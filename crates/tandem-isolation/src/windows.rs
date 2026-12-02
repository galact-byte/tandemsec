use std::{
    io,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::NtOpenFile,
        System::IO::NtDeviceIoControlFile,
    },
    Win32::{
        Foundation::{CloseHandle, HANDLE, UNICODE_STRING},
        System::{IO::IO_STATUS_BLOCK, Threading::WaitForSingleObject},
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this handle was returned by an owning Windows API call.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// An independently opened kernel driver handle; no Sandboxie DLL is loaded.
pub struct Driver(Handle);
impl Driver {
    pub fn open() -> io::Result<Self> {
        let mut path = "\\Device\\SandboxieDriverApi"
            .encode_utf16()
            .collect::<Vec<_>>();
        let mut unicode = UNICODE_STRING {
            Length: (path.len() * 2) as u16,
            MaximumLength: (path.len() * 2) as u16,
            Buffer: path.as_mut_ptr(),
        };
        let attrs = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: &mut unicode,
            Attributes: 0x40,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        let mut ios = IO_STATUS_BLOCK::default();
        // SAFETY: all pointers are live for the call; the device path is counted,
        // and synchronous IO retains no caller-owned buffers after completion.
        let status = unsafe { NtOpenFile(&mut handle, 0x120089, &attrs, &mut ios, 7, 0x20) };
        check(status)?;
        Ok(Self(Handle(handle)))
    }

    fn request(&self, args: &[u64; 8]) -> io::Result<()> {
        let mut ios = IO_STATUS_BLOCK::default();
        // SAFETY: only this module creates request arrays; every encoded pointer
        // references a live, suitably sized buffer. The device is synchronous.
        let status = unsafe {
            NtDeviceIoControlFile(
                self.0.0,
                ptr::null_mut(),
                None,
                ptr::null(),
                &mut ios,
                0x222007,
                args.as_ptr().cast(),
                64,
                ptr::null_mut(),
                0,
            )
        };
        if status == 0x103 {
            // SAFETY: wait for this synchronous handle before stack buffers expire.
            if unsafe { WaitForSingleObject(self.0.0, u32::MAX) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: completed IO supplies the NTSTATUS member of this union.
            check(unsafe { ios.Anonymous.Status })
        } else {
            check(status)
        }
    }

    pub fn version(&self) -> io::Result<String> {
        let mut buffer = [0u16; 16];
        self.request(&[0x12340001, buffer.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0])?;
        String::from_utf16(&buffer[..buffer.iter().position(|v| *v == 0).unwrap_or(16)])
            .map_err(io::Error::other)
    }

    pub fn wfp_enabled(&self) -> io::Result<bool> {
        let mut flags = 0u32;
        self.request(&[0x12340044, 0, &mut flags as *mut u32 as u64, 4, 0, 0, 0, 0])?;
        Ok(flags & 1 != 0)
    }

    pub fn process_box(&self, pid: u32) -> io::Result<Option<String>> {
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero PID is not an isolation identity",
            ));
        }
        let mut buffer = [0u16; 34];
        let mut name = UNICODE_STRING {
            Length: 0,
            MaximumLength: 68,
            Buffer: buffer.as_mut_ptr(),
        };
        match self.request(&[
            0x12340007,
            pid as u64,
            &mut name as *mut UNICODE_STRING as u64,
            0,
            0,
            0,
            0,
            0,
        ]) {
            Ok(()) => {
                if name.Length > 68 || !name.Length.is_multiple_of(2) {
                    return Err(io::Error::other("invalid kernel box name length"));
                }
                let text = String::from_utf16(&buffer[..usize::from(name.Length) / 2])
                    .map_err(io::Error::other)?;
                Ok((!text.is_empty()).then_some(text))
            }
            Err(e) if e.raw_os_error() == Some(0xc000000bu32 as i32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn configuration_path(&self) -> io::Result<PathBuf> {
        let section = [0u16; 66];
        let mut setting = [0u16; 66];
        for (target, value) in setting.iter_mut().zip("IniLocation".encode_utf16()) {
            *target = value;
        }
        let mut buffer = [0u16; 32760];
        let mut output = UNICODE_STRING {
            Length: 0,
            MaximumLength: (buffer.len() * 2) as u16,
            Buffer: buffer.as_mut_ptr(),
        };
        let mut index = 0u32;
        self.request(&[
            0x1234000f,
            section.as_ptr() as u64,
            setting.as_ptr() as u64,
            &mut index as *mut u32 as u64,
            &mut output as *mut UNICODE_STRING as u64,
            0,
            0,
            0,
        ])?;
        let value = String::from_utf16(
            &buffer[..buffer.iter().position(|v| *v == 0).unwrap_or(buffer.len())],
        )
        .map_err(io::Error::other)?;
        let path = match value.as_str() {
            "H" => installation()?.join("Sandboxie.ini"),
            "W" => {
                // SAFETY: the supplied size is the full writable UTF-16 buffer.
                let count = unsafe {
                    windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW(
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                    )
                } as usize;
                if count == 0 || count >= buffer.len() {
                    return Err(io::Error::last_os_error());
                }
                PathBuf::from(String::from_utf16(&buffer[..count]).map_err(io::Error::other)?)
                    .join("Sandboxie.ini")
            }
            _ => PathBuf::from(value.strip_prefix("\\??\\").unwrap_or(&value)),
        };
        if !path.is_absolute() || !path.is_file() {
            return Err(io::Error::other(
                "driver returned invalid configuration path",
            ));
        }
        Ok(path)
    }

    /// Rebuild kernel WFP policy after a configuration transaction.
    pub fn reconfigure(&self) -> io::Result<()> {
        self.request(&[0x12340010, u32::MAX as u64, 1, 0, 0, 0, 0, 0])
    }
}
fn check(status: i32) -> io::Result<()> {
    if status < 0 {
        Err(io::Error::from_raw_os_error(status))
    } else {
        Ok(())
    }
}

/// Keeps the original process object alive, preventing PID reuse in supervision.
pub struct Process(Handle);
// SAFETY: this wrapper owns an immutable kernel process handle. Its only shared
// operations are documented thread-safe wait/query calls; CloseHandle runs once.
unsafe impl Send for Process {}
// SAFETY: no shared mutable user-mode buffers or process mutation is exposed.
unsafe impl Sync for Process {}
impl Process {
    pub fn open(pid: u32) -> io::Result<Self> {
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero owner PID",
            ));
        }
        // SAFETY: no pointers; returned process handle has query/wait rights only.
        let handle =
            unsafe { windows_sys::Win32::System::Threading::OpenProcess(0x101000, 0, pid) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(Handle(handle)))
        }
    }
    pub fn running(&self) -> io::Result<bool> {
        // SAFETY: owned live process handle, with SYNCHRONIZE rights.
        match unsafe { WaitForSingleObject(self.0.0, 0) } {
            0 => Ok(false),
            0x102 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }
    pub fn creation_time(&self) -> io::Result<u64> {
        use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
        let (mut creation, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: all FILETIME outputs are allocated and this handle has query rights.
        if unsafe { GetProcessTimes(self.0.0, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
    }
}

fn wide(path: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut text = path.encode_wide().collect::<Vec<_>>();
    if text.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in Windows argument",
        ));
    }
    text.push(0);
    Ok(text)
}

/// Starts only this program's dedicated supervisor, never a shell command.
pub fn elevate(exe: &Path, ticket: &Path) -> io::Result<Process> {
    use windows_sys::Win32::UI::Shell::{SHELLEXECUTEINFOW, ShellExecuteExW};
    if !exe.is_file()
        || !ticket.is_file()
        || !ticket.is_absolute()
        || ticket
            .to_string_lossy()
            .chars()
            .any(|c| c == '"' || c.is_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid supervisor ticket",
        ));
    }
    let file = wide(exe.as_os_str())?;
    let args = wide(std::ffi::OsStr::new(&format!(
        "__isolation-supervisor \"{}\"",
        ticket.display()
    )))?;
    let verb = wide(std::ffi::OsStr::new("runas"))?;
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: 0x40 | 0x100,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    // SAFETY: string buffers live through the synchronous call; NOCLOSEPROCESS
    // transfers an owning process handle, not a borrowed application handle.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other("supervisor returned no process handle"));
    }
    Ok(Process(Handle(info.hProcess)))
}

/// Resolve the installed driver's directory instead of embedding a local path.
pub fn installation() -> io::Result<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };
    let key = wide(std::ffi::OsStr::new(
        "SYSTEM\\CurrentControlSet\\Services\\SbieDrv",
    ))?;
    let value = wide(std::ffi::OsStr::new("ImagePath"))?;
    let mut buffer = [0u16; 32768];
    let mut bytes = (buffer.len() * 2) as u32;
    // SAFETY: the output buffer length is in bytes and covers the full allocation.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let path =
        String::from_utf16(&buffer[..buffer.iter().position(|v| *v == 0).unwrap_or(buffer.len())])
            .map_err(io::Error::other)?;
    let path = path
        .trim_matches('"')
        .strip_prefix("\\??\\")
        .unwrap_or(path.trim_matches('"'));
    let home = Path::new(path)
        .parent()
        .ok_or_else(|| io::Error::other("driver path has no parent"))?;
    if !home.join("Start.exe").is_file() || !home.join("SbieIni.exe").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Sandboxie command line tools not installed next to driver",
        ));
    }
    Ok(home.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_monitor_uses_an_independent_live_process_handle() {
        let owner = Process::open(std::process::id()).unwrap();
        assert!(owner.running().unwrap());
        assert!(owner.creation_time().unwrap() > 0);
        assert!(Process::open(0).is_err());
    }
    #[test]
    #[ignore = "requires installed Sandboxie; registry is read-only"]
    fn service_installation_resolves_existing_external_binaries() {
        let home = installation().unwrap();
        assert!(home.join("Start.exe").is_file());
        assert!(home.join("SbieIni.exe").is_file());
        assert!(
            Driver::open()
                .unwrap()
                .configuration_path()
                .unwrap()
                .is_file()
        );
    }
}
