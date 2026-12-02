use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

fn open_file(path: &Path, write: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    options.open(path)
}

pub(crate) struct Configuration<'a> {
    path: PathBuf,
    lease: Option<File>,
    original: Vec<u8>,
    expected: Vec<u8>,
    reload: &'a dyn Fn() -> io::Result<()>,
    changed: bool,
}
impl<'a> Configuration<'a> {
    pub fn open(path: &Path, reload: &'a dyn Fn() -> io::Result<()>) -> io::Result<Self> {
        let mut file = open_file(path, false)?;
        let mut original = Vec::new();
        file.read_to_end(&mut original)?;
        Ok(Self {
            path: path.into(),
            lease: Some(file),
            expected: original.clone(),
            original,
            reload,
            changed: false,
        })
    }
    pub fn original(&self) -> &[u8] {
        &self.original
    }
    /// Preserve deny rules if descendants could not be conclusively stopped.
    // Only the Windows session uses this; non-Windows builds compile the module for tests alone.
    #[cfg(windows)]
    pub fn retain_applied(&mut self) {
        self.changed = false;
    }
    fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        // The driver opens with FILE_SHARE_READ, so retaining a write handle
        // during reload would reject the kernel reader. Compare at both gaps.
        self.lease.take();
        let mut file = open_file(&self.path, true)?;
        let mut current = Vec::new();
        file.read_to_end(&mut current)?;
        if current != self.expected {
            return Err(io::Error::other(
                "configuration changed concurrently; refusing overwrite",
            ));
        }
        self.changed = true;
        let written = (|| {
            file.seek(SeekFrom::Start(0))?;
            file.write_all(bytes)?;
            file.set_len(bytes.len() as u64)?;
            file.sync_all()
        })();
        file.seek(SeekFrom::Start(0))?;
        self.expected.clear();
        file.read_to_end(&mut self.expected)?;
        drop(file);
        let mut lease = open_file(&self.path, false)?;
        let mut current = Vec::new();
        lease.read_to_end(&mut current)?;
        self.lease = Some(lease);
        if current != self.expected {
            return Err(io::Error::other(
                "configuration changed before reload; refusing overwrite",
            ));
        }
        written
    }
    pub fn apply(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.replace(bytes)?;
        (self.reload)()
    }
    pub fn restore(&mut self) -> io::Result<()> {
        if !self.changed {
            return Ok(());
        }
        self.replace(&self.original.clone())?;
        (self.reload)()?;
        if self.expected != self.original {
            return Err(io::Error::other("configuration rollback byte mismatch"));
        }
        self.changed = false;
        Ok(())
    }
}
impl Drop for Configuration<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            eprintln!("isolation configuration rollback failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[test]
    fn applied_configuration_is_visible_and_drop_restores_exact_bytes() {
        let path =
            std::env::temp_dir().join(format!("isolation-config-{}.ini", uuid::Uuid::now_v7()));
        let baseline = b"[GlobalSettings]\r\n; original\r\n";
        std::fs::write(&path, baseline).unwrap();
        let reloads = Cell::new(0);
        {
            let reload = || {
                reloads.set(reloads.get() + 1);
                Ok(())
            };
            let mut config = Configuration::open(&path, &reload).unwrap();
            assert_eq!(config.original(), baseline);
            config.apply(b"modified\r\n").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"modified\r\n");
        }
        assert_eq!(std::fs::read(&path).unwrap(), baseline);
        assert_eq!(reloads.get(), 2);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    #[cfg(windows)]
    fn kernel_reader_can_open_using_its_actual_read_only_share_mode() {
        use std::os::windows::fs::OpenOptionsExt;
        let path =
            std::env::temp_dir().join(format!("isolation-config-{}.ini", uuid::Uuid::now_v7()));
        std::fs::write(&path, b"baseline").unwrap();
        {
            let reload = || {
                OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .open(&path)
                    .map(drop)
            };
            let mut config = Configuration::open(&path, &reload).unwrap();
            config.apply(b"new").unwrap();
            config.restore().unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"baseline");
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn failed_kernel_reload_does_not_leave_the_new_configuration_installed() {
        let path =
            std::env::temp_dir().join(format!("isolation-config-{}.ini", uuid::Uuid::now_v7()));
        std::fs::write(&path, b"baseline").unwrap();
        let calls = Cell::new(0);
        let reload = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err(io::Error::other("reload refused"))
            } else {
                Ok(())
            }
        };
        {
            let mut config = Configuration::open(&path, &reload).unwrap();
            assert!(config.apply(b"new").is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"baseline");
        assert_eq!(calls.get(), 2);
        std::fs::remove_file(path).unwrap();
    }
}
