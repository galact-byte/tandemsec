//! `tandemsec android`: trust the proxy CA on a rooted emulator and point its
//! global HTTP proxy at tandemsec, then undo both.
//!
//! Apps on Android 7 and later ignore user-installed CAs, so the CA goes into
//! the system store. That directory sits on a read-only partition: a tmpfs
//! filled with a copy of it is mounted on top, so a device restart also undoes
//! the change. Android 14 reads CAs from the Conscrypt APEX instead, which
//! this does not handle.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::{Args, Subcommand};
use tandem_proxy::{LocalCa, android_cert_name};

use crate::{Result, find_on_path};

const CACERTS: &str = "/system/etc/security/cacerts";
const STAGING: &str = "/data/local/tmp";
/// API level of Android 14.
const CONSCRYPT_APEX_SDK: u32 = 34;
const INSTALLED: &str = "tandemsec-ca-installed";
const REMOVED: &str = "tandemsec-ca-removed";

#[derive(Args)]
pub(crate) struct DeviceArgs {
    /// adb executable [default: adb on PATH; MuMu ships one in nx_main]
    #[arg(long)]
    adb: Option<PathBuf>,
    /// Device serial; a host:port serial is connected first
    #[arg(long)]
    device: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum AndroidCmd {
    /// Trust the proxy CA as a system CA and set the global HTTP proxy (root needed)
    Setup {
        #[command(flatten)]
        device: DeviceArgs,
        /// Proxy host as seen from the device; 10.0.2.2 is the computer on emulators
        #[arg(long, default_value = "10.0.2.2")]
        host: String,
        #[arg(long, default_value_t = 8899)]
        port: u16,
    },
    /// Clear the HTTP proxy and remove the CA again
    Restore {
        #[command(flatten)]
        device: DeviceArgs,
    },
}

pub(crate) fn android_cmd(data: &Path, cmd: AndroidCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        AndroidCmd::Setup { device, host, port } => setup(data, device, &host, port, out),
        AndroidCmd::Restore { device } => restore(data, device, out),
    }
}

fn setup(
    data: &Path,
    device: DeviceArgs,
    host: &str,
    port: u16,
    out: &mut dyn Write,
) -> Result<()> {
    check_host(host)?;
    let ca = LocalCa::load_or_create(&data.join("ca"))?;
    let name = android_cert_name(ca.cert_der())?;
    let adb = Adb::connect(device)?;
    let sdk = adb.sdk()?;
    if sdk >= CONSCRYPT_APEX_SDK {
        return Err(format!(
            "the device runs Android 14 or later (API {sdk}), which reads CAs from the \
             Conscrypt APEX; only Android 7 to 13 are supported"
        )
        .into());
    }
    adb.require_root()?;

    let cert = ca.cert_path();
    let cert = cert.to_str().ok_or("the CA path is not valid UTF-8")?;
    adb.run(&["push", cert, &format!("{STAGING}/{name}")])?;
    let reply = adb.su(&install_script(&name))?;
    if !reply.contains(INSTALLED) {
        return Err(format!("could not install the CA: {}", reply.trim()).into());
    }
    adb.shell(&format!("settings put global http_proxy {host}:{port}"))?;

    writeln!(
        out,
        "Installed the proxy CA as {CACERTS}/{name} (Android API {sdk})."
    )?;
    writeln!(out, "HTTP proxy: {host}:{port}")?;
    writeln!(
        out,
        "Start `tandemsec proxy -p <project> --port {port}`, then restart the app to capture it."
    )?;
    writeln!(
        out,
        "Undo with `tandemsec android restore`; restarting the device also removes the CA."
    )?;
    Ok(())
}

fn restore(data: &Path, device: DeviceArgs, out: &mut dyn Write) -> Result<()> {
    let ca = LocalCa::load_or_create(&data.join("ca"))?;
    let name = android_cert_name(ca.cert_der())?;
    let adb = Adb::connect(device)?;
    adb.shell("settings delete global http_proxy")?;
    adb.require_root()?;
    let reply = adb.su(&restore_script(&name))?;
    if !reply.contains(REMOVED) {
        return Err(format!("the CA is still installed: {}", reply.trim()).into());
    }
    writeln!(
        out,
        "Cleared the HTTP proxy and removed the proxy CA; the device is restored."
    )?;
    Ok(())
}

/// The host ends up in a device shell command, so only plain host names and
/// IPv4 addresses pass.
fn check_host(host: &str) -> Result<()> {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    if host.is_empty() || !host.chars().all(plain) {
        return Err(format!("invalid proxy host {host:?}: use a host name or IPv4 address").into());
    }
    Ok(())
}

/// Mounts the tmpfs copy unless an earlier run already did, then adds the CA.
/// `name` is hex from `android_cert_name`, so it needs no quoting.
fn install_script(name: &str) -> String {
    let copy = format!("{STAGING}/tandemsec-cacerts");
    [
        "set -e".to_owned(),
        format!(
            "if ! grep -q \" {CACERTS} tmpfs \" /proc/mounts; then rm -rf {copy}; mkdir {copy}; \
             cp {CACERTS}/* {copy}/; mount -t tmpfs tmpfs {CACERTS}; cp {copy}/* {CACERTS}/; \
             rm -rf {copy}; fi"
        ),
        format!("cp {STAGING}/{name} {CACERTS}/{name}"),
        format!("rm -f {STAGING}/{name}"),
        format!("chown root:root {CACERTS}/*"),
        format!("chmod 644 {CACERTS}/*"),
        format!("chcon u:object_r:system_file:s0 {CACERTS}/*"),
        format!("test -f {CACERTS}/{name} && echo {INSTALLED}"),
    ]
    .join("; ")
}

/// Unmounts only a tmpfs that holds our CA, so another tool's overlay stays.
fn restore_script(name: &str) -> String {
    [
        format!(
            "if grep -q \" {CACERTS} tmpfs \" /proc/mounts && [ -f {CACERTS}/{name} ]; then \
             umount {CACERTS}; fi"
        ),
        format!("rm -f {STAGING}/{name}"),
        format!("[ -f {CACERTS}/{name} ] || echo {REMOVED}"),
    ]
    .join("; ")
}

struct Adb {
    binary: PathBuf,
    serial: Option<String>,
}

impl Adb {
    fn connect(device: DeviceArgs) -> Result<Self> {
        let binary = match device.adb {
            Some(path) if path.is_file() => path,
            Some(path) => return Err(format!("adb not found at {}", path.display()).into()),
            None => find_on_path("adb")
                .ok_or("adb not found on PATH; pass --adb (MuMu ships one in nx_main)")?,
        };
        let adb = Self {
            binary,
            serial: device.device,
        };
        if let Some(serial) = adb.serial.as_deref()
            && serial.contains(':')
        {
            // `adb connect` exits 0 even when it cannot connect.
            let reply = adb.raw(&["connect", serial])?;
            if !reply.contains("connected to") {
                return Err(format!("adb connect {serial}: {}", reply.trim()).into());
            }
        }
        Ok(adb)
    }

    fn raw(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", self.binary.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "adb {} failed: {} {}",
                args.join(" "),
                stderr.trim(),
                stdout.trim()
            )
            .into());
        }
        Ok(stdout)
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let mut all = Vec::with_capacity(args.len() + 2);
        if let Some(serial) = &self.serial {
            all.extend(["-s", serial.as_str()]);
        }
        all.extend_from_slice(args);
        self.raw(&all)
    }

    /// adb joins its arguments into one device shell command line anyway.
    fn shell(&self, command: &str) -> Result<String> {
        self.run(&["shell", command])
    }

    fn su(&self, script: &str) -> Result<String> {
        debug_assert!(!script.contains('\''));
        self.shell(&format!("su -c '{script}'"))
    }

    fn sdk(&self) -> Result<u32> {
        let reply = self.shell("getprop ro.build.version.sdk")?;
        reply
            .trim()
            .parse()
            .map_err(|_| format!("unexpected Android API level {:?}", reply.trim()).into())
    }

    fn require_root(&self) -> Result<()> {
        match self.shell("su -c id") {
            Ok(reply) if reply.contains("uid=0") => Ok(()),
            Ok(reply) => Err(format!("su did not give root: {}", reply.trim()).into()),
            Err(e) => {
                Err(format!("the device needs root (su) for the system CA store: {e}").into())
            }
        }
    }
}
