use std::{
    io::{self, Read},
    net::SocketAddr,
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use crate::{Operation, Result, error::invalid};
use serde_json::{Value, json};

#[derive(Debug, Clone, Default)]
pub struct ScanCancellation(Arc<AtomicBool>);
impl ScanCancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    /// Reuse bounded output collection for a host-supplied isolation wrapper.
    pub fn output(&self, command: &mut Command) -> io::Result<Output> {
        if self.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "scan cancelled before wrapper launch",
            ));
        }
        output(command, self)
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    #[test]
    fn pre_cancelled_wrapper_never_spawns_its_program() {
        let signal = ScanCancellation::default();
        signal.cancel();
        let error = signal
            .output(&mut Command::new("nonexistent-isolation-wrapper"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
}

#[derive(Debug, Clone)]
pub struct DdddScanOptions {
    pub scan_type: String,
    pub host_discovery: String,
    pub poc: bool,
    pub brute: bool,
    pub host_bind: bool,
    pub subdomains: bool,
    pub paths: bool,
    pub concurrency: u32,
    pub oob_service: Option<String>,
    pub headless: bool,
    pub code: bool,
}
impl Default for DdddScanOptions {
    fn default() -> Self {
        Self {
            scan_type: "tcp".into(),
            host_discovery: "none".into(),
            poc: true,
            brute: true,
            host_bind: true,
            subdomains: false,
            paths: true,
            concurrency: 32,
            oob_service: None,
            headless: false,
            code: false,
        }
    }
}
impl DdddScanOptions {
    pub fn from_json(value: &Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| invalid("dddd options", "", "expected an object"))?;
        let mut result = Self::default();
        for (key, value) in object {
            match key.as_str() {
                "scan_type" | "host_discovery" => {
                    let text = value
                        .as_str()
                        .ok_or_else(|| invalid("dddd options", key, "expected a string"))?;
                    if key == "scan_type" {
                        result.scan_type = text.into();
                    } else {
                        result.host_discovery = text.into();
                    }
                }
                "oob_service" => {
                    if !value.is_null() {
                        result.oob_service = Some(
                            value
                                .as_str()
                                .ok_or_else(|| {
                                    invalid("dddd options", key, "expected a service name")
                                })?
                                .into(),
                        );
                    }
                }
                "concurrency" => {
                    result.concurrency = value
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| {
                            invalid("dddd options", key, "expected a positive integer")
                        })?;
                }
                "poc" | "brute" | "host_bind" | "subdomains" | "paths" | "headless" | "code" => {
                    let enabled = value
                        .as_bool()
                        .ok_or_else(|| invalid("dddd options", key, "expected a boolean"))?;
                    match key.as_str() {
                        "poc" => result.poc = enabled,
                        "brute" => result.brute = enabled,
                        "host_bind" => result.host_bind = enabled,
                        "subdomains" => result.subdomains = enabled,
                        "headless" => result.headless = enabled,
                        "code" => result.code = enabled,
                        _ => result.paths = enabled,
                    }
                }
                _ => {
                    return Err(invalid(
                        "dddd options",
                        key,
                        "unknown option; raw arguments and external services are not accepted",
                    ));
                }
            }
        }
        result.validate()?;
        Ok(result)
    }

    pub fn operation(&self) -> Operation {
        if self.poc || self.brute {
            Operation::Exploit
        } else {
            Operation::ActiveScan
        }
    }

    pub fn requires_isolation(&self) -> bool {
        self.headless || self.code
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.requires_isolation() && !self.poc {
            return Err(invalid(
                "dddd options",
                "",
                "headless/code require enabled POC checks",
            ));
        }
        if !matches!(self.scan_type.as_str(), "tcp" | "syn")
            || !matches!(self.host_discovery.as_str(), "none" | "icmp" | "tcp")
            || !(1..=64).contains(&self.concurrency)
        {
            return Err(invalid(
                "dddd options",
                "",
                "scan_type must be tcp/syn; host_discovery none/icmp/tcp; concurrency 1..64 (scan gate connection limit)",
            ));
        }
        if self.oob_service.as_ref().is_some_and(|s| {
            !self.poc || s.trim().is_empty() || s.len() > 128 || s.chars().any(char::is_control)
        }) {
            return Err(invalid(
                "dddd options",
                "oob_service",
                "requires an OOB service name and enabled POC checks",
            ));
        }
        Ok(())
    }

    pub(crate) fn json(&self) -> Value {
        json!({"scan_type":self.scan_type,"host_discovery":self.host_discovery,"poc":self.poc,"brute":self.brute,"host_bind":self.host_bind,"subdomains":self.subdomains,"paths":self.paths,"concurrency":self.concurrency,"oob_service":self.oob_service,"headless":self.headless,"code":self.code})
    }

    pub(crate) fn arguments(&self, command: &mut Command) {
        command.args(["-st", &self.scan_type]);
        for flag in ["-tst", "-tc", "-wt", "-gpt"] {
            command.arg(flag).arg(self.concurrency.to_string());
        }
        if !self.poc {
            command.arg(if self.brute { "-no-web-poc" } else { "-no-poc" });
        }
        for (disabled, flag) in [
            (!self.brute, "-no-brute"),
            (!self.host_bind, "-no-host-bind"),
            (!self.subdomains, "-no-subdomain-brute"),
            (!self.paths, "-no-dir"),
        ] {
            if disabled {
                command.arg(flag);
            }
        }
        for (enabled, flag) in [(self.headless, "-headless"), (self.code, "-code")] {
            if enabled {
                command.arg(flag);
            }
        }
        match self.host_discovery.as_str() {
            "icmp" => {
                command.arg("-ping");
            }
            "tcp" => {
                command.args(["-tp", "-no-icmp-ping"]);
            }
            _ => {}
        }
    }
}

/// A trusted host adapter that owns confinement, cancellation and child cleanup.
/// Never construct an adapter from scanner output or model-provided arguments.
/// An error is terminal: the caller must not retry outside the isolation boundary.
pub trait ScanIsolation: Send + Sync {
    fn output(&self, command: &mut Command, cancellation: &ScanCancellation) -> io::Result<Output>;
}

// No Debug implementation: the per-run token must not enter logs.
pub struct ControlledScan {
    pub gate: SocketAddr,
    pub options: DdddScanOptions,
    pub cancellation: ScanCancellation,
    pub(crate) token: String,
    pub(crate) oob: Option<(SocketAddr, String, String)>,
    pub(crate) isolation: Option<Arc<dyn ScanIsolation>>,
}
impl ControlledScan {
    pub fn new(
        gate: SocketAddr,
        token: String,
        options: DdddScanOptions,
        cancellation: ScanCancellation,
    ) -> Result<Self> {
        options.validate()?;
        if !gate.ip().is_loopback()
            || gate.port() == 0
            || token.len() < 32
            || token.len() > 256
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(invalid(
                "scan gate",
                "",
                "requires a nonzero loopback endpoint and a 32..256 byte visible ASCII secret",
            ));
        }
        Ok(Self {
            gate,
            token,
            options,
            cancellation,
            oob: None,
            isolation: None,
        })
    }

    pub fn with_isolation(mut self, executor: Arc<dyn ScanIsolation>) -> Self {
        self.isolation = Some(executor);
        self
    }

    pub fn with_oob_gate(
        mut self,
        gate: SocketAddr,
        token: String,
        endpoint: String,
    ) -> Result<Self> {
        if self.options.oob_service.is_none()
            || !gate.ip().is_loopback()
            || gate.port() == 0
            || token.len() < 32
            || token.len() > 256
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(invalid(
                "OOB gate",
                "",
                "requires an enabled OOB service and a nonzero loopback endpoint with a 32..256 byte visible ASCII secret",
            ));
        }
        let url =
            url::Url::parse(&endpoint).map_err(|_| invalid("OOB server", "", "invalid URL"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(invalid(
                "OOB server",
                "",
                "requires an HTTP(S) origin without credentials, query or fragment",
            ));
        }
        self.oob = Some((gate, token, endpoint));
        Ok(self)
    }
}

// dddd's machine-readable output is a separate file. Drain human logs while
// retaining only a bounded tail, so a blocked pipe cannot prevent cancellation.
fn capture(mut reader: impl Read) -> io::Result<Vec<u8>> {
    const LIMIT: usize = 64 * 1024;
    let mut tail = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let size = reader.read(&mut buffer)?;
        if size == 0 {
            return Ok(tail);
        }
        tail.extend_from_slice(&buffer[..size]);
        if tail.len() > LIMIT {
            tail.drain(..tail.len() - LIMIT);
        }
    }
}

pub(crate) fn output(command: &mut Command, cancellation: &ScanCancellation) -> io::Result<Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let out = thread::spawn(move || capture(stdout));
    let err = thread::spawn(move || capture(stderr));
    let status = loop {
        if cancellation.is_cancelled() {
            let _ = child.kill();
            break child.wait();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error);
            }
        }
    };
    let stdout = out
        .join()
        .map_err(|_| io::Error::other("scanner stdout reader panicked"))?;
    let stderr = err
        .join()
        .map_err(|_| io::Error::other("scanner stderr reader panicked"))?;
    Ok(Output {
        status: status?,
        stdout: stdout?,
        stderr: stderr?,
    })
}
