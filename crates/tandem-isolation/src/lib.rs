//! A safe boundary around the optional external Sandboxie installation.
use std::{io, net::SocketAddr, path::Path};
#[cfg(any(windows, test))]
mod config;

// This is the only module permitted to contain unsafe Windows ABI calls.
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::{Driver, Process, elevate, installation};
#[cfg(windows)]
mod session;
#[cfg(windows)]
pub use session::{Session, supervise};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Adds a dedicated, default-deny box without changing existing box rules.
/// The caller owns the configuration transaction and must restore its baseline.
pub fn policy(
    original: &[u8],
    name: &str,
    root: &Path,
    work: &Path,
    control: &Path,
    allowed: &[SocketAddr],
) -> io::Result<Vec<u8>> {
    if !name.starts_with("Tandem_")
        || name.len() != 23
        || !name[7..].bytes().all(|b| b.is_ascii_hexdigit())
        || allowed.is_empty()
        || allowed.len() > 3
        || allowed
            .iter()
            .any(|a| !a.is_ipv4() || !a.ip().is_loopback() || a.port() == 0)
    {
        return Err(invalid(
            "requires a dedicated box and explicit IPv4 loopback gateway ports",
        ));
    }
    let path = |p: &Path| -> io::Result<String> {
        let value = p
            .to_str()
            .ok_or_else(|| invalid("non-Unicode isolation path"))?;
        if value.is_empty()
            || value
                .chars()
                .any(|c| c.is_control() || matches!(c, '*' | '?' | ',' | '[' | ']'))
        {
            return Err(invalid("isolation path contains configuration syntax"));
        }
        Ok(value.replace('/', "\\"))
    };
    let (root, work, control) = (path(root)?, path(work)?, path(control)?);
    let unicode = original.starts_with(&[255, 254]);
    let text = if unicode {
        if !original.len().is_multiple_of(2) {
            return Err(invalid("truncated UTF-16 configuration"));
        }
        String::from_utf16(
            &original[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&v| u16::from_le_bytes(v))
                .collect::<Vec<_>>(),
        )
        .map_err(|_| invalid("invalid UTF-16 configuration"))?
    } else {
        std::str::from_utf8(original)
            .map_err(|_| invalid("configuration must be UTF-8 or UTF-16LE"))?
            .to_owned()
    };
    let mut globals = 0;
    let mut in_global = false;
    let mut wfp = 0;
    let mut result = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_global = trimmed.eq_ignore_ascii_case("[GlobalSettings]");
            if trimmed.eq_ignore_ascii_case(&format!("[{name}]")) {
                return Err(invalid("dedicated sandbox already exists"));
            }
            if in_global {
                globals += 1;
            }
        }
        if in_global
            && trimmed
                .split_once('=')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("NetworkEnableWFP"))
        {
            wfp += 1;
            if wfp > 1 {
                return Err(invalid("ambiguous WFP setting"));
            }
            result.push_str("NetworkEnableWFP=y\r\n");
        } else {
            result.push_str(line);
            result.push_str("\r\n");
        }
    }
    if globals != 1 {
        return Err(invalid("requires one unambiguous GlobalSettings section"));
    }
    if wfp == 0 {
        let offset = result
            .lines()
            .scan(0, |offset, line| {
                let start = *offset;
                *offset += line.len() + 2;
                Some((start, line))
            })
            .find(|(_, line)| line.trim().eq_ignore_ascii_case("[GlobalSettings]"))
            .map(|(offset, line)| offset + line.len() + 2)
            .unwrap();
        result.insert_str(offset, "NetworkEnableWFP=y\r\n");
    }
    result.push_str(&format!("\r\n[{name}]\r\nEnabled=y\r\nConfigLevel=10\r\nFileRootPath={root}\r\nDropAdminRights=y\r\nBlockNetworkFiles=y\r\nAllowNetworkAccess=y\r\nPromptForInternetAccess=n\r\nOpenFilePath={work}\\*\r\nClosedFilePath={control}\\*\r\nNetworkAccess=*,Block\r\n"));
    for addr in allowed {
        result.push_str(&format!(
            "NetworkAccess=*,Allow;Port={};Address={};Protocol=TCP\r\n",
            addr.port(),
            addr.ip()
        ));
    }
    Ok(if unicode {
        std::iter::once(0xfeff)
            .chain(result.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        result.into_bytes()
    })
}
