//! Task-lifetime native TCP/UDP relay. The scanner sends one bounded JSON
//! handshake, then TCP bytes or big-endian u16-length UDP frames. No fallback
//! or arbitrary HTTP CONNECT: URL-authorized traffic uses the existing proxy.
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tandem_project::{Decision, Operation, Project, ToolConnection};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    process::Command,
    sync::{Semaphore, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{ProxyError, raw_probe::SynProbe};

const HEADER_LIMIT: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 64;
const MAX_DATAGRAM: usize = 65_507;

pub struct ScanGateConfig {
    pub listener: std::net::TcpListener,
    pub project: Project,
    pub tool: String,
    /// Random per-run secret, at least 32 bytes. Never included in audit data.
    pub token: String,
    /// Minimum operation chosen by the host, never downgraded by the child.
    pub operation: tandem_project::Operation,
    /// The fixed patched dddd-next binary used for isolated raw SYN batches.
    pub raw_probe_binary: Option<std::path::PathBuf>,
}

pub struct ScanGateHandle {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    worker: JoinHandle<()>,
}

pub async fn start_scan_gate(config: ScanGateConfig) -> Result<ScanGateHandle, ProxyError> {
    config.project.ensure_active()?;
    let addr = config.listener.local_addr()?;
    if !addr.ip().is_loopback()
        || config.token.len() < 32
        || !matches!(
            config.operation,
            tandem_project::Operation::ActiveScan | tandem_project::Operation::Exploit
        )
    {
        return Err(ProxyError::InvalidRequest(
            "scan gate requires loopback and a per-run secret of at least 32 bytes".into(),
        ));
    }
    config.listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(config.listener)?;
    let project = Arc::new(Mutex::new(config.project));
    let token = Arc::new(config.token);
    let tool = Arc::new(config.tool);
    let operation = config.operation;
    let raw_probe_binary = Arc::new(config.raw_probe_binary);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let (stop, mut stopped) = oneshot::channel();
    let worker = tokio::spawn(async move {
        let mut tunnels = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = tunnels.join_next(), if !tunnels.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break };
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    if !peer.ip().is_loopback() { continue }
                    let (project, token, tool, raw_probe_binary) = (Arc::clone(&project), Arc::clone(&token), Arc::clone(&tool), Arc::clone(&raw_probe_binary));
                    tunnels.spawn(async move {
                        let _slot = slot;
                        // Neither raw handshake content nor protocol payloads are logged.
                        let _ = relay(stream, project, &token, &tool, raw_probe_binary.as_ref().as_deref(), operation).await;
                    });
                }
            }
        }
        tunnels.abort_all();
        while tunnels.join_next().await.is_some() {}
    });
    Ok(ScanGateHandle {
        addr,
        stop: Some(stop),
        worker,
    })
}

impl ScanGateHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.worker).await;
    }
}

impl Drop for ScanGateHandle {
    fn drop(&mut self) {
        // Aborting the owner drops its JoinSet, cancelling every open tunnel.
        self.worker.abort();
    }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "scan connection denied")
}

pub(crate) fn authenticates(actual: &str, expected: &str) -> bool {
    actual.len() == expected.len()
        && actual
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

struct Request {
    network: String,
    host: String,
    port: u16,
    operation: Operation,
    syn: Option<SynProbe>,
}

async fn handshake(reader: &mut BufReader<TcpStream>, token: &str) -> io::Result<Request> {
    let mut bytes = Vec::new();
    (&mut *reader)
        .take(HEADER_LIMIT as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() > HEADER_LIMIT || bytes.last() != Some(&b'\n') {
        return Err(denied());
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if !authenticates(value["token"].as_str().ok_or_else(denied)?, token) {
        return Err(denied());
    }
    let operation = match value["operation"].as_str() {
        Some("active_scan") => Operation::ActiveScan,
        Some("exploit") => Operation::Exploit,
        _ => return Err(denied()),
    };
    let network = value["network"].as_str().ok_or_else(denied)?.to_owned();
    let port = value["port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(denied)?;
    if !match network.as_str() {
        "tcp" | "udp" => port != 0,
        "icmp" | "syn" => port == 0,
        _ => false,
    } {
        return Err(denied());
    }
    Ok(Request {
        network: network.clone(),
        host: value["host"].as_str().ok_or_else(denied)?.to_owned(),
        port,
        operation,
        syn: if network == "syn" {
            Some(SynProbe::parse(&value).ok_or_else(denied)?)
        } else {
            None
        },
    })
}

async fn response(reader: &mut BufReader<TcpStream>, ok: bool) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(&json!({ "ok": ok })).map_err(io::Error::other)?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await
}

async fn relay(
    stream: TcpStream,
    project: Arc<Mutex<Project>>,
    token: &str,
    tool: &str,
    raw_probe_binary: Option<&std::path::Path>,
    operation: tandem_project::Operation,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let request = match timeout(HANDSHAKE_TIMEOUT, handshake(&mut reader, token)).await {
        Ok(Ok(request)) => request,
        _ => {
            response(&mut reader, false).await?;
            return Err(denied());
        }
    };
    let authorized = {
        let mut project = project.lock().map_err(|_| denied())?;
        project
            .authorize_tool_connection(&ToolConnection {
                tool,
                network: &request.network,
                host: &request.host,
                port: request.port,
                operation: if operation == tandem_project::Operation::Exploit {
                    operation
                } else {
                    request.operation
                },
                raw_ports: request.syn.as_ref().map(|probe| probe.ports.as_str()),
                raw_rate: request.syn.as_ref().map(|probe| probe.rate),
            })
            .is_ok_and(|d| matches!(d, Decision::Allow { .. }))
    };
    if !authorized {
        response(&mut reader, false).await?;
        return Err(denied());
    }
    // DNS runs only after the literal hostname has passed the same local rules
    // as every other target. The caller never supplies a substitute resolved IP.
    if let Some(probe) = &request.syn {
        let Some(binary) = raw_probe_binary else {
            response(&mut reader, false).await?;
            return Ok(());
        };
        let mut extra = [0];
        let result = tokio::select! {
            result = timeout(IDLE_TIMEOUT, probe.execute(binary, &request.host)) => result.ok().and_then(Result::ok),
            _ = reader.read(&mut extra) => return Ok(()),
        };
        let mut result = serde_json::to_vec(
            &json!({"ok": result.is_some(), "ports": result.unwrap_or_default()}),
        )
        .map_err(io::Error::other)?;
        result.push(b'\n');
        reader.get_mut().write_all(&result).await?;
    } else if request.network == "icmp" {
        let probe = timeout(DIAL_TIMEOUT, icmp_echo(&request.host));
        let mut extra = [0];
        let alive = tokio::select! {
            result = probe => result.ok().and_then(Result::ok),
            _ = reader.read(&mut extra) => return Ok(()),
        };
        let mut result =
            serde_json::to_vec(&json!({"ok": alive.is_some(), "alive": alive.unwrap_or(false)}))
                .map_err(io::Error::other)?;
        result.push(b'\n');
        reader.get_mut().write_all(&result).await?;
    } else if request.network == "tcp" {
        match timeout(
            DIAL_TIMEOUT,
            TcpStream::connect((request.host.as_str(), request.port)),
        )
        .await
        {
            Ok(Ok(mut upstream)) => {
                response(&mut reader, true).await?;
                tokio::io::copy_bidirectional(&mut reader, &mut upstream).await?;
            }
            _ => {
                response(&mut reader, false).await?;
            }
        }
    } else {
        match timeout(DIAL_TIMEOUT, connect_udp(&request.host, request.port)).await {
            Ok(Ok(upstream)) => {
                response(&mut reader, true).await?;
                relay_udp(reader, upstream).await?;
            }
            _ => {
                response(&mut reader, false).await?;
            }
        }
    }
    Ok(())
}

async fn icmp_echo(host: &str) -> io::Result<bool> {
    // Resolve only after authorization and pass only a literal IP to the OS.
    // Neither shell syntax nor a target-supplied ping option reaches Command.
    let ip = lookup_host((host, 0))
        .await?
        .next()
        .ok_or_else(denied)?
        .ip();
    #[cfg(windows)]
    let mut command = {
        let system_root = std::env::var_os("SystemRoot").ok_or_else(denied)?;
        let mut command =
            Command::new(std::path::PathBuf::from(system_root).join("System32/ping.exe"));
        command.args(["-n", "1", "-w", "1000"]);
        command
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut command = Command::new("ping");
        #[cfg(target_os = "macos")]
        command.args(["-n", "-c", "1", "-W", "1000"]);
        #[cfg(not(target_os = "macos"))]
        command.args(["-n", "-c", "1", "-W", "1"]);
        command
    };
    let output = command
        .arg(ip.to_string())
        .kill_on_drop(true)
        .output()
        .await?;
    // On Windows an unreachable reply may still exit zero. Match the echo
    // response marker, as the standalone scanner does, rather than exit alone.
    let text = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    Ok(output.status.success() && (text.contains("ttl=") || text.contains("hlim=")))
}

async fn connect_udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    let addr = lookup_host((host, port)).await?.next().ok_or_else(denied)?;
    let local = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(addr).await?;
    Ok(socket)
}

async fn relay_udp(reader: BufReader<TcpStream>, upstream: UdpSocket) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(reader);
    let send = async {
        loop {
            let len = usize::from(read.read_u16().await?);
            if len > MAX_DATAGRAM {
                return Err(denied());
            }
            let mut bytes = vec![0; len];
            read.read_exact(&mut bytes).await?;
            upstream.send(&bytes).await?;
        }
    };
    let receive = async {
        let mut bytes = vec![0; MAX_DATAGRAM];
        loop {
            let len = upstream.recv(&mut bytes).await?;
            write.write_u16(len as u16).await?;
            write.write_all(&bytes[..len]).await?;
        }
    };
    tokio::select! {
        result = timeout(IDLE_TIMEOUT, send) => result.map_err(io::Error::other)?,
        result = timeout(IDLE_TIMEOUT, receive) => result.map_err(io::Error::other)?,
    }
}
