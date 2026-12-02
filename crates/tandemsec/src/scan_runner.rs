use std::{net::TcpListener, path::Path};
use tandem_project::{
    ControlledScan, DdddScanOptions, Operation, Project, ScanCancellation, ScanTool, ToolImport,
    ToolScan,
};
use tandem_proxy::{Client, LocalCa, OutOfScope, ProxyConfig, ScanGateConfig};

struct CancelOnDrop(Option<ScanCancellation>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(signal) = &self.0 {
            signal.cancel();
        }
    }
}

pub(crate) struct RunOptions<'a> {
    pub insecure: bool,
    pub native: DdddScanOptions,
    pub cancellation: ScanCancellation,
    pub keys: &'a dyn crate::KeyStore,
}

pub(crate) async fn run(
    data: &Path,
    mut project: Project,
    recorder: Project,
    mut scan: ToolScan,
    config: RunOptions<'_>,
) -> crate::Result<ToolImport> {
    let RunOptions {
        insecure,
        native: options,
        cancellation,
        keys,
    } = config;
    if scan.tool != ScanTool::DdddNext {
        return Err("native options require dddd-next".into());
    }
    let token = crate::web::new_token();
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut control = ControlledScan::new(
        listener.local_addr()?,
        token.clone(),
        options.clone(),
        cancellation.clone(),
    )?;
    let mut cancel_guard = CancelOnDrop(Some(cancellation.clone()));
    let oob = if let Some(name) = &options.oob_service {
        let service = project
            .http_services()?
            .into_iter()
            .find(|s| {
                s.name == *name
                    && s.purpose == tandem_project::OutboundPurpose::Oob
                    && s.status == tandem_project::ServiceStatus::Active
            })
            .ok_or("active OOB service not found")?;
        let credential = keys.get(&crate::keys::account(project.id(), &service.id))?;
        if let Some(key) = &credential {
            tandem_model::ApiKey::new(key)?;
        }
        let token = crate::web::new_token();
        let mut outbound_project = crate::open(data, project.id())?;
        crate::outbound::unlock(&mut outbound_project, keys)?;
        let gate = tandem_proxy::start_oob_gate(tandem_proxy::OobGateConfig {
            project: outbound_project,
            service: name.clone(),
            run: crate::web::new_token(),
            token: token.clone(),
            credential,
            cancellation: cancellation.clone(),
        })?;
        control = control.with_oob_gate(gate.addr(), token, service.endpoint)?;
        Some(gate)
    } else {
        None
    };
    let gate_project = crate::open(data, project.id())?;
    let gate = tandem_proxy::start_scan_gate(ScanGateConfig {
        listener,
        project: gate_project,
        tool: scan.tool.name().into(),
        token,
        operation: options.operation(),
        raw_probe_binary: Some(std::path::absolute(&scan.binary)?),
    })
    .await?;
    let proxy = tandem_proxy::start(ProxyConfig {
        listener: TcpListener::bind(("127.0.0.1", 0))?,
        project: recorder,
        ca: LocalCa::load_or_create(&data.join("ca"))?,
        client: if options.operation() == Operation::Exploit {
            Client::ToolExploit(scan.tool.name().into())
        } else {
            Client::Tool(scan.tool.name().into())
        },
        out_of_scope: OutOfScope::Block,
        upstream_tls: crate::upstream(insecure),
        max_body_bytes: crate::MAX_BODY_BYTES,
    })
    .await?;
    scan.proxy = Some(format!("http://{}", proxy.addr()));
    if options.requires_isolation() {
        let mut allowed = vec![gate.addr(), proxy.addr()];
        if let Some(oob) = &oob {
            allowed.push(oob.addr());
        }
        control = control.with_isolation(std::sync::Arc::new(Isolation {
            data: data.to_path_buf(),
            allowed,
        }));
    }
    let result =
        tokio::task::spawn_blocking(move || project.scan_tool_controlled(&scan, &control)).await;
    if let Some(oob) = oob {
        oob.shutdown().await;
    }
    gate.shutdown().await;
    proxy.shutdown().await;
    cancel_guard.0 = None;
    Ok(result??)
}

struct Isolation {
    data: std::path::PathBuf,
    allowed: Vec<std::net::SocketAddr>,
}
impl tandem_project::ScanIsolation for Isolation {
    fn output(
        &self,
        command: &mut std::process::Command,
        cancellation: &ScanCancellation,
    ) -> std::io::Result<std::process::Output> {
        #[cfg(not(windows))]
        {
            let _ = (&self.data, &self.allowed, command, cancellation);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "headless/code isolation currently requires Windows Sandboxie",
            ))
        }
        #[cfg(windows)]
        {
            use std::{
                io,
                sync::atomic::{AtomicBool, Ordering},
                thread,
                time::Duration,
            };
            if cancellation.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "scan cancelled before isolation setup",
                ));
            }
            let work = command.get_current_dir().ok_or_else(|| {
                io::Error::other("isolated scanner requires a private working directory")
            })?;
            let mut session = tandem_isolation::Session::start(&self.data, work, &self.allowed)?;
            let mut wrapped = session.wrap(command);
            let finished = AtomicBool::new(false);
            let result = thread::scope(|scope| {
                let watcher = scope.spawn(|| -> io::Result<()> {
                    while !finished.load(Ordering::Acquire) {
                        if cancellation.is_cancelled() || !session.healthy()? {
                            cancellation.cancel();
                            session.request_stop()?;
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    Ok(())
                });
                let output = cancellation.output(&mut wrapped);
                finished.store(true, Ordering::Release);
                let monitored = watcher
                    .join()
                    .map_err(|_| io::Error::other("isolation monitor panicked"))?;
                monitored?;
                output
            });
            session.finish()?;
            result
        }
    }
}
