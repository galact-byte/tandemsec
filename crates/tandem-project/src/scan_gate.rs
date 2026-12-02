//! Per-connection authorization for native scanner protocols. HTTP stays in
//! the URL-aware proxy; a URL-prefix grant must never authorize a raw socket.
use serde_json::json;

use crate::{
    Decision, Operation, Project, Target,
    audit::{self, Event},
    error::{Result, invalid},
    project::now_ms,
};

/// Metadata only: neither the run credential nor service passwords belong here.
pub struct ToolConnection<'a> {
    pub tool: &'a str,
    pub network: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub operation: Operation,
    pub raw_ports: Option<&'a str>,
    pub raw_rate: Option<u32>,
}

impl Project {
    /// Rechecks current rules (including expiry/archive) before every socket
    /// is opened, and commits the decision before the caller may send bytes.
    pub fn authorize_tool_connection(
        &mut self,
        connection: &ToolConnection<'_>,
    ) -> Result<Decision> {
        self.ensure_active()?;
        let valid_endpoint = match connection.network {
            "tcp" | "udp" => connection.port != 0,
            "icmp" => connection.port == 0,
            "syn" => {
                connection.port == 0
                    && connection
                        .raw_ports
                        .is_some_and(|ports| !ports.is_empty() && ports.len() <= 3000)
                    && connection.raw_rate.is_some_and(|rate| rate > 0)
            }
            _ => false,
        };
        if !valid_endpoint {
            return Err(invalid(
                "scanner connection",
                "",
                "expected TCP/UDP with a nonzero port, or ICMP/SYN with port zero",
            ));
        }
        if !matches!(
            connection.operation,
            Operation::ActiveScan | Operation::Exploit
        ) {
            return Err(invalid(
                "scanner operation",
                "",
                "a passive grant cannot authorize native probes",
            ));
        }
        let target = Target::host(connection.host)?;
        let now = now_ms();
        let decision = self.check_scope(&target, connection.operation, now)?;
        audit::append(
            &self.conn,
            Event {
                name: "tool.connection",
                actor: None,
                data: json!({
                        "tool": connection.tool,
                        "network": connection.network,
                        "host": connection.host,
                        "port": connection.port,
                "ports": connection.raw_ports,
                "rate": connection.raw_rate,
                        "operation": connection.operation.to_string(),
                        "allowed": matches!(decision, Decision::Allow { .. }),
                        "decision": format!("{decision:?}"),
                    }),
            },
            now,
        )?;
        Ok(decision)
    }
}
