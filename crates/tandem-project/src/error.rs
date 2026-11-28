use std::path::PathBuf;

/// Errors returned by project storage and scope checks.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid {field}: {value:?} ({reason})")]
    InvalidValue {
        field: &'static str,
        value: String,
        reason: &'static str,
    },

    /// Project ids double as directory names, so anything but a canonical UUID is rejected.
    #[error("invalid project id: {0:?}")]
    InvalidProjectId(String),

    #[error("project not found: {0}")]
    ProjectNotFound(String),

    #[error("{path} holds project {found}, expected {expected}")]
    ProjectMismatch {
        path: PathBuf,
        expected: String,
        found: String,
    },

    #[error("unsupported project schema version {0:?}")]
    UnsupportedSchema(String),

    /// design §5.3: loosening a control (outbound level, limits, budget, prices)
    /// needs an explicit, recorded human confirmation.
    #[error("this change loosens a control and requires a confirmation reason")]
    ConfirmationRequired,

    /// design §5.2: in a controlled project, external requests wait for a human.
    #[error("this outbound request needs a human approval")]
    ApprovalRequired,

    /// The policy or the mapping changed between preview and release; preview again.
    #[error("the outbound preview is out of date; preview the request again")]
    PreviewStale,

    #[error("project is archived; reactivate it before making changes")]
    Archived,

    /// ADR 0010: the AI acts only at Copilot level or above.
    #[error("AI is set to manual in this project; switch it to copilot first")]
    AgentDisabled,

    /// ADR 0015: autonomous runs need the Autonomous level.
    #[error("AI is not set to autonomous in this project; switch it to autonomous first")]
    NotAutonomous,

    /// ADR 0015: the run is not running, or was stopped by this check.
    #[error("agent run {id} is {status}{}", reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    RunHalted {
        id: String,
        status: crate::model::RunStatus,
        reason: Option<String>,
    },

    /// ADR 0010: a turn needs a model call the outbound gateway let through.
    #[error("outbound record {0} was not released")]
    NotReleased(String),

    /// ADR 0010: each proposal is decided once and runs at most once.
    #[error("agent proposal {id} is already {status}")]
    ProposalDecided {
        id: String,
        status: crate::model::ProposalStatus,
    },

    /// ADR 0009: mapped values are encrypted; external requests and restoring
    /// sealed placeholders need the project's redaction key.
    #[error("the redaction key for this project has not been supplied")]
    RedactionLocked,

    #[error("this redaction key does not belong to the project")]
    RedactionKeyMismatch,

    /// A sealed entry failed authentication: tampered with or damaged.
    #[error("redaction entry {0} is damaged and cannot be decrypted")]
    RedactionCorrupt(String),

    #[error("cryptography error: {0}")]
    Crypto(&'static str),

    /// design §9.6: traffic bodies are purged only once the engagement is over.
    #[error("archive the project before purging traffic bodies")]
    NotArchived,

    #[error("{kind} not found: {id}")]
    NotFound { kind: &'static str, id: String },

    /// A stored blob no longer matches its content hash.
    #[error("blob {sha256} does not match its hash")]
    BlobCorrupt { sha256: String },

    /// design §10.2: tools and AI may only move a finding to pending review.
    #[error("{actor} may not {action}")]
    NotPermitted {
        actor: crate::model::Actor,
        action: &'static str,
    },

    /// A HAR document that cannot be imported; nothing was stored.
    #[error("invalid HAR: {0}")]
    InvalidHar(String),

    /// Scanner output that cannot be imported; nothing was stored.
    #[error("invalid {tool} output: {reason}")]
    InvalidToolOutput { tool: &'static str, reason: String },

    /// An external tool exited with a failure; nothing was stored.
    #[error("{tool} failed: {reason}")]
    ToolFailed { tool: &'static str, reason: String },

    /// A scan target the scope rules do not allow; the tool was not started.
    #[error("{target} is out of scope: {reason}")]
    OutOfScope { target: String, reason: String },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) fn invalid(field: &'static str, value: &str, reason: &'static str) -> Error {
    Error::InvalidValue {
        field,
        value: value.to_owned(),
        reason,
    }
}
