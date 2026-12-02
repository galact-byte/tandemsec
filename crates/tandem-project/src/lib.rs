//! Projects, assets and authorization rules, stored one SQLite database per
//! project (ADR 0001), plus the scope decision every outgoing action must pass
//! (ADR 0002).

mod agent;
mod asset_search;
mod audit;
mod code;
mod error;
mod findings;
mod gitleaks;
mod har;
mod interactsh;
mod model;
mod opengrep;
mod outbound;
mod outbound_http;
mod outbound_pending;
mod project;
mod purge;
mod redact;
mod redaction;
mod repository;
mod rules;
mod run;
mod sarif;
mod scan;
mod scan_control;
mod scan_gate;
mod storage;
mod target;
mod tools;
mod traffic;
mod usage;
mod workspace;

pub use agent::{
    AgentProposal, AgentSession, AgentTurn, AgentTurnRecorded, MAX_OBSERVATIONS, MAX_PROPOSALS,
    NewAgentTurn, NewProposal, ProposalOutcome, ProposedRequest,
};
pub use asset_search::AssetSearchRequest;
pub use audit::AuditStatus;
pub use code::{
    CodeLanguage, CodeOutline, CodeSnippet, CodeSymbol, MAX_PARSE_BYTES, MAX_SNIPPET_LINE_CHARS,
    MAX_SNIPPET_LINES, SNIPPET_CONTEXT_LINES, SkippedFile, SymbolKind,
};
pub use error::{Error, Result};
pub use gitleaks::GitleaksScan;
pub use interactsh::{InteractshOperation, InteractshRequest};
pub use model::{
    Actor, Asset, AssetAdded, AssetKind, AssetStatus, AutonomyLevel, BodyRef, CodeLocation,
    CodeRepository, Confidence, DecidedBy, Evidence, EvidenceKind, Exchange, ExchangeFilter,
    ExchangeSource, FieldWrite, Finding, FindingField, FindingStatus, HttpLocation, Location,
    MessageRole, ModelProtocol, NewAsset, NewBody, NewEvidence, NewExchange, NewObservation,
    NewProject, NewRepository, NewRule, Observation, ObservationAdded, ObservationStatus,
    Operation, Operations, OutboundDecision, OutboundLevel, OutboundPurpose, ProjectInfo,
    ProjectStatus, ProposalStatus, Recorded, RepositoryImport, Rule, RuleEffect, RuleStatus,
    RunStatus, Scenario, ServiceLocality, ServiceStatus, Severity, StateChange, TargetKind,
};
pub use opengrep::OpengrepScan;
pub use outbound::{
    Approval, NewService, OutboundLimits, OutboundMessage, OutboundPreview, OutboundRecord,
    OutboundRequest, OutboundService, Release, Sendable, Verdict,
};
pub use outbound_http::{
    HttpCredential, HttpOutboundPreview, HttpOutboundRequest, HttpPayload, HttpQueryEncoding,
    HttpRelease, HttpService, NewHttpService, SendableHttp,
};
pub use project::Project;
pub use purge::BodyPurge;
pub use redaction::RedactionKey;
pub use rules::{Decision, Denial, ScopeSnapshot};
pub use run::{AgentRun, MAX_RUN_MINUTES, MAX_RUN_REQUESTS, MAX_RUN_TURNS, NewAgentRun, RunLimits};
pub use sarif::SarifImport;
pub use scan::{ScanTool, ToolScan};
pub use scan_control::{ControlledScan, DdddScanOptions, ScanCancellation, ScanIsolation};
pub use scan_gate::ToolConnection;
pub use storage::StorageUsage;
pub use target::Target;
pub use tools::{ToolFormat, ToolImport};
pub use usage::{ModelPrice, NewUsage, PricedModel, UsageRecord, UsageRow, UsageSummary};
pub use workspace::Workspace;
