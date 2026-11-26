//! Projects, assets and authorization rules, stored one SQLite database per
//! project (ADR 0001), plus the scope decision every outgoing action must pass
//! (ADR 0002).

mod error;
mod har;
mod model;
mod project;
mod rules;
mod target;
mod traffic;
mod workspace;

pub use error::{Error, Result};
pub use model::{
    Actor, Asset, AssetAdded, AssetKind, AssetStatus, AutonomyLevel, BodyRef, Exchange,
    ExchangeFilter, ExchangeSource, FieldWrite, NewAsset, NewBody, NewExchange, NewProject,
    NewRule, Operation, Operations, OutboundLevel, ProjectInfo, ProjectStatus, Recorded, Rule,
    RuleEffect, RuleStatus, Scenario, StateChange, TargetKind,
};
pub use project::Project;
pub use rules::{Decision, Denial, ScopeSnapshot};
pub use target::Target;
pub use workspace::Workspace;
