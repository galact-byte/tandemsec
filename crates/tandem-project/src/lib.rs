//! Projects, assets and authorization rules, stored one SQLite database per
//! project (ADR 0001), plus the scope decision every outgoing action must pass
//! (ADR 0002).

mod error;
mod model;
mod project;
mod rules;
mod target;
mod workspace;

pub use error::{Error, Result};
pub use model::{
    Actor, Asset, AssetAdded, AssetKind, AssetStatus, AutonomyLevel, FieldWrite, NewAsset,
    NewProject, NewRule, Operation, Operations, OutboundLevel, ProjectInfo, ProjectStatus, Rule,
    RuleEffect, RuleStatus, Scenario, StateChange, TargetKind,
};
pub use project::Project;
pub use rules::{Decision, Denial};
pub use target::Target;
pub use workspace::Workspace;
