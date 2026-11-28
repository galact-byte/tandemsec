//! Copilot agent loop (ADR 0010): builds what the model sees and reads what
//! it proposes.
//!
//! Nothing here sends anything or touches the project. The context goes out
//! through the outbound gateway (which redacts it), proposals are stored by
//! `Project::record_agent_turn` (which restores placeholders and validates
//! again), and only a person's approval lets a proposal run through replay.
//! Parsing therefore keeps placeholder text as it is and only drops entries
//! that would make the data layer refuse the whole turn.

mod context;
mod reply;

pub use context::{
    CodeExcerpt, Context, ExchangeSummary, MAX_CHECKED_URLS, MAX_CODE_EXCERPTS, MAX_DETAIL_CHARS,
    PastProposal, PastTurn, RecordedObservation, ScopeRule, UrlCheck,
};
pub use reply::{CodeRequest, MAX_CODE_REQUESTS, ParsedReply, parse_reply};
