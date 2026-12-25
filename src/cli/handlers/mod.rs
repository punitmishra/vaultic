//! Command handlers.
//!
//! Convention: each CLI command is implemented as a free function named
//! after the command (e.g. `init`, `add`, `get`) with the signature
//! `pub fn <command>(ctx: &CommandCtx, <clap fields>) -> Result<(), Box<dyn std::error::Error>>`,
//! living in a domain handler file in this directory. The dispatcher in `super::run_command` destructures each
//! `Commands` variant and delegates to exactly one such function, with no
//! business logic of its own. Add a new command as a new handler function
//! (or a new handler file), never as an inline match-arm body.

pub mod ai;
pub mod audit;
pub mod batch;
pub mod credential;
pub mod entries;
pub mod generate;
pub mod identity;
pub mod misc;
pub mod recovery;
pub mod share;
pub mod totp;
pub mod transfer;
pub mod unlock_method;
pub mod vault;
