//! Static SemVer API and wheel/ABI breaking-change detection for Python and TypeScript packages.

pub mod archive;
pub mod assign;
pub mod binary;
pub mod calls;
pub mod cli;
pub mod config;
pub mod diff;
pub mod engine;
pub mod finding;
pub mod gitsrc;
pub mod isolate;
pub mod model;
pub mod python;
pub mod range;
pub mod report;
pub mod snapshot;
pub mod solver;
pub mod ts;
pub mod ty;
pub mod version;
pub mod vfs;
pub mod wheel;

/// Crate version, as reported by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
