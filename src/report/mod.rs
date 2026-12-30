//! Report renderers.

pub mod markdown;
pub mod sarif;
pub mod text;

/// Render a report as pretty JSON.
pub fn json(r: &crate::engine::Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}
