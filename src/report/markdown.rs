//! Markdown output, for pull-request comments.

use std::fmt::Write as _;

use crate::engine::Report;
use crate::finding::Severity;

/// Escape text for a Markdown table cell: every Markdown metacharacter is backslash-escaped (no links, images,
/// emphasis or code spans from untrusted text), no raw HTML, no newlines or control characters.
fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => out.push('\u{fffd}'),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.' | '!' | '|' | '~' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn code(s: &str) -> String {
    // A code span that cannot be broken out of: use a fence longer than any backtick run inside.
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with('`') || s.ends_with('`') {
        " "
    } else {
        ""
    };
    // Inside a table only the pipe needs escaping; code spans render everything else literally.
    let body: String = s
        .replace('|', "\\|")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("{fence}{pad}{body}{pad}{fence}")
}

/// Render a report as Markdown.
pub fn render(r: &Report) -> String {
    let mut out = String::new();
    let status = match r.exit_code {
        0 => "✅ passes",
        3 => "⚠️ incomplete",
        _ => "❌ fails",
    };
    let _ = writeln!(out, "### semver-poly-guard: {status}\n");
    let _ = writeln!(out, "{}\n", cell(&r.verdict));
    let c = &r.counts;
    let _ = writeln!(
        out,
        "**{}** breaking · **{}** semantic · **{}** review · {} additive · analysis {}",
        c.breaking,
        c.semantic,
        c.review,
        c.additive,
        if r.complete { "complete" } else { "incomplete" }
    );
    if let (Some(req), Some(act)) = (r.required_bump, r.actual_bump) {
        let _ = writeln!(
            out,
            "\nRelease: needs **{}**, `{}` → `{}` is **{}**.",
            format!("{req:?}").to_lowercase(),
            cell(r.old.version.as_deref().unwrap_or("?")),
            cell(r.new.version.as_deref().unwrap_or("?")),
            format!("{act:?}").to_lowercase()
        );
    }
    if let Some(rec) = &r.recommended_version {
        let _ = writeln!(out, "\nRecommended next version: {}.", code(rec));
    }
    if !r.bump_drivers.is_empty() {
        let list: Vec<String> = r.bump_drivers.iter().map(|d| code(d)).collect();
        let _ = writeln!(out, "\nBump drivers: {}.", list.join(", "));
    }
    let shown: Vec<_> = r.findings.iter().filter(|f| f.severity != Severity::Additive).collect();
    if !shown.is_empty() {
        let _ = writeln!(
            out,
            "\n| | Rule | Symbol | What changed | Witness |\n|---|---|---|---|---|"
        );
        for f in shown.iter().take(200) {
            let icon = match f.severity {
                Severity::Breaking => "🔴",
                Severity::Semantic => "🟠",
                Severity::Review => "🔵",
                Severity::Additive => "",
            };
            let _ = writeln!(
                out,
                "| {icon} | `{}` | {} | {} | {} |",
                f.rule,
                code(&f.symbol),
                cell(&f.message),
                f.witness.as_deref().map(code).unwrap_or_default()
            );
        }
        if shown.len() > 200 {
            let _ = writeln!(out, "\n…and {} more (see the JSON or SARIF report).", shown.len() - 200);
        }
    }
    if !r.policy_violations.is_empty() {
        let _ = writeln!(out, "\n#### Policy violations ({})\n", r.policy_violations.len());
        for v in &r.policy_violations {
            let _ = writeln!(out, "- `{}`: {}", cell(v.kind), cell(&v.message));
        }
    }
    if !r.notes.is_empty() {
        let _ = writeln!(out, "\n<details><summary>Notes ({})</summary>\n", r.notes.len());
        for n in r.notes.iter().take(50) {
            let _ = writeln!(out, "- {}", cell(n));
        }
        let _ = writeln!(out, "\n</details>");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_cannot_break_the_table_or_inject_html() {
        assert_eq!(cell("a|b<script>\nc"), "a\\|b&lt;script&gt; c");
        // No links, images or control characters from untrusted text.
        assert_eq!(cell("[x](https://e)"), "\\[x\\]\\(https://e\\)");
        assert_eq!(cell("![i](u)\u{1b}"), "\\!\\[i\\]\\(u\\)\u{fffd}");
        assert_eq!(code("x`y"), "``x`y``");
        assert_eq!(code("`edge"), "`` `edge ``");
    }
}
