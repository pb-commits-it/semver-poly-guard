//! Human-readable terminal output.

use std::fmt::Write as _;

use crate::engine::Report;
use crate::finding::Severity;

/// Render options.
#[derive(Clone, Copy, Debug, Default)]
pub struct TextOptions {
    /// Use ANSI colour.
    pub color: bool,
    /// List additive findings individually.
    pub show_additive: bool,
}

struct Paint {
    on: bool,
}

impl Paint {
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn sev(&self, s: Severity) -> String {
        let label = format!("{:<8}", s.label());
        match s {
            Severity::Breaking => self.wrap("1;31", &label),
            Severity::Semantic => self.wrap("1;33", &label),
            Severity::Review => self.wrap("1;34", &label),
            Severity::Additive => self.wrap("2", &label),
        }
    }
    fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
}

/// Strip control characters so untrusted names cannot inject terminal escapes.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { '\u{fffd}' } else { c })
        .collect()
}

fn side_line(label: &str, s: &crate::engine::Side) -> String {
    let mut out = format!("{label}  {}", clean(&s.input));
    match (&s.package, &s.version) {
        (Some(p), Some(v)) => {
            let _ = write!(out, "  ({} {})", clean(p), clean(v));
        }
        (Some(p), None) => {
            let _ = write!(out, "  ({})", clean(p));
        }
        (None, Some(v)) => {
            let _ = write!(out, "  ({})", clean(v));
        }
        (None, None) => {}
    }
    let _ = write!(out, "  {} modules, {} names", s.modules, s.names);
    out
}

/// Render a report.
pub fn render(r: &Report, o: TextOptions) -> String {
    let p = Paint { on: o.color };
    let mut out = String::new();
    let _ = writeln!(out, "{}  {}", p.bold(&r.tool), p.dim(r.language));
    let _ = writeln!(out, "  {}", side_line("old", &r.old));
    let _ = writeln!(out, "  {}", side_line("new", &r.new));
    let shown: Vec<_> = r
        .findings
        .iter()
        .filter(|f| o.show_additive || f.severity != Severity::Additive)
        .collect();
    if !shown.is_empty() {
        out.push('\n');
    }
    for (i, f) in shown.into_iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "  {}  {}  {}  {}",
            p.sev(f.severity),
            p.bold(f.rule),
            clean(&f.symbol),
            p.dim(f.consumer.as_str())
        );
        let _ = writeln!(out, "            {}", clean(&f.message));
        if let Some(w) = &f.witness {
            let _ = writeln!(out, "            {}  {}", p.dim("witness"), clean(w));
        }
        if let Some(l) = &f.old {
            let _ = writeln!(
                out,
                "            {}      {}:{}:{}",
                p.dim("old"),
                clean(&l.file),
                l.line,
                l.col
            );
        }
        if let Some(l) = &f.new {
            let _ = writeln!(
                out,
                "            {}      {}:{}:{}",
                p.dim("new"),
                clean(&l.file),
                l.line,
                l.col
            );
        }
    }
    if !r.notes.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "  {}", p.dim("notes"));
        for n in r.notes.iter().take(20) {
            let _ = writeln!(out, "    - {}", clean(n));
        }
        if r.notes.len() > 20 {
            let _ = writeln!(out, "    - … {} more (see --format json)", r.notes.len() - 20);
        }
    }
    out.push('\n');
    let c = &r.counts;
    let _ = writeln!(
        out,
        "  {} breaking · {} semantic · {} review · {} additive    analysis {}",
        c.breaking,
        c.semantic,
        c.review,
        c.additive,
        if r.complete { "complete" } else { "incomplete" }
    );
    if let Some(req) = r.required_bump {
        let fmt = |b: crate::version::Bump| format!("{b:?}").to_lowercase();
        match r.actual_bump {
            Some(a) => {
                let _ = writeln!(out, "  release  needs {}, is {}", fmt(req), fmt(a));
            }
            None => {
                let _ = writeln!(out, "  release  needs {} (versions unknown)", fmt(req));
            }
        }
    }
    if let Some(rec) = &r.recommended_version {
        let _ = writeln!(out, "  next     recommend {}", clean(rec));
    }
    if !r.bump_drivers.is_empty() {
        let joined: Vec<String> = r.bump_drivers.iter().map(|d| clean(d)).collect();
        let _ = writeln!(out, "  drivers  {}", joined.join(", "));
    }
    if !r.policy_violations.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "  {}", p.wrap("1;31", "policy violations"));
        for v in &r.policy_violations {
            let _ = writeln!(out, "    - [{}] {}", clean(v.kind), clean(&v.message));
        }
    }
    let status = match r.exit_code {
        0 => p.wrap("1;32", "PASS"),
        3 => p.wrap("1;33", "INCOMPLETE"),
        _ => p.wrap("1;31", "FAIL"),
    };
    let _ = writeln!(out, "  {status} (exit {}): {}", r.exit_code, clean(&r.verdict));
    out
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn control_characters_are_neutralised() {
        assert_eq!(clean("a\x1b[31mb"), "a\u{fffd}[31mb");
    }
}
