//! Command-line interface.

use std::io::{IsTerminal, Write};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::engine::{self, CheckOptions, FailOn};
use crate::report;

/// Output format for `check`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable text.
    Text,
    /// JSON report.
    Json,
    /// SARIF 2.1.0 (code-scanning upload).
    Sarif,
    /// Markdown (pull-request comment).
    Markdown,
}

/// Output format for utility subcommands (`text` or `json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SimpleFormat {
    /// Human-readable text.
    Text,
    /// JSON output.
    Json,
}

/// Static SemVer checker for Python packages, wheels and TypeScript declarations.
#[derive(Parser, Debug)]
#[command(name = "semver-poly-guard", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug)]
struct CheckArgs {
    /// The released (baseline) version: a directory, .whl, .tar.gz/.tgz, a directory of release artifacts, or
    /// git:<rev>[:<subdir>].
    old: String,
    /// The candidate version, in the same forms.
    new: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Lowest severity that makes the command fail [default: semantic, or the config file's `fail_on`].
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// Exit 0 instead of 3 when the analysis is incomplete and nothing else fails.
    #[arg(long)]
    allow_incomplete: bool,
    /// Only analyse these top-level Python packages (repeatable).
    #[arg(long = "package", value_name = "NAME")]
    packages: Vec<String>,
    /// List additive findings in text output.
    #[arg(long)]
    show_additive: bool,
    /// Extract in this process instead of a bounded worker (debugging only; no resource limits).
    #[arg(long)]
    no_isolate: bool,
    /// Version of OLD (overrides metadata).
    #[arg(long, value_name = "VERSION")]
    old_version: Option<String>,
    /// Version of NEW (overrides metadata).
    #[arg(long, value_name = "VERSION")]
    new_version: Option<String>,
    /// How to treat versions below 1.0 [default: minor-is-major, or the config file's `pre1`].
    #[arg(long, value_enum)]
    pre1: Option<crate::version::Pre1>,
    /// Configuration file with defaults and reviewed exceptions.
    #[arg(long, value_name = "FILE")]
    config: Option<String>,
    /// Repository for `git:<rev>[:<subdir>]` inputs.
    #[arg(long, value_name = "DIR")]
    repo: Option<String>,
    /// Prefix for SARIF artifact paths (the package's directory inside the repository).
    #[arg(long, value_name = "PATH", default_value = "")]
    sarif_root: String,
    /// Prefix for OLD-side SARIF artifact paths under `OLDROOT` (defaults to `--sarif-root`).
    #[arg(long, value_name = "PATH")]
    sarif_old_root: Option<String>,
    /// Evaluation date (`YYYY-MM-DD`) for expiring ignores and demotions (defaults to UTC today).
    #[arg(long, value_name = "YYYY-MM-DD")]
    as_of: Option<String>,
    /// Fail (exit 1) when analysis is incomplete; overrides `--allow-incomplete`.
    #[arg(long)]
    require_complete: bool,
    /// Fail (exit 1) when any ignore or demotion is expired (overrides `deny_expired_ignores = false`).
    #[arg(long)]
    deny_expired_ignores: bool,
    /// Fail (exit 1) when any non-expired ignore matches zero findings.
    #[arg(long)]
    deny_unused_ignores: bool,
    /// Fail (exit 1) when any ignore uses a prefix wildcard (e.g. `pkg.*`).
    #[arg(long)]
    deny_wildcard_ignores: bool,
    /// Require `expires` on every `[[ignore]]`.
    #[arg(long)]
    require_expires: bool,
    /// Require a non-empty `ticket` on every `[[ignore]]`.
    #[arg(long)]
    require_ticket: bool,
    /// Maximum allowed ignored findings (stricter of CLI and config wins).
    #[arg(long, value_name = "N")]
    max_ignored: Option<usize>,
    /// Wall-clock budget for the comparison, in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 120)]
    worker_timeout: u64,
    /// Expected SHA-256 hex digest for an OLD snapshot input (out-of-band tamper pin).
    #[arg(long, value_name = "SHA256")]
    expect_old_sha256: Option<String>,
    /// Expected SHA-256 hex digest for a NEW snapshot input (out-of-band tamper pin).
    #[arg(long, value_name = "SHA256")]
    expect_new_sha256: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Compare two versions of a package and report breaking changes.
    Check(Box<CheckArgs>),
    /// Internal: extraction worker.
    #[command(name = "__extract", hide = true)]
    Extract {
        /// Input to extract.
        #[arg(last = true)]
        rest: Vec<String>,
    },
    /// Explain a rule.
    Explain {
        /// Rule id, e.g. PY-PARAM-REMOVED.
        rule: String,
    },
    /// Print the public API extracted from one input, as JSON.
    Surface {
        /// A directory.
        input: String,
        /// Only analyse these top-level Python packages (repeatable).
        #[arg(long = "package", value_name = "NAME")]
        packages: Vec<String>,
    },
    /// List the rules.
    Rules {
        /// Output format (`text` or `markdown`).
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Parse, match, and intersect SemVer, Cargo, or PEP 440 version ranges.
    Range {
        /// Primary range specifier.
        spec_a: String,
        /// Optional second range specifier to intersect with `spec_a`.
        spec_b: Option<String>,
        /// Version range ecosystem (`semver`, `cargo`, or `pep440`).
        #[arg(long, value_enum)]
        ecosystem: crate::range::RangeEcosystem,
        /// Test whether a concrete version satisfies the range (or intersection).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = SimpleFormat::Text)]
        format: SimpleFormat,
    },
    /// Solve a polyglot dependency constraint manifest (SemVer, Cargo, PEP 440) and explain conflicts.
    Resolve {
        /// Path to a JSON or TOML dependency graph manifest.
        manifest: String,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = SimpleFormat::Text)]
        format: SimpleFormat,
        /// Override maximum CDCL branching decisions.
        #[arg(long, value_name = "N")]
        max_decisions: Option<u64>,
        /// Override maximum CDCL conflicts.
        #[arg(long, value_name = "N")]
        max_conflicts: Option<u64>,
        /// Skip deletion-based 1-minimal MUS minimization on UNSAT.
        #[arg(long)]
        no_minimize: bool,
        /// Solve in this process instead of a bounded worker (debugging only; no resource limits).
        #[arg(long)]
        no_isolate: bool,
        /// Wall-clock budget for the solver worker, in seconds.
        #[arg(long, value_name = "SECS", default_value_t = 120)]
        worker_timeout: u64,
    },
    /// Extract and save an integrity-checked SHA-256 API surface snapshot (`.spg.json`).
    Snapshot {
        /// Input to snapshot: directory, .whl, .tar.gz/.tgz, artifact set, or git:<rev>[:<subdir>].
        input: String,
        /// Write snapshot JSON atomically to FILE (prints `sha256: <hex>` to stderr). Writes to stdout if omitted.
        #[arg(long, short = 'o', value_name = "FILE")]
        output: Option<String>,
        /// Only analyse these top-level Python packages (repeatable).
        #[arg(long = "package", value_name = "NAME")]
        packages: Vec<String>,
        /// Repository for `git:<rev>[:<subdir>]` inputs.
        #[arg(long, value_name = "DIR")]
        repo: Option<String>,
        /// Wall-clock budget for the extraction worker, in seconds.
        #[arg(long, value_name = "SECS", default_value_t = 120)]
        worker_timeout: u64,
    },
    /// Policy-as-code configuration governance commands.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCommand {
    /// Validate a configuration file and check waiver governance rules against `--as-of`.
    Validate {
        /// Path to the TOML configuration file.
        #[arg(long, value_name = "FILE")]
        config: String,
        /// Evaluation date (`YYYY-MM-DD`; defaults to UTC today).
        #[arg(long, value_name = "YYYY-MM-DD")]
        as_of: Option<String>,
        /// Fail when any ignore or demotion is expired (overrides `deny_expired_ignores = false`).
        #[arg(long)]
        deny_expired_ignores: bool,
        /// Fail when any ignore uses a prefix wildcard.
        #[arg(long)]
        deny_wildcard_ignores: bool,
        /// Require `expires` on every `[[ignore]]`.
        #[arg(long)]
        require_expires: bool,
        /// Require a non-empty `ticket` on every `[[ignore]]`.
        #[arg(long)]
        require_ticket: bool,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = SimpleFormat::Text)]
        format: SimpleFormat,
    },
}

fn load_config(path: &str) -> Result<crate::config::Config, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut text = String::new();
    // Read one byte past the limit so an oversized file is rejected, not truncated.
    f.take((1 << 20) + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{path}: {e}"))?;
    crate::config::parse(&text).map_err(|e| format!("{path}: {e}"))
}

fn render(
    r: &engine::Report,
    format: Format,
    sarif_root: &str,
    sarif_old_root: Option<&str>,
    show_additive: bool,
) -> String {
    match format {
        Format::Json => report::json(r),
        Format::Sarif => report::sarif::render(r, sarif_root, sarif_old_root),
        Format::Markdown => report::markdown::render(r),
        Format::Text => {
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            report::text::render(r, report::text::TextOptions { color, show_additive })
        }
    }
}

/// Run the CLI; returns the process exit code.
pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if e.use_stderr() {
                // Usage errors quote the arguments, which may come from untrusted sources.
                eprint!("{}", report::text::clean(&e.render().to_string()));
                return 2;
            }
            let _ = e.print();
            return 0;
        }
    };
    match cli.command {
        Command::Check(check_args) => {
            let CheckArgs {
                old,
                new,
                format,
                fail_on,
                allow_incomplete,
                packages,
                show_additive,
                no_isolate,
                worker_timeout,
                old_version,
                new_version,
                pre1,
                config,
                repo,
                sarif_root,
                sarif_old_root,
                as_of,
                require_complete,
                deny_expired_ignores,
                deny_unused_ignores,
                deny_wildcard_ignores,
                require_expires,
                require_ticket,
                max_ignored,
                expect_old_sha256,
                expect_new_sha256,
            } = *check_args;
            let cfg = match config.as_deref().map(load_config).transpose() {
                Ok(c) => c.unwrap_or_default(),
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    return 2;
                }
            };
            // Stricter-wins merge between CLI flags and config file.
            let cfg_fail_on = cfg.fail_on.as_deref().map(|s| match s {
                "breaking" => FailOn::Breaking,
                "review" => FailOn::Review,
                "never" => FailOn::Never,
                _ => FailOn::Semantic,
            });
            let fail_on = match (fail_on, cfg_fail_on) {
                (Some(a), Some(b)) => FailOn::stricter(a, b),
                (a, b) => a.or(b).unwrap_or(FailOn::Semantic),
            };
            let cfg_pre1 = cfg.pre1.as_deref().map(|s| match s {
                "anything-goes" => crate::version::Pre1::AnythingGoes,
                _ => crate::version::Pre1::MinorIsMajor,
            });
            let pre1 = match (pre1, cfg_pre1) {
                (Some(crate::version::Pre1::MinorIsMajor), _) | (_, Some(crate::version::Pre1::MinorIsMajor)) => {
                    crate::version::Pre1::MinorIsMajor
                }
                (a, b) => a.or(b).unwrap_or(crate::version::Pre1::MinorIsMajor),
            };
            let mut policy = cfg.policy;
            policy.require_complete |= require_complete;
            policy.deny_expired_ignores |= deny_expired_ignores;
            policy.deny_unused_ignores |= deny_unused_ignores;
            policy.deny_wildcard_ignores |= deny_wildcard_ignores;
            policy.require_expires |= require_expires;
            policy.require_ticket |= require_ticket;
            policy.max_ignored = match (max_ignored, policy.max_ignored) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let opts = CheckOptions {
                fail_on,
                allow_incomplete,
                packages: if packages.is_empty() { None } else { Some(packages) },
                isolate: !no_isolate,
                budget: crate::isolate::Budget {
                    wall: std::time::Duration::from_secs(worker_timeout.max(1)),
                    ..crate::isolate::Budget::default()
                },
                old_version,
                new_version,
                pre1,
                repo,
                ignores: cfg.ignore,
                policy,
                rule_overrides: cfg.rule_override,
                as_of,
                expect_old_sha256,
                expect_new_sha256,
            };
            if opts.isolate {
                // Run the whole comparison in a bounded worker (this binary with `--no-isolate`) and relay its
                // output. A worker that crashes, overruns or floods produces an incomplete report here.
                let mut args: Vec<String> = std::env::args().skip(1).collect();
                args.push("--no-isolate".into());
                match crate::isolate::run_raw(&args, opts.budget) {
                    Ok((code, stdout, stderr)) => {
                        use std::io::Write as _;
                        let _ = std::io::stdout().lock().write_all(&stdout);
                        let _ = std::io::stderr()
                            .lock()
                            .write_all(report::text::clean(&stderr).as_bytes());
                        return code;
                    }
                    Err(f) => {
                        let r = engine::failed_report(&old, &new, &opts, &f.0);
                        let text = render(&r, format, &sarif_root, sarif_old_root.as_deref(), show_additive);
                        let mut out = std::io::stdout().lock();
                        let _ = writeln!(out, "{}", text.trim_end());
                        return r.exit_code;
                    }
                }
            }
            #[cfg(debug_assertions)]
            engine::test_fault_hook();
            match engine::check(&old, &new, &opts) {
                Ok(r) => {
                    let text = render(&r, format, &sarif_root, sarif_old_root.as_deref(), show_additive);
                    let mut out = std::io::stdout().lock();
                    let _ = writeln!(out, "{}", text.trim_end());
                    r.exit_code
                }
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    2
                }
            }
        }
        Command::Extract { rest } => {
            let Some((input, flags)) = rest.split_first() else {
                return 2;
            };
            let mut packages = Vec::new();
            let mut repo = None;
            let mut it = flags.iter();
            while let Some(f) = it.next() {
                match (f.as_str(), it.next()) {
                    ("--package", Some(p)) => packages.push(p.clone()),
                    ("--repo", Some(r)) => repo = Some(r.clone()),
                    _ => return 2,
                }
            }
            engine::worker_main(input, if packages.is_empty() { None } else { Some(packages) }, repo)
        }
        Command::Surface { input, packages } => {
            let mut args = Vec::new();
            for p in packages {
                args.push("--package".to_string());
                args.push(p);
            }
            match crate::isolate::run(&input, &args, crate::isolate::Budget::default()) {
                Ok(crate::isolate::WorkerReply::Ok(s)) => {
                    let mut out = std::io::stdout().lock();
                    let _ = writeln!(out, "{}", serde_json::to_string_pretty(&s).unwrap_or_default());
                    0
                }
                Ok(crate::isolate::WorkerReply::InputError(e)) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    2
                }
                Err(f) => {
                    eprintln!("semver-poly-guard: {}", report::text::clean(&f.0));
                    3
                }
            }
        }
        Command::Explain { rule } => match crate::finding::rule(&rule.to_uppercase()) {
            Some(r) => {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{}  {}\n\n{}", r.id, r.title, r.help);
                0
            }
            None => {
                eprintln!(
                    "semver-poly-guard: unknown rule {:?}; `semver-poly-guard rules` lists them",
                    report::text::clean(&rule)
                );
                2
            }
        },
        Command::Rules { format } => {
            let mut out = std::io::stdout().lock();
            if format == Format::Markdown {
                let _ = writeln!(out, "| Rule | Title | What it means |\n|---|---|---|");
                for r in crate::finding::RULES {
                    let _ = writeln!(out, "| `{}` | {} | {} |", r.id, r.title, r.help.replace('|', "\\|"));
                }
            } else {
                for r in crate::finding::RULES {
                    let _ = writeln!(out, "{:<34} {}", r.id, r.title);
                }
            }
            0
        }
        Command::Range {
            spec_a,
            spec_b,
            ecosystem,
            version,
            format,
        } => run_range(&spec_a, spec_b.as_deref(), ecosystem, version.as_deref(), format),
        Command::Resolve {
            manifest,
            format,
            max_decisions,
            max_conflicts,
            no_minimize,
            no_isolate,
            worker_timeout,
        } => run_resolve(
            &manifest,
            format,
            max_decisions,
            max_conflicts,
            no_minimize,
            no_isolate,
            worker_timeout,
        ),
        Command::Snapshot {
            input,
            output,
            packages,
            repo,
            worker_timeout,
        } => run_snapshot(&input, output.as_deref(), packages, repo.as_deref(), worker_timeout),
        Command::Policy { action } => match action {
            PolicyCommand::Validate {
                config,
                as_of,
                deny_expired_ignores,
                deny_wildcard_ignores,
                require_expires,
                require_ticket,
                format,
            } => run_policy_validate(
                &config,
                as_of.as_deref(),
                deny_expired_ignores,
                deny_wildcard_ignores,
                require_expires,
                require_ticket,
                format,
            ),
        },
    }
}

fn run_range(
    spec_a: &str,
    spec_b: Option<&str>,
    ecosystem: crate::range::RangeEcosystem,
    version: Option<&str>,
    format: SimpleFormat,
) -> i32 {
    let ra = match crate::range::VersionRange::parse(spec_a, ecosystem) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
            return 2;
        }
    };
    let rb = match spec_b {
        Some(sb) => match crate::range::VersionRange::parse(sb, ecosystem) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                return 2;
            }
        },
        None => None,
    };
    let ver = match version {
        Some(v) => match ecosystem.parse_version(v) {
            Ok(pv) => Some(pv),
            Err(e) => {
                eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                return 2;
            }
        },
        None => None,
    };

    let mut out = std::io::stdout().lock();
    match (rb, ver) {
        (Some(rb), None) => {
            let inter = match ra.intersect(&rb) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    return 2;
                }
            };
            let witness = inter.witness().map(|w| w.canonical_string());
            let intersects = witness.is_some();
            let a_subset_b = match ra.is_subset_of(&rb) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    return 2;
                }
            };
            let b_subset_a = match rb.is_subset_of(&ra) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    return 2;
                }
            };
            match format {
                SimpleFormat::Json => {
                    let obj = serde_json::json!({
                        "ecosystem": ecosystem.as_str(),
                        "spec_a": spec_a,
                        "spec_b": spec_b.unwrap_or_default(),
                        "intersects": intersects,
                        "witness": witness,
                        "a_subset_b": a_subset_b,
                        "b_subset_a": b_subset_a,
                    });
                    let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                }
                SimpleFormat::Text => {
                    let _ = writeln!(
                        out,
                        "ecosystem: {}  intersects: {}  witness: {}  a_subset_b: {}  b_subset_a: {}",
                        ecosystem.as_str(),
                        intersects,
                        witness.as_deref().unwrap_or("none"),
                        a_subset_b,
                        b_subset_a
                    );
                }
            }
            if intersects { 0 } else { 1 }
        }
        (Some(rb), Some(ver)) => {
            let inter = match ra.intersect(&rb) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
                    return 2;
                }
            };
            let matches = inter.matches(&ver);
            let witness = inter.witness().map(|w| w.canonical_string());
            let intersects = witness.is_some();
            match format {
                SimpleFormat::Json => {
                    let obj = serde_json::json!({
                        "ecosystem": ecosystem.as_str(),
                        "spec_a": spec_a,
                        "spec_b": spec_b.unwrap_or_default(),
                        "version": ver.text,
                        "matches": matches,
                        "intersects": intersects,
                        "witness": witness,
                    });
                    let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                }
                SimpleFormat::Text => {
                    let _ = writeln!(
                        out,
                        "ecosystem: {}  version: {}  matches: {}  intersects: {}",
                        ecosystem.as_str(),
                        report::text::clean(&ver.text),
                        matches,
                        intersects
                    );
                }
            }
            if matches { 0 } else { 1 }
        }
        (None, Some(ver)) => {
            let matches = ra.matches(&ver);
            match format {
                SimpleFormat::Json => {
                    let obj = serde_json::json!({
                        "ecosystem": ecosystem.as_str(),
                        "spec_a": spec_a,
                        "version": ver.text,
                        "matches": matches,
                    });
                    let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                }
                SimpleFormat::Text => {
                    let _ = writeln!(
                        out,
                        "ecosystem: {}  version: {}  matches: {}",
                        ecosystem.as_str(),
                        report::text::clean(&ver.text),
                        matches
                    );
                }
            }
            if matches { 0 } else { 1 }
        }
        (None, None) => {
            let witness = ra.witness().map(|w| w.canonical_string());
            let non_empty = witness.is_some();
            match format {
                SimpleFormat::Json => {
                    let obj = serde_json::json!({
                        "ecosystem": ecosystem.as_str(),
                        "spec_a": spec_a,
                        "non_empty": non_empty,
                        "intersects": non_empty,
                        "witness": witness,
                    });
                    let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                }
                SimpleFormat::Text => {
                    let _ = writeln!(
                        out,
                        "ecosystem: {}  non_empty: {}  witness: {}",
                        ecosystem.as_str(),
                        non_empty,
                        witness.as_deref().unwrap_or("none")
                    );
                }
            }
            if non_empty { 0 } else { 1 }
        }
    }
}

fn run_resolve(
    manifest: &str,
    format: SimpleFormat,
    max_decisions: Option<u64>,
    max_conflicts: Option<u64>,
    no_minimize: bool,
    no_isolate: bool,
    worker_timeout: u64,
) -> i32 {
    if !no_isolate {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        args.push("--no-isolate".into());
        let budget = crate::isolate::Budget {
            wall: std::time::Duration::from_secs(worker_timeout.max(1)),
            ..crate::isolate::Budget::default()
        };
        match crate::isolate::run_raw(&args, budget) {
            Ok((code, stdout, stderr)) => {
                let _ = std::io::stdout().lock().write_all(&stdout);
                let _ = std::io::stderr()
                    .lock()
                    .write_all(report::text::clean(&stderr).as_bytes());
                return code;
            }
            Err(f) => {
                let mut out = std::io::stdout().lock();
                match format {
                    SimpleFormat::Json => {
                        let obj = serde_json::json!({
                            "status": "worker_failed",
                            "error": f.0,
                        });
                        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                    }
                    SimpleFormat::Text => {
                        let _ = writeln!(out, "status: worker_failed\nerror: {}", report::text::clean(&f.0));
                    }
                }
                return 3;
            }
        }
    }

    let graph = match crate::solver::Graph::load_file(std::path::Path::new(manifest)) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
            return 2;
        }
    };
    let mut budget = crate::solver::SolverBudget::default();
    if let Some(d) = max_decisions {
        budget.max_decisions = d;
    }
    if let Some(c) = max_conflicts {
        budget.max_conflicts = c;
    }
    let opts = crate::solver::SolveOptions {
        budget,
        minimize: !no_minimize,
    };
    let res = match crate::solver::solve(&graph, opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
            return 2;
        }
    };

    let mut out = std::io::stdout().lock();
    match format {
        SimpleFormat::Json => {
            let _ = writeln!(out, "{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        SimpleFormat::Text => match &res {
            crate::solver::SolveResult::Sat {
                selected,
                optimal,
                stats,
            } => {
                let _ = writeln!(
                    out,
                    "status: sat  optimal: {optimal}  packages: {}  conflicts: {}  decisions: {}",
                    selected.len(),
                    stats.conflicts,
                    stats.decisions
                );
                for (pkg, ver) in selected {
                    let _ = writeln!(out, "  {} {}", report::text::clean(pkg), report::text::clean(ver));
                }
            }
            crate::solver::SolveResult::Unsat { witness, stats } => {
                let _ = writeln!(
                    out,
                    "status: unsat  minimal: {}  constraints: {}  conflicts: {}",
                    witness.is_minimal,
                    witness.constraints.len(),
                    stats.conflicts
                );
                let _ = writeln!(out, "{}", report::text::clean(&witness.explanation));
            }
            crate::solver::SolveResult::BudgetExceeded { reason, stats } => {
                let _ = writeln!(
                    out,
                    "status: budget_exceeded  conflicts: {}  decisions: {}\nreason: {}",
                    stats.conflicts,
                    stats.decisions,
                    report::text::clean(reason)
                );
            }
        },
    }

    match res {
        crate::solver::SolveResult::Sat { .. } => 0,
        crate::solver::SolveResult::Unsat { .. } => 1,
        crate::solver::SolveResult::BudgetExceeded { .. } => 3,
    }
}

fn run_snapshot(
    input: &str,
    output: Option<&str>,
    packages: Vec<String>,
    repo: Option<&str>,
    worker_timeout: u64,
) -> i32 {
    let mut args = Vec::new();
    if let Some(r) = repo {
        args.push("--repo".to_string());
        args.push(r.to_string());
    }
    for p in &packages {
        args.push("--package".to_string());
        args.push(p.clone());
    }
    let budget = crate::isolate::Budget {
        wall: std::time::Duration::from_secs(worker_timeout.max(1)),
        ..crate::isolate::Budget::default()
    };
    let surfaces = match crate::isolate::run(input, &args, budget) {
        Ok(crate::isolate::WorkerReply::Ok(s)) => s,
        Ok(crate::isolate::WorkerReply::InputError(e)) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e));
            return 2;
        }
        Err(f) => {
            eprintln!("semver-poly-guard: {}", report::text::clean(&f.0));
            return 3;
        }
    };
    let pkg_opt = if packages.is_empty() { None } else { Some(packages) };
    let snap = match crate::snapshot::SurfaceSnapshot::from_surfaces(surfaces, pkg_opt) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
            return 2;
        }
    };
    if let Some(path) = output {
        if let Err(e) = snap.write_atomic(std::path::Path::new(path)) {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e.to_string()));
            return 2;
        }
        eprintln!("sha256: {}", snap.sha256);
    } else {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&snap).unwrap_or_default());
    }
    0
}

fn run_policy_validate(
    config_path: &str,
    as_of: Option<&str>,
    deny_expired_ignores: bool,
    deny_wildcard_ignores: bool,
    require_expires: bool,
    require_ticket: bool,
    format: SimpleFormat,
) -> i32 {
    let cfg = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e));
            return 2;
        }
    };
    let as_of_str = match as_of {
        Some(d) => {
            if let Err(e) = crate::config::parse_ymd(d) {
                eprintln!("semver-poly-guard: error: {}", report::text::clean(&e));
                return 2;
            }
            d.to_string()
        }
        None => crate::config::today_utc_ymd(),
    };
    let mut policy = cfg.policy.clone();
    policy.deny_expired_ignores |= deny_expired_ignores;
    policy.deny_wildcard_ignores |= deny_wildcard_ignores;
    policy.require_expires |= require_expires;
    policy.require_ticket |= require_ticket;

    let violations = match crate::config::evaluate_config_governance(&cfg, &policy, &as_of_str) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("semver-poly-guard: error: {}", report::text::clean(&e));
            return 2;
        }
    };
    let passed = violations.is_empty();
    let mut out = std::io::stdout().lock();
    match format {
        SimpleFormat::Json => {
            let obj = serde_json::json!({
                "config": config_path,
                "as_of": as_of_str,
                "passed": passed,
                "ignores": cfg.ignore.len(),
                "rule_overrides": cfg.rule_override.len(),
                "violations": violations,
            });
            let _ = writeln!(out, "{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
        }
        SimpleFormat::Text => {
            let _ = writeln!(
                out,
                "policy validate: {}  as_of={}  ignores={}  rule_overrides={}  violations={}",
                if passed { "PASS" } else { "FAIL" },
                as_of_str,
                cfg.ignore.len(),
                cfg.rule_override.len(),
                violations.len()
            );
            for v in &violations {
                let _ = writeln!(out, "  - {}", report::text::clean(v));
            }
        }
    }
    if passed { 0 } else { 1 }
}
