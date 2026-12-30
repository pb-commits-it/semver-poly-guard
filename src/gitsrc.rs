//! Read a package from a git revision with `git` plumbing only (no checkout, no hooks, no network).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::vfs::{InputError, Limits, Tree, normalise, relevant};

/// A hardened `git` invocation: empty environment except `PATH`, no system or global config, no lazy fetching,
/// no prompts, no pager, fsmonitor and hooks disabled, replace refs ignored, every protocol forbidden.
fn git(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.env_clear();
    if let Some(p) = std::env::var_os("PATH") {
        c.env("PATH", p);
    }
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("HOME", "/nonexistent")
        .arg("--no-replace-objects")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
        ])
        .arg("-C")
        .arg(repo)
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    c
}

fn run(mut c: Command, max: usize) -> Result<Vec<u8>, InputError> {
    c.stdout(Stdio::piped());
    let mut child = c.spawn().map_err(|e| InputError::Io(format!("cannot run git: {e}")))?;
    let mut out = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| InputError::Io("git has no stdout".into()))?
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| InputError::Io(format!("reading git output: {e}")))?;
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = (&mut e).take(4096).read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| InputError::Io(format!("git: {e}")))?;
    if out.len() > max {
        return Err(InputError::Invalid(format!("git output exceeds {max} bytes")));
    }
    if !status.success() {
        return Err(InputError::Invalid(format!("git failed: {}", err.trim())));
    }
    Ok(out)
}

/// Parse a `git:<rev>[:<subdir>]` input.
pub fn parse_spec(input: &str) -> Option<(String, Option<String>)> {
    let rest = input.strip_prefix("git:")?;
    match rest.split_once(':') {
        Some((rev, sub)) if !sub.is_empty() => Some((rev.to_string(), Some(sub.to_string()))),
        Some((rev, _)) => Some((rev.to_string(), None)),
        None => Some((rest.to_string(), None)),
    }
}

/// Read the relevant files of `rev` (optionally below `subdir`) from the repository at `repo`.
pub fn read(repo: &Path, rev: &str, subdir: Option<&str>, limits: &Limits) -> Result<Tree, InputError> {
    if rev.is_empty() || rev.starts_with('-') || rev.contains('\0') {
        return Err(InputError::Invalid(format!("invalid revision {rev:?}")));
    }
    let mut c = git(repo);
    c.args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
        .arg(format!("{rev}^{{commit}}"));
    let sha = String::from_utf8_lossy(&run(c, 1024)?).trim().to_string();
    if sha.len() < 40 || !sha.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(InputError::Invalid(format!("{rev} is not a commit")));
    }
    let prefix = match subdir {
        Some(s) => Some(normalise(s, limits.max_path_len).map_err(InputError::Invalid)?),
        None => None,
    };
    let mut c = git(repo);
    c.args(["ls-tree", "-r", "-z", "-l", "--full-tree"]).arg(&sha);
    if let Some(p) = &prefix {
        c.arg("--").arg(p);
    }
    let listing = run(c, 64 << 20)?;
    let mut tree = Tree {
        label: format!("git:{rev} ({})", &sha[..12]),
        ..Tree::default()
    };
    let mut wanted: Vec<(String, String, u64)> = Vec::new();
    for rec in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let rec = String::from_utf8_lossy(rec);
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        let f: Vec<&str> = meta.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let rel = match &prefix {
            Some(p) => match path.strip_prefix(&format!("{p}/")) {
                Some(r) => r.to_string(),
                None => continue,
            },
            None => path.to_string(),
        };
        let rel = normalise(&rel, limits.max_path_len).map_err(InputError::Invalid)?;
        let skipped = f[0] == "120000" || f[1] == "commit";
        if !(relevant(&rel) || skipped) {
            continue;
        }
        match (f[0], f[1]) {
            ("120000", _) => {
                tree.notes
                    .push(format!("{rel}: symbolic link in the revision, not followed"));
                tree.incomplete = true;
            }
            (_, "commit") => {
                tree.notes.push(format!("{rel}: submodule in the revision, not read"));
                tree.incomplete = true;
            }
            (_, "blob") => {
                let size: u64 = f[3].parse().unwrap_or(u64::MAX);
                if size > limits.max_file_bytes {
                    tree.notes
                        .push(format!("{rel}: larger than the per-file limit, skipped"));
                    tree.incomplete = true;
                } else {
                    wanted.push((rel, f[2].to_string(), size));
                }
            }
            _ => {}
        }
        if wanted.len() > limits.max_files {
            return Err(InputError::Invalid(format!(
                "more than {} relevant files",
                limits.max_files
            )));
        }
    }
    // Stream every blob through one `cat-file --batch`.
    let mut c = git(repo);
    c.args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = c.spawn().map_err(|e| InputError::Io(format!("cannot run git: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| InputError::Io("git has no stdin".into()))?;
    let ids: Vec<String> = wanted.iter().map(|(_, id, _)| id.clone()).collect();
    let writer = std::thread::spawn(move || {
        for id in ids {
            if writeln!(stdin, "{id}").is_err() {
                break;
            }
        }
    });
    let mut reader = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| InputError::Io("git has no stdout".into()))?,
    );
    let mut total = 0u64;
    for (rel, id, size) in &wanted {
        let mut header = String::new();
        reader
            .by_ref()
            .take(512)
            .read_line(&mut header)
            .map_err(|e| InputError::Io(format!("git cat-file: {e}")))?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 || parts[0] != id || parts[1] != "blob" || parts[2].parse::<u64>().ok() != Some(*size) {
            let _ = child.kill();
            return Err(InputError::Invalid(format!("unexpected git cat-file reply for {rel}")));
        }
        let mut data = vec![0u8; *size as usize];
        reader
            .read_exact(&mut data)
            .map_err(|e| InputError::Io(format!("git cat-file: {e}")))?;
        let mut nl = [0u8; 1];
        reader
            .read_exact(&mut nl)
            .map_err(|e| InputError::Io(format!("git cat-file: {e}")))?;
        tree.insert(rel.clone(), data, limits, &mut total)?;
    }
    let _ = writer.join();
    let _ = child.wait();
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs() {
        assert_eq!(parse_spec("git:v1.2.0"), Some(("v1.2.0".into(), None)));
        assert_eq!(
            parse_spec("git:HEAD~1:packages/lib"),
            Some(("HEAD~1".into(), Some("packages/lib".into())))
        );
        assert_eq!(parse_spec("dir"), None);
    }
}
