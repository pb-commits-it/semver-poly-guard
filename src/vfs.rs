//! Bounded, read-only views of package inputs as an in-memory file tree.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Limits applied to every input.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum number of files kept.
    pub max_files: usize,
    /// Maximum bytes of one file.
    pub max_file_bytes: u64,
    /// Maximum total bytes kept.
    pub max_total_bytes: u64,
    /// Maximum path length.
    pub max_path_len: usize,
    /// Maximum directory depth.
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_files: 50_000,
            max_file_bytes: 64 << 20,
            max_total_bytes: 1 << 30,
            max_path_len: 4096,
            max_depth: 64,
        }
    }
}

/// A file tree keyed by normalised POSIX relative path.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    /// Human label of the input (path or archive name).
    pub label: String,
    /// Files.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Non-fatal notes (skipped entries, limits hit).
    pub notes: Vec<String>,
    /// A limit was hit or entries were skipped in a way that may hide API.
    pub incomplete: bool,
}

/// Input errors.
#[derive(Debug)]
pub enum InputError {
    /// I/O failure.
    Io(String),
    /// Unsupported or malformed input.
    Invalid(String),
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputError::Io(s) | InputError::Invalid(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for InputError {}

/// Which files an extractor wants; everything else is skipped without being read.
/// Is a file relevant to the API surface (read into the tree)?
pub fn relevant(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.ends_with(".py")
        || name.ends_with(".pyi")
        || name.ends_with(".d.ts")
        || name.ends_with(".d.mts")
        || name.ends_with(".d.cts")
        || name == "package.json"
        || name == "py.typed"
        || name == "METADATA"
        || name == "WHEEL"
        || name == "PKG-INFO"
        || name == "pyproject.toml"
        || name == "setup.py"
        || name == "setup.cfg"
        || name.ends_with(".so")
        || name.contains(".so.")
        || name.ends_with(".pyd")
        || name.ends_with(".dylib")
        || name.ends_with(".dll")
}

/// Directories never descended into.
fn skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".hg"
            | ".svn"
            | "node_modules"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".tox"
            | ".nox"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".ruff_cache"
            | "target"
    )
}

/// Normalise a relative path from an archive or directory walk; rejects traversal, absolute paths and NUL.
pub fn normalise(raw: &str, max_len: usize) -> Result<String, String> {
    if raw.len() > max_len {
        return Err(format!("path longer than {max_len} bytes"));
    }
    if raw.contains('\0') {
        return Err("path contains NUL".into());
    }
    let unified = raw.replace('\\', "/");
    if unified.starts_with('/') || unified.as_bytes().get(1) == Some(&b':') {
        return Err(format!("absolute path {raw:?}"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for p in unified.split('/') {
        match p {
            "" | "." => {}
            ".." => return Err(format!("path traversal in {raw:?}")),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err("empty path".into());
    }
    Ok(parts.join("/"))
}

impl Tree {
    /// Insert a file, enforcing limits. Duplicate normalised paths are an error.
    pub fn insert(&mut self, path: String, data: Vec<u8>, limits: &Limits, total: &mut u64) -> Result<(), InputError> {
        if self.files.len() >= limits.max_files {
            return Err(InputError::Invalid(format!(
                "more than {} relevant files",
                limits.max_files
            )));
        }
        *total += data.len() as u64;
        if *total > limits.max_total_bytes {
            return Err(InputError::Invalid(format!(
                "relevant files exceed {} bytes in total",
                limits.max_total_bytes
            )));
        }
        if self.files.contains_key(&path) {
            return Err(InputError::Invalid(format!(
                "duplicate path {path:?} after normalisation"
            )));
        }
        self.files.insert(path, data);
        Ok(())
    }

    /// Read a directory recursively. Symlinks are never followed; special files are skipped.
    pub fn from_dir(root: &Path, limits: &Limits) -> Result<Tree, InputError> {
        let meta = fs::symlink_metadata(root).map_err(|e| InputError::Io(format!("{}: {e}", root.display())))?;
        if !meta.is_dir() {
            return Err(InputError::Invalid(format!("{} is not a directory", root.display())));
        }
        let mut tree = Tree {
            label: root.display().to_string(),
            ..Tree::default()
        };
        let mut total = 0u64;
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
        while let Some((dir, rel, depth)) = stack.pop() {
            if depth > limits.max_depth {
                tree.notes
                    .push(format!("{rel}: deeper than {} levels, skipped", limits.max_depth));
                tree.incomplete = true;
                continue;
            }
            let mut entries: Vec<_> = fs::read_dir(&dir)
                .map_err(|e| InputError::Io(format!("{}: {e}", dir.display())))?
                .filter_map(Result::ok)
                .collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                let ft = match entry.file_type() {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if ft.is_symlink() {
                    if relevant(&child_rel) || fs::metadata(entry.path()).map(|m| m.is_dir()).unwrap_or(false) {
                        tree.notes.push(format!("{child_rel}: symbolic link not followed"));
                        tree.incomplete = true;
                    }
                    continue;
                }
                if ft.is_dir() {
                    if !skip_dir(&name) {
                        stack.push((entry.path(), child_rel, depth + 1));
                    }
                    continue;
                }
                if !ft.is_file() || !relevant(&child_rel) {
                    continue;
                }
                let path = normalise(&child_rel, limits.max_path_len).map_err(InputError::Invalid)?;
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if len > limits.max_file_bytes {
                    tree.notes
                        .push(format!("{path}: {len} bytes exceeds per-file limit, skipped"));
                    tree.incomplete = true;
                    continue;
                }
                let data = match read_regular(&entry.path(), limits.max_file_bytes) {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        // Changed under us (a link, a special file or grown past the limit): not read.
                        tree.notes.push(format!("{path}: changed while being read, skipped"));
                        tree.incomplete = true;
                        continue;
                    }
                    Err(e) => return Err(InputError::Io(format!("{path}: {e}"))),
                };
                tree.insert(path, data, limits, &mut total)?;
            }
        }
        Ok(tree)
    }
}

/// Read a regular file without following a symbolic link in its last component and without blocking on special
/// files; the type and size are checked on the opened descriptor. `None` if it is not a regular file or exceeds
/// `max` bytes.
fn read_regular(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = match opts.open(path) {
        Ok(f) => f,
        // ELOOP: the last component is now a symbolic link.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Ok(None);
    }
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn regular_files_are_read_without_following_links() {
        let d = std::env::temp_dir().join(format!("spg-vfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a.py"), b"x = 1\n").unwrap();
        std::os::unix::fs::symlink(d.join("a.py"), d.join("link.py")).unwrap();
        assert_eq!(read_regular(&d.join("a.py"), 100).unwrap().unwrap(), b"x = 1\n");
        assert!(read_regular(&d.join("link.py"), 100).unwrap().is_none());
        assert!(read_regular(&d.join("a.py"), 3).unwrap().is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn normalise_rejects_traversal_and_absolute() {
        assert_eq!(normalise("a/./b//c.py", 100).unwrap(), "a/b/c.py");
        assert!(normalise("../x.py", 100).is_err());
        assert!(normalise("a/../../x.py", 100).is_err());
        assert!(normalise("/etc/passwd", 100).is_err());
        assert!(normalise("C:\\x.py", 100).is_err());
        assert!(normalise("a\\..\\..\\x", 100).is_err());
        assert!(normalise("a\0b", 100).is_err());
        assert!(normalise(&"a".repeat(200), 100).is_err());
    }

    #[test]
    fn duplicate_paths_are_errors() {
        let mut t = Tree::default();
        let mut total = 0;
        let l = Limits::default();
        t.insert("a.py".into(), vec![], &l, &mut total).unwrap();
        assert!(t.insert("a.py".into(), vec![], &l, &mut total).is_err());
    }
}
