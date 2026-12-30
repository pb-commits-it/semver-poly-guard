//! Bounded readers for wheels (`.whl`, zip), sdists and npm packages (`.tar.gz` / `.tgz`). Nothing is written to
//! disk; every entry name is normalised and checked; sizes are counted from the bytes actually decompressed.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::vfs::{InputError, Limits, Tree, normalise, relevant};

/// Maximum size of an archive file itself.
pub const MAX_ARCHIVE_BYTES: u64 = 512 << 20;
/// Maximum number of entries in one archive (relevant or not).
pub const MAX_ENTRIES: usize = 100_000;

fn open_checked(path: &Path) -> Result<File, InputError> {
    let f = File::open(path).map_err(|e| InputError::Io(format!("{}: {e}", path.display())))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > MAX_ARCHIVE_BYTES {
        return Err(InputError::Invalid(format!(
            "{}: {len} bytes exceeds the {MAX_ARCHIVE_BYTES}-byte archive limit",
            path.display()
        )));
    }
    Ok(f)
}

/// Read a zip archive (wheel).
pub fn read_zip(path: &Path, limits: &Limits) -> Result<Tree, InputError> {
    let f = open_checked(path)?;
    let mut z = zip::ZipArchive::new(f)
        .map_err(|e| InputError::Invalid(format!("{}: not a zip archive: {e}", path.display())))?;
    if z.len() > MAX_ENTRIES {
        return Err(InputError::Invalid(format!(
            "{}: more than {MAX_ENTRIES} entries",
            path.display()
        )));
    }
    let mut tree = Tree {
        label: path.display().to_string(),
        ..Tree::default()
    };
    let mut total = 0u64;
    for i in 0..z.len() {
        let mut entry = z
            .by_index(i)
            .map_err(|e| InputError::Invalid(format!("{}: entry {i}: {e}", path.display())))?;
        let raw = entry
            .name()
            .map_err(|e| InputError::Invalid(format!("{}: entry {i}: {e}", path.display())))?
            .to_string();
        if entry.is_dir() {
            continue;
        }
        let name = normalise(&raw, limits.max_path_len)
            .map_err(|e| InputError::Invalid(format!("{}: {e}", path.display())))?;
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            // Its target is unknown (it may be a directory of modules): never certify past a skipped link.
            {
                tree.notes
                    .push(format!("{name}: symbolic link inside the archive, skipped"));
                tree.incomplete = true;
            }
            continue;
        }
        if !relevant(&name) {
            continue;
        }
        let mut data = Vec::new();
        (&mut entry)
            .take(limits.max_file_bytes + 1)
            .read_to_end(&mut data)
            .map_err(|e| InputError::Invalid(format!("{}: {name}: {e}", path.display())))?;
        if data.len() as u64 > limits.max_file_bytes {
            tree.notes
                .push(format!("{name}: larger than the per-file limit, skipped"));
            tree.incomplete = true;
            continue;
        }
        tree.insert(name, data, limits, &mut total)?;
    }
    Ok(tree)
}

/// Read a gzip-compressed tar archive. `strip` removes the single top-level directory (`pkg-1.0/`, `package/`).
pub fn read_targz(path: &Path, limits: &Limits, strip: bool) -> Result<Tree, InputError> {
    let f = open_checked(path)?;
    // Bound the decompressed stream as a whole, not just per entry.
    let gz = flate2::read::GzDecoder::new(f).take(limits.max_total_bytes.saturating_mul(4));
    let mut ar = tar::Archive::new(gz);
    let mut tree = Tree {
        label: path.display().to_string(),
        ..Tree::default()
    };
    let mut total = 0u64;
    let mut count = 0usize;
    let entries = ar
        .entries()
        .map_err(|e| InputError::Invalid(format!("{}: not a tar.gz archive: {e}", path.display())))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| InputError::Invalid(format!("{}: {e}", path.display())))?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(InputError::Invalid(format!(
                "{}: more than {MAX_ENTRIES} entries",
                path.display()
            )));
        }
        let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let kind = entry.header().entry_type();
        if kind.is_dir() || kind.is_pax_global_extensions() || kind.is_pax_local_extensions() {
            continue;
        }
        let mut name = normalise(&raw, limits.max_path_len)
            .map_err(|e| InputError::Invalid(format!("{}: {e}", path.display())))?;
        if strip {
            match name.split_once('/') {
                Some((_, rest)) => name = rest.to_string(),
                None => continue,
            }
        }
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            // Links and special entries may stand for directories of modules: never certify past them.
            {
                tree.notes
                    .push(format!("{name}: link or special file inside the archive, skipped"));
                tree.incomplete = true;
            }
            continue;
        }
        if !relevant(&name) {
            continue;
        }
        let mut data = Vec::new();
        (&mut entry)
            .take(limits.max_file_bytes + 1)
            .read_to_end(&mut data)
            .map_err(|e| InputError::Invalid(format!("{}: {name}: {e}", path.display())))?;
        if data.len() as u64 > limits.max_file_bytes {
            tree.notes
                .push(format!("{name}: larger than the per-file limit, skipped"));
            tree.incomplete = true;
            continue;
        }
        tree.insert(name, data, limits, &mut total)?;
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("spg-archive-{}-{name}", std::process::id()))
    }

    fn zip_with(path: &Path, entries: &[(&str, &[u8])]) {
        let f = File::create(path).unwrap();
        let mut w = zip::ZipWriter::new(f);
        for (n, d) in entries {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn zip_slip_and_absolute_names_are_rejected() {
        let p = tmp("slip.whl");
        zip_with(&p, &[("../../evil.py", b"x = 1")]);
        let r = read_zip(&p, &Limits::default());
        let _ = std::fs::remove_file(&p);
        assert!(matches!(r, Err(InputError::Invalid(m)) if m.contains("traversal")));
    }

    #[test]
    fn duplicate_normalised_names_are_rejected() {
        let p = tmp("dup.whl");
        zip_with(&p, &[("pkg/a.py", b"x = 1"), ("pkg//a.py", b"x = 2")]);
        let r = read_zip(&p, &Limits::default());
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(&r, Err(InputError::Invalid(m)) if m.contains("duplicate")),
            "{r:?}"
        );
    }

    #[test]
    fn oversized_entries_are_skipped_and_noted() {
        let p = tmp("big.whl");
        let big = vec![b'#'; 4096];
        zip_with(&p, &[("pkg/__init__.py", b"x = 1"), ("pkg/big.py", &big)]);
        let limits = Limits {
            max_file_bytes: 1024,
            ..Limits::default()
        };
        let t = read_zip(&p, &limits).unwrap();
        let _ = std::fs::remove_file(&p);
        assert!(t.files.contains_key("pkg/__init__.py"));
        assert!(!t.files.contains_key("pkg/big.py"));
        assert!(t.incomplete);
    }

    #[test]
    fn tar_links_are_skipped_and_top_directory_stripped() {
        let p = tmp("pkg.tgz");
        {
            let f = File::create(&p).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            let body = b"{\"name\": \"x\"}";
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "package/package.json", &body[..]).unwrap();
            let mut l = tar::Header::new_gnu();
            l.set_entry_type(tar::EntryType::Symlink);
            l.set_size(0);
            l.set_cksum();
            b.append_link(&mut l, "package/index.d.ts", "/etc/passwd").unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let t = read_targz(&p, &Limits::default(), true).unwrap();
        let _ = std::fs::remove_file(&p);
        assert!(t.files.contains_key("package.json"));
        assert!(!t.files.contains_key("index.d.ts"));
        assert!(t.incomplete);
    }

    #[test]
    fn every_skipped_link_marks_the_tree_incomplete() {
        let build = |link: &str| {
            let p = tmp(&format!("dl-{}.tgz", link.replace('/', "_")));
            {
                let f = File::create(&p).unwrap();
                let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
                let mut b = tar::Builder::new(gz);
                let mut d = tar::Header::new_gnu();
                d.set_entry_type(tar::EntryType::Directory);
                d.set_size(0);
                d.set_mode(0o755);
                d.set_cksum();
                b.append_data(&mut d, "package/real/", &b""[..]).unwrap();
                let mut l = tar::Header::new_gnu();
                l.set_entry_type(tar::EntryType::Symlink);
                l.set_size(0);
                l.set_cksum();
                b.append_link(&mut l, link, "real").unwrap();
                b.into_inner().unwrap().finish().unwrap();
            }
            let t = read_targz(&p, &Limits::default(), true).unwrap();
            let _ = std::fs::remove_file(&p);
            t
        };
        assert!(
            build("package/pkg").incomplete,
            "a link that may be a directory hides API"
        );
        assert!(
            build("package/pkg.js").incomplete,
            "names do not tell files from directories"
        );
    }

    #[test]
    fn gzip_bomb_is_bounded() {
        let p = tmp("bomb.tgz");
        {
            let f = File::create(&p).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::best());
            let mut b = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            let size = 8u64 << 20;
            h.set_size(size);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "package/index.d.ts", std::io::repeat(b' ').take(size))
                .unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let limits = Limits {
            max_file_bytes: 1 << 20,
            ..Limits::default()
        };
        let t = read_targz(&p, &limits, true).unwrap();
        let _ = std::fs::remove_file(&p);
        assert!(t.files.is_empty());
        assert!(t.incomplete);
    }
}
