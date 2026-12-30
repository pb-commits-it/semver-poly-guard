//! Distribution name and version from static metadata (`METADATA`, `PKG-INFO`, `pyproject.toml`).

use crate::vfs::Tree;

/// `(name, version)` when statically known.
pub fn name_version(tree: &Tree) -> (Option<String>, Option<String>) {
    // Wheel / sdist metadata first: exactly what an installer sees.
    let meta = tree
        .files
        .iter()
        .find(|(k, _)| {
            let mut parts = k.split('/');
            let first = parts.next().unwrap_or("");
            let second = parts.next();
            (first.ends_with(".dist-info") && second == Some("METADATA") && parts.next().is_none())
                || (*k == "PKG-INFO")
        })
        .map(|(_, v)| v);
    if let Some(bytes) = meta {
        let text = String::from_utf8_lossy(bytes);
        let mut name = None;
        let mut version = None;
        for line in text.lines() {
            if line.is_empty() {
                break;
            }
            if let Some(v) = line.strip_prefix("Name:") {
                name.get_or_insert_with(|| v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Version:") {
                version.get_or_insert_with(|| v.trim().to_string());
            }
        }
        return (name, version);
    }
    if let Some(bytes) = tree.files.get("pyproject.toml")
        && let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(doc) = text.parse::<toml::Table>()
        && let Some(project) = doc.get("project").and_then(|p| p.as_table())
    {
        let name = project.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let version = project.get("version").and_then(|v| v.as_str()).map(str::to_string);
        return (name, version);
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_metadata_and_pyproject() {
        let mut t = Tree::default();
        t.files.insert(
            "x-1.0.dist-info/METADATA".into(),
            b"Metadata-Version: 2.1\nName: X\nVersion: 1.0\n\nName: body".to_vec(),
        );
        assert_eq!(name_version(&t), (Some("X".into()), Some("1.0".into())));
        let mut t = Tree::default();
        t.files.insert(
            "pyproject.toml".into(),
            b"[project]\nname = \"lib\"\nversion = \"2.3.1\"\n".to_vec(),
        );
        assert_eq!(name_version(&t), (Some("lib".into()), Some("2.3.1".into())));
        let mut t = Tree::default();
        t.files.insert(
            "pyproject.toml".into(),
            b"[project]\nname = \"lib\"\ndynamic = [\"version\"]\n".to_vec(),
        );
        assert_eq!(name_version(&t), (Some("lib".into()), None));
    }
}
