use std::path::{Component, Path, PathBuf};

pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() { out.push(".."); }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn is_test_path(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "tests")
        || path.file_name().is_some_and(|n| n.to_string_lossy().ends_with("_test.rs"))
}

pub fn ignored(path: &Path, root: &Path, patterns: &[String]) -> bool {
    let Ok(rel) = path.strip_prefix(root) else { return true; };
    let name = rel.to_string_lossy().replace('\\', "/");
    patterns.iter().any(|raw| {
        let p = raw.trim_matches('/').replace('\\', "/");
        !p.is_empty() && (name == p || name.starts_with(&format!("{p}/")))
    })
}
