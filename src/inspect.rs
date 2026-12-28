use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn source_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root).into_iter()
        .filter_entry(|e| !skip(e.path()))
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension() == Some("rs".as_ref()))
        .map(|entry| entry.into_path()).collect()
}

fn skip(p: &Path) -> bool {
    p.file_name().is_some_and(|n| {
        let s = n.to_string_lossy();
        s == "target" || s.starts_with('.')
    })
}
