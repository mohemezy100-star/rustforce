use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn source_files(root: &Path, ignore: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
        let p = e.path();
        let n = p.file_name().unwrap_or_default().to_string_lossy();
        !(n == "target" || n == ".git" || n == "node_modules" || crate::util::ignored(p, root, ignore))
    }) {
        let entry = entry?;
        if entry.file_type().is_file() && entry.path().extension().is_some_and(|x| x == "rs") {
            files.push(entry.into_path());
        }
    }
    files.sort();
    Ok(files)
}
