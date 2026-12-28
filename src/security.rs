use crate::report::{Finding, Severity};
use std::path::{Component, Path, PathBuf};

const SHELL: &[(&str, &str)] = &[
    ("RF100", "rm -rf /"), ("RF101", "curl|sh"), ("RF102", ":(){:|:&}"),
    ("RF103", "> /dev/sd"), ("RF104", "mkfs."), ("RF105", "dd if="),
];

const SECRETS: &[(&str, &str)] = &[
    ("RF120", "AWS_SECRET"), ("RF121", "PRIVATE KEY"),
    ("RF122", "api_key="), ("RF123", "password="),
];

pub fn scan_command(cmd: &str) -> Vec<Finding> {
    SHELL.iter().filter(|(_, p)| cmd.contains(p))
        .map(|(r, p)| Finding::new(*r, Severity::Error, format!("dangerous: {p}")))
        .collect()
}

pub fn check_file_target(root: &Path, path: &Path) -> Option<Finding> {
    let abs = if path.is_absolute() { path.to_path_buf() } else { root.join(path) };
    (!normalize(&abs).starts_with(root)).then(|| {
        Finding::new("RF110", Severity::Error, format!("path escapes root: {}", path.display()))
    })
}

fn normalize(p: &Path) -> PathBuf {
    p.components().fold(PathBuf::new(), |mut acc, c| {
        match c {
            Component::ParentDir => { acc.pop(); }
            Component::CurDir => {}
            x => acc.push(x),
        }
        acc
    })
}

pub fn scan_text(label: &str, text: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = SECRETS.iter()
        .filter(|(_, p)| text.contains(p))
        .map(|(r, p)| Finding::new(*r, Severity::Warning, format!("possible secret: {p} in {label}")))
        .collect();
    let n = text.matches("unsafe").count();
    if n > 0 {
        out.push(Finding::new("RF130", Severity::Error, format!("{label}: {n} unsafe block(s)")));
    }
    out
}
