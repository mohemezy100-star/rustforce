use cap_std::{ambient_authority, fs::{Dir, OpenOptions}};
use regex::Regex;
use std::{io::{self, Read, Seek, SeekFrom, Write}, path::{Component, Path, PathBuf}, sync::LazyLock};
use crate::report::{Finding, Severity};

static SHELL_RULES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| vec![
    ("RF100", Regex::new(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:--no-preserve-root\s+)?/(?:\s|$)").expect("static regex")),
    ("RF100", Regex::new(r"(?i)\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(?:--no-preserve-root\s+)?/(?:\s|$)").expect("static regex")),
    ("RF101", Regex::new(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b").expect("static regex")),
    ("RF102", Regex::new(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?").expect("static regex")),
    ("RF104", Regex::new(r"(?i)\bmkfs(?:\.[a-z0-9]+)?\b").expect("static regex")),
    ("RF105", Regex::new(r"(?i)\bdd\b[^\n]*\bof\s*=\s*/dev/(?:sd|nvme|vd|hd)").expect("static regex")),
]);
static SECRET_RULES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| vec![
    ("RF120", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("static regex")),
    ("RF121", Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").expect("static regex")),
    ("RF125", Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").expect("static regex")),
    ("RF126", Regex::new(r"\bsk-(?:live-)?[A-Za-z0-9_-]{20,}\b").expect("static regex")),
    ("RF127", Regex::new(r#"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})"#).expect("static regex")),
]);

fn invalid_path(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

fn confined(root: &Path, cwd: Option<&Path>, path: &Path) -> io::Result<(Dir, PathBuf)> {
    let root = std::fs::canonicalize(root)?;
    let base = if path.is_absolute() { PathBuf::new() } else {
        std::fs::canonicalize(cwd.unwrap_or(&root))?
    };
    let absolute = crate::util::normalize(if path.is_absolute() { path } else { &base.join(path) });
    let relative = absolute.strip_prefix(&root).map_err(|_| invalid_path(format!("path outside root: {}", path.display())))?;
    if relative.as_os_str().is_empty() || relative.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(invalid_path("invalid or empty relative path"));
    }
    let dir = Dir::open_ambient_dir(&root, ambient_authority())?;
    let mut prefix = PathBuf::new();
    for part in relative.components() {
        prefix.push(part.as_os_str());
        match dir.symlink_metadata(&prefix) {
            Ok(m) if m.file_type().is_symlink() => return Err(invalid_path(format!("symlink path rejected: {}", path.display()))),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok((dir, relative.to_path_buf()))
}

pub fn check_file_target(root: &Path, cwd: Option<&Path>, path: &Path) -> Option<Finding> {
    confined(root, cwd, path).err().map(|e| Finding::new("RF110", Severity::Error, e.to_string()))
}

pub fn safe_read(root: &Path, cwd: Option<&Path>, path: &Path) -> io::Result<String> {
    let (dir, rel) = confined(root, cwd, path)?;
    let mut file = dir.open(rel)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

pub fn safe_write_if_unchanged(
    root: &Path, cwd: Option<&Path>, path: &Path, expected: &str, content: &[u8],
) -> io::Result<()> {
    let (dir, rel) = confined(root, cwd, path)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    let mut file = dir.open_with(rel, &options)?;
    let mut current = String::new();
    file.read_to_string(&mut current)?;
    if current != expected {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "file changed since validation"));
    }
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(content)
}

pub fn check_patch_path(root: &Path, raw: &str) -> Option<Finding> {
    let normalized = raw.replace('\\', "/");
    let path = Path::new(&normalized);
    check_file_target(root, None, path).map(|mut f| {
        f.rule = "RF111".into();
        f.message = format!("unsafe patch target {raw}: {}", f.message);
        f
    })
}

pub fn scan_command(command: &str) -> Vec<Finding> {
    SHELL_RULES.iter().filter(|(_, re)| re.is_match(command))
        .map(|(rule, re)| Finding::new(*rule, Severity::Error, format!("dangerous command pattern: {}", re.as_str())))
        .collect()
}

pub fn scan_text(label: &str, text: &str) -> Vec<Finding> {
    SECRET_RULES.iter().filter(|(_, re)| re.is_match(text))
        .map(|(rule, _)| Finding::new(*rule, Severity::Warning, format!("possible credential in {label}")))
        .collect()
}

pub fn shell_and_text(command: &str) -> Vec<Finding> {
    let mut out = scan_command(command);
    out.extend(scan_text("command", command));
    out
}
