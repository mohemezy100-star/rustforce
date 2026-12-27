use std::path::Path;

pub fn is_test_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.contains("/tests/") || s.ends_with("_test.rs")
}