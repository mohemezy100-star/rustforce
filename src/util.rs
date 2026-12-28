use std::path::Path;

/// True for paths under any `tests/` dir or named `*_test.rs` (Win + Unix).
pub fn is_test_path(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str() == "tests")
        || p.to_string_lossy().ends_with("_test.rs")
}
