use rust_force::{config::CompressionConfig, engine, gate, hooks, report::Severity, security};
use serde_json::json;
use std::path::Path;

fn loose() -> CompressionConfig {
    CompressionConfig { min_lines_for_ratio: 10_000, ..Default::default() }
}

#[test]
fn compression_budget_blocks_uncompressed_rewrite() {
    let source = "pub fn a() -> u32 {\n let mut x=0;\n for i in 0..10 { x+=i; }\n x\n}\npub fn b() -> u32 {\n let mut x=1;\n for i in 1..10 { x*=i; }\n x\n}\n";
    let cfg = CompressionConfig { min_lines_for_ratio: 1, ..Default::default() };
    let report = gate::check("src/lib.rs", Some(source), source, &cfg, 0);
    assert!(!report.passed);
    assert!(report.findings.iter().any(|f| f.rule == "RF500"));
}

#[test]
fn unsafe_ast_constructs_are_counted() {
    let source = "pub unsafe fn a() {}\npub struct S;\nunsafe impl Send for S {}\npub unsafe trait T {}\npub fn b() { unsafe { let _ = 1; } }\n";
    let report = gate::check("src/lib.rs", None, source, &loose(), 0);
    let finding = report.findings.iter().find(|f| f.rule == "RF520").unwrap();
    assert!(finding.message.contains("4"), "{}", finding.message);
}

#[test]
fn cfg_test_is_skipped_but_cfg_not_test_is_scanned() {
    let test = "#[cfg(test)]\nmod tests { pub fn f() { return; } }\n";
    assert!(!gate::check("src/lib.rs", None, test, &loose(), 0).findings.iter().any(|f| f.rule == "RF553"));
    let prod = "#[cfg(not(test))]\npub fn f() { return; }\n";
    assert!(gate::check("src/lib.rs", None, prod, &loose(), 0).findings.iter().any(|f| f.rule == "RF553"));
}

#[test]
fn invalid_config_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join(".rust-force.json"), "{invalid").unwrap();
    let outcome = engine::tool_hook("claude", root.path(), "Write",
        &json!({"file_path":"a.rs","cwd":root.path(),"content":"fn x(){}"}), "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("RF900"));
}

#[test]
fn missing_write_path_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    let outcome = engine::tool_hook("claude", root.path(), "Write",
        &json!({"content":"fn x(){}"}), "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("RF903"));
}

#[test]
fn edit_must_match_exactly_once() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "fn x() {}\nfn x() {}\n").unwrap();
    let payload = json!({"file_path":"src/lib.rs","cwd":root.path(),
        "old_string":"fn x() {}","new_string":"fn y() {}"});
    let outcome = engine::tool_hook("claude", root.path(), "Edit", &payload, "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("RF901"));
}

#[test]
fn edit_with_unmatched_search_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "fn x() {}\n").unwrap();
    let payload = json!({"file_path":"src/lib.rs","cwd":root.path(),
        "old_string":"missing","new_string":"fn y() {}"});
    assert_eq!(engine::tool_hook("claude", root.path(), "Edit", &payload, "").code, 2);
}

#[test]
fn patch_traversal_and_unrecognized_patch_are_denied() {
    let root = tempfile::tempdir().unwrap();
    let traversal = engine::tool_hook("claude", root.path(), "apply_patch",
        &json!({"patch":"*** Begin Patch\n*** Add File: ../../outside.rs\n+fn x(){}\n*** End Patch"}), "");
    assert_eq!(traversal.code, 2);
    assert!(traversal.reason.unwrap().contains("RF111"));
    let opaque = engine::tool_hook("claude", root.path(), "apply_patch", &json!({"patch":"opaque"}), "");
    assert_eq!(opaque.code, 2);
    assert!(opaque.reason.unwrap().contains("RF902"));
}

#[test]
fn codex_apply_patch_command_payload_is_supported() {
    let root = tempfile::tempdir().unwrap();
    let patch = r#"*** Begin Patch
*** Add File: src/new.rs
+pub fn f() {}
*** End Patch"#;
    let outcome = engine::tool_hook("codex", root.path(), "apply_patch", &json!({"command":patch}), "");
    assert_eq!(outcome.code, 0, "{:?}", outcome.reason);
}

#[cfg(unix)]
#[test]
fn apply_patch_new_unsafe_rust_is_blocked_before_execution() {
    let root = tempfile::tempdir().unwrap();
    let patch = r#"*** Begin Patch
*** Add File: src/new.rs
+pub unsafe fn run() {}
*** End Patch"#;
    let outcome = engine::tool_hook("codex", root.path(), "apply_patch",
        &json!({"command":patch,"cwd":root.path()}), "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("RF520"));
}

#[test]
fn apply_patch_update_checks_reconstructed_rust() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"),
        "pub fn value() -> u32 {\n    1\n}\n").unwrap();
    let patch = r#"*** Begin Patch
*** Update File: src/lib.rs
@@
 pub fn value() -> u32 {
-    1
+    unsafe { 1 }
 }
*** End Patch"#;
    let outcome = engine::tool_hook("codex", root.path(), "apply_patch",
        &json!({"command":patch,"cwd":root.path()}), "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("RF520"));
}

#[test]
fn apply_patch_ambiguous_update_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
    let patch = r#"*** Begin Patch
*** Update File: src/lib.rs
@@
+pub fn other() {}
*** End Patch"#;
    let outcome = engine::tool_hook("codex", root.path(), "apply_patch",
        &json!({"command":patch,"cwd":root.path()}), "");
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("insertion-only"));
}

#[test]
fn capability_io_rejects_symlinks_and_escape() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.rs");
    std::fs::write(&secret, "fn secret() {}").unwrap();
    symlink(&secret, root.path().join("link.rs")).unwrap();
    assert!(security::safe_read(root.path(), None, Path::new("link.rs")).is_err());
    assert!(security::safe_write_if_unchanged(root.path(), None, Path::new("link.rs"), "fn secret() {}", b"bad").is_err());
    assert!(security::check_file_target(root.path(), None, Path::new("../secret.rs")).is_some());
    assert_eq!(std::fs::read_to_string(secret).unwrap(), "fn secret() {}");
}

#[test]
fn autofix_write_rejects_stale_source() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.rs"), "fn original() {}\n").unwrap();
    std::fs::write(root.path().join("a.rs"), "fn changed() {}\n").unwrap();
    let error = security::safe_write_if_unchanged(root.path(), None, Path::new("a.rs"),
        "fn original() {}\n", b"fn fixed() {}\n").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(std::fs::read_to_string(root.path().join("a.rs")).unwrap(), "fn changed() {}\n");
}

#[test]
fn relative_paths_resolve_from_supplied_cwd() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn f() { return; }\n").unwrap();
    assert!(security::safe_read(root.path(), Some(root.path()), Path::new("src/lib.rs")).unwrap().contains("return"));
}

#[test]
fn git_index_scan_skips_test_sources() {
    let root = tempfile::tempdir().unwrap();
    let findings = gate::scan_git_index(root.path(), &[Path::new("tests/long.rs").into()], &loose(), 0, &[]).unwrap();
    assert!(findings.is_empty());
}

#[test]
fn git_index_rejects_paths_outside_root() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("escape.rs");
    let findings = gate::scan_git_index(root.path(), &[file], &loose(), 0, &[]).unwrap();
    assert!(findings.iter().any(|f| f.rule == "RF115" && f.severity == Severity::Error));
}

#[test]
fn missing_scan_file_is_an_error() {
    let root = tempfile::tempdir().unwrap();
    let findings = gate::scan_files(root.path(), &[Path::new("missing.rs").into()], &loose(), 0, &[]).unwrap();
    assert!(findings.iter().any(|f| f.rule == "RF116" && f.severity == Severity::Error));
}

#[test]
fn high_entropy_secret_is_detected_without_echoing_value() {
    let value = "aZ9K4mR8vC2xP7nQ5wT1uH6jE3sL9dB4";
    let findings = security::scan_text("src/lib.rs", &format!("const API_TOKEN = \"{value}\";"));
    assert!(findings.iter().any(|f| f.rule == "RF128"));
    assert!(findings.iter().all(|f| !f.message.contains(value)));
}

#[test]
fn destructive_device_redirection_is_detected() {
    let findings = security::scan_command("echo data > /dev/sda");
    assert!(findings.iter().any(|f| f.rule == "RF103"));
}

#[test]
fn secrets_are_reported_without_echoing_values() {
    let key = "AKIA1234567890ABCDEF";
    let findings = security::scan_text("src/lib.rs", key);
    assert_eq!(findings.len(), 1);
    assert!(!findings[0].message.contains(key));
}

#[test]
fn post_tool_use_reports_without_blocking() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn f() { return; }\n").unwrap();
    let payload = json!({"hook_event_name":"PostToolUse","tool_input":{
        "file_path":"src/lib.rs","cwd":root.path()}});
    let outcome = hooks::evaluate("claude", None, root.path(), &payload);
    assert_eq!(outcome.code, 0);
    assert!(outcome.reason.is_some());
}

#[test]
fn post_tool_use_scans_apply_patch_target() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn f() { return; }\n").unwrap();
    let payload = json!({
        "hook_event_name":"PostToolUse",
        "cwd":root.path(),
        "tool_name":"apply_patch",
        "tool_input":{"command":"*** Begin Patch\n*** Update File: src/lib.rs\n*** End Patch"}
    });
    let outcome = hooks::evaluate("codex", None, root.path(), &payload);
    assert_eq!(outcome.code, 0);
    assert!(outcome.reason.is_some());
}

#[test]
fn pre_tool_hook_rejects_missing_tool_metadata() {
    let root = tempfile::tempdir().unwrap();
    let outcome = hooks::evaluate("claude", None, root.path(), &json!({
        "hook_event_name":"PreToolUse",
        "tool_input":{}
    }));
    assert_eq!(outcome.code, 2);
    assert!(outcome.reason.unwrap().contains("tool_name"));
}

#[cfg(unix)]
#[test]
fn path_with_parent_component_is_rejected_even_when_it_normalizes_inside() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file.rs"), "fn x() {}").unwrap();
    assert!(security::safe_read(root.path(), None, Path::new("dir/../file.rs")).is_err());
}

#[test]
fn invalid_rust_is_a_gate_error() {
    let report = gate::check("bad.rs", None, "fn broken(", &loose(), 0);
    assert!(!report.passed);
    assert!(report.findings.iter().any(|f| f.rule == "RF505"));
}
