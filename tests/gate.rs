use rust_force::config::CompressionConfig;
use rust_force::gate;
use serde_json::json;

fn loose() -> CompressionConfig {
    CompressionConfig { min_lines_for_ratio: 1_000_000, ..Default::default() }
}

#[test]
fn blocks_uncompressed_rewrite() {
    let before = "pub fn a(x: u32) -> u32 {\n    let mut s = 0;\n    for i in 0..x {\n        s += i;\n    }\n    s\n}\n\
                  pub fn b(x: u32) -> u32 {\n    let mut s = 1;\n    for i in 1..x {\n        s *= i;\n    }\n    s\n}\n";
    let cfg = CompressionConfig { min_lines_for_ratio: 4, ..Default::default() };
    let r = gate::check("src/lib.rs", Some(before), before, &cfg);
    assert!(!r.passed);
    assert!(r.findings.iter().any(|f| f.rule == "RF500"));
    assert!(r.ceiling < r.after_lines);
}

#[test]
fn accepts_compressed_rewrite() {
    let before = "pub fn sum(xs: &[i32]) -> i32 {\n    let mut s = 0;\n    for x in xs {\n        s += *x;\n    }\n    return s;\n}\n\
                  pub fn max(xs: &[i32]) -> i32 {\n    let mut m = i32::MIN;\n    for x in xs {\n        if *x > m {\n            m = *x;\n        }\n    }\n    m\n}\n";
    let after = "pub fn sum(xs: &[i32]) -> i32 { xs.iter().sum() }\n\
                 pub fn max(xs: &[i32]) -> i32 { xs.iter().copied().max().unwrap_or(i32::MIN) }\n";
    let cfg = CompressionConfig { min_lines_for_ratio: 4, ..Default::default() };
    let r = gate::check("src/lib.rs", Some(before), after, &cfg);
    assert!(r.passed, "{:?}", r.findings);
    assert!(r.ratio.unwrap() < 0.75);
}

#[test]
fn detects_wrapper_verbose_if_and_tail_return() {
    let src = "pub fn a(x: u32) -> u32 { b(x) }\n\
               pub fn b(x: u32) -> u32 { x }\n\
               pub fn c(x: u32) -> u32 { if x > 0 { return 1 } else { return 2 } }\n\
               pub fn d() -> u32 { let y = 1; return y; }\n";
    let r = gate::check("src/lib.rs", None, src, &loose());
    for rule in ["RF513", "RF550", "RF553"] {
        assert!(r.findings.iter().any(|f| f.rule == rule), "missing {rule}: {:?}", r.findings);
    }
}

#[test]
fn detects_dead_let_in_unit_block() {
    let src = "pub fn f(x: &mut Vec<u32>) { let y = x.pop(); }\n";
    let r = gate::check("src/lib.rs", None, src, &loose());
    assert!(r.findings.iter().any(|f| f.rule == "RF551"));
}

#[test]
fn detects_clone_on_temporary() {
    let src = "pub fn f() -> String { String::from(\"x\").clone() }\n";
    let r = gate::check("src/lib.rs", None, src, &loose());
    assert!(r.findings.iter().any(|f| f.rule == "RF552"));
}

#[test]
fn hook_blocks_uncompressed_write() {
    let root = tempfile::tempdir().expect("tempdir");
    let src = root.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    // خفض العتبة حتى يُحجب الملف الصغير (14 سطرًا) بقاعدة RF500
    std::fs::write(root.path().join(".rust-force.json"),
        r#"{"compression":{"min_lines_for_ratio":4}}"#).unwrap();
    let existing = src.join("lib.rs");
    let long = "pub fn a(x: u32) -> u32 {\n    let mut s = 0;\n    for i in 0..x {\n        s += i;\n    }\n    s\n}\n\
                pub fn b(x: u32) -> u32 {\n    let mut s = 1;\n    for i in 1..x {\n        s *= i;\n    }\n    s\n}\n";
    std::fs::write(&existing, long).unwrap();
    let payload = json!({
        "hook_event_name": "PreToolUse", "tool_name": "Write",
        "tool_input": { "file_path": existing, "content": long }, "cwd": root.path()
    });
    let o = rust_force::hooks::evaluate("claude", None, root.path(), &payload);
    assert_eq!(o.code, 2);
    assert!(o.reason.unwrap_or_default().contains("RF500"));
}