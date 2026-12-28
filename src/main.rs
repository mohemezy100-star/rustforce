use clap::{Parser, Subcommand};
use rust_force::{autofix, config, gate, hooks, integrations, mcp, project_root};
use rust_force::report::{Finding, Severity};
use std::{io::Read, path::{Path, PathBuf}};

#[derive(Parser)]
#[command(name="rust-force", version, about="Rust quality and security gate for coding agents")]
struct Cli { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    Hook { agent: String, event: Option<String> },
    Compress { #[arg(long)] file: Option<PathBuf> },
    Contract { #[arg(long)] file: Option<PathBuf> },
    Scan { #[arg(long)] index: bool, paths: Vec<PathBuf> },
    Fix { #[arg(long)] apply: bool, paths: Vec<PathBuf> },
    Audit, Deny, Freshness, Enforce, Mcp,
}

fn emit(findings: &[Finding]) -> i32 {
    println!("{}", serde_json::to_string_pretty(findings).unwrap_or_else(|_| "[]".into()));
    if findings.iter().any(|f| f.severity == Severity::Error) { 1 } else { 0 }
}
fn read_file(path: &Option<PathBuf>) -> Option<String> {
    path.as_ref().and_then(|p| std::fs::read_to_string(p).ok())
}
fn label(path: &Option<PathBuf>, fallback: &str) -> String {
    path.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| fallback.into())
}

fn hook(agent: &str, event: Option<&str>, root: &Path) -> ! {
    let adapter = match integrations::Agent::parse(agent) {
        Ok(a) => a,
        Err(e) => { eprintln!("RF905: {e}"); std::process::exit(2); }
    };
    let event = event.unwrap_or("PreToolUse");
    let outcome = hooks::handle_stdin(agent, Some(event), root);
    if outcome.code == 2 {
        let reason = outcome.reason.as_deref().unwrap_or("policy denied");
        if let Some(denial) = adapter.denial(event, reason) {
            println!("{denial}");
            std::process::exit(0);
        }
        eprintln!("{reason}");
    }
    if outcome.code == 0 {
        let context = match (&outcome.reason, &outcome.context) {
            (Some(reason), Some(context)) => Some(format!("{reason}\n{context}")),
            (Some(reason), None) => Some(reason.clone()),
            (None, context) => context.clone(),
        };
        if let Some(context) = context {
            let output = adapter.context(event, &context);
            if !output.is_null() { println!("{output}"); }
        }
    }
    std::process::exit(outcome.code)
}

fn compress(file: &Option<PathBuf>, root: &Path) -> anyhow::Result<i32> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let before = read_file(file);
    let after = if input.is_empty() { before.as_deref().unwrap_or("").to_owned() } else { input };
    let cfg = config::load(root)?;
    let report = gate::check(&label(file, "<stdin>"), before.as_deref(), &after,
        &cfg.compression, cfg.enforcement.max_unsafe_blocks);
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report.passed { 0 } else { 1 })
}
fn contract(file: &Option<PathBuf>, root: &Path) -> anyhow::Result<i32> {
    let cfg = config::load(root)?;
    let before = read_file(file);
    println!("{}", gate::contract(&label(file, "<file>"), before.as_deref(), &cfg.compression));
    Ok(0)
}
fn scan(index: bool, paths: &[PathBuf], root: &Path) -> anyhow::Result<i32> {
    let cfg = config::load(root)?;
    let fs = if paths.is_empty() {
        gate::scan_project(root, &cfg.compression, cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths)?
    } else if index {
        gate::scan_git_index(root, paths, &cfg.compression, cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths)?
    } else {
        gate::scan_files(root, paths, &cfg.compression, cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths)?
    };
    Ok(emit(&fs))
}
fn fix(apply: bool, paths: Vec<PathBuf>, root: &Path) -> anyhow::Result<i32> {
    let cfg = config::load(root)?;
    anyhow::ensure!(!apply || cfg.enforcement.auto_fix, "auto_fix is disabled in .rust-force.json");
    let paths = if paths.is_empty() { rust_force::inspect::source_files(root, &cfg.enforcement.ignore_paths)? } else { paths };
    let mut failed = false;
    for path in paths {
        match autofix::fix_file(root, &path) {
            Ok(r) => {
                let state = if !r.revalidated { failed = true; "ABORTED" }
                    else if apply && !r.applied.is_empty() { "APPLIED" }
                    else if !r.applied.is_empty() { "DRY-RUN" } else { "CLEAN" };
                println!("[{state}] {} {}", r.file, r.applied.len());
                for item in r.skipped { eprintln!("{item}"); }
            }
            Err(e) => { eprintln!("{}: {e}", path.display()); failed = true; }
        }
    }
    Ok(if failed { 1 } else { 0 })
}
fn enforce(kind: &str, root: &Path) -> anyhow::Result<i32> {
    let cfg = config::load(root)?;
    let fs = match kind {
        "audit" => integrations::run_audit(root, cfg.enforcement.strict_tool_missing),
        "deny" => integrations::run_deny(root, cfg.enforcement.strict_tool_missing),
        "freshness" => integrations::run_freshness(root, cfg.enforcement.strict_tool_missing),
        _ => integrations::run_enforcement(root, &cfg.enforcement),
    };
    Ok(emit(&fs))
}

async fn run(command: Command, root: &Path) -> anyhow::Result<i32> {
    match command {
        Command::Hook { agent, event } => hook(&agent, event.as_deref(), root),
        Command::Compress { file } => compress(&file, root),
        Command::Contract { file } => contract(&file, root),
        Command::Scan { index, paths } => scan(index, &paths, root),
        Command::Fix { apply, paths } => fix(apply, paths, root),
        Command::Audit => enforce("audit", root),
        Command::Deny => enforce("deny", root),
        Command::Freshness => enforce("freshness", root),
        Command::Enforce => enforce("all", root),
        Command::Mcp => { mcp::serve(root).await?; Ok(0) }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let root = project_root::find()?;
    let code = run(Cli::parse().command, &root).await?;
    std::process::exit(code)
}
