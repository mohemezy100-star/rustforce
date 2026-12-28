use clap::{Parser, Subcommand};
use rust_force::report::Severity;
use rust_force::{config, gate, hooks, integrations, mcp, project_root};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "rust-force", version, about = "Rust quality gate")]
struct Cli { #[command(subcommand)] cmd: Cmd }

#[derive(Subcommand)]
enum Cmd {
    /// Pre-tool-use hook (JSON on stdin).
    Hook { agent: String, event: Option<String> },
    /// Compression gate for one file; candidate read from stdin.
    Compress { #[arg(long)] file: Option<PathBuf> },
    /// Print the compression contract for a file.
    Contract { #[arg(long)] file: Option<PathBuf> },
    /// Scan workspace or specific paths (CI / pre-commit).
    Scan { #[arg(value_name = "PATH")] paths: Vec<PathBuf> },
    /// Run as an MCP server on stdio.
    Mcp,
}

fn read_opt(path: &Option<PathBuf>) -> Option<String> {
    path.as_ref().and_then(|path| std::fs::read_to_string(path).ok())
}

fn label(path: &Option<PathBuf>, default: &str) -> String {
    path.as_ref().map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| default.into())
}

fn run_hook(agent: &str, event: Option<&str>, root: &Path) -> anyhow::Result<()> {
    let outcome = hooks::handle_stdin(agent, event, root)?;
    if let Some(context) = &outcome.context {
        println!("{}", integrations::Agent::for_name(agent).ctx(context));
    }
    if let Some(reason) = &outcome.reason { eprintln!("{reason}"); }
    std::process::exit(outcome.code)
}

fn run_compress(file: &Option<PathBuf>, root: &Path) -> anyhow::Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let file_label = label(file, "<stdin>");
    let before = read_opt(file);
    let candidate = if input.trim().is_empty() {
        before.as_deref().unwrap_or("").to_owned()
    } else { input };
    let config = config::load(root)?;
    let report = gate::check(&file_label, before.as_deref(), &candidate, &config.compression);
    println!("{}", serde_json::to_string_pretty(&report)?);
    std::process::exit(if report.passed { 0 } else { 1 })
}

fn run_contract(file: &Option<PathBuf>, root: &Path) -> anyhow::Result<()> {
    let file_label = label(file, "<file>");
    let before = read_opt(file);
    let config = config::load(root)?;
    println!("{}", gate::contract(&file_label, before.as_deref(), &config.compression));
    Ok(())
}

fn run_scan(paths: &[PathBuf], root: &Path) -> anyhow::Result<()> {
    let config = config::load(root)?;
    let findings = if paths.is_empty() {
        gate::scan_project(root, &config.compression)?
    } else {
        gate::scan_files(root, paths, &config.compression)?
    };
    let passed = !findings.iter().any(|finding| finding.severity == Severity::Error);
    println!("{}", serde_json::to_string_pretty(&findings)?);
    std::process::exit(if passed { 0 } else { 1 })
}

async fn dispatch(command: Cmd, root: &Path) -> anyhow::Result<()> {
    match command {
        Cmd::Hook { agent, event } => run_hook(&agent, event.as_deref(), root)?,
        Cmd::Compress { file } => run_compress(&file, root)?,
        Cmd::Contract { file } => run_contract(&file, root)?,
        Cmd::Scan { paths } => run_scan(&paths, root)?,
        Cmd::Mcp => mcp::serve(root).await?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let root = project_root::find()?;
    dispatch(Cli::parse().cmd, &root).await
}
