use clap::{Parser, Subcommand};
use rust_force::report::Severity;
use rust_force::{config, gate, hooks, integrations, mcp, project_root};
use std::io::Read;
use std::path::PathBuf;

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

fn read_opt(p: &Option<PathBuf>) -> Option<String> {
    p.as_ref().and_then(|p| std::fs::read_to_string(p).ok())
}

fn label(p: &Option<PathBuf>, dflt: &str) -> String {
    p.as_ref().map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| dflt.into())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let root = project_root::find()?;
    match Cli::parse().cmd {
        Cmd::Hook { agent, event } => {
            let o = hooks::handle_stdin(&agent, event.as_deref(), &root)?;
            if let Some(c) = &o.context {
                println!("{}", integrations::Agent::for_name(&agent).ctx(c));
            }
            if let Some(r) = &o.reason { eprintln!("{r}"); }
            std::process::exit(o.code);
        }
        Cmd::Compress { file } => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            let label = label(&file, "<stdin>");
            let before = read_opt(&file);
            let candidate = if buf.trim().is_empty() {
                before.as_deref().unwrap_or("").to_string()
            } else { buf };
            let cfg = config::load(&root)?;
            let r = gate::check(&label, before.as_deref(), &candidate, &cfg.compression);
            println!("{}", serde_json::to_string_pretty(&r)?);
            std::process::exit(if r.passed { 0 } else { 1 });
        }
        Cmd::Contract { file } => {
            let label = label(&file, "<file>");
            let before = read_opt(&file);
            let cfg = config::load(&root)?;
            println!("{}", gate::contract(&label, before.as_deref(), &cfg.compression));
        }
        Cmd::Scan { paths } => {
            let cfg = config::load(&root)?;
            let findings = if paths.is_empty() {
                gate::scan_project(&root, &cfg.compression)?
            } else {
                gate::scan_files(&root, &paths, &cfg.compression)?
            };
            let pass = !findings.iter().any(|f| f.severity == Severity::Error);
            println!("{}", serde_json::to_string_pretty(&findings)?);
            std::process::exit(if pass { 0 } else { 1 });
        }
        Cmd::Mcp => mcp::serve(&root).await?,
    }
    Ok(())
}
