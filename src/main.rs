use clap::{Parser, Subcommand};
use rust_force::{config, gate, hooks, integrations, mcp, project_root};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "rust-force", version, about = "Rust quality gate")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Hook { agent: String, event: Option<String> },
    Compress { #[arg(long)] file: Option<PathBuf> },
    Contract { #[arg(long)] file: Option<PathBuf> },
    Mcp,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let root = project_root::find()?;
    match Cli::parse().cmd {
        Cmd::Hook { agent, event } => {
            let o = hooks::handle_stdin(&agent, event.as_deref(), &root)?;
            if let Some(c) = &o.context {
                if let Some(a) = integrations::Agent::from_str(&agent) {
                    println!("{}", a.ctx(c));
                }
            }
            if let Some(r) = &o.reason { eprintln!("{r}"); }
            std::process::exit(o.code);
        }
        Cmd::Compress { file } => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            let label = file.as_ref().map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "<stdin>".into());
            let before = file.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
            let candidate = if buf.trim().is_empty() {
                before.as_deref().unwrap_or("").to_string()
            } else { buf };
            let cfg = config::load(&root)?;
            let r = gate::check(&label, before.as_deref(), &candidate, &cfg.compression);
            println!("{}", serde_json::to_string_pretty(&r)?);
            std::process::exit(if r.passed { 0 } else { 1 });
        }
        Cmd::Contract { file } => {
            let label = file.as_ref().map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "<file>".into());
            let before = file.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
            let cfg = config::load(&root)?;
            println!("{}", gate::contract(&label, before.as_deref(), &cfg.compression));
        }
        Cmd::Mcp => mcp::serve(&root).await?,
    }
    Ok(())
}