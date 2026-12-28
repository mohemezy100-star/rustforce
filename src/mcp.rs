use crate::config;
use crate::gate;
use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn serve(root: &std::path::Path) -> Result<()> {
    let mut r = BufReader::new(tokio::io::stdin()).lines();
    let mut o = tokio::io::stdout();
    while let Some(l) = r.next_line().await? {
        let v = handle(&serde_json::from_str(&l)?, root)?;
        o.write_all(format!("{}\n", serde_json::to_string(&v)?).as_bytes()).await?;
        o.flush().await?;
    }
    Ok(())
}

fn handle(req: &Value, root: &std::path::Path) -> Result<Value> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let r = match req["method"].as_str() {
        Some("tools/list") => json!({"tools": tools()}),
        Some("tools/call") => call(req, root)?,
        m => json!({"error": format!("unknown method: {m:?}")}),
    };
    Ok(json!({"jsonrpc": "2.0", "id": id, "result": r}))
}

fn tools() -> Vec<Value> {
    vec![
        json!({"name":"check_compression","description":"Pre-write compression gate.","inputSchema":{"type":"object","properties":{"file":{"type":"string"},"before":{"type":"string"},"after":{"type":"string"}},"required":["after"]}}),
        json!({"name":"compression_contract","description":"Contract text for injection.","inputSchema":{"type":"object","properties":{"file":{"type":"string"},"before":{"type":"string"}}}}),
    ]
}

fn call(req: &Value, root: &std::path::Path) -> Result<Value> {
    let a = &req["params"]["arguments"];
    let file = a.get("file").and_then(Value::as_str).unwrap_or("<candidate>");
    let before = a.get("before").and_then(Value::as_str);
    match req["params"]["name"].as_str().unwrap_or("") {
        "check_compression" => {
            let after = a.get("after").and_then(Value::as_str)
                .ok_or_else(|| crate::error::ForceError::Message("missing `after`".into()))?;
            let cfg = config::load(root)?.compression;
            let r = gate::check(file, before, after, &cfg);
            Ok(json!({"content":[{"type":"text","text":serde_json::to_string_pretty(&r)?}]}))
        }
        "compression_contract" => {
            let c = gate::contract(file, before, &config::CompressionConfig::default());
            Ok(json!({"content":[{"type":"text","text":c}]}))
        }
        n => anyhow::bail!("unknown tool: {n}"),
    }
}
