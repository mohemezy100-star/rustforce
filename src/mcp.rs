use crate::{config, gate};
use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const SERVER: &str = "rust-force";

pub async fn serve(root: &std::path::Path) -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle(&request, root),
            Err(e) => Some(error(Value::Null, -32700, format!("parse error: {e}"))),
        };
        if let Some(response) = response {
            stdout.write_all(serde_json::to_string(&response)?.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}
fn info() -> Value { json!({"io.modelcontextprotocol/serverInfo":{"name":SERVER,"version":env!("CARGO_PKG_VERSION")}}) }
fn error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message.into()}})
}
fn result(id: Value, mut body: Value, modern: bool, cacheable: bool) -> Value {
    if modern {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("_meta".into(), info());
            obj.insert("resultType".into(), json!("complete"));
            if cacheable {
                obj.insert("ttlMs".into(), json!(30_000));
                obj.insert("cacheScope".into(), json!("private"));
            }
        }
    }
    json!({"jsonrpc":"2.0","id":id,"result":body})
}
fn tools() -> Vec<Value> {
    let annotations = json!({"readOnlyHint":true,"destructiveHint":false});
    vec![
        json!({"name":"check_compression","description":"Validate candidate Rust source before writing.",
            "inputSchema":{"type":"object","properties":{"file":{"type":"string"},"before":{"type":"string"},"after":{"type":"string"}},"required":["after"]},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        json!({"name":"compression_contract","description":"Return the source contract.",
            "inputSchema":{"type":"object","properties":{"file":{"type":"string"},"before":{"type":"string"}}},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        json!({"name":"scan_workspace","description":"Read-only Rust workspace security and quality scan.",
            "inputSchema":{"type":"object","properties":{}},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        json!({"name":"check_file","description":"Read-only scan for one Rust file under the workspace.",
            "inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
    ]
}
fn handle(req: &Value, root: &std::path::Path) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let version = req.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .or_else(|| req.pointer("/_meta/io.modelcontextprotocol~1protocolVersion"))
        .and_then(Value::as_str);
    if let Some(v) = version {
        if v != MODERN && v != LEGACY {
            return Some(error(id, -32001, format!("unsupported protocol version {v}; supported: {MODERN}, {LEGACY}")));
        }
    }
    let modern = version == Some(MODERN);
    Some(match method {
        "server/discover" => result(id, json!({
            "supportedVersions":[MODERN, LEGACY],
            "capabilities":{"tools":{"listChanged":false}},
            "instructions":"Rust quality and security checks before code changes.",
            "ttlMs":30000,"cacheScope":"private","resultType":"complete"
        }), true, false),
        "initialize" => {
            let requested = req["params"]["protocolVersion"].as_str().unwrap_or(LEGACY);
            if requested != LEGACY {
                return Some(error(id, -32001, format!("unsupported legacy protocol version {requested}; supported: {LEGACY}")));
            }
            result(id, json!({"protocolVersion":LEGACY,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":SERVER,"version":env!("CARGO_PKG_VERSION")}}), false, false)
        }
        "tools/list" => result(id, json!({"tools":tools()}), modern, true),
        "resources/list" => result(id, json!({"resources":[]} ), modern, true),
        "tools/call" => call(req, root, id, modern),
        "ping" if !modern => result(id, json!({}), false, false),
        "notifications/initialized" | "notifications/cancelled" => return None,
        _ => error(id, -32601, format!("method not found: {method}")),
    })
}
fn call(req: &Value, root: &std::path::Path, id: Value, modern: bool) -> Value {
    let args = &req["params"]["arguments"];
    let name = req["params"]["name"].as_str().unwrap_or("");
    let cfg = match config::load(root) {
        Ok(c) => c,
        Err(e) => return error(id, -32603, e.to_string()),
    };
    let output: Result<String> = match name {
        "check_compression" => {
            let Some(after) = args["after"].as_str() else { return error(id, -32602, "missing after"); };
            let file = args["file"].as_str().unwrap_or("<candidate>");
            let report = gate::check(file, args["before"].as_str(), after,
                &cfg.compression, cfg.enforcement.max_unsafe_blocks);
            serde_json::to_string_pretty(&report).map_err(Into::into)
        }
        "compression_contract" => {
            let file = args["file"].as_str().unwrap_or("<candidate>");
            Ok(gate::contract(file, args["before"].as_str(), &cfg.compression))
        }
        "scan_workspace" => gate::scan_project(root, &cfg.compression,
            cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths)
            .and_then(|v| serde_json::to_string_pretty(&v).map_err(Into::into)),
        "check_file" => {
            let Some(path) = args["path"].as_str() else { return error(id, -32602, "missing path"); };
            gate::scan_files(root, &[path.into()], &cfg.compression,
                cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths)
                .and_then(|v| serde_json::to_string_pretty(&v).map_err(Into::into))
        }
        _ => return error(id, -32602, format!("unknown tool: {name}")),
    };
    match output {
        Ok(text) => result(id, json!({"content":[{"type":"text","text":text}],"isError":false}), modern, false),
        Err(e) => error(id, -32603, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn supports_modern_discovery() {
        let response = handle(&json!({"jsonrpc":"2.0","id":1,"method":"server/discover"}), Path::new(".")).unwrap();
        assert_eq!(response["result"]["supportedVersions"][0], MODERN);
        assert_eq!(response["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], SERVER);
    }

    #[test]
    fn supports_legacy_initialize_and_modern_lists() {
        let root = Path::new(".");
        assert_eq!(handle(&json!({"jsonrpc":"2.0","id":2,"method":"initialize"}), root).unwrap()["result"]["protocolVersion"], LEGACY);
        let list = handle(&json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":MODERN}}}), root).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
        assert_eq!(list["result"]["cacheScope"], "private");
    }

    #[test]
    fn modern_tool_results_have_required_type() {
        let root = tempfile::tempdir().unwrap();
        let request = json!({
            "jsonrpc":"2.0", "id":4, "method":"tools/call",
            "params":{
                "_meta":{"io.modelcontextprotocol/protocolVersion":MODERN},
                "name":"compression_contract",
                "arguments":{"file":"src/lib.rs"}
            }
        });
        let response = handle(&request, root.path()).unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(response["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], SERVER);
        assert!(response["result"].get("cacheScope").is_none());
    }

    #[test]
    fn ignores_notifications() {
        assert!(handle(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}), Path::new(".")).is_none());
    }
}
