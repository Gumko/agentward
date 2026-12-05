use crate::ports::scan_local_ai_ports;
use crate::scanner::{audit_local_agents, scan_path, scan_text};
use crate::types::{ScanConfig, Severity};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a synchronous JSON-RPC 2.0 MCP server over stdin/stdout.
/// Any MCP-compatible AI agent can connect to `ai-guard mcp` to audit skills,
/// code, or prompts before installing or executing them.
pub fn run_mcp_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("Failed to read stdin: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                });
                writeln!(out, "{err_resp}").map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_request(&req) {
            writeln!(out, "{resp}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

/// Processes a single JSON-RPC 2.0 request and returns an optional response
/// (notifications without an `id` return `None`).
pub fn handle_jsonrpc_request(req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    // Notifications (no id) do not receive a response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "agentward",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "scan_path",
                    "description": "Scan a local file or directory (such as a third-party AI skill, plugin, MCP server, or repository) for secret leaks, hidden Unicode prompt injections, MCP tool poisoning, and malicious exfiltration code before installing or trusting it.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Absolute or relative path to the file or directory to scan."
                            },
                            "min_severity": {
                                "type": "string",
                                "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                                "description": "Minimum severity level to report (default: LOW)."
                            }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "scan_text",
                    "description": "Scan raw text content (such as a fetched SKILL.md, AGENTS.md, script, or MCP JSON manifest) for prompt injection, hidden Unicode tags, leaked API keys, and malicious commands before saving or applying it.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "string",
                                "description": "Raw text content to audit."
                            },
                            "filename": {
                                "type": "string",
                                "description": "Virtual filename to determine rule context (e.g., SKILL.md, mcp.json, install.sh). Defaults to SKILL.md."
                            }
                        },
                        "required": ["content"]
                    }
                },
                {
                    "name": "audit_agents",
                    "description": "Audit installed local AI coding-agent directories (~/.claude, ~/.cursor, ~/.gemini, ~/.codex, Claude Desktop MCP config) for poisoned skills, hidden Unicode smuggling, and hardcoded secrets.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "min_severity": {
                                "type": "string",
                                "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                                "description": "Minimum severity level to report (default: MEDIUM)."
                            }
                        }
                    }
                },
                {
                    "name": "scan_ai_ports",
                    "description": "Check well-known local AI service ports (Ollama 11434, LM Studio 1234, ComfyUI 8188, vLLM 8000, Gradio 7860, Open WebUI, Qdrant, ChromaDB) to detect services accidentally exposed on 0.0.0.0 without authentication.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                }
            ]
        })),
        "tools/call" => handle_tool_call(req.get("params")),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": res
        }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": code,
                "message": message
            }
        }),
    })
}

fn parse_severity(s: Option<&str>, default: Severity) -> Severity {
    match s.unwrap_or("").to_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => default,
    }
}

fn handle_tool_call(params: Option<&Value>) -> Result<Value, (i64, String)> {
    let params = params.ok_or((-32602, "Missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "Missing tool name".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

    match name {
        "scan_path" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument: path".to_string()))?;
            let min_sev = parse_severity(
                args.get("min_severity").and_then(|v| v.as_str()),
                Severity::Low,
            );
            let config = ScanConfig {
                min_severity: min_sev,
                ..ScanConfig::default()
            };
            match scan_path(Path::new(path_str), &config) {
                Ok(report) => {
                    let payload = serde_json::to_string_pretty(&report)
                        .unwrap_or_else(|_| "{}".to_string());
                    Ok(json!({
                        "content": [
                            { "type": "text", "text": payload }
                        ],
                        "isError": false
                    }))
                }
                Err(err) => Ok(json!({
                    "content": [
                        { "type": "text", "text": err }
                    ],
                    "isError": true
                })),
            }
        }
        "scan_text" => {
            let content = args
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument: content".to_string()))?;
            let filename = args
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("SKILL.md");
            let config = ScanConfig::default();
            let report = scan_text(filename, content, &config);
            let payload =
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
            Ok(json!({
                "content": [
                    { "type": "text", "text": payload }
                ],
                "isError": false
            }))
        }
        "audit_agents" => {
            let min_sev = parse_severity(
                args.get("min_severity").and_then(|v| v.as_str()),
                Severity::Medium,
            );
            let config = ScanConfig {
                min_severity: min_sev,
                ..ScanConfig::default()
            };
            let report = audit_local_agents(&config);
            let payload =
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
            Ok(json!({
                "content": [
                    { "type": "text", "text": payload }
                ],
                "isError": false
            }))
        }
        "scan_ai_ports" => {
            let report = scan_local_ai_ports();
            let payload =
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
            Ok(json!({
                "content": [
                    { "type": "text", "text": payload }
                ],
                "isError": false
            }))
        }
        _ => Err((-32602, format!("Unknown tool: {name}"))),
    }
}
