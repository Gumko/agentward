use serde::Serialize;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct AiPortStatus {
    pub service: String,
    pub port: u16,
    pub status: String,      // "EXPOSED", "LOCALHOST", "CLOSED"
    pub bind_address: String,
    pub risk: String,        // "HIGH", "SAFE", "NONE"
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortScanReport {
    pub total_checked: usize,
    pub open_count: usize,
    pub exposed_count: usize,
    pub ports: Vec<AiPortStatus>,
}

const KNOWN_AI_PORTS: &[(&str, u16, &str)] = &[
    ("Ollama API", 11434, "Unauthenticated LLM inference & model management"),
    ("LM Studio Server", 1234, "Local OpenAI-compatible inference server"),
    ("ComfyUI", 8188, "Node-based image/workflow server with custom Python nodes"),
    ("vLLM / Local API", 8000, "OpenAI-compatible inference or FastAPI server"),
    ("Gradio / Text-Gen-WebUI", 7860, "ML web interface (often exposes file/model controls)"),
    ("Open WebUI", 3000, "Local LLM chat frontend"),
    ("Open WebUI / LocalAI", 8080, "Local AI gateway or web UI"),
    ("Qdrant Vector DB", 6333, "RAG vector database (often unauthenticated by default)"),
    ("ChromaDB", 8001, "RAG vector store API"),
];

/// Parses OS listening sockets (`netstat -ano` on Windows, `ss -lnt` on Linux, `lsof` on macOS)
/// to distinguish `0.0.0.0` / `::` (exposed to LAN) from `127.0.0.1` / `::1` (localhost-only).
fn collect_listening_binds() -> HashMap<u16, String> {
    let mut map: HashMap<u16, String> = HashMap::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("netstat").args(["-ano", "-p", "TCP"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[3].eq_ignore_ascii_case("LISTENING") {
                    if let Some((ip, port)) = split_host_port(parts[1]) {
                        insert_bind(&mut map, port, ip);
                    }
                }
            }
        }
        if let Ok(out) = Command::new("netstat").args(["-ano", "-p", "TCPv6"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[3].eq_ignore_ascii_case("LISTENING") {
                    if let Some((ip, port)) = split_host_port(parts[1]) {
                        insert_bind(&mut map, port, ip);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ss").args(["-lntH"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    if let Some((ip, port)) = split_host_port(parts[3]) {
                        insert_bind(&mut map, port, ip);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(addr_col) = parts.iter().find(|p| p.contains(':')) {
                    if let Some((ip, port)) = split_host_port(addr_col) {
                        insert_bind(&mut map, port, ip);
                    }
                }
            }
        }
    }

    map
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    Some((clean_host, port))
}

fn is_exposed_bind(ip: &str) -> bool {
    matches!(ip, "0.0.0.0" | "::" | "*")
}

fn insert_bind(map: &mut HashMap<u16, String>, port: u16, ip: String) {
    match map.get(&port) {
        Some(existing) if is_exposed_bind(existing) => {}
        _ => {
            map.insert(port, ip);
        }
    }
}

/// Scans well-known local AI service ports to detect exposed `0.0.0.0` services.
pub fn scan_local_ai_ports() -> PortScanReport {
    let binds = collect_listening_binds();
    let mut results = Vec::with_capacity(KNOWN_AI_PORTS.len());
    let mut open_count = 0usize;
    let mut exposed_count = 0usize;

    for &(service, port, desc) in KNOWN_AI_PORTS {
        let bind_opt = binds.get(&port).cloned().or_else(|| {
            // Fallback quick TCP connect probe on localhost if netstat/ss wasn't available
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
                Some("127.0.0.1".to_string())
            } else {
                None
            }
        });

        match bind_opt {
            Some(ip) if is_exposed_bind(&ip) => {
                open_count += 1;
                exposed_count += 1;
                results.push(AiPortStatus {
                    service: service.to_string(),
                    port,
                    status: "EXPOSED".to_string(),
                    bind_address: format!("{ip}:{port}"),
                    risk: "HIGH".to_string(),
                    note: format!("{desc}. Bound to {ip} — reachable from LAN/network! Bind to 127.0.0.1 instead."),
                });
            }
            Some(ip) => {
                open_count += 1;
                results.push(AiPortStatus {
                    service: service.to_string(),
                    port,
                    status: "LOCALHOST".to_string(),
                    bind_address: format!("{ip}:{port}"),
                    risk: "SAFE".to_string(),
                    note: format!("{desc}. Safely bound to loopback ({ip})."),
                });
            }
            None => {
                results.push(AiPortStatus {
                    service: service.to_string(),
                    port,
                    status: "CLOSED".to_string(),
                    bind_address: format!(":{port}"),
                    risk: "NONE".to_string(),
                    note: desc.to_string(),
                });
            }
        }
    }

    PortScanReport {
        total_checked: results.len(),
        open_count,
        exposed_count,
        ports: results,
    }
}
