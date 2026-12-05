use crate::credits::get_about_info;
use crate::ports::scan_local_ai_ports;
use crate::report::format_sarif;
use crate::scanner::{audit_local_agents, discover_agent_locations, scan_path, scan_text};
use crate::types::{ScanConfig, ScanReport, Severity};
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const LOGO_JPG: &[u8] = include_bytes!("../assets/logo.jpg");
const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/agentward.ico");

#[derive(Deserialize)]
struct ScanPathReq {
    path: String,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default = "default_true")]
    check_entropy: bool,
}

#[derive(Deserialize)]
struct ScanTextReq {
    content: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default = "default_true")]
    check_entropy: bool,
}

#[derive(Deserialize)]
struct AuditAgentsReq {
    #[serde(default)]
    min_severity: Option<String>,
}

fn default_true() -> bool {
    true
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

/// Binds to `127.0.0.1:<preferred_port>`, automatically scanning up to 50 subsequent ports
/// and finally falling back to an OS-assigned ephemeral port (`:0`) if busy.
pub fn bind_with_fallback(preferred_port: u16) -> Result<(TcpListener, u16), String> {
    if preferred_port > 0 {
        for offset in 0..=50u16 {
            if let Some(candidate) = preferred_port.checked_add(offset) {
                if let Ok(listener) = TcpListener::bind(("127.0.0.1", candidate)) {
                    let actual = listener
                        .local_addr()
                        .map(|a| a.port())
                        .unwrap_or(candidate);
                    return Ok((listener, actual));
                }
            }
        }
    }

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Failed to bind any local port on 127.0.0.1: {e}"))?;
    let actual = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound port: {e}"))?
        .port();
    Ok((listener, actual))
}

pub fn run_ui_server(port: u16, open_browser: bool) -> Result<(), String> {
    let (listener, actual_port) = bind_with_fallback(port)?;

    let url = format!("http://127.0.0.1:{actual_port}");
    if actual_port != port && port != 0 {
        println!("Port {port} is busy, switched automatically to {actual_port}.");
    }
    println!("AgentWard GUI running at {url}");
    println!("Press Ctrl+C to stop.");

    if open_browser {
        open_in_browser(&url);
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || {
                    let _ = handle_connection(stream);
                });
            }
            Err(e) => {
                eprintln!("Connection error: {e}");
            }
        }
    }

    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        // Try launching Edge in sleek standalone app-window mode first; fall back to default browser.
        let edge_ok = Command::new("cmd")
            .args(["/C", "start", "", "msedge", &format!("--app={url}")])
            .spawn()
            .is_ok();
        if !edge_ok {
            let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn pick_folder_native() -> Result<Option<String>, String> {
    #[cfg(target_os = "windows")]
    {
        let ps_script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select a skill or repository folder to scan with AgentWard'
$dlg.ShowNewFolderButton = $false
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output $dlg.SelectedPath
}
"#;
        let output = Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", ps_script])
            .output()
            .map_err(|e| format!("Failed to open folder dialog: {e}"))?;
        let selected = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if selected.is_empty() {
            Ok(None)
        } else {
            Ok(Some(selected))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Native folder picker is currently supported on Windows".to_string())
    }
}

fn handle_connection(mut stream: TcpStream) -> Result<(), String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_response(&mut stream, "400 Bad Request", "text/plain", b"Bad Request");
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut host_valid = true;

    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header).map_err(|e| e.to_string())?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0).min(10 * 1024 * 1024);
            } else if key == "host" {
                let host_only = val.split(':').next().unwrap_or("");
                if host_only != "127.0.0.1" && host_only != "localhost" {
                    host_valid = false;
                }
            }
        }
    }

    if !host_valid {
        return write_response(&mut stream, "403 Forbidden", "text/plain", b"Forbidden host");
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
            )
        }
        ("GET", "/logo.jpg") => {
            write_response(&mut stream, "200 OK", "image/jpeg", LOGO_JPG)
        }
        ("GET", "/icon.png") => {
            write_response(&mut stream, "200 OK", "image/png", ICON_PNG)
        }
        ("GET", "/favicon.ico") => {
            write_response(&mut stream, "200 OK", "image/x-icon", FAVICON_ICO)
        }
        ("GET", "/manifest.json") => {
            let manifest = json!({
                "name": "AgentWard",
                "short_name": "AgentWard",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#0b0f17",
                "theme_color": "#0b0f17",
                "icons": [
                    { "src": "/icon.png", "sizes": "256x256", "type": "image/png" },
                    { "src": "/favicon.ico", "sizes": "16x16 32x32 48x48 64x64 128x128 256x256", "type": "image/x-icon" }
                ]
            });
            write_json(&mut stream, "200 OK", &manifest)
        }
        ("GET", "/api/health") => {
            let payload = json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION")
            });
            write_json(&mut stream, "200 OK", &payload)
        }
        ("GET", "/api/about") => {
            let info = get_about_info();
            write_json(&mut stream, "200 OK", &info)
        }
        ("GET", "/api/agents") => {
            let locs = discover_agent_locations();
            write_json(&mut stream, "200 OK", &json!({ "agents": locs }))
        }
        ("GET", "/api/scan-ports") => {
            let report = scan_local_ai_ports();
            write_json(&mut stream, "200 OK", &report)
        }
        ("POST", "/api/pick-folder") => match pick_folder_native() {
            Ok(selected) => write_json(&mut stream, "200 OK", &json!({ "path": selected })),
            Err(err) => write_json(&mut stream, "500 Internal Server Error", &json!({ "error": err })),
        },
        ("POST", "/api/scan-path") => {
            let req: ScanPathReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "error": format!("Invalid JSON: {e}") }),
                    )
                }
            };
            let config = ScanConfig {
                min_severity: parse_severity(req.min_severity.as_deref(), Severity::Low),
                check_entropy: req.check_entropy,
                ..ScanConfig::default()
            };
            match scan_path(Path::new(req.path.trim()), &config) {
                Ok(report) => write_json(&mut stream, "200 OK", &report),
                Err(err) => write_json(&mut stream, "400 Bad Request", &json!({ "error": err })),
            }
        }
        ("POST", "/api/scan-text") => {
            let req: ScanTextReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "error": format!("Invalid JSON: {e}") }),
                    )
                }
            };
            let config = ScanConfig {
                min_severity: parse_severity(req.min_severity.as_deref(), Severity::Low),
                check_entropy: req.check_entropy,
                ..ScanConfig::default()
            };
            let filename = req.filename.as_deref().unwrap_or("SKILL.md");
            let report = scan_text(filename, &req.content, &config);
            write_json(&mut stream, "200 OK", &report)
        }
        ("POST", "/api/audit-agents") => {
            let req: AuditAgentsReq = serde_json::from_slice(&body).unwrap_or(AuditAgentsReq {
                min_severity: None,
            });
            let config = ScanConfig {
                min_severity: parse_severity(req.min_severity.as_deref(), Severity::Medium),
                ..ScanConfig::default()
            };
            let report = audit_local_agents(&config);
            write_json(&mut stream, "200 OK", &report)
        }
        ("POST", "/api/export-sarif") => {
            let report: ScanReport = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "error": format!("Invalid report JSON: {e}") }),
                    )
                }
            };
            match format_sarif(&report) {
                Ok(sarif) => write_response(
                    &mut stream,
                    "200 OK",
                    "application/sarif+json; charset=utf-8",
                    sarif.as_bytes(),
                ),
                Err(err) => write_json(&mut stream, "500 Internal Server Error", &json!({ "error": err })),
            }
        }
        _ => write_response(&mut stream, "404 Not Found", "text/plain", b"Not Found"),
    }
}

fn write_json<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: &str,
    value: &T,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    write_response(stream, status, "application/json; charset=utf-8", &bytes)
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), String> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}
