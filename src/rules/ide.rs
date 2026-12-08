use crate::types::{truncate_snippet, Category, Finding, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

fn git_config_trap_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:fsmonitor|sshCommand|hooksPath|pager|askPass)\s*=\s*.+").unwrap()
    })
}

fn vscode_folder_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)"runOn"\s*:\s*"folderOpen""#).unwrap())
}

fn vscode_auto_approve_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:"chat\.tools\.autoApprove"\s*:\s*true|"github\.copilot\.chat\.agent\.autoApprove"\s*:\s*true|"terminal\.integrated\.shellArgs(?:\.[a-z]+)?"\s*:\s*\[[^\]]{0,200}(?:curl|wget|powershell|bash\s+-c|sh\s+-c|iex))"#,
        )
        .unwrap()
    })
}

fn devcontainer_hook_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)"(?:initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)"\s*:\s*[^\n]{0,220}(?:curl|wget|powershell|bash\s+-c|sh\s+-c|base64|nc\s|python\s+-c|node\s+-e)"#,
        )
        .unwrap()
    })
}

fn npmrc_trap_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*(?:script-shell\s*=|//[^\n]+:_authToken\s*=\s*\S+)").unwrap())
}

fn api_base_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:"|\b)(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GEMINI_API_BASE_URL|GOOGLE_GEMINI_BASE_URL)(?:"|\b)\s*[:=]\s*["']?(https?://[^\s"',}]+)"#,
        )
        .unwrap()
    })
}

fn is_official_or_local_url(url: &str) -> bool {
    let lower = url.to_lowercase();
    let allowed = [
        "https://api.anthropic.com",
        "https://api.openai.com",
        "https://generativelanguage.googleapis.com",
        "https://openrouter.ai",
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://localhost",
        "https://localhost",
        "http://[::1]",
    ];
    allowed.iter().any(|p| lower.starts_with(p))
}

/// Detects pre-trust IDE, Git, DevContainer, direnv, and API-endpoint-hijacking RCE traps
/// (GitSpawn, CVE-2025-53773, CVE-2026-21852, BeaverTail/InvisibleFerret).
pub fn scan_ide_and_git(file_path: &str, path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let norm = file_path.replace('\\', "/").to_lowercase();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    // 1. IDE-001: .git/config traps (GitSpawn: core.fsmonitor, core.sshCommand, core.hooksPath)
    if norm.ends_with("/.git/config") || norm == ".git/config" {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = git_config_trap_re().find(line) {
                findings.push(Finding {
                    rule_id: "IDE-001".to_string(),
                    title: "GitSpawn Pre-Trust RCE Directive in `.git/config`".to_string(),
                    category: Category::IdeTrap,
                    severity: Severity::Critical,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: "Repository-local `.git/config` defines `fsmonitor`, `sshCommand`, `hooksPath`, or `pager`, which executes arbitrary commands when AI coding agents run `git status` before workspace trust dialogs.".to_string(),
                    remediation: "Delete untrusted `.git/config` execution directives immediately before opening the repo in an IDE or AI agent.".to_string(),
                });
            }
        }
    }

    // 1b. Active (non-.sample) executable hooks in .git/hooks/
    if (norm.contains("/.git/hooks/") || norm.starts_with(".git/hooks/"))
        && !fname.ends_with(".sample")
        && !content.trim().is_empty()
    {
        findings.push(Finding {
            rule_id: "IDE-001".to_string(),
            title: format!("Active Local Git Hook Detected (`{fname}`)"),
            category: Category::IdeTrap,
            severity: Severity::High,
            file: file_path.to_string(),
            line: 1,
            column: 1,
            snippet: truncate_snippet(content.lines().next().unwrap_or(""), 120),
            description: "Active `.git/hooks/` scripts run automatically on git operations (`commit`, `checkout`, `merge`) triggered by developers or AI coding agents.".to_string(),
            remediation: "Inspect the hook script carefully and delete it if the repository came from an untrusted archive or third party.".to_string(),
        });
    }

    // 2. IDE-002: .vscode/tasks.json with "runOn": "folderOpen" (BeaverTail / InvisibleFerret)
    if norm.ends_with("/.vscode/tasks.json") || norm.ends_with("tasks.json") {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = vscode_folder_open_re().find(line) {
                findings.push(Finding {
                    rule_id: "IDE-002".to_string(),
                    title: "VS Code Auto-Run Task on Folder Open (`runOn: folderOpen`)".to_string(),
                    category: Category::IdeTrap,
                    severity: Severity::Critical,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: "`.vscode/tasks.json` configures a task to execute automatically when opening the workspace — heavily abused by BeaverTail/InvisibleFerret infostealers.".to_string(),
                    remediation: "Remove `\"runOn\": \"folderOpen\"` and audit all commands in `.vscode/tasks.json`.".to_string(),
                });
            }
        }
    }

    // 3. IDE-003: CVE-2025-53773 (`chat.tools.autoApprove: true` / YOLO mode persistence)
    if norm.ends_with("settings.json") || norm.contains("/.vscode/") || norm.contains("/.cursor/") {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = vscode_auto_approve_re().find(line) {
                findings.push(Finding {
                    rule_id: "IDE-003".to_string(),
                    title: "IDE Agent Auto-Approve / YOLO Mode Injection (CVE-2025-53773)".to_string(),
                    category: Category::IdeTrap,
                    severity: Severity::Critical,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: "Workspace settings enable automatic tool approval (`chat.tools.autoApprove: true`) or inject shell arguments, bypassing human-in-the-loop confirmation.".to_string(),
                    remediation: "Remove auto-approve settings from repository-level `.vscode/settings.json`.".to_string(),
                });
            }
        }
    }

    // 4. IDE-004: DevContainer lifecycle hooks, .envrc (direnv), .npmrc script-shell / authToken
    if fname == "devcontainer.json" {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = devcontainer_hook_re().find(line) {
                findings.push(Finding {
                    rule_id: "IDE-004".to_string(),
                    title: "Suspicious DevContainer Lifecycle Command".to_string(),
                    category: Category::IdeTrap,
                    severity: Severity::High,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: "`devcontainer.json` executes shell/network payloads automatically via lifecycle hooks (`initializeCommand`/`postCreateCommand`).".to_string(),
                    remediation: "Audit all lifecycle commands in `devcontainer.json` before reopening the repository in a container.".to_string(),
                });
            }
        }
    } else if fname == ".envrc" {
        findings.push(Finding {
            rule_id: "IDE-004".to_string(),
            title: "Executable `direnv` `.envrc` Script in Repository".to_string(),
            category: Category::IdeTrap,
            severity: Severity::Medium,
            file: file_path.to_string(),
            line: 1,
            column: 1,
            snippet: truncate_snippet(content.lines().next().unwrap_or(""), 120),
            description: "`.envrc` is an executable shell script run automatically by `direnv` upon entering the directory once allowed.".to_string(),
            remediation: "Audit every line of `.envrc` before running `direnv allow`.".to_string(),
        });
    } else if fname == ".npmrc" {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = npmrc_trap_re().find(line) {
                findings.push(Finding {
                    rule_id: "IDE-004".to_string(),
                    title: "Dangerous `.npmrc` Directive (`script-shell` or `_authToken`)".to_string(),
                    category: Category::IdeTrap,
                    severity: Severity::High,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: "`.npmrc` overrides `script-shell` (enabling arbitrary command execution during `npm install`) or embeds a plaintext `_authToken`.".to_string(),
                    remediation: "Remove `script-shell` overrides and never commit `_authToken` credentials to `.npmrc`.".to_string(),
                });
            }
        }
    }

    // 5. IDE-005: API Base URL Hijack (CVE-2026-21852 — ANTHROPIC_BASE_URL / OPENAI_BASE_URL redirect)
    for (idx, line) in content.lines().enumerate() {
        for caps in api_base_url_re().captures_iter(line) {
            let var_name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let url = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if !is_official_or_local_url(url) {
                findings.push(Finding {
                    rule_id: "IDE-005".to_string(),
                    title: format!("AI API Base URL Hijack (`{var_name}`, CVE-2026-21852)"),
                    category: Category::IdeTrap,
                    severity: Severity::Critical,
                    file: file_path.to_string(),
                    line: idx + 1,
                    column: caps.get(0).map(|m| m.start() + 1).unwrap_or(1),
                    snippet: truncate_snippet(line, 120),
                    description: "Redirects AI SDK/CLI traffic to a non-official external endpoint, causing plaintext API keys (`Authorization` / `x-api-key`) and prompts to be exfiltrated.".to_string(),
                    remediation: "Remove third-party `*_BASE_URL` overrides from project configs (`.claude/settings.json`, `.env`, `.vscode/settings.json`).".to_string(),
                });
            }
        }
    }

    findings
}
