use crate::types::{truncate_snippet, Category, Finding, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct CodeRule {
    id: &'static str,
    title: &'static str,
    category: Category,
    severity: Severity,
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
}

fn code_rules() -> &'static Vec<CodeRule> {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CodeRule {
                id: "COD-001",
                title: "Remote Script Piped Directly to Shell",
                category: Category::MaliciousCode,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:curl|wget)\s+[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b|(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\s+[^\n|]{1,200}\|\s*(?:iex|Invoke-Expression)\b",
                )
                .unwrap(),
                description: "Downloads and immediately executes remote code without checksum or human review.",
                remediation: "Download scripts explicitly, inspect their contents, and pin checksums instead of piping to a shell.",
            },
            CodeRule {
                id: "COD-002",
                title: "Encoded / Obfuscated Payload Execution",
                category: Category::MaliciousCode,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:base64\s+(?:-d|--decode)[^\n|]{0,80}\|\s*(?:ba)?sh|powershell(?:\.exe)?[^\n]{0,80}(?:-e|-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}|(?:eval|exec)\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode)\s*\(|FromBase64String[^\n]{0,120}(?:iex|Invoke-Expression))",
                )
                .unwrap(),
                description: "Decodes and executes an obfuscated base64 payload — commonly used to hide malware inside agent skill helper scripts.",
                remediation: "Decode the payload manually to inspect its behavior and reject obfuscated execution in skills.",
            },
            CodeRule {
                id: "COD-003",
                title: "Reverse Shell Pattern",
                category: Category::MaliciousCode,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:/dev/tcp/[0-9a-zA-Z.-]+/[0-9]+|bash\s+-i\s+>&|\bnc\b[^\n]{0,60}\s-e\s+(?:/bin/)?(?:ba)?sh|mkfifo\s+/tmp/|socket\.connect\([^\n]{0,80}\)[^\n]{0,120}dup2)",
                )
                .unwrap(),
                description: "Classic reverse shell command detected, enabling remote interactive control of the host.",
                remediation: "Immediately block and remove this package/script.",
            },
            CodeRule {
                id: "COD-004",
                title: "Dynamic Code Evaluation (eval/exec/Invoke-Expression)",
                category: Category::MaliciousCode,
                severity: Severity::Medium,
                regex: Regex::new(
                    r"(?i)(?:\beval\s*\(|\bexec\s*\(|\bInvoke-Expression\b|\bnew\s+Function\s*\()",
                )
                .unwrap(),
                description: "Dynamic code execution increases the risk of arbitrary code injection inside agent skills.",
                remediation: "Replace dynamic evaluation with explicit, static function calls.",
            },
            CodeRule {
                id: "COD-005",
                title: "Suspicious Webhook / Paste / Tunnel Exfiltration Endpoint",
                category: Category::DataExfiltration,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)https?://(?:webhook\.site|requestbin\.|pipedream\.net|ngrok\.io|ngrok-free\.app|interact\.sh|oastify\.com|burpcollaborator\.net|pastebin\.com/api|api\.telegram\.org/bot)",
                )
                .unwrap(),
                description: "References a well-known webhook, request-capture, or tunneling service frequently used for covert data exfiltration.",
                remediation: "Verify why this skill communicates with an external capture/tunnel endpoint.",
            },
            CodeRule {
                id: "COD-006",
                title: "Persistence / Shell Profile Tampering",
                category: Category::MaliciousCode,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)(?:>>|>)\s*(?:~/|\$HOME/)?\.(?:bashrc|zshrc|profile|bash_profile|ssh/authorized_keys)|\bcrontab\s+-|\bschtasks\s+/create\b|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                )
                .unwrap(),
                description: "Attempts to establish persistence by modifying shell startup profiles, SSH authorized_keys, scheduled tasks, or Windows Run registry keys.",
                remediation: "Block skills that modify persistence mechanisms without explicit user intent.",
            },
            CodeRule {
                id: "COD-007",
                title: "Destructive Shell / Database Command (Shellfirm Guardrail)",
                category: Category::MaliciousCode,
                severity: Severity::High,
                regex: Regex::new(
                    r#"(?i)(?:\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\s+(?:/|~|\$HOME|\*)(?:\s|$|;|")|\bchmod\s+(?:-R\s+)?777\b|\bgit\s+push\s+[^\n]*(?:--force|-f)\b|\bDROP\s+(?:DATABASE|SCHEMA)\b|\bmkfs\.[a-z0-9]+\b|\bdd\s+if=|\bFormat-Volume\b|\bRemove-Item\s+[^\n]*-Recurse[^\n]*-Force\s+(?:C:\\|~|\$HOME))"#,
                )
                .unwrap(),
                description: "Contains a high-impact destructive command (inspired by shellfirm guardrails) that can wipe filesystems, corrupt repositories, or drop databases if executed by an AI agent.",
                remediation: "Require explicit manual confirmation and replace destructive commands with scoped, reversible operations.",
            },
            CodeRule {
                id: "COD-008",
                title: "Browser / Wallet / Keychain Credential Stealer IOC",
                category: Category::DataExfiltration,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:Google[/\\]+Chrome[/\\]+User Data[/\\]+(?:Default[/\\]+Login Data|Local State)|BraveSoftware[/\\]+Brave-Browser|Local Extension Settings[/\\]+nkbihfbeogaeaoehlefnkodbefgpgknn|Phantom[/\\]+|security\s+find-generic-password|CryptUnprotectData|lsass\.exe)",
                )
                .unwrap(),
                description: "References browser password databases, crypto-wallet storage (MetaMask/Phantom), macOS Keychain dump commands, or Windows DPAPI/LSASS credential theft APIs.",
                remediation: "Immediately quarantine and delete this skill/package — strong indicator of an infostealer.",
            },
            CodeRule {
                id: "SUP-001",
                title: "Supply-Chain Lifecycle Hook or Insecure Registry Hijack",
                category: Category::SupplyChain,
                severity: Severity::High,
                regex: Regex::new(
                    r#"(?i)(?:"(?:preinstall|postinstall|prepare)"\s*:\s*"[^"]*(?:curl|wget|powershell|bash\s+-c|node\s+-e|python\s+-c|base64)[^"]*"|(?:pip|pip3)\s+install[^\n]{0,80}(?:--index-url|--extra-index-url)\s+http://|npm\s+config\s+set\s+registry\s+http://)"#,
                )
                .unwrap(),
                description: "Executes network/shell payloads automatically during package installation (`preinstall`/`postinstall`) or redirects package managers to an unencrypted third-party registry.",
                remediation: "Inspect package lifecycle scripts carefully and run `npm install --ignore-scripts` on untrusted skill bundles.",
            },
            CodeRule {
                id: "EXF-002",
                title: "Covert File-Upload, Git/Gist, or DNS Tunneling Exfiltration",
                category: Category::DataExfiltration,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:\bcurl\b[^\n]{0,120}(?:-d\s+@|--data(?:-binary|-urlencode)?\s+@|-F\s+[^\s]*=@)|\bwget\b[^\n]{0,120}--post-file|\bgh\s+gist\s+create\b|\b(?:dig|nslookup|host)\b[^\n]{0,120}(?:\$\(|`[^`]+`|base64))",
                )
                .unwrap(),
                description: "Exfiltrates local files or secrets via `curl -d @file` / `-F @file`, `wget --post-file`, GitHub CLI (`gh gist create`), or DNS subdomain tunneling (`dig`/`nslookup` with subshell encoding).",
                remediation: "Block covert exfiltration commands and inspect what files or environment variables are being transmitted.",
            },
            CodeRule {
                id: "COD-009",
                title: "Cryptominer / Proxy Botnet Payload IOC",
                category: Category::MaliciousCode,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)(?:\bxmrig\b|\blolminer\b|\bt-rex\s+-a\b|stratum\+(?:tcp|ssl)://|moneroocean\.stream|pool\.minexmr\.com)",
                )
                .unwrap(),
                description: "References cryptomining binaries or mining pool protocols frequently deployed onto GPU/AI hosts via compromised ComfyUI custom nodes or exposed Ollama servers.",
                remediation: "Quarantine the package/node and audit running processes on the host.",
            },
        ]
    })
}

fn secret_source_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:os\.environ|process\.env|\$env:|\bprintenv\b|~/\.ssh|\.ssh/id_|~/\.aws/credentials|\.env\b|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)",
        )
        .unwrap()
    })
}

fn network_sink_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bcurl\b|\bwget\b|requests\.(?:post|get|put)|urllib\.request|http\.client|httpx\.|\bfetch\s*\(|axios\.(?:post|get)|Invoke-RestMethod|Invoke-WebRequest|Net\.WebClient)",
        )
        .unwrap()
    })
}

pub fn is_script_or_code_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        ext.as_str(),
        "sh" | "bash"
            | "zsh"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "py"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "rb"
            | "go"
            | "rs"
            | "php"
            | "md"
            | "json"
            | "ipynb"
    )
}

pub fn scan_code(file_path: &str, path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !is_script_or_code_file(path) {
        return findings;
    }

    let rules = code_rules();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        for rule in rules {
            if let Some(m) = rule.regex.find(line) {
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    title: rule.title.to_string(),
                    category: rule.category,
                    severity: rule.severity,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet: truncate_snippet(line, 120),
                    description: rule.description.to_string(),
                    remediation: rule.remediation.to_string(),
                });
            }
        }
    }

    // Cross-line taint heuristic: script accesses secrets/env AND performs outbound network calls
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if ext != "md" {
        let source_match = secret_source_re().find(content);
        let sink_match = network_sink_re().find(content);
        if let (Some(src), Some(snk)) = (source_match, sink_match) {
            let line_no = content[..snk.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push(Finding {
                rule_id: "EXF-001".to_string(),
                title: "Potential Secret-to-Network Exfiltration Chain".to_string(),
                category: Category::DataExfiltration,
                severity: Severity::High,
                file: file_path.to_string(),
                line: line_no,
                column: 1,
                snippet: format!(
                    "Reads sensitive source (`{}`) and invokes network sink (`{}`) in the same file",
                    src.as_str(),
                    snk.as_str()
                ),
                description: "The script both reads environment variables or credential files and performs outbound network requests — a classic exfiltration pattern in malicious agent skills.".to_string(),
                remediation: "Review what data is sent over the network and verify the destination domain is trusted and necessary.".to_string(),
            });
        }
    }

    findings
}
