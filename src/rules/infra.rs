use crate::types::{truncate_snippet, Category, Finding, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct InfraRule {
    id: &'static str,
    title: &'static str,
    category: Category,
    severity: Severity,
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
}

fn infra_rules() -> &'static Vec<InfraRule> {
    static RULES: OnceLock<Vec<InfraRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            InfraRule {
                id: "MDL-001",
                title: "Unsafe ML Model / Pickle Deserialization (RCE Risk)",
                category: Category::ModelSecurity,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:\bpickle\.loads?\s*\(|\b(?:dill|cloudpickle|shelve|marshal)\.loads?\s*\(|\bjoblib\.load\s*\(|\byaml\.unsafe_load\s*\(|\btorch\.load\s*\([^)\n]*weights_only\s*=\s*False)",
                )
                .unwrap(),
                description: "Deserializing untrusted pickle/PyTorch files executes arbitrary Python code upon loading — a top malware vector in ML/LLM repos.",
                remediation: "Use `.safetensors` or `.gguf` formats instead of pickle, or pass `weights_only=True` to `torch.load()`.",
            },
            InfraRule {
                id: "MDL-002",
                title: "HuggingFace `trust_remote_code=True` Arbitrary Code Execution",
                category: Category::ModelSecurity,
                severity: Severity::High,
                regex: Regex::new(r"(?i)\btrust_remote_code\s*=\s*True\b").unwrap(),
                description: "Enabling `trust_remote_code=True` downloads and executes arbitrary Python scripts directly from a remote model repository.",
                remediation: "Audit the remote model repository code first, pin a specific git revision/commit hash, or avoid `trust_remote_code=True`.",
            },
            InfraRule {
                id: "INF-001",
                title: "AI Service Bound to All Interfaces (0.0.0.0) Without Auth",
                category: Category::AiInfra,
                severity: Severity::High,
                regex: Regex::new(
                    r#"(?i)(?:OLLAMA_HOST\s*[:=]\s*["']?0\.0\.0\.0|(?:--listen|--host)\s+(?:=\s*)?["']?0\.0\.0\.0\b|["']?(?:host|bind)["']?\s*[:=]\s*["']0\.0\.0\.0["'])"#,
                )
                .unwrap(),
                description: "Binds a local LLM/AI service (Ollama, ComfyUI, vLLM, LM Studio) to `0.0.0.0`, exposing unauthenticated inference and model APIs to the local network or internet.",
                remediation: "Bind local AI services strictly to `127.0.0.1` or place them behind an authenticated reverse proxy / VPN.",
            },
            InfraRule {
                id: "INF-002",
                title: "Docker Sandbox Escape / Privileged Host Exposure",
                category: Category::AiInfra,
                severity: Severity::Critical,
                regex: Regex::new(
                    r#"(?i)(?:/var/run/docker\.sock|\bprivileged\s*:\s*true\b|--privileged\b|\bnetwork_mode\s*:\s*["']?host\b|\bpid\s*:\s*["']?host\b)"#,
                )
                .unwrap(),
                description: "Container configuration mounts the Docker socket or runs in privileged/host mode, allowing a compromised AI agent to break out of the sandbox and take over the host.",
                remediation: "Never mount `docker.sock` or enable `privileged: true` for AI agent sandboxes.",
            },
            InfraRule {
                id: "INF-003",
                title: "Cloud Metadata SSRF / K8s Service Account Token Access",
                category: Category::AiInfra,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|/var/run/secrets/kubernetes\.io/serviceaccount|https?://[^\s/]*\.(?:nip\.io|sslip\.io|localtest\.me)\b)",
                )
                .unwrap(),
                description: "Targets cloud instance metadata endpoints (AWS/Azure/GCP IMDS), wildcard DNS SSRF-bypass domains (`nip.io`/`sslip.io`), or Kubernetes pod service account tokens.",
                remediation: "Enforce IMDSv2, block link-local/private IPs at the socket layer, and never allow AI agents to query cloud metadata or Kubernetes token paths.",
            },
        ]
    })
}

fn torch_load_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\btorch\.load\s*\(([^)\n]*)\)").unwrap())
}

/// Checks if a file path has an unsafe legacy binary model extension (`.pkl`, `.pt`, `.pth`, `.ckpt`).
/// Works without reading large binary files into memory.
pub fn scan_model_filename(path: &Path) -> Option<Finding> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if fname == "terraform.tfstate" || fname.ends_with(".tfstate") {
        let display = path.to_string_lossy().to_string();
        return Some(Finding {
            rule_id: "INF-003".to_string(),
            title: "Plaintext Terraform State File (`terraform.tfstate`)".to_string(),
            category: Category::AiInfra,
            severity: Severity::Critical,
            file: display.clone(),
            line: 1,
            column: 1,
            snippet: display,
            description: "Terraform state files store infrastructure secrets, database passwords, and cloud keys in plaintext and are a top target for AI coding agent leaks.".to_string(),
            remediation: "Remove `terraform.tfstate` from the repository and use an encrypted remote backend.".to_string(),
        });
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if matches!(ext.as_str(), "pkl" | "pickle" | "pt" | "pth" | "ckpt") {
        let display = path.to_string_lossy().to_string();
        return Some(Finding {
            rule_id: "MDL-003".to_string(),
            title: format!("Legacy Pickle-Based Model File (.{ext})"),
            category: Category::ModelSecurity,
            severity: Severity::Medium,
            file: display.clone(),
            line: 1,
            column: 1,
            snippet: display,
            description: "Pickle-based ML checkpoint files can contain embedded arbitrary code payloads that execute when loaded.".to_string(),
            remediation: "Prefer `.safetensors` or `.gguf` model weights from verified publishers; scan legacy checkpoints in an isolated sandbox.".to_string(),
        });
    }
    None
}

pub fn scan_infra_and_models(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rules = infra_rules();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;

        let mut flagged_torch_explicit = false;
        for rule in rules {
            if let Some(m) = rule.regex.find(line) {
                if rule.id == "MDL-001" && line.to_lowercase().contains("torch.load") {
                    flagged_torch_explicit = true;
                }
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

        // Flag `torch.load(...)` when `weights_only=True` is omitted
        if !flagged_torch_explicit {
            if let Some(caps) = torch_load_call_re().captures(line) {
                let args = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if !args.to_lowercase().contains("weights_only=true")
                    && !args.to_lowercase().contains("weights_only = true")
                {
                    let m = caps.get(0).unwrap();
                    findings.push(Finding {
                        rule_id: "MDL-001".to_string(),
                        title: "PyTorch `torch.load()` Without `weights_only=True`".to_string(),
                        category: Category::ModelSecurity,
                        severity: Severity::High,
                        file: file_path.to_string(),
                        line: line_no,
                        column: m.start() + 1,
                        snippet: truncate_snippet(line, 120),
                        description: "Calling `torch.load()` without `weights_only=True` allows pickle deserialization code execution on untrusted weights.".to_string(),
                        remediation: "Add `weights_only=True` or migrate weights to `.safetensors`.".to_string(),
                    });
                }
            }
        }
    }

    findings
}
