use crate::types::{redact_secret, Category, Finding, Severity};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

struct SecretRule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
}

fn secret_rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            SecretRule {
                id: "SEC-001",
                title: "OpenAI API Key",
                severity: Severity::Critical,
                regex: Regex::new(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
                description: "Hardcoded OpenAI API key detected. Exposure allows unauthorized billing and model access.",
                remediation: "Revoke the key in OpenAI dashboard and load it via environment variables or a secret manager.",
            },
            SecretRule {
                id: "SEC-002",
                title: "Anthropic API Key",
                severity: Severity::Critical,
                regex: Regex::new(r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}\b").unwrap(),
                description: "Hardcoded Anthropic Claude API key detected.",
                remediation: "Rotate the key in Anthropic Console and remove it from source/config files.",
            },
            SecretRule {
                id: "SEC-003",
                title: "Google / Gemini API Key",
                severity: Severity::High,
                regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
                description: "Google Cloud or Gemini API key detected in plaintext.",
                remediation: "Restrict or rotate the key in Google Cloud / AI Studio and store it outside the repository.",
            },
            SecretRule {
                id: "SEC-004",
                title: "GitHub Personal Access Token",
                severity: Severity::Critical,
                regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap(),
                description: "GitHub token detected. Compromise can grant read/write access to private repositories.",
                remediation: "Revoke the token in GitHub Settings -> Developer Settings and use short-lived tokens.",
            },
            SecretRule {
                id: "SEC-005",
                title: "AWS Access Key ID",
                severity: Severity::Critical,
                regex: Regex::new(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b").unwrap(),
                description: "AWS Access Key ID detected.",
                remediation: "Disable and rotate the IAM access key immediately; prefer IAM roles or AWS SSO.",
            },
            SecretRule {
                id: "SEC-006",
                title: "HuggingFace Access Token",
                severity: Severity::High,
                regex: Regex::new(r"\bhf_[A-Za-z0-9]{30,}\b").unwrap(),
                description: "HuggingFace API token detected.",
                remediation: "Revoke the token in HuggingFace settings and inject it via environment variables.",
            },
            SecretRule {
                id: "SEC-007",
                title: "Slack Token or Webhook",
                severity: Severity::High,
                regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+").unwrap(),
                description: "Slack API token or incoming webhook URL detected.",
                remediation: "Rotate the Slack token/webhook and store it securely in secrets management.",
            },
            SecretRule {
                id: "SEC-008",
                title: "Telegram Bot Token",
                severity: Severity::High,
                regex: Regex::new(r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b").unwrap(),
                description: "Telegram Bot API token detected.",
                remediation: "Revoke the token via @BotFather (/revoke) and store it in environment variables.",
            },
            SecretRule {
                id: "SEC-009",
                title: "Stripe Secret Key",
                severity: Severity::Critical,
                regex: Regex::new(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b").unwrap(),
                description: "Live Stripe secret key detected.",
                remediation: "Roll the key immediately in Stripe Dashboard.",
            },
            SecretRule {
                id: "SEC-010",
                title: "Private Cryptographic Key (PEM/SSH)",
                severity: Severity::Critical,
                regex: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----").unwrap(),
                description: "Private key material embedded in file.",
                remediation: "Remove the private key from the workspace and rotate the keypair.",
            },
            SecretRule {
                id: "SEC-011",
                title: "GitLab Personal Access Token",
                severity: Severity::Critical,
                regex: Regex::new(r"\bglpat-[A-Za-z0-9_-]{20,}\b").unwrap(),
                description: "GitLab Personal Access Token detected.",
                remediation: "Revoke the token in GitLab and use CI/CD masked variables.",
            },
            SecretRule {
                id: "SEC-012",
                title: "Discord Webhook URL",
                severity: Severity::Medium,
                regex: Regex::new(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+").unwrap(),
                description: "Discord webhook URL detected. Often abused as a data exfiltration sink in malicious skills.",
                remediation: "Verify whether this webhook is legitimate; rotate if exposed.",
            },
            SecretRule {
                id: "SEC-013",
                title: "JSON Web Token (JWT)",
                severity: Severity::Medium,
                regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
                description: "Hardcoded JWT detected; may grant authenticated session access.",
                remediation: "Remove hardcoded tokens and obtain them dynamically at runtime.",
            },
            SecretRule {
                id: "SEC-014",
                title: "OpenRouter API Key",
                severity: Severity::Critical,
                regex: Regex::new(r"\bsk-or-v1-[0-9a-fA-F]{48,}\b").unwrap(),
                description: "Hardcoded OpenRouter API key detected.",
                remediation: "Revoke the key in OpenRouter settings and store it in environment variables.",
            },
            SecretRule {
                id: "SEC-015",
                title: "Groq API Key",
                severity: Severity::High,
                regex: Regex::new(r"\bgsk_[A-Za-z0-9]{40,}\b").unwrap(),
                description: "Hardcoded Groq API key detected.",
                remediation: "Rotate the key in Groq Console and remove it from source files.",
            },
            SecretRule {
                id: "SEC-016",
                title: "Perplexity API Key",
                severity: Severity::High,
                regex: Regex::new(r"\bpplx-[A-Za-z0-9]{40,}\b").unwrap(),
                description: "Hardcoded Perplexity API key detected.",
                remediation: "Revoke the key in Perplexity API settings.",
            },
            SecretRule {
                id: "SEC-017",
                title: "xAI (Grok) API Key",
                severity: Severity::High,
                regex: Regex::new(r"\bxai-[A-Za-z0-9]{40,}\b").unwrap(),
                description: "Hardcoded xAI API key detected.",
                remediation: "Rotate the key in xAI Console.",
            },
            SecretRule {
                id: "SEC-018",
                title: "Replicate API Token",
                severity: Severity::High,
                regex: Regex::new(r"\br8_[A-Za-z0-9]{30,}\b").unwrap(),
                description: "Hardcoded Replicate API token detected.",
                remediation: "Revoke the token in Replicate account settings.",
            },
            SecretRule {
                id: "SEC-019",
                title: "npm Access Token",
                severity: Severity::Critical,
                regex: Regex::new(r"\bnpm_[A-Za-z0-9]{36}\b").unwrap(),
                description: "npm registry access token detected; exposure enables package supply-chain takeover.",
                remediation: "Revoke the token on npmjs.com immediately.",
            },
            SecretRule {
                id: "SEC-020",
                title: "PyPI API Token",
                severity: Severity::Critical,
                regex: Regex::new(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{30,}\b").unwrap(),
                description: "PyPI upload token detected; compromise allows publishing malicious Python packages.",
                remediation: "Revoke the token in PyPI Account Settings.",
            },
            SecretRule {
                id: "SEC-021",
                title: "SendGrid API Key",
                severity: Severity::High,
                regex: Regex::new(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b").unwrap(),
                description: "SendGrid API key detected.",
                remediation: "Rotate the key in SendGrid dashboard.",
            },
            SecretRule {
                id: "SEC-022",
                title: "Docker Hub Personal Access Token",
                severity: Severity::High,
                regex: Regex::new(r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b").unwrap(),
                description: "Docker Hub Personal Access Token detected.",
                remediation: "Revoke the token in Docker Hub security settings.",
            },
            SecretRule {
                id: "SEC-023",
                title: "Database Connection String With Embedded Password",
                severity: Severity::Critical,
                regex: Regex::new(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s]{6,}@[^\s/]+").unwrap(),
                description: "Database or broker URI contains an embedded plaintext password.",
                remediation: "Move database credentials to environment variables or a secret manager.",
            },
        ]
    })
}

fn generic_secret_assignment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([a-z0-9_]*(?:api_?key|secret_?key|access_?token|auth_?token|private_?key|bearer_?token|client_?secret|password|passwd)[a-z0-9_]*)\s*[:=]\s*["']([A-Za-z0-9/+=_.-]{16,})["']"#,
        )
        .unwrap()
    })
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        len += 1;
    }
    let len_f = len as f64;
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / len_f;
            -p * p.log2()
        })
        .sum()
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_lowercase();
    let placeholders = [
        "your_",
        "example",
        "placeholder",
        "changeme",
        "replace_me",
        "dummy",
        "test_key",
        "fake_",
        "xxxx",
        "00000000",
        "12345678",
        "abcdef",
        "insert_",
    ];
    placeholders.iter().any(|p| lower.contains(p))
}

pub fn scan_secrets(file_path: &str, content: &str, check_entropy: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rules = secret_rules();
    let generic_re = generic_secret_assignment_re();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;

        let mut matched_known_on_line = false;
        for rule in rules {
            if let Some(m) = rule.regex.find(line) {
                let raw = m.as_str();
                if is_placeholder(raw) {
                    continue;
                }
                matched_known_on_line = true;
                let snippet = if rule.id == "SEC-010" {
                    raw.to_string()
                } else {
                    redact_secret(raw)
                };
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    title: rule.title.to_string(),
                    category: Category::SecretLeak,
                    severity: rule.severity,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet,
                    description: rule.description.to_string(),
                    remediation: rule.remediation.to_string(),
                });
            }
        }

        if check_entropy && !matched_known_on_line {
            for caps in generic_re.captures_iter(line) {
                let Some(key_match) = caps.get(1) else { continue };
                let Some(val_match) = caps.get(2) else { continue };
                let val = val_match.as_str();
                if is_placeholder(val) {
                    continue;
                }
                let entropy = shannon_entropy(val);
                if entropy >= 3.8 {
                    findings.push(Finding {
                        rule_id: "SEC-099".to_string(),
                        title: format!("High-Entropy Secret Assignment ({})", key_match.as_str()),
                        category: Category::SecretLeak,
                        severity: Severity::High,
                        file: file_path.to_string(),
                        line: line_no,
                        column: val_match.start() + 1,
                        snippet: format!(
                            "{} = \"{}\" (entropy: {:.2})",
                            key_match.as_str(),
                            redact_secret(val),
                            entropy
                        ),
                        description: "A sensitive-looking variable is assigned a high-entropy string that resembles a real secret or API token.".to_string(),
                        remediation: "Move secrets out of code/config into environment variables or a vault.".to_string(),
                    });
                }
            }
        }
    }

    findings
}
