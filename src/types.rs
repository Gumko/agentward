use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    pub fn score(&self) -> u32 {
        match self {
            Severity::Critical => 40,
            Severity::High => 20,
            Severity::Medium => 10,
            Severity::Low => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SecretLeak,
    PiiLeak,
    HiddenUnicode,
    PromptInjection,
    McpPoisoning,
    MaliciousCode,
    DataExfiltration,
    SupplyChain,
    ModelSecurity,
    AiInfra,
    IdeTrap,
    A2aSecurity,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::SecretLeak => "secret_leak",
            Category::PiiLeak => "pii_leak",
            Category::HiddenUnicode => "hidden_unicode",
            Category::PromptInjection => "prompt_injection",
            Category::McpPoisoning => "mcp_poisoning",
            Category::MaliciousCode => "malicious_code",
            Category::DataExfiltration => "data_exfiltration",
            Category::SupplyChain => "supply_chain",
            Category::ModelSecurity => "model_security",
            Category::AiInfra => "ai_infra",
            Category::IdeTrap => "ide_trap",
            Category::A2aSecurity => "a2a_security",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub description: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub files_scanned: usize,
    pub total_findings: usize,
    pub risk_score: u32,
    pub verdict: String,
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target: String,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub min_severity: Severity,
    pub max_file_size_bytes: u64,
    pub include_hidden: bool,
    pub check_entropy: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            max_file_size_bytes: 2 * 1024 * 1024, // 2 MiB
            include_hidden: true,
            check_entropy: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentLocation {
    pub agent: String,
    pub path: PathBuf,
    pub scan_paths: Vec<PathBuf>,
    pub exists: bool,
}

impl ScanReport {
    pub fn from_findings(target: String, files_scanned: usize, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
        });

        let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
        let mut raw_score: u32 = 0;

        for f in &findings {
            *by_severity
                .entry(f.severity.as_str().to_string())
                .or_insert(0) += 1;
            *by_category
                .entry(f.category.as_str().to_string())
                .or_insert(0) += 1;
            raw_score = raw_score.saturating_add(f.severity.score());
        }

        let risk_score = raw_score.min(100);
        let verdict = if findings.iter().any(|f| f.severity == Severity::Critical) || risk_score >= 60 {
            "BLOCK"
        } else if findings.iter().any(|f| f.severity == Severity::High) || risk_score >= 25 {
            "WARN"
        } else if !findings.is_empty() {
            "REVIEW"
        } else {
            "SAFE"
        }
        .to_string();

        let summary = ScanSummary {
            files_scanned,
            total_findings: findings.len(),
            risk_score,
            verdict,
            by_severity,
            by_category,
        };

        Self {
            target,
            summary,
            findings,
        }
    }
}

/// Masks middle characters of a secret so reports never re-leak full credentials.
pub fn redact_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 10 {
        return "***REDACTED***".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}...{suffix}")
}

/// Truncates a line snippet safely on UTF-8 char boundaries.
pub fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let cut: String = trimmed.chars().take(max_chars).collect();
        format!("{cut}...")
    }
}
