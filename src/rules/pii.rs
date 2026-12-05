use crate::types::{redact_secret, Category, Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// Validates a credit card number using the Luhn checksum algorithm to avoid false positives.
fn passes_luhn(digits_only: &str) -> bool {
    let digits: Vec<u32> = digits_only
        .chars()
        .filter_map(|c| c.to_digit(10))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Reject all-same-digit sequences like 0000000000000000
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn cc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2})|220[0-4])[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{3,4}\b")
            .unwrap()
    })
}

fn ssn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:00[1-9]|0[1-9][0-9]|[1-5][0-9]{2}|6[0-5][0-9]|66[0-5]|66[7-9]|[7-8][0-9]{2})-(?:0[1-9]|[1-9][0-9])-(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})\b")
            .unwrap()
    })
}

fn iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b").unwrap()
    })
}

fn snils_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:снилс|snils)[^\n0-9]{0,12}([0-9]{3}-[0-9]{3}-[0-9]{3}[ -][0-9]{2})\b")
            .unwrap()
    })
}

/// Scans text for sensitive Personally Identifiable Information (PII / DLP).
/// Inspired by cloakrs, American Express EarlyBird, DontFeedTheAI, and DataFog.
pub fn scan_pii(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;

        // 1. Payment Card Numbers (Visa, MasterCard, Amex, Discover, Mir) with Luhn check
        for m in cc_re().find_iter(line) {
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if passes_luhn(&digits) {
                findings.push(Finding {
                    rule_id: "PII-001".to_string(),
                    title: "Payment Card Number (Luhn-Verified)".to_string(),
                    category: Category::PiiLeak,
                    severity: Severity::High,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet: redact_secret(m.as_str()),
                    description: "A valid Luhn-verified payment card number was detected. Sending payment data into AI contexts violates PCI-DSS.".to_string(),
                    remediation: "Mask or remove payment card numbers before passing files to AI agents or committing to Git.".to_string(),
                });
            }
        }

        // 2. US Social Security Number
        if line.to_lowercase().contains("ssn") || line.to_lowercase().contains("social") {
            if let Some(m) = ssn_re().find(line) {
                findings.push(Finding {
                    rule_id: "PII-002".to_string(),
                    title: "US Social Security Number (SSN)".to_string(),
                    category: Category::PiiLeak,
                    severity: Severity::High,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet: redact_secret(m.as_str()),
                    description: "Sensitive personal identifier (SSN) detected in plaintext.".to_string(),
                    remediation: "Anonymize or redact personal identifiers before sharing with LLM tools.".to_string(),
                });
            }
        }

        // 3. International Bank Account Number (IBAN)
        if line.to_lowercase().contains("iban") {
            if let Some(m) = iban_re().find(line) {
                findings.push(Finding {
                    rule_id: "PII-003".to_string(),
                    title: "IBAN Bank Account Number".to_string(),
                    category: Category::PiiLeak,
                    severity: Severity::Medium,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet: redact_secret(m.as_str()),
                    description: "International Bank Account Number (IBAN) detected in plaintext.".to_string(),
                    remediation: "Redact banking identifiers from prompts, fixtures, and AI workspace files.".to_string(),
                });
            }
        }

        // 4. Russian SNILS
        if let Some(caps) = snils_re().captures(line) {
            if let Some(m) = caps.get(1) {
                findings.push(Finding {
                    rule_id: "PII-004".to_string(),
                    title: "Russian SNILS Personal Identifier".to_string(),
                    category: Category::PiiLeak,
                    severity: Severity::High,
                    file: file_path.to_string(),
                    line: line_no,
                    column: m.start() + 1,
                    snippet: redact_secret(m.as_str()),
                    description: "Russian personal insurance number (СНИЛС) detected in plaintext.".to_string(),
                    remediation: "Remove or mask personal identifiers (152-ФЗ / GDPR compliance) before feeding into AI models.".to_string(),
                });
            }
        }
    }

    findings
}
