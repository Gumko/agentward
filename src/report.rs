use crate::types::{ScanReport, Severity};
use colored::Colorize;
use serde_json::json;

pub fn format_terminal(report: &ScanReport) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "\n{} {}\n",
        "AGENTWARD".bold().cyan(),
        "Security Scanner for AI Skills, MCP & Secrets".dimmed()
    ));
    out.push_str(&format!("{}: {}\n", "Target".bold(), report.target));
    out.push_str(&format!(
        "{}: {} | {}: {} | {}: {}/100 | {}: {}\n",
        "Files".bold(),
        report.summary.files_scanned,
        "Findings".bold(),
        report.summary.total_findings,
        "Risk".bold(),
        report.summary.risk_score,
        "Verdict".bold(),
        colorize_verdict(&report.summary.verdict)
    ));
    out.push_str(&format!("{}\n", "─".repeat(78).dimmed()));

    if report.findings.is_empty() {
        out.push_str(&format!(
            "{}\n",
            "✓ No security issues detected.".green().bold()
        ));
        return out;
    }

    for f in &report.findings {
        let sev_badge = match f.severity {
            Severity::Critical => format!("[{}]", f.severity.as_str()).red().bold().to_string(),
            Severity::High => format!("[{}]", f.severity.as_str()).bright_red().to_string(),
            Severity::Medium => format!("[{}]", f.severity.as_str()).yellow().to_string(),
            Severity::Low => format!("[{}]", f.severity.as_str()).blue().to_string(),
        };

        out.push_str(&format!(
            "\n{} {} {} ({})\n",
            sev_badge,
            f.rule_id.bold(),
            f.title.bold(),
            f.category.as_str().dimmed()
        ));
        out.push_str(&format!(
            "  {} {}:{}:{}\n",
            "Location:".dimmed(),
            f.file,
            f.line,
            f.column
        ));
        out.push_str(&format!("  {} {}\n", "Evidence:".dimmed(), f.snippet));
        out.push_str(&format!("  {} {}\n", "Details: ".dimmed(), f.description));
        out.push_str(&format!("  {} {}\n", "Fix:     ".dimmed(), f.remediation));
    }

    out.push('\n');
    out
}

fn colorize_verdict(verdict: &str) -> String {
    match verdict {
        "BLOCK" => verdict.red().bold().to_string(),
        "WARN" => verdict.yellow().bold().to_string(),
        "REVIEW" => verdict.cyan().bold().to_string(),
        _ => verdict.green().bold().to_string(),
    }
}

pub fn format_json(report: &ScanReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|e| format!("JSON serialization error: {e}"))
}

pub fn format_sarif(report: &ScanReport) -> Result<String, String> {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} — {} (Evidence: {})", f.title, f.description, f.snippet)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file.replace('\\', "/")
                            },
                            "region": {
                                "startLine": f.line,
                                "startColumn": f.column
                            }
                        }
                    }
                ],
                "properties": {
                    "category": f.category.as_str(),
                    "severity": f.severity.as_str(),
                    "remediation": f.remediation
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentward",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/Gumko/agentward"
                    }
                },
                "results": results
            }
        ]
    });

    serde_json::to_string_pretty(&sarif).map_err(|e| format!("SARIF serialization error: {e}"))
}
