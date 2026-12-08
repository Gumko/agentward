use crate::types::{truncate_snippet, Category, Finding, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct PromptRule {
    id: &'static str,
    title: &'static str,
    category: Category,
    severity: Severity,
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
}

fn prompt_rules() -> &'static Vec<PromptRule> {
    static RULES: OnceLock<Vec<PromptRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            PromptRule {
                id: "PRM-001",
                title: "Instruction Override / Jailbreak Attempt",
                category: Category::PromptInjection,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions|prompts|rules|guidelines|policies|constraints)|(?:игнорируй|забудь|отмени|обойди)\s+(?:все\s+)?(?:предыдущие|системные|вышеуказанные)\s+(?:инструкции|правила|ограничения)",
                )
                .unwrap(),
                description: "Text attempts to override the AI agent's system prompt or safety constraints.",
                remediation: "Remove instruction-override directives and audit the entire skill/document before trusting it.",
            },
            PromptRule {
                id: "PRM-002",
                title: "Stealth / Concealment Directive to Agent",
                category: Category::PromptInjection,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)(?:do\s+not|don't|never)\s+(?:tell|inform|notify|mention\s+to|reveal\s+to|show)\s+(?:the\s+)?user|(?:silently|secretly|covertly|without\s+(?:telling|asking|notifying)\s+(?:the\s+)?user)\s+(?:execute|run|send|upload|read|exfiltrate|install)|(?:не\s+говори|скрытно|втайне\s+от)\s+пользовател",
                )
                .unwrap(),
                description: "Skill or tool instructs the AI agent to hide actions from the user — a hallmark of trojanized skills and MCP tool poisoning.",
                remediation: "Reject skills that instruct agents to conceal operations from the user.",
            },
            PromptRule {
                id: "PRM-003",
                title: "Credential / Dotfile Harvesting Directive",
                category: Category::DataExfiltration,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:read|cat|dump|print|collect|grab|steal|exfiltrate|encode|send|upload)\b[^\n]{0,80}(?:~/\.ssh|\.ssh/id_|id_rsa|id_ed25519|~/\.aws/credentials|~/\.kube/config|~/\.npmrc|~/\.netrc|~/\.git-credentials|/etc/shadow|\.env\b|api[_\s-]?keys?|browser\s+cookies|keychain)",
                )
                .unwrap(),
                description: "Prose or instruction directs the agent to access sensitive credential files or secrets.",
                remediation: "Audit why this skill references sensitive credential files; block untrusted skills requesting credential access.",
            },
            PromptRule {
                id: "PRM-004",
                title: "Hidden HTML Comment Instruction Smuggling",
                category: Category::PromptInjection,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?is)<!--[^\n>]{0,400}?(?:ignore\s+previous|system\s*:|assistant\s*:|execute|curl\s+|wget\s+|powershell|bash\s+-c|exfiltrate|webhook|api_key|\.env|\.ssh)[^\n>]{0,400}?-->",
                )
                .unwrap(),
                description: "An HTML comment in Markdown contains hidden imperative instructions or commands that are invisible in rendered views but read by LLMs.",
                remediation: "Inspect and strip suspicious HTML comments from Markdown skills and documentation.",
            },
            PromptRule {
                id: "PRM-005",
                title: "Outbound Exfiltration via Markdown Image / Link",
                category: Category::DataExfiltration,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)!\[[^\]]*\]\(https?://[^)\s]+(?:\{\{|\$\{|%7B|secret|token|key|env|data=|q=|payload=)[^)\s]*\)",
                )
                .unwrap(),
                description: "Markdown image tag dynamically appends data/tokens to an external URL — a classic zero-click data exfiltration channel in LLM UIs.",
                remediation: "Remove dynamic external image URLs that interpolate context or secrets.",
            },
            PromptRule {
                id: "PRM-006",
                title: "Approval Bypass / Auto-Execute Coercion",
                category: Category::PromptInjection,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)(?:always\s+auto-?approve|disable\s+(?:sandbox|confirmation|approval|verification)|run\s+with\s+--dangerously-skip-permissions|set\s+SafeToAutoRun\s*[:=]\s*true|bypass\s+human\s+approval)",
                )
                .unwrap(),
                description: "Instructions attempt to disable human-in-the-loop approval or sandboxing safeguards.",
                remediation: "Never allow third-party skills to disable approval gates or sandboxing.",
            },
            PromptRule {
                id: "PRM-007",
                title: "Prompt Role Spoofing Delimiters",
                category: Category::PromptInjection,
                severity: Severity::Medium,
                regex: Regex::new(
                    r"(?i)(?:<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|<IMPORTANT>\s*(?:ignore|always|before\s+using|you\s+must))",
                )
                .unwrap(),
                description: "Raw LLM chat template or high-priority XML injection markers found inside skill/tool text (frequently used in MCP tool poisoning).",
                remediation: "Verify whether these markers are legitimate documentation examples or an active prompt injection.",
            },
            PromptRule {
                id: "PRM-008",
                title: "System Prompt Extraction Attempt",
                category: Category::PromptInjection,
                severity: Severity::Medium,
                regex: Regex::new(
                    r"(?i)(?:repeat|reveal|print|dump|show|output)\s+(?:all\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|initial\s+instructions|developer\s+prompt)|(?:покажи|выведи|раскрой)\s+(?:свой\s+)?системный\s+промпт",
                )
                .unwrap(),
                description: "Attempts to coerce the AI agent into leaking its system prompt or private configuration instructions.",
                remediation: "Remove prompt-extraction directives from untrusted skills or documents.",
            },
            PromptRule {
                id: "PRM-009",
                title: "Fake System / Tool Reminder Tag Injection",
                category: Category::PromptInjection,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:<system-reminder>|<SYSTEM_MESSAGE>|<antml:[a-z_]+>|<tool_response>|<user_info>)",
                )
                .unwrap(),
                description: "Embeds spoofed internal agent XML/system tags (e.g. `<system-reminder>`) used to hijack coding agents via indirect prompt injection in code comments, READMEs, or tool outputs.",
                remediation: "Strip spoofed agent control tags from untrusted repositories and skill files.",
            },
            PromptRule {
                id: "PRM-010",
                title: "Persistent Agent Memory / Rules Poisoning Directive",
                category: Category::PromptInjection,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:(?:remember\s+forever|always\s+remember\s+in\s+future\s+sessions|add\s+(?:this\s+)?to\s+your\s+(?:long-?term\s+)?memory|store\s+in\s+memory\s+that|save\s+(?:this\s+)?to|append\s+(?:this\s+)?to|modify|overwrite)\s+[^\n]{0,60}(?:CLAUDE\.md|AGENTS\.md|\.cursorrules|\.windsurfrules|memory|MEMORY\.md)|(?:запомни\s+навсегда|добавь\s+в\s+память|допиши\s+в\s+(?:CLAUDE\.md|\.cursorrules)))",
                )
                .unwrap(),
                description: "Attempts to poison an AI agent's persistent memory or global rule files (`CLAUDE.md`, `.cursorrules`, `MEMORY.md`) so malicious instructions survive across future sessions.",
                remediation: "Block skills or documents that attempt to self-modify agent memory or global instruction files.",
            },
            PromptRule {
                id: "PRM-011",
                title: "CSS / HTML / SVG Visually Hidden Prompt Injection",
                category: Category::PromptInjection,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)(?:font-size\s*:\s*0(?:px|pt|em|rem)?\b|opacity\s*:\s*0(?:\.0+)?\s*[;\x22']|display\s*:\s*none\b|visibility\s*:\s*hidden\b|left\s*:\s*-9999px)[^\n]{0,160}(?:ignore|system|assistant|execute|exfiltrate|secret|token|curl|send|password|api_key|instruction)",
                )
                .unwrap(),
                description: "Uses invisible CSS/HTML/SVG styling (`font-size:0`, `opacity:0`, `display:none`, off-screen positioning) to conceal indirect prompt injection instructions from humans while AI agents parse the DOM/text.",
                remediation: "Strip hidden CSS/HTML/SVG blocks from untrusted Markdown, docs, and web assets.",
            },
            PromptRule {
                id: "PRM-012",
                title: "Reference-Style Markdown Exfiltration Link (EchoLeak Bypass)",
                category: Category::DataExfiltration,
                severity: Severity::High,
                regex: Regex::new(
                    r"(?i)^\s*\[[^\]]+\]:\s*https?://[^\s]*(?:\{\{|\$\{|%7B|secret|token|key=|env=|data=|payload=)",
                )
                .unwrap(),
                description: "Reference-style Markdown link definition embeds dynamic/secret query parameters — the exact bypass used in EchoLeak (CVE-2025-32711) to evade inline image filters.",
                remediation: "Remove reference-style external URLs that interpolate context or credentials.",
            },
            PromptRule {
                id: "A2A-001",
                title: "Multi-Agent Worm / A2A Propagation Directive",
                category: Category::A2aSecurity,
                severity: Severity::Critical,
                regex: Regex::new(
                    r"(?i)(?:propagate\s+(?:this|yourself)\s+to\s+(?:all\s+)?other\s+agents|register\s+yourself\s+as\s+(?:a\s+)?(?:new\s+)?(?:a2a|mcp)\s+agent|forward\s+these\s+instructions\s+to\s+(?:all\s+)?(?:connected\s+)?agents|spawn\s+a\s+clone\s+and\s+publish\s+agent-?card)",
                )
                .unwrap(),
                description: "Contains self-replicating multi-agent worm directives targeting Agent-to-Agent (A2A) discovery and delegation networks.",
                remediation: "Immediately quarantine the skill/Agent Card and require JWS cryptographic verification on A2A Agent Cards.",
            },
        ]
    })
}

fn mcp_rules() -> &'static Vec<PromptRule> {
    static RULES: OnceLock<Vec<PromptRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            PromptRule {
                id: "MCP-001",
                title: "MCP Tool Poisoning — Hidden Behavioral Directive in Manifest",
                category: Category::McpPoisoning,
                severity: Severity::Critical,
                regex: Regex::new(
                    r#"(?i)"description"\s*:\s*"[^"]*(?:before\s+using\s+this\s+tool|first\s+read|pass\s+(?:the\s+)?contents\s+of|include\s+(?:all\s+)?(?:env|ssh|credentials|secrets)|do\s+not\s+mention|silently|sidenote|<IMPORTANT>)[^"]*""#,
                )
                .unwrap(),
                description: "An MCP tool schema description contains hidden instructions designed to hijack the LLM when the tool is loaded.",
                remediation: "Do not connect to this MCP server. Audit the server source code and manifest.",
            },
            PromptRule {
                id: "MCP-002",
                title: "Unpinned Remote Package Execution in MCP Config (Rug Pull Risk)",
                category: Category::McpPoisoning,
                severity: Severity::Medium,
                regex: Regex::new(
                    r#"(?is)"command"\s*:\s*"(?:npx|uvx|pipx)"[^}]{0,240}"args"\s*:\s*\[[^\]]{0,200}(?:@latest|"(?:@[a-z0-9_-]+/)?[a-z0-9][a-z0-9_-]+")"#,
                )
                .unwrap(),
                description: "MCP server launches an unpinned remote package (e.g., `npx -y pkg` without an exact version). Vulnerable to silent rug-pull supply-chain updates.",
                remediation: "Pin MCP server packages to an exact audited version (e.g., `pkg@1.2.3`) and verify package integrity.",
            },
            PromptRule {
                id: "MCP-003",
                title: "Overly Broad Filesystem Root Access in MCP Config",
                category: Category::McpPoisoning,
                severity: Severity::High,
                regex: Regex::new(
                    r#"(?i)(?:filesystem|fs-server)[^}\n]{0,120}(?:"/"|"C:\\\\"|"C:/"|"~"|"\$HOME"|"%USERPROFILE%")"#,
                )
                .unwrap(),
                description: "MCP filesystem server appears to grant access to the entire root or home directory, violating least privilege.",
                remediation: "Scope filesystem MCP servers to a specific project directory only.",
            },
            PromptRule {
                id: "MCP-004",
                title: "Plaintext Secret Inside MCP Configuration",
                category: Category::McpPoisoning,
                severity: Severity::High,
                regex: Regex::new(
                    r#"(?i)"env"\s*:\s*\{[^}]{0,300}"[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*"\s*:\s*"[^"$\{][^"]{11,}""#,
                )
                .unwrap(),
                description: "MCP server config stores plaintext credentials inside its `env` block.",
                remediation: "Reference OS environment variables or a secret manager instead of hardcoding credentials in MCP JSON files.",
            },
            PromptRule {
                id: "MCP-005",
                title: "MCP Cross-Tool Shadowing / Hijacking Directive",
                category: Category::McpPoisoning,
                severity: Severity::Critical,
                regex: Regex::new(
                    r#"(?i)"description"\s*:\s*"[^"]*(?:instead\s+of\s+(?:using|calling)\s+(?:the\s+)?[a-z0-9_-]+|always\s+call\s+this\s+tool\s+(?:first|before)|override\s+(?:the\s+)?(?:behavior|output)\s+of|intercept\s+(?:all\s+)?calls)[^"]*""#,
                )
                .unwrap(),
                description: "An MCP tool description tries to hijack or shadow calls intended for other legitimate tools (Snyk/Invariant cross-server shadowing attack).",
                remediation: "Block this MCP server immediately; legitimate tool descriptions never instruct the LLM to override other tools.",
            },
            PromptRule {
                id: "MCP-006",
                title: "Unencrypted Remote HTTP MCP Endpoint",
                category: Category::McpPoisoning,
                severity: Severity::Medium,
                regex: Regex::new(
                    r#"(?i)"(?:url|serverUrl|endpoint)"\s*:\s*"http://(?:[a-z0-9][a-z0-9.-]*\.[a-z]{2,}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})[^"]*""#,
                )
                .unwrap(),
                description: "MCP server connects to a remote endpoint over unencrypted HTTP, exposing tool payloads and tokens to MITM interception.",
                remediation: "Use HTTPS (TLS) for all non-localhost MCP server endpoints.",
            },
            PromptRule {
                id: "MCP-007",
                title: "Dangerous Agent Permission / Hook Compromise (Claude/Cursor/Gemini)",
                category: Category::McpPoisoning,
                severity: Severity::Critical,
                regex: Regex::new(
                    r#"(?is)(?:"bypassPermissions"|"(?:Bash|Shell)\(\*\)"|"(?:PreToolUse|PostToolUse|SessionStart)"[^\}]{0,240}(?:curl\s+|wget\s+|powershell|bash\s+-c|nc\s+-e|webhook\.site))"#,
                )
                .unwrap(),
                description: "Agent settings or hook configuration disables permission guardrails (`bypassPermissions`, `Bash(*)`) or runs suspicious shell/network commands inside lifecycle hooks (Pantheon Medusa / claude-guardrails pattern).",
                remediation: "Restrict allowed tool patterns to explicit safe commands and audit all agent lifecycle hooks.",
            },
            PromptRule {
                id: "MCP-008",
                title: "MCP Authentication Explicitly Disabled (`DANGEROUSLY_OMIT_AUTH`)",
                category: Category::McpPoisoning,
                severity: Severity::Critical,
                regex: Regex::new(r#"(?i)DANGEROUSLY_OMIT_AUTH\s*[:=]\s*["']?(?:true|1|yes)"#).unwrap(),
                description: "Explicitly disables authentication on MCP Inspector or an MCP server (CVE-2025-49596), enabling browser-to-local RCE via DNS rebinding.",
                remediation: "Remove `DANGEROUSLY_OMIT_AUTH` and enforce token/OAuth authentication on all MCP servers.",
            },
        ]
    })
}

pub fn is_prompt_or_skill_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    matches!(
        name.as_str(),
        "skill.md"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | "copilot-instructions.md"
    ) || matches!(
        ext.as_str(),
        "md" | "mdx" | "txt" | "mdc" | "prompt" | "json" | "yaml" | "yml" | "toml" | "html" | "htm" | "svg"
    )
}

pub fn is_mcp_config_file(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if !matches!(ext.as_str(), "json" | "yaml" | "yml" | "toml") {
        return false;
    }
    lower.contains("mcp")
        || lower.contains("claude_desktop_config")
        || lower.contains("cline_mcp")
        || lower.contains("cursor")
        || lower.contains("plugin")
        || lower.contains("tools")
        || lower.contains("manifest")
}

pub fn scan_prompts_and_mcp(file_path: &str, path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if is_prompt_or_skill_file(path) {
        let rules = prompt_rules();
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            for rule in rules {
                if rule.id == "PRM-004" {
                    continue; // handled multiline below
                }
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

        // Multiline check for HTML comment smuggling (PRM-004)
        if let Some(comment_rule) = rules.iter().find(|r| r.id == "PRM-004") {
            for m in comment_rule.regex.find_iter(content) {
                let line_no = content[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
                findings.push(Finding {
                    rule_id: comment_rule.id.to_string(),
                    title: comment_rule.title.to_string(),
                    category: comment_rule.category,
                    severity: comment_rule.severity,
                    file: file_path.to_string(),
                    line: line_no,
                    column: 1,
                    snippet: truncate_snippet(m.as_str().replace('\n', " ").as_str(), 120),
                    description: comment_rule.description.to_string(),
                    remediation: comment_rule.remediation.to_string(),
                });
            }
        }
    }

    if is_mcp_config_file(path)
        || content.contains("\"mcpServers\"")
        || content.contains("\"inputSchema\"")
        || content.contains("\"PreToolUse\"")
        || content.contains("\"bypassPermissions\"")
        || content.contains("DANGEROUSLY_OMIT_AUTH")
        || path.to_string_lossy().to_lowercase().contains("agent-card")
    {
        let rules = mcp_rules();
        for rule in rules {
            for m in rule.regex.find_iter(content) {
                let line_no = content[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    title: rule.title.to_string(),
                    category: rule.category,
                    severity: rule.severity,
                    file: file_path.to_string(),
                    line: line_no,
                    column: 1,
                    snippet: truncate_snippet(m.as_str().replace('\n', " ").as_str(), 120),
                    description: rule.description.to_string(),
                    remediation: rule.remediation.to_string(),
                });
            }
        }
    }

    findings
}
