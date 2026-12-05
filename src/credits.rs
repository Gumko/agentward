use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct LocalizedText {
    pub en: &'static str,
    pub ru: &'static str,
    pub zh: &'static str,
}

impl LocalizedText {
    pub fn for_lang(&self, lang: &str) -> &'static str {
        match lang {
            "ru" => self.ru,
            "zh" => self.zh,
            _ => self.en,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CreditEntry {
    pub cycle: u8,
    pub category: &'static str,
    pub repo: &'static str,
    pub author: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub stars: u32,
    pub contribution: LocalizedText,
}

#[derive(Debug, Clone, Serialize)]
pub struct AboutInfo {
    pub app_name: &'static str,
    pub version: &'static str,
    pub description: LocalizedText,
    pub research_summary: LocalizedText,
    pub total_repos_analyzed: usize,
    pub research_cycles: usize,
    pub credits: Vec<CreditEntry>,
}

pub fn get_about_info() -> AboutInfo {
    AboutInfo {
        app_name: "AgentWard",
        version: env!("CARGO_PKG_VERSION"),
        description: LocalizedText {
            en: "High-performance Rust security scanner for the AI agent ecosystem: protects against poisoned skills (SKILL.md), MCP Tool Poisoning, invisible Unicode injections, API key & PII leaks, and supply-chain attacks.",
            ru: "Высокопроизводительный сканер безопасности на Rust для экосистемы AI-агентов: защита от отравленных скиллов (SKILL.md), MCP Tool Poisoning, невидимых Unicode-инъекций, утечек API-ключей, PII и атак на цепочку поставок.",
            zh: "面向 AI 智能体生态的高性能 Rust 安全扫描器：防护恶意技能（SKILL.md）、MCP 工具投毒、隐藏 Unicode 注入、API 密钥与个人隐私（PII）泄露以及供应链攻击。",
        },
        research_summary: LocalizedText {
            en: "Analyzed 250 top open-source GitHub repositories across 5 research cycles of 50 repositories each (Secret Scanning, LLM Guardrails, MCP & Agent Security, SAST/YARA/Supply-Chain, PII/DLP/Unicode). Best architectural patterns and rule families were unified into a single native Rust binary.",
            ru: "Проанализировано 250 топовых open-source репозиториев GitHub за 5 исследовательских циклов по 50 репозиториев (Secret Scanning, LLM Guardrails, MCP/Agent Security, SAST/YARA/Supply-Chain, PII/DLP/Unicode). Лучшие архитектурные идеи и классы правил объединены в единый нативный бинарник на Rust.",
            zh: "通过 5 个研究周期（每周期 50 个仓库，共 250 个热门开源 GitHub 仓库）全面调研了密钥扫描、LLM 防护栏、MCP 与智能体安全、SAST/YARA/供应链以及 PII/DLP/Unicode 安全方案，并将核心规则与架构整合为单一原生 Rust 二进制程序。",
        },
        total_repos_analyzed: 250,
        research_cycles: 5,
        credits: vec![
            // Cycle 1: Secret & Credential Scanners
            CreditEntry {
                cycle: 1,
                category: "Secret & Credential Scanners",
                repo: "deepfence/SecretScanner",
                author: "Deepfence",
                url: "https://github.com/deepfence/SecretScanner",
                license: "MIT",
                stars: 3399,
                contribution: LocalizedText {
                    en: "Multi-tier secret classification, context awareness, and risk prioritization for filesystem scanning.",
                    ru: "Многоуровневая классификация секретов, учёт контекста и приоритезация рисков при сканировании файловых систем.",
                    zh: "文件系统扫描中的多级密钥分类、上下文识别与风险优先级排序。",
                },
            },
            CreditEntry {
                cycle: 1,
                category: "Secret & Credential Scanners",
                repo: "praetorian-inc/noseyparker",
                author: "Praetorian Security",
                url: "https://github.com/praetorian-inc/noseyparker",
                license: "Apache-2.0",
                stars: 2343,
                contribution: LocalizedText {
                    en: "High-speed Rust scanning architecture for textual data and configs with low false-positive rates.",
                    ru: "Высокоскоростная Rust-архитектура сканирования текстов и конфигов с минимизацией ложных срабатываний.",
                    zh: "高速 Rust 文本与配置扫描架构，兼顾高吞吐与低误报率。",
                },
            },
            CreditEntry {
                cycle: 1,
                category: "Secret & Credential Scanners",
                repo: "Pantheon-Security/medusa",
                author: "Pantheon Security",
                url: "https://github.com/Pantheon-Security/medusa",
                license: "AGPL-3.0",
                stars: 1029,
                contribution: LocalizedText {
                    en: "Claude Code compromise auditing concept (.claude/ hooks, settings.json, overly permissive rules).",
                    ru: "Концепция аудита компрометации Claude Code (.claude/ hooks, settings.json, опасные разрешения).",
                    zh: "Claude Code 入侵检测理念（审计 .claude/ 钩子、settings.json 与危险权限）。",
                },
            },
            CreditEntry {
                cycle: 1,
                category: "Secret & Credential Scanners",
                repo: "newrelic/rusty-hog",
                author: "New Relic",
                url: "https://github.com/newrelic/rusty-hog",
                license: "Apache-2.0",
                stars: 555,
                contribution: LocalizedText {
                    en: "Combining signature-based secret detection with Shannon entropy analysis in Rust.",
                    ru: "Комбинация сигнатурного поиска ключей и проверки энтропии Шеннона на Rust.",
                    zh: "在 Rust 中结合特征签名匹配与香农熵（Shannon Entropy）检测。",
                },
            },
            CreditEntry {
                cycle: 1,
                category: "Secret & Credential Scanners",
                repo: "fadidevv/keyhunter",
                author: "fadidevv",
                url: "https://github.com/fadidevv/keyhunter",
                license: "MIT",
                stars: 225,
                contribution: LocalizedText {
                    en: "Modern AI provider key signatures (OpenAI, Anthropic, Groq, OpenRouter, Perplexity, HuggingFace, Stripe).",
                    ru: "Сигнатуры современных AI-провайдеров (OpenAI, Anthropic, Groq, OpenRouter, Perplexity, HuggingFace, Stripe).",
                    zh: "主流 AI 服务商密钥规则（OpenAI、Anthropic、Groq、OpenRouter、Perplexity、HuggingFace、Stripe）。",
                },
            },
            // Cycle 2: LLM & Prompt Injection Guardrails
            CreditEntry {
                cycle: 2,
                category: "LLM & Prompt Injection Guardrails",
                repo: "kaplanelad/shellfirm",
                author: "Elad Kaplan (kaplanelad)",
                url: "https://github.com/kaplanelad/shellfirm",
                license: "Apache-2.0",
                stars: 955,
                contribution: LocalizedText {
                    en: "Guardrail rules blocking destructive terminal commands from AI coding agents (rm -rf, git push --force, chmod 777, DROP DATABASE).",
                    ru: "Правила защиты от деструктивных терминальных команд AI-агентов (rm -rf, git push --force, chmod 777, DROP DATABASE).",
                    zh: "针对 AI 编程智能体的破坏性终端命令防护规则（rm -rf、git push --force、chmod 777、DROP DATABASE）。",
                },
            },
            CreditEntry {
                cycle: 2,
                category: "LLM & Prompt Injection Guardrails",
                repo: "leolee99/PIGuard",
                author: "leolee99 (ACL 2025)",
                url: "https://github.com/leolee99/PIGuard",
                license: "MIT",
                stars: 93,
                contribution: LocalizedText {
                    en: "Prompt injection & system-prompt extraction taxonomy with precision-oriented trigger mitigation.",
                    ru: "Таксономия prompt-инъекций, извлечения системного промпта и баланса точности против ложных срабатываний.",
                    zh: "提示词注入与系统提示提取分类体系，减少过度防御导致的误报。",
                },
            },
            CreditEntry {
                cycle: 2,
                category: "LLM & Prompt Injection Guardrails",
                repo: "dwarvesf/claude-guardrails",
                author: "Dwarves Foundation",
                url: "https://github.com/dwarvesf/claude-guardrails",
                license: "MIT",
                stars: 51,
                contribution: LocalizedText {
                    en: "Auditing deny rules, shell hooks, and wildcard Bash(*) permissions in coding-agent configs.",
                    ru: "Модель проверки запрещающих правил, shell-хуков и опасных разрешений Bash(*) в конфигах кодинг-агентов.",
                    zh: "审计编程智能体配置中的拒绝规则、Shell 钩子与通配符 Bash(*) 权限。",
                },
            },
            // Cycle 3: MCP & AI Agent Security
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "NVIDIA/SkillSpector",
                author: "NVIDIA",
                url: "https://github.com/NVIDIA/SkillSpector",
                license: "Apache-2.0",
                stars: 28844,
                contribution: LocalizedText {
                    en: "AI agent skill (SKILL.md) scanning architecture, SARIF 2.1.0 export, risk scoring, and SAFE/WARN/BLOCK verdicts.",
                    ru: "Архитектура сканирования AI-скиллов (SKILL.md), экспорт SARIF 2.1.0, оценка риска и вердикты SAFE/WARN/BLOCK.",
                    zh: "AI 技能（SKILL.md）安全扫描架构、SARIF 2.1.0 导出、风险评分与 SAFE/WARN/BLOCK 判定。",
                },
            },
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "Tencent/AI-Infra-Guard",
                author: "Tencent",
                url: "https://github.com/Tencent/AI-Infra-Guard",
                license: "Apache-2.0",
                stars: 7886,
                contribution: LocalizedText {
                    en: "Unified multi-surface auditing combining Agent Scan, Skills Scan, and MCP Scan.",
                    ru: "Комплексный подход: одновременный аудит Agent Scan, Skills Scan и MCP Scan.",
                    zh: "一体化多维审计思路：同时覆盖智能体扫描、技能扫描与 MCP 扫描。",
                },
            },
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "snyk/agent-scan",
                author: "Snyk (ex-Invariant Labs)",
                url: "https://github.com/snyk/agent-scan",
                license: "Apache-2.0",
                stars: 3313,
                contribution: LocalizedText {
                    en: "Detection of MCP Tool Poisoning, cross-tool shadowing, rug-pull risks, and hidden manifest directives.",
                    ru: "Обнаружение MCP Tool Poisoning, cross-tool shadowing, rug-pull рисков и скрытых директив в описаниях инструментов.",
                    zh: "检测 MCP 工具投毒、跨工具劫持（shadowing）、Rug-Pull 供应链风险与隐藏指令。",
                },
            },
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "affaan-m/agentshield",
                author: "affaan-m",
                url: "https://github.com/affaan-m/agentshield",
                license: "MIT",
                stars: 1484,
                contribution: LocalizedText {
                    en: "Auditing local AI agent profiles, MCP server configs, and least-privilege violations.",
                    ru: "Аудит конфигураций агентов, избыточных прав MCP-серверов и локальных профилей.",
                    zh: "审计本地 AI 智能体配置文件、MCP 服务器权限与最小权限违规。",
                },
            },
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "HeadyZhang/agent-audit",
                author: "HeadyZhang",
                url: "https://github.com/HeadyZhang/agent-audit",
                license: "MIT",
                stars: 252,
                contribution: LocalizedText {
                    en: "Static taint heuristic pairing secret/env reads (sources) with outbound network calls (sinks).",
                    ru: "Идея статического taint-анализа: связка чтения секретов (source) и сетевой отправки (sink) в одном скрипте.",
                    zh: "静态污点启发式分析：在同一脚本中关联密钥读取（源）与外发网络请求（汇）。",
                },
            },
            CreditEntry {
                cycle: 3,
                category: "MCP & AI Agent Security",
                repo: "highflame-ai/ramparts",
                author: "Highflame AI",
                url: "https://github.com/highflame-ai/ramparts",
                license: "Apache-2.0",
                stars: 99,
                contribution: LocalizedText {
                    en: "Fast Rust-based MCP & SKILL scanning approach for indirect attack vectors.",
                    ru: "Реализация быстрого MCP & SKILL сканера на Rust для перехвата косвенных векторов атак.",
                    zh: "基于 Rust 的高速 MCP 与技能扫描方案，用于拦截间接攻击向量。",
                },
            },
            // Cycle 4: SAST, YARA & Supply-Chain Security
            CreditEntry {
                cycle: 4,
                category: "SAST, YARA & Supply-Chain",
                repo: "spyre-project/spyre",
                author: "Spyre Project",
                url: "https://github.com/spyre-project/spyre",
                license: "LGPL-3.0",
                stars: 185,
                contribution: LocalizedText {
                    en: "IOC-driven signature matching model for local file threat hunting.",
                    ru: "IOC-ориентированный подход к сигнатурному поиску вредоносных индикаторов в локальных файлах.",
                    zh: "基于 IOC 威胁指标的本地文件特征扫描模型。",
                },
            },
            CreditEntry {
                cycle: 4,
                category: "SAST, YARA & Supply-Chain",
                repo: "wahidhendrawan/KalaScan",
                author: "Wahid Hendrawan",
                url: "https://github.com/wahidhendrawan/KalaScan",
                license: "GPL-3.0",
                stars: 3,
                contribution: LocalizedText {
                    en: "Infostealer IOCs (browser databases, crypto wallets, keychain) and package lifecycle supply-chain checks.",
                    ru: "Детекция token stealers (браузеры, криптокошельки, keychain) и атак на цепочку поставок (postinstall/preinstall).",
                    zh: "窃密木马指标检测（浏览器密码库、加密钱包、钥匙串）与包安装钩子（postinstall）供应链防护。",
                },
            },
            // Cycle 5: PII, DLP & Unicode Security
            CreditEntry {
                cycle: 5,
                category: "PII, DLP & Unicode Security",
                repo: "americanexpress/earlybird",
                author: "American Express",
                url: "https://github.com/americanexpress/earlybird",
                license: "Apache-2.0",
                stars: 775,
                contribution: LocalizedText {
                    en: "Repository DLP scanning for PII, Luhn-verified payment cards, and IBAN numbers.",
                    ru: "DLP-сканирование репозиториев на персональные данные (PII), банковские карты с проверкой Луна и IBAN.",
                    zh: "代码仓库 DLP 扫描：检测个人敏感信息、通过 Luhn 算法校验的银行卡号与 IBAN。",
                },
            },
            CreditEntry {
                cycle: 5,
                category: "PII, DLP & Unicode Security",
                repo: "zeroc00I/DontFeedTheAI",
                author: "zeroc00I",
                url: "https://github.com/zeroc00I/DontFeedTheAI",
                license: "MIT",
                stars: 682,
                contribution: LocalizedText {
                    en: "Preventing accidental leakage of credentials, internal endpoints, and PII into LLM contexts.",
                    ru: "Концепция защиты от случайного скармливания чувствительных данных, ключей и PII языковым моделям.",
                    zh: "防止凭据、内部地址与个人隐私数据意外泄露给大语言模型的防护理念。",
                },
            },
            CreditEntry {
                cycle: 5,
                category: "PII, DLP & Unicode Security",
                repo: "kadir/cloakrs",
                author: "kadir",
                url: "https://github.com/kadir/cloakrs",
                license: "MIT",
                stars: 62,
                contribution: LocalizedText {
                    en: "Fast Rust PII detection & redaction engine design (cards, SSN, national IDs).",
                    ru: "Быстрый движок детекции и маскирования PII на Rust (карты, SSN, национальные идентификаторы).",
                    zh: "基于 Rust 的高速 PII 检测与脱敏引擎设计（银行卡、社保号与身份标识）。",
                },
            },
            CreditEntry {
                cycle: 5,
                category: "Tooling & Inspiration",
                repo: "erkamyaman/rust-anything",
                author: "Erkam Yaman",
                url: "https://github.com/erkamyaman/rust-anything",
                license: "MIT",
                stars: 0,
                contribution: LocalizedText {
                    en: "Inspiration for building a compact, fast Rust tool seamlessly compatible with AI coding-agent workflows.",
                    ru: "Вдохновение для создания компактного, быстрого Rust-инструмента, совместимого с экосистемой AI-агентов.",
                    zh: "启发打造轻量、高速且与 AI 编程智能体工作流无缝集成的 Rust 安全工具。",
                },
            },
        ],
    }
}
