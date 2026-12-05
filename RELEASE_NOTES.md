### EN — AgentWard v1.0.0 Initial Release

- **Single-Binary Rust Security Scanner (~2.8 MB):** Runs as a dark-mode **Desktop/Web GUI** (`agentward`), **CLI** (`scan`, `audit-agents`, `scan-ports`), and **local MCP server** (`mcp`).
- **Trilingual Interface:** Full **English** (default), **Russian**, and **Simplified Chinese** UI with a first-launch language selector and automatic free-port fallback.
- **Comprehensive AI Agent Protection:**
  - **Secrets & PII/DLP:** 23+ AI/cloud key signatures, Shannon entropy check, auto-redaction, Luhn-verified payment cards, SSN, IBAN, and SNILS.
  - **Hidden Unicode & Homoglyphs:** Unicode Tag (`U+E0000–U+E007F`) decoding, Bidi overrides, zero-width steganography, and mixed Cyrillic/Latin spoofing.
  - **Prompt & MCP Security:** `SKILL.md` / `.cursorrules` / `CLAUDE.md` prompt injection, fake `<system-reminder>` tags, persistent memory poisoning, MCP Tool Poisoning, cross-tool shadowing, and agent hook audits.
  - **ML Models & AI Infrastructure:** Unsafe `torch.load` / `pickle` / `trust_remote_code=True`, `.pkl`/`.pt` checkpoints, `0.0.0.0` AI service exposure, Docker escapes, and live scanning of 9 local AI service ports.

<details>
<summary><b>Русский (RU) — Первый релиз AgentWard v1.0.0</b></summary>

- **Единый нативный бинарник на Rust (~2.8 MB):** работает в трёх режимах — **GUI** (`agentward`), **CLI** (`scan`, `audit-agents`, `scan-ports`) и **локальный MCP-сервер** (`mcp`).
- **Трёхъязычный интерфейс:** полная поддержка **English** (по умолчанию), **Русского** и **Китайского** с экраном выбора языка при первом запуске и автоматическим обходом занятых портов.
- **Комплексная защита AI-агентов:**
  - **Секреты и PII/DLP:** 23+ сигнатуры ключей AI и облаков, энтропия Шеннона, авто-маскирование, банковские карты с проверкой Луна, SSN, IBAN и СНИЛС.
  - **Скрытый Unicode и омоглифы:** декодирование невидимых Unicode Tags (`U+E0000–U+E007F`), Bidi-атаки, zero-width стеганография и смешивание кириллицы с латиницей.
  - **Промпты и MCP:** защита от prompt injection в `SKILL.md` / `.cursorrules` / `CLAUDE.md`, фейковых тегов `<system-reminder>`, отравления памяти агента, MCP Tool Poisoning, cross-tool shadowing и опасных хуков.
  - **ML-модели и AI-инфраструктура:** небезопасный `torch.load` / `pickle` / `trust_remote_code=True`, чекпоинты `.pkl`/`.pt`, конфиги `0.0.0.0`, побег из Docker и живой скан 9 локальных AI-портов.

</details>

<details>
<summary><b>简体中文 (ZH) — AgentWard v1.0.0 首个正式版本</b></summary>

- **单一原生 Rust 可执行文件（约 2.8 MB）：** 同时支持 **桌面/Web 图形界面**（`agentward`）、**命令行**（`scan`、`audit-agents`、`scan-ports`）与 **本地 MCP 服务器**（`mcp`）。
- **三语界面：** 完整支持 **English**（默认）、**Русский** 与 **简体中文**，提供首次启动语言选择页面与端口占用自动切换。
- **全面防护 AI 智能体生态：**
  - **密钥与隐私 (PII/DLP)：** 23+ 种 AI 与云服务商密钥规则、香农熵检测、自动脱敏、Luhn 校验银行卡、SSN、IBAN 与 SNILS。
  - **隐藏 Unicode 与同形字：** 实时解码不可见 Unicode 标签（`U+E0000–U+E007F`）、双向文本控制符、零宽字符隐写及西里尔/拉丁混淆。
  - **提示词与 MCP 安全：** 检测 `SKILL.md` / `.cursorrules` / `CLAUDE.md` 提示词注入、伪造 `<system-reminder>` 标签、持久化记忆投毒、MCP 工具投毒、跨工具劫持与危险钩子配置。
  - **ML 模型与 AI 基础设施：** 检测不安全的 `torch.load` / `pickle` / `trust_remote_code=True`、`.pkl`/`.pt` 模型文件、`0.0.0.0` 服务暴露、Docker 逃逸配置以及 9 个常见本地 AI 端口实时扫描。

</details>
