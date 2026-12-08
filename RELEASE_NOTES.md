### EN — What's New in v1.0.1

- **Pre-Trust IDE & Git RCE Protection (`IDE-001..005`):**
  - Fixed `.git` blind spot to inspect `.git/config` (`core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `pager` — *GitSpawn*) and active `.git/hooks/*` scripts.
  - Added detection for `.vscode/tasks.json` (`"runOn": "folderOpen"` — *BeaverTail / InvisibleFerret*), `.vscode/settings.json` (`"chat.tools.autoApprove": true` — `CVE-2025-53773`), `.devcontainer/devcontainer.json` hooks, `.envrc`, `.npmrc` (`script-shell` / `_authToken`), and **API Base URL Hijacking** (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE_URL` — `CVE-2026-21852`).
- **Advanced Unicode & Terminal Injection Defense (`UNI-005..006`):**
  - Detects **Variation Selectors / Emoji Smuggling / Sneaky Bits** (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`).
  - Detects **ANSI Escape & OSC 52** terminal/clipboard hijacking sequences (`\x1b]52;`, cursor-clearing line-jumping).
- **Indirect Prompt, EchoLeak, MCP & A2A Security (`PRM-011..012`, `MCP-008`, `A2A-001`):**
  - Detects CSS/HTML/SVG invisible text (`font-size: 0`, `opacity: 0`, `display: none`), EchoLeak reference-style Markdown exfiltration links (`[ref]: https://...`), `DANGEROUSLY_OMIT_AUTH` (`CVE-2025-49596`), and A2A multi-agent worm propagation directives.
- **Covert Exfiltration, Cloud SSRF & GPU Malware (`EXF-002`, `INF-003`, `COD-009`):**
  - Catches `curl -d @file` / `-F @file`, `wget --post-file`, `gh gist create`, DNS subdomain tunneling (`dig`/`nslookup`), Cloud Metadata SSRF (`169.254.169.254`, `metadata.google.internal`, `nip.io`), K8s service account tokens, plaintext `terraform.tfstate`, `.ipynb` notebook scanning, and cryptominer IOCs (`xmrig`, `lolminer`, `stratum+tcp://`).
- **Anti-Rug-Pull SHA-256 Pinning (`agentward lock` & `agentward verify`):**
  - Zero-dependency FIPS 180-4 SHA-256 lockfile engine to detect silent Day-3 skill or MCP manifest tampering.

<details>
<summary><b>Русский (RU) — Что нового в v1.0.1</b></summary>

- **Защита от Pre-Trust IDE и Git RCE (`IDE-001..005`):**
  - Закрыта слепая зона `.git`: теперь сканер проверяет `.git/config` (`core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `pager` — *GitSpawn*) и активные `.git/hooks/*`.
  - Добавлена детекция `.vscode/tasks.json` (`"runOn": "folderOpen"` — *BeaverTail / InvisibleFerret*), `.vscode/settings.json` (`"chat.tools.autoApprove": true` — `CVE-2025-53773`), хуков `.devcontainer/devcontainer.json`, `.envrc`, `.npmrc` (`script-shell` / `_authToken`) и **угона API Base URL** (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE_URL` — `CVE-2026-21852`).
- **Расширенная защита от Unicode и терминальных инъекций (`UNI-005..006`):**
  - Детекция **Variation Selectors / Emoji Smuggling / Sneaky Bits** (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`).
  - Детекция **ANSI Escape и OSC 52** (скрытие команд в терминале и угон буфера обмена).
- **EchoLeak, A2A и MCP-уязвимости (`PRM-011..012`, `MCP-008`, `A2A-001`):**
  - Детекция CSS-невидимого текста (`font-size: 0`, `opacity: 0`, `display: none`), reference-ссылок Markdown (`EchoLeak`), `DANGEROUSLY_OMIT_AUTH` (`CVE-2025-49596`) и самораспространяющихся A2A-червей.
- **Скрытая эксфильтрация, Cloud SSRF и майнеры (`EXF-002`, `INF-003`, `COD-009`):**
  - Перехват `curl -d @file` / `-F @file`, `wget --post-file`, `gh gist create`, DNS-туннелирования (`dig`/`nslookup`), Cloud Metadata SSRF (`169.254.169.254`, `metadata.google.internal`, `nip.io`), токенов Kubernetes, `terraform.tfstate`, сканирования `.ipynb` и криптомайнеров (`xmrig`, `lolminer`, `stratum+tcp://`).
- **Защита от Rug Pull (`agentward lock` и `agentward verify`):**
  - Встроенный SHA-256 пиннинг файлов скиллов и MCP-конфигов без внешних зависимостей для выявления скрытых подмен после установки.

</details>

<details>
<summary><b>简体中文 (ZH) — v1.0.1 更新内容</b></summary>

- **Pre-Trust IDE 与 Git RCE 防护 (`IDE-001..005`)：**
  - 修复 `.git` 盲区，精准扫描 `.git/config`（`core.fsmonitor`、`core.sshCommand`、`core.hooksPath` — *GitSpawn*）与活动 `.git/hooks/*`。
  - 新增检测 `.vscode/tasks.json`（`runOn: folderOpen`）、`.vscode/settings.json`（`chat.tools.autoApprove: true` — `CVE-2025-53773`）、`devcontainer.json`、`.envrc`、`.npmrc` 及 **API Base URL 劫持**（`ANTHROPIC_BASE_URL`、`OPENAI_BASE_URL` — `CVE-2026-21852`）。
- **高级 Unicode 与终端注入防护 (`UNI-005..006`)：**
  - 检测 **Variation Selectors / Emoji Smuggling / Sneaky Bits**（`U+FE00–U+FE0F`、`U+E0100–U+E01EF`）。
  - 检测 **ANSI 转义与 OSC 52** 终端/剪贴板劫持序列。
- **EchoLeak、A2A 与 MCP 安全增强 (`PRM-011..012`, `MCP-008`, `A2A-001`)：**
  - 检测 CSS/HTML/SVG 隐藏提示词注入、EchoLeak 引用式 Markdown 外带链接、`DANGEROUSLY_OMIT_AUTH`（`CVE-2025-49596`）与 A2A 多智能体蠕虫指令。
- **隐蔽外发、云元数据 SSRF 与挖矿木马 (`EXF-002`, `INF-003`, `COD-009`)：**
  - 拦截 `curl -d @file`、`gh gist create`、DNS 隧道外发、云元数据 SSRF（`169.254.169.254`、`metadata.google.internal`、`nip.io`）、K8s 服务账号令牌、`terraform.tfstate`、`.ipynb` 笔记本扫描及挖矿程序指标（`xmrig`、`stratum+tcp://`）。
- **抗 Rug Pull SHA-256 锁定 (`agentward lock` / `agentward verify`)：**
  - 零外部依赖 SHA-256 哈希校验，防止已安装技能或 MCP 配置在后续被静默篡改。

</details>
