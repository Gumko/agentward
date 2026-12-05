# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

[English](README.md) | [Русский](README.ru.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9&label=downloads)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-服务器)

<p>
  <a href="#快速开始">快速开始</a> •
  <a href="#核心特性">核心特性</a> •
  <a href="#为什么选择-agentward">对比优势</a> •
  <a href="#工作原理">工作原理</a> •
  <a href="#安全与病毒扫描">安全报告</a> •
  <a href="#路线图">路线图</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**面向 AI 智能体生态的高性能单文件 Rust 安全扫描器** —— 保护开发者与 AI 编程智能体（Claude Code、Gemini / Antigravity、Cursor / Grok Build、OpenAI Codex）免受恶意技能（`SKILL.md`）、MCP 工具投毒、隐藏 Unicode 注入、ML/Pickle 反序列化后门、本地暴露 AI 端口、个人隐私（PII）及密钥泄露威胁。

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="快速开始"></a>
## 🚀 快速开始（30 秒内运行）

### 方式 1：PowerShell 一键下载并启动便携版 `.exe`
无需安装 Rust 或任何运行环境，直接从 GitHub 获取最新版本并打开图形界面：
```powershell
irm https://github.com/Gumko/agentward/releases/latest/download/agentward-windows-x86_64.exe -OutFile agentward.exe; .\agentward.exe
```
或前往 [**Releases**](https://github.com/Gumko/agentward/releases/latest) 手动下载 **Windows / Linux / macOS** 版本并核对 `SHA256SUMS.txt`。

<details>
<summary><b>方式 2：从源码构建、命令行 (CLI) 与 MCP 服务器</b></summary>

```bash
git clone https://github.com/Gumko/agentward.git
cd agentward
cargo build --release
```

```bash
# 1. 启动图形界面（自动绕过已占用端口）
./target/release/agentward

# 2. 扫描技能目录或代码仓库
./target/release/agentward scan ./examples/poisoned_skill

# 3. 导出 JSON 或 SARIF 2.1.0（适用于 GitHub Code Scanning / CI）
./target/release/agentward scan . --format sarif --output report.sarif

# 4. 审计本地 AI 智能体（Claude、Gemini/Antigravity、Cursor/Grok Build、Codex）
./target/release/agentward audit-agents

# 5. 扫描本地 AI 服务端口（Ollama、LM Studio、ComfyUI、vLLM、Qdrant、ChromaDB）
./target/release/agentward scan-ports
```

<a id="mcp-服务器"></a>
**作为本地 MCP 服务器接入**（Claude Desktop、Cursor、Antigravity 等）：
```json
{
  "mcpServers": {
    "agentward": {
      "command": "/path/to/agentward",
      "args": ["mcp"]
    }
  }
}
```

</details>

---

<a id="核心特性"></a>
## ✨ 核心特性

- **密钥与熵值检测 (`SEC-001..023`, `SEC-099`)：** 覆盖 OpenAI、Anthropic、Google/Gemini、OpenRouter、Groq、Perplexity、xAI、Replicate、GitHub、GitLab、AWS、HuggingFace、Stripe、Slack、Telegram、Discord Webhook、npm、PyPI、SendGrid、Docker Hub、PEM/SSH 私钥、JWT、含密码数据库连接串及香农熵检测（报告自动脱敏）。
- **个人隐私 / DLP 防护 (`PII-001..004`)：** 支持 **Luhn 算法校验**银行卡号、美国 SSN、IBAN 与俄罗斯 SNILS。
- **隐藏 Unicode 与同形字解码 (`UNI-001..004`)：** 检测不可见 Unicode 标签块（`U+E0000–U+E007F`）并**实时解码隐藏文本**，同时拦截 Bidi 控制符（Trojan Source）、零宽字符隐写与西里尔/拉丁混淆。
- **提示词与 MCP 工具投毒 (`PRM-001..010`, `MCP-001..007`)：** 深度审计 `SKILL.md`、`AGENTS.md`、`CLAUDE.md`、`.cursorrules` 与 MCP 配置，拦截指令覆盖、隐蔽执行、HTML 注释偷渡、Markdown 图片外带、伪造 `<system-reminder>` 标签、持久化记忆投毒、跨工具劫持、`npx -y` Rug-Pull 风险及危险智能体钩子（`bypassPermissions`、`Bash(*)`、`PreToolUse`/`PostToolUse`）。
- **ML 模型与 AI 基础设施 (`MDL-001..003`, `INF-001..002`, 本地端口扫描)：** 检测不安全的 `torch.load()`、`pickle.load`、`joblib.load`、`yaml.unsafe_load`、`trust_remote_code=True`、旧版 `.pkl`/`.pt`/`.ckpt` 文件、`0.0.0.0` 暴露配置与 Docker 逃逸，并支持按需扫描 9 个常见本地 AI 服务端口。
- **恶意代码与供应链 (`COD-001..008`, `EXF-001`, `SUP-001`)：** 拦截 `curl | bash`、`iwr | iex`、Base64 混淆、反弹 Shell、持久化篡改、高危破坏命令（`rm -rf /`、`git push --force`、`chmod 777`、`DROP DATABASE`）、浏览器/钱包/钥匙串窃密指标、密钥外发污点链及恶意 `preinstall`/`postinstall` 钩子。
- **三合一原生 Rust 体验：** 约 2.8 MB 单文件集成 **GUI + CLI + MCP**，支持 **English / Русский / 简体中文**、自动切换空闲端口与 `JSON` / `SARIF 2.1.0` 导出。

---

<a id="为什么选择-agentward"></a>
## ⚖️ 为什么选择 AgentWard？

| 能力 | AgentWard | 传统密钥扫描器 | Python/Node 技能扫描器 |
| :--- | :---: | :---: | :---: |
| **单一原生 Rust 可执行文件（约 2.8 MB，零依赖）** | ✅ | ⚠️ 视工具而定 | ❌ 需要 Python/Node |
| **内置桌面/Web GUI + CLI + MCP 服务器** | ✅ | ❌ 仅 CLI | ⚠️ 仅 CLI 或 MCP |
| **AI 技能 (`SKILL.md`)、MCP 投毒与记忆投毒检测** | ✅ | ❌ | ✅ |
| **隐藏 Unicode 标签解码 + 同形字混淆检测** | ✅ | ❌ | ⚠️ 部分支持 |
| **密钥 + Luhn PII + ML/Pickle + Docker + AI 端口** | ✅ | ⚠️ 仅密钥 | ⚠️ 部分支持 |
| **三语界面 (`EN` / `RU` / `ZH`) + SARIF 2.1.0** | ✅ | ❌ | ❌ |

---

<a id="路线图"></a>
## 🗺️ 路线图

- [x] 多线程 Rust 扫描引擎：Secrets、PII、Unicode、Prompt/MCP、Code/Supply-Chain 与 ML/Infra
- [x] 三语桌面/Web GUI（`EN` / `RU` / `ZH`），自动绕过占用端口与本地目录选择
- [x] 本地 MCP 服务器（`scan_path`、`scan_text`、`audit_agents`、`scan_ai_ports`）与 JSON/SARIF 导出
- [x] 跨平台 CI 与发布流水线（SHA-256、VirusTotal 与 Hybrid Analysis）
- [ ] 通过 `agentward.toml` 自定义规则与白名单
- [ ] 克隆前直接扫描 GitHub URL 与 `.zip` 技能压缩包
- [ ] 反 Slopsquatting 在线 npm/PyPI 包校验（`agentward check-deps`）

---

## 💡 常见场景与 FAQ

<details>
<summary><b>展开常见使用场景与排查说明</b></summary>

- **安装前审计第三方 `SKILL.md` 或 MCP 服务器：** 将文件拖入 AgentWard 窗口，或通过 `agentward mcp` 让智能体自动调用 `scan_path`/`scan_text`，提前拦截隐藏 Unicode、提示词注入与恶意 `postinstall`。
- **检查本地 Ollama / ComfyUI / LM Studio 是否暴露到局域网：** 打开 **🌐 AI 端口** 标签页（或运行 `agentward scan-ports`），确认本地 AI 接口仅绑定在 `127.0.0.1` 而非 `0.0.0.0`。
- **CI/CD 安全门禁：** 在 GitHub Actions 中执行 `agentward scan . --fail-on high --format sarif --output report.sarif`，拦截含泄露密钥、PII 或被投毒 `.cursorrules` 的 PR。
- **AI 智能体与爬虫索引：** 请查看 [llms.txt](llms.txt) 与 [AGENTS.md](AGENTS.md)。

</details>

---

<a id="工作原理"></a>
## ⚙️ 工作原理

AgentWard **100% 本地运行** —— 零遥测、不上传文件，采用线性时间防 ReDoS 的 Rust `regex` 引擎。

```mermaid
flowchart LR
  User["GUI (127.0.0.1) / CLI / MCP 客户端"] --> Core["AgentWard Rust 扫描引擎 (rayon)"]
  Core --> R1["密钥与 Luhn PII"]
  Core --> R2["隐藏 Unicode 与同形字"]
  Core --> R3["SKILL.md / MCP / 记忆防护"]
  Core --> R4["恶意代码、供应链与 ML/Docker"]
  Core --> Ports["按需本地 AI 端口扫描"]
  R1 & R2 & R3 & R4 --> Out["判定 (SAFE/WARN/BLOCK) + JSON / SARIF"]
```

---

<a id="安全与病毒扫描"></a>
## 🛡️ 安全与病毒扫描报告

> 完整安全说明请见 **[SECURITY.md](SECURITY.md)** —— 每个 GitHub Release 均自动附带 `SHA256SUMS.txt`、**VirusTotal** 与 **Hybrid Analysis** 扫描链接：[Releases](https://github.com/Gumko/agentward/releases/latest)。

| 审计项 | 状态 | 说明 |
| :--- | :--- | :--- |
| **VirusTotal** | 🔍 **[最新 Release 报告](https://github.com/Gumko/agentward/releases/latest)** | 每次发布自动通过 VirusTotal API v3 上传扫描 |
| **Hybrid Analysis (Falcon Sandbox)** | 🔍 **[最新 Release 报告](https://github.com/Gumko/agentward/releases/latest)** | 每次发布自动提交沙箱分析 |
| **SHA-256 校验值** | ✅ **自动生成** | 每个 [**Release**](https://github.com/Gumko/agentward/releases/latest) 均包含 `SHA256SUMS.txt` |
| **网络策略** | ✅ **100% 离线** | 零遥测；GUI 严格绑定 `127.0.0.1` 并校验 `Host` 头 |
| **开源代码** | ✅ **100% 开放 Rust** | 无混淆、线性 `regex`，通过 `clippy -D warnings` 检查 |

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/agentward&type=Date)](https://www.star-history.com/#Gumko/agentward&Date)

---

## 🤝 参与贡献

欢迎提交新规则、误报修复与问题反馈！
- 阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [行为准则](CODE_OF_CONDUCT.md)
- 提交 [Bug 报告](https://github.com/Gumko/agentward/issues/new?template=bug_report.yml) 或 [新规则 / 功能建议](https://github.com/Gumko/agentward/issues/new?template=feature_request.yml)

> 如果 **AgentWard** 帮助你拦截了恶意技能、密钥泄露或暴露的 AI 端口，欢迎点亮 ⭐ Star 支持项目！

---

## 🙏 致谢与分析的开源安全项目

<details>
<summary><b>AgentWard 借鉴与致谢的开源安全项目（同样展示在 GUI「关于」窗口中）</b></summary>

- **密钥扫描：** [deepfence/SecretScanner](https://github.com/deepfence/SecretScanner) · [praetorian-inc/noseyparker](https://github.com/praetorian-inc/noseyparker) · [Pantheon-Security/medusa](https://github.com/Pantheon-Security/medusa) · [newrelic/rusty-hog](https://github.com/newrelic/rusty-hog) · [fadidevv/keyhunter](https://github.com/fadidevv/keyhunter)
- **LLM 防护栏：** [kaplanelad/shellfirm](https://github.com/kaplanelad/shellfirm) · [leolee99/PIGuard](https://github.com/leolee99/PIGuard) · [dwarvesf/claude-guardrails](https://github.com/dwarvesf/claude-guardrails)
- **MCP 与智能体安全：** [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) · [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) · [snyk/agent-scan](https://github.com/snyk/agent-scan) · [affaan-m/agentshield](https://github.com/affaan-m/agentshield) · [HeadyZhang/agent-audit](https://github.com/HeadyZhang/agent-audit) · [highflame-ai/ramparts](https://github.com/highflame-ai/ramparts)
- **SAST、IOC 与供应链：** [spyre-project/spyre](https://github.com/spyre-project/spyre) · [wahidhendrawan/KalaScan](https://github.com/wahidhendrawan/KalaScan)
- **PII、DLP 与灵感来源：** [americanexpress/earlybird](https://github.com/americanexpress/earlybird) · [zeroc00I/DontFeedTheAI](https://github.com/zeroc00I/DontFeedTheAI) · [kadir/cloakrs](https://github.com/kadir/cloakrs) · [erkamyaman/rust-anything](https://github.com/erkamyaman/rust-anything)

</details>

---

## ☕ 支持项目

AgentWard 100% 免费开源。如果它保护了你的 AI 工作流，欢迎自愿打赏支持开发：

| 币种 / 网络 | 地址 |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

<a id="开源协议"></a>
## 📄 开源协议

MIT — 详见 [LICENSE](LICENSE).
