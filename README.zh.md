# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

[English](README.md) | [Русский](README.ru.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-服务器)

<p>
  <a href="#快速开始">快速开始</a> •
  <a href="#检测能力">检测能力</a> •
  <a href="#运行模式">GUI / CLI / MCP</a> •
  <a href="#ci-与病毒扫描">CI 与 VirusTotal</a> •
  <a href="SECURITY.md">安全策略</a> •
  <a href="CONTRIBUTING.md">参与贡献</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**面向 AI 智能体生态的高性能单文件 Rust 安全扫描器** —— 保护开发者与 AI 编程智能体（Claude Code、Gemini / Antigravity、Cursor / Grok Build、OpenAI Codex）免受恶意技能（`SKILL.md`）、MCP 工具投毒、隐藏 Unicode 注入、ML/Pickle 反序列化后门、本地暴露 AI 端口、个人隐私（PII）及密钥泄露威胁。

所有功能打包在 **约 2.8 MB 的单一原生可执行文件** 中，零外部运行时依赖，支持 **三种模式**：
1. **桌面 / Web 图形界面**（`agentward` 或直接双击 `agentward.exe`）—— 深色交互式面板，内置 **English**、**Русский**、**简体中文** 三语切换，支持首次启动语言选择、自动跳过占用端口、拖拽文件、本地文件夹选择、一键审计本地智能体、AI 端口扫描与 JSON/SARIF 导出。
2. **命令行扫描器**（`agentward scan`、`agentward audit-agents`、`agentward scan-ports`）—— 基于 `rayon` 的多线程扫描、彩色终端报告、CI/CD 退出码以及 `JSON` / `SARIF 2.1.0` 输出。
3. **本地 MCP 服务器**（`agentward mcp`）—— 通过 stdio 提供 JSON-RPC 2.0 工具（`scan_path`、`scan_text`、`audit_agents`、`scan_ai_ports`），让 AI 智能体在安装第三方技能**之前**先完成安全审计。

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="检测能力"></a>
## 检测能力

| 模块 | 检测范围 |
|---|---|
| **密钥泄露 (`SEC-001..023`, `SEC-099`)** | OpenAI、Anthropic、Google/Gemini、OpenRouter、Groq、Perplexity、xAI、Replicate、GitHub、GitLab、AWS、HuggingFace、Stripe、Slack、Telegram、Discord Webhook、npm、PyPI、SendGrid、Docker Hub、PEM/SSH 私钥、JWT、含密码的数据库连接串，以及香农熵检测（报告中自动脱敏） |
| **隐私数据 / DLP (`PII-001..004`)** | 经过 **Luhn 算法校验**的银行卡号、美国 SSN、IBAN 银行账号、俄罗斯 SNILS |
| **隐藏 Unicode (`UNI-001..004`)** | 不可见 Unicode 标签块（`U+E0000–U+E007F`）并**实时解码隐藏文本**、双向文本控制符（Trojan Source）、零宽字符隐写以及西里尔/拉丁同形异义字符混淆 |
| **提示词与 MCP 安全 (`PRM-001..010`, `MCP-001..007`)** | 指令覆盖（英/俄）、隐蔽执行指令、凭据窃取、HTML 注释偷渡、Markdown 图片外带、伪造 `<system-reminder>` 系统标签、持久化记忆投毒（`CLAUDE.md`、`.cursorrules`、`MEMORY.md`）、**MCP 工具投毒**、跨工具劫持、未锁定版本的 `npx -y` Rug-Pull 风险、未加密 HTTP MCP 端点及危险智能体钩子（`bypassPermissions`、`Bash(*)`、`PreToolUse`/`PostToolUse`） |
| **ML 模型与 AI 基础设施 (`MDL-001..003`, `INF-001..002`)** | 未开启 `weights_only=True` 的 `torch.load()`、`pickle.load`、`joblib.load`、`yaml.unsafe_load`、HuggingFace `trust_remote_code=True`、旧版 `.pkl`/`.pt`/`.ckpt` 模型文件、`0.0.0.0` 暴露配置（`OLLAMA_HOST=0.0.0.0`）、Docker 逃逸配置（`docker.sock`、`privileged: true`）以及 9 个常见本地 AI 服务端口实时检测 |
| **恶意代码与供应链 (`COD-001..008`, `EXF-001`, `SUP-001`)** | `curl \| bash`、`iwr \| iex`、Base64 混淆执行、反弹 Shell、持久化篡改、高危破坏性命令（`rm -rf /`、`git push --force`、`chmod 777`、`DROP DATABASE`）、浏览器/加密钱包/钥匙串窃密指标、密钥读取到网络外发污点链路以及恶意 `preinstall`/`postinstall` 钩子 |

---

<a id="快速开始"></a>
<a id="运行模式"></a>
## 快速开始

### 下载预编译版本
前往 [GitHub Releases](https://github.com/Gumko/agentward/releases/latest) 直接下载 Windows `.exe`、Linux 或 macOS 二进制文件（附带 SHA-256 校验值、VirusTotal 与 Hybrid Analysis 报告链接）。

### 或从源码构建
```bash
cargo build --release
```

### 1. 启动图形界面 (GUI)
```bash
# 双击 agentward.exe 或无参数运行（自动绕过已占用端口）
./target/release/agentward
```

### 2. 命令行 (CLI)
```bash
# 扫描技能目录或代码仓库
./target/release/agentward scan ./examples/poisoned_skill

# 导出 JSON 或 SARIF 2.1.0（适用于 GitHub Code Scanning / CI）
./target/release/agentward scan . --format sarif --output report.sarif

# 审计本地已安装的 AI 智能体（Claude、Gemini/Antigravity、Cursor/Grok Build、Codex）
./target/release/agentward audit-agents

# 扫描本地 AI 服务端口（Ollama、LM Studio、ComfyUI、vLLM、Qdrant、ChromaDB）
./target/release/agentward scan-ports

# 查看开源致谢信息（en | ru | zh）
./target/release/agentward about --lang zh
```

<a id="mcp-服务器"></a>
### 3. 作为 MCP 服务器接入
将以下配置添加到 MCP 客户端（Claude Desktop、Cursor、Antigravity 等）：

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

---

<a id="ci-与病毒扫描"></a>
## CI/CD、VirusTotal 与 Hybrid Analysis
- **[.github/workflows/ci.yml](.github/workflows/ci.yml)** —— 在 Windows、Linux、macOS 上自动运行测试、Clippy (`-D warnings`) 与冒烟验证。
- **[.github/workflows/release.yml](.github/workflows/release.yml)** —— 推送 `v*` 标签后自动编译跨平台发布包，生成 `SHA256SUMS.txt`，并自动提交至 **VirusTotal** 与 **Hybrid Analysis（Falcon Sandbox）**。

## 致谢
AgentWard 的检测规则体系凝聚了安全社区众多优秀开源项目的最佳实践。可在 GUI 的**「关于」**窗口或执行 `agentward about --lang zh` 查看完整作者与项目致谢列表。

<a id="开源协议"></a>
## 开源协议
[MIT](LICENSE)
