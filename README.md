# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

**English** | [Русский](README.ru.md) | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-server)

<p>
  <a href="#quick-start">Quick Start</a> •
  <a href="#detection-coverage">Detection Coverage</a> •
  <a href="#gui-cli-mcp">GUI / CLI / MCP</a> •
  <a href="#ci-virustotal">CI &amp; VirusTotal</a> •
  <a href="SECURITY.md">Security</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Fast, single-binary Rust security scanner for the AI agent ecosystem** — protects developers and AI coding agents (Claude Code, Gemini / Antigravity, Cursor / Grok Build, OpenAI Codex) against poisoned skills (`SKILL.md`), MCP Tool Poisoning, hidden Unicode smuggling, ML/Pickle backdoors, exposed local AI ports, PII, and secret leaks.

Everything ships inside **one native ~2.8 MB executable** with zero runtime dependencies and **three modes**:
1. **Desktop / Web GUI** (`agentward` or `agentward ui`) — dark-mode interactive dashboard in **English**, **Русский**, and **简体中文** with first-launch language picker, automatic free-port fallback, drag-and-drop, native folder browser, 1-click local agent audit, live AI port scanner, and JSON/SARIF export.
2. **CLI Scanner** (`agentward scan`, `agentward audit-agents`, `agentward scan-ports`) — parallel file scanning (`rayon`), colored terminal output, CI/CD exit codes, `JSON`, and `SARIF 2.1.0`.
3. **Local MCP Server** (`agentward mcp`) — stdio JSON-RPC 2.0 server (`scan_path`, `scan_text`, `audit_agents`, `scan_ai_ports`) so your AI agent can audit untrusted skills **before** installing them.

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="detection-coverage"></a>
## Detection Coverage

| Module | What AgentWard Catches |
|---|---|
| **Secrets (`SEC-001..023`, `SEC-099`)** | OpenAI, Anthropic, Google/Gemini, OpenRouter, Groq, Perplexity, xAI, Replicate, GitHub, GitLab, AWS, HuggingFace, Stripe, Slack, Telegram, Discord webhooks, npm, PyPI, SendGrid, Docker Hub, PEM/SSH private keys, JWTs, DB URIs with passwords, plus Shannon entropy detection (auto-redacted in reports) |
| **PII / DLP (`PII-001..004`)** | Payment card numbers with **Luhn checksum validation**, US SSN, IBAN bank accounts, Russian SNILS |
| **Hidden Unicode (`UNI-001..004`)** | Invisible Unicode Tags (`U+E0000–U+E007F`) with **live ASCII decoding**, Bidi overrides (Trojan Source), zero-width steganography, and mixed Cyrillic/Latin homoglyph spoofing |
| **Prompt & MCP Security (`PRM-001..010`, `MCP-001..007`)** | Instruction overrides (EN + RU), stealth directives, credential harvesting, HTML-comment smuggling, Markdown image exfiltration, fake `<system-reminder>` tags, persistent memory poisoning (`CLAUDE.md`, `.cursorrules`, `MEMORY.md`), **MCP Tool Poisoning**, cross-tool shadowing, unpinned `npx -y` rug-pull risks, unencrypted HTTP MCP endpoints, and dangerous agent hooks (`bypassPermissions`, `Bash(*)`, `PreToolUse`/`PostToolUse`) |
| **ML Models & AI Infra (`MDL-001..003`, `INF-001..002`)** | Unsafe `torch.load()` without `weights_only=True`, `pickle.load`, `joblib.load`, `yaml.unsafe_load`, HuggingFace `trust_remote_code=True`, legacy `.pkl`/`.pt`/`.ckpt` files, `0.0.0.0` exposed AI configs (`OLLAMA_HOST=0.0.0.0`), Docker escapes (`docker.sock`, `privileged: true`), plus live scanning of 9 local AI ports |
| **Malicious Code & Supply Chain (`COD-001..008`, `EXF-001`, `SUP-001`)** | `curl \| bash`, `iwr \| iex`, base64 execution, reverse shells, persistence tampering, destructive agent commands (`rm -rf /`, `git push --force`, `chmod 777`, `DROP DATABASE`), browser/crypto-wallet/keychain infostealer IOCs, secret-to-network taint chains, and malicious `preinstall`/`postinstall` hooks |

---

<a id="quick-start"></a>
<a id="gui-cli-mcp"></a>
## Quick Start

### Download Prebuilt Binary
Grab the latest verified binary from [GitHub Releases](https://github.com/Gumko/agentward/releases/latest) (Windows `.exe`, Linux, macOS — with SHA-256 checksums, VirusTotal & Hybrid Analysis links).

### Or Build from Source
```bash
cargo build --release
```

### 1. Desktop / Web GUI
```bash
# Double-click agentward.exe or run with no arguments (auto-skips busy ports)
./target/release/agentward
```

### 2. CLI Commands
```bash
# Scan a skill folder or repository
./target/release/agentward scan ./examples/poisoned_skill

# Export to JSON or SARIF 2.1.0 (for GitHub Code Scanning / CI)
./target/release/agentward scan . --format sarif --output report.sarif

# Audit installed local AI agents (Claude, Gemini/Antigravity, Cursor/Grok Build, Codex)
./target/release/agentward audit-agents

# Scan local AI service ports (Ollama, LM Studio, ComfyUI, vLLM, Qdrant, ChromaDB)
./target/release/agentward scan-ports

# Show open-source attributions (en | ru | zh)
./target/release/agentward about --lang en
```

<a id="mcp-server"></a>
### 3. Connect as an MCP Server
Add AgentWard to your MCP client configuration (Claude Desktop, Cursor, Antigravity, etc.):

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

<a id="ci-virustotal"></a>
## CI/CD, VirusTotal & Hybrid Analysis
- **[.github/workflows/ci.yml](.github/workflows/ci.yml)** — runs tests, Clippy (`-D warnings`), and smoke checks across Windows, Linux, and macOS.
- **[.github/workflows/release.yml](.github/workflows/release.yml)** — builds cross-platform release binaries on every `v*` tag, generates `SHA256SUMS.txt`, and submits every artifact to **VirusTotal** and **Hybrid Analysis (Falcon Sandbox)**.

## Acknowledgments
AgentWard's rule taxonomy builds on insights from open-source security projects across secret scanning, LLM guardrails, MCP security, supply-chain analysis, and PII/DLP. Open the **About** window in the GUI or run `agentward about` for full author credits.

<a id="license"></a>
## License
[MIT](LICENSE)
