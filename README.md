<p align="center">
  <img src="assets/logo.jpg" alt="AgentWard Logo" width="140" />
</p>

<h1 align="center">AgentWard</h1>

<p align="center">
  <strong>Fast, single-binary Rust security scanner for AI agent skills, MCP servers, hidden Unicode injections, PII &amp; secret leaks.</strong>
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2021-orange?logo=rust" />
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue.svg" />
  <img alt="MCP Ready" src="https://img.shields.io/badge/MCP-2024--11--05-blueviolet" />
  <img alt="Languages" src="https://img.shields.io/badge/UI-EN%20%7C%20RU%20%7C%20%E4%B8%AD%E6%96%87-38bdf8" />
</p>

---

**AgentWard** protects developers and AI coding agents (Claude Code, Gemini / Antigravity, Cursor / Grok Build, OpenAI Codex) against supply-chain attacks hidden inside third-party skills (`SKILL.md`, `AGENTS.md`, `.cursorrules`), MCP tool manifests, and bundled helper scripts.

Everything ships inside **one native ~2.5 MB executable** with zero runtime dependencies and **three modes**:
1. **Desktop / Web GUI** (`agentward` or `agentward ui`) — dark-mode interactive dashboard in **English**, **Русский**, and **中文**, with drag-and-drop, native folder picker, 1-click local agent audit, and JSON/SARIF export.
2. **CLI Scanner** (`agentward scan`, `agentward audit-agents`) — parallel file scanning (`rayon`), colored terminal reports, CI/CD exit codes, `JSON`, and `SARIF 2.1.0`.
3. **Local MCP Server** (`agentward mcp`) — stdio JSON-RPC 2.0 server so your AI agent can audit untrusted skills and repositories **before** installing or running them.

---

## Detection Coverage

| Module | What AgentWard Catches |
|---|---|
| **Secrets (`SEC-001..023`, `SEC-099`)** | OpenAI, Anthropic, Google/Gemini, OpenRouter, Groq, Perplexity, xAI, Replicate, GitHub, GitLab, AWS, HuggingFace, Stripe, Slack, Telegram, Discord webhooks, npm, PyPI, SendGrid, Docker Hub, PEM/SSH private keys, JWTs, DB URIs with passwords, plus Shannon entropy detection (auto-redacted in reports) |
| **PII / DLP (`PII-001..004`)** | Payment card numbers with **Luhn checksum validation**, US SSN, IBAN bank accounts, Russian SNILS |
| **Hidden Unicode (`UNI-001..004`)** | Invisible Unicode Tags (`U+E0000–U+E007F`) with **live ASCII payload decoding**, Bidi overrides (Trojan Source), zero-width steganography, and mixed Cyrillic/Latin homoglyph spoofing |
| **Prompt & MCP Security (`PRM-001..008`, `MCP-001..007`)** | Instruction overrides (EN + RU), stealth directives, credential harvesting, HTML-comment smuggling, Markdown image exfiltration, system-prompt extraction, **MCP Tool Poisoning**, cross-tool shadowing, unpinned `npx -y` rug-pull risks, unencrypted HTTP MCP endpoints, and dangerous agent hooks (`bypassPermissions`, `Bash(*)`, `PreToolUse`/`PostToolUse`) |
| **Malicious Code & Supply Chain (`COD-001..008`, `EXF-001`, `SUP-001`)** | `curl \| bash`, `iwr \| iex`, base64-obfuscated execution, reverse shells, persistence tampering, destructive agent commands (`rm -rf /`, `git push --force`, `chmod 777`, `DROP DATABASE`), browser/crypto-wallet/keychain infostealer IOCs, secret-to-network taint chains, and malicious `preinstall`/`postinstall` hooks |

---

## Quick Start

### Build from source
```bash
cargo build --release
```
The standalone binary will be created at `target/release/agentward` (`target\release\agentward.exe` on Windows).

### Launch the GUI
```bash
# Opens standalone app window on http://127.0.0.1:8787
./target/release/agentward
```

### Run via CLI
```bash
# Scan a skill folder or repository
./target/release/agentward scan ./examples/poisoned_skill

# Export to JSON or SARIF 2.1.0 (for GitHub Code Scanning / CI)
./target/release/agentward scan . --format sarif --output report.sarif

# Audit installed local AI agents (Claude, Gemini/Antigravity, Cursor/Grok Build, Codex)
./target/release/agentward audit-agents

# Show credits & open-source attributions (en | ru | zh)
./target/release/agentward about --lang en
```

### Connect as an MCP Server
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

Exposed MCP tools:
- `scan_path(path, min_severity?)` — audit a local skill folder or cloned repo before installing.
- `scan_text(content, filename?)` — audit raw `SKILL.md`, `mcp.json`, or script text before saving.
- `audit_agents(min_severity?)` — audit installed local AI agent directories.

---

## CI/CD & Automatic VirusTotal Releases
- **[.github/workflows/ci.yml](.github/workflows/ci.yml)** — runs tests, Clippy linting, and smoke checks across Windows, Linux, and macOS on every push and PR.
- **[.github/workflows/release.yml](.github/workflows/release.yml)** — on any `v*` tag (e.g. `git tag v1.0.0 && git push origin v1.0.0`), builds cross-platform binaries, generates `SHA256SUMS.txt`, automatically submits every release binary to **VirusTotal** (when `VIRUSTOTAL_API_KEY` is configured in *Settings → Secrets and variables → Actions*), and attaches direct VirusTotal report links to the GitHub Release.

## Acknowledgments & Research
AgentWard's detection taxonomy was informed by an analysis of **250 top open-source security repositories on GitHub** across 5 research domains (Secret Scanning, LLM Guardrails, MCP & Agent Security, SAST/Supply-Chain, and PII/DLP/Unicode). See the built-in **About** window in the GUI or run `agentward about` for full author and project attributions.

## License
[MIT](LICENSE)
