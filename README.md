# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

**English** | [Русский](README.ru.md) | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9&label=downloads)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-server)

<p>
  <a href="#quick-start">Quick Start</a> •
  <a href="#features">Features</a> •
  <a href="#comparison">Why AgentWard</a> •
  <a href="#how-it-works">How It Works</a> •
  <a href="#security">Security</a> •
  <a href="#roadmap">Roadmap</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Fast, single-binary Rust security scanner for the AI agent ecosystem** — protects developers and AI coding agents (Claude Code, Gemini / Antigravity, Cursor / Grok Build, OpenAI Codex) against poisoned skills (`SKILL.md`), MCP Tool Poisoning, hidden Unicode smuggling, ML/Pickle backdoors, exposed local AI ports, PII, and secret leaks.

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="quick-start"></a>
## 🚀 Quick Start (Under 30 Seconds)

### Option 1: One-Line PowerShell (Portable `.exe`)
Download the latest release directly from GitHub and launch the GUI (no Rust or runtime required):
```powershell
irm https://github.com/Gumko/agentward/releases/latest/download/agentward-windows-x86_64.exe -OutFile agentward.exe; .\agentward.exe
```
Or download manually for **Windows / Linux / macOS** from [**Releases**](https://github.com/Gumko/agentward/releases/latest) and verify `SHA256SUMS.txt`.

<details>
<summary><b>Option 2: Build from Source, CLI &amp; MCP Server (Rust)</b></summary>

```bash
git clone https://github.com/Gumko/agentward.git
cd agentward
cargo build --release
```

```bash
# 1. Launch GUI (auto-skips busy ports)
./target/release/agentward

# 2. Scan a skill folder or repository via CLI
./target/release/agentward scan ./examples/poisoned_skill

# 3. Export to JSON or SARIF 2.1.0 (for GitHub Code Scanning / CI)
./target/release/agentward scan . --format sarif --output report.sarif

# 4. Audit installed local AI agents (Claude, Gemini/Antigravity, Cursor/Grok Build, Codex)
./target/release/agentward audit-agents

# 5. Scan local AI service ports (Ollama, LM Studio, ComfyUI, vLLM, Qdrant, ChromaDB)
./target/release/agentward scan-ports
```

<a id="mcp-server"></a>
**Connect as a Local MCP Server** (Claude Desktop, Cursor, Antigravity, etc.):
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

<a id="features"></a>
## ✨ Features

- **Secrets & Entropy Detection (`SEC-001..023`, `SEC-099`):**
  - Detects OpenAI, Anthropic, Google/Gemini, OpenRouter, Groq, Perplexity, xAI, Replicate, GitHub, GitLab, AWS, HuggingFace, Stripe, Slack, Telegram, Discord webhooks, npm, PyPI, SendGrid, Docker Hub, PEM/SSH private keys, JWTs, and database URIs with embedded passwords — plus Shannon entropy analysis with automatic secret redaction in reports.
- **PII / DLP Protection (`PII-001..004`):**
  - Catches payment card numbers with **Luhn checksum validation**, US SSN, IBAN bank accounts, and Russian SNILS before they leak into prompts or repositories.
- **Hidden Unicode & Homoglyph Decoding (`UNI-001..004`):**
  - Detects invisible Unicode Tags (`U+E0000–U+E007F`) and **decodes the hidden ASCII payload live**, plus Bidi overrides (Trojan Source), zero-width steganography, and mixed Cyrillic/Latin homoglyph spoofing.
- **Prompt Injection & MCP Tool Poisoning (`PRM-001..010`, `MCP-001..007`):**
  - Audits `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and MCP manifests for EN/RU instruction overrides, stealth directives, credential harvesting, HTML-comment smuggling, Markdown image exfiltration, fake `<system-reminder>` tags, persistent memory poisoning, cross-tool shadowing, unpinned `npx -y` rug-pull risks, unencrypted HTTP MCP endpoints, and compromised agent hooks (`bypassPermissions`, `Bash(*)`, `PreToolUse`/`PostToolUse`).
- **ML Models & AI Infrastructure (`MDL-001..003`, `INF-001..002`, Live Port Scanner):**
  - Flags unsafe `torch.load()` without `weights_only=True`, `pickle.load`, `joblib.load`, `yaml.unsafe_load`, HuggingFace `trust_remote_code=True`, legacy `.pkl`/`.pt`/`.ckpt` files (without reading gigabytes), `0.0.0.0` AI service configs (`OLLAMA_HOST=0.0.0.0`), and Docker escapes (`docker.sock`, `privileged: true`).
  - Includes an on-demand **AI Ports Scanner** checking 9 local AI services (`Ollama`, `LM Studio`, `ComfyUI`, `vLLM`, `Gradio`, `Open WebUI`, `Qdrant`, `ChromaDB`) for accidental `0.0.0.0` network exposure.
- **Malicious Code & Supply Chain (`COD-001..008`, `EXF-001`, `SUP-001`):**
  - Catches `curl | bash`, `iwr | iex`, base64-obfuscated payloads, reverse shells, persistence tampering, destructive agent commands (`rm -rf /`, `git push --force`, `chmod 777`, `DROP DATABASE`), browser/crypto-wallet/keychain infostealer IOCs, secret-to-network taint chains, and malicious `preinstall`/`postinstall` hooks.
- **3-in-1 Native Rust Experience:**
  - Single ~2.8 MB executable with **Desktop/Web GUI**, **CLI**, and **MCP Server**, trilingual UI (**English**, **Русский**, **简体中文**), automatic free-port fallback, native Windows folder picker, and `JSON` / `SARIF 2.1.0` export.

---

<a id="comparison"></a>
## ⚖️ Why AgentWard?

| Capability | AgentWard | Generic Secret Scanners | Python/Node Skill Scanners |
| :--- | :---: | :---: | :---: |
| **Single Native Rust Binary (~2.8 MB, Zero Runtime)** | ✅ | ⚠️ Varies | ❌ Requires Python/Node |
| **Built-In Desktop/Web GUI + CLI + MCP Server** | ✅ | ❌ CLI-only | ⚠️ CLI or MCP only |
| **AI Skills (`SKILL.md`), MCP Poisoning & Memory Poisoning** | ✅ | ❌ | ✅ |
| **Hidden Unicode Tag Decoding + Homoglyphs** | ✅ | ❌ | ⚠️ Partial |
| **Secrets + Luhn PII + ML/Pickle + Docker + Live AI Ports** | ✅ | ⚠️ Secrets only | ⚠️ Partial |
| **Trilingual UI (`EN` / `RU` / `ZH`) + SARIF 2.1.0** | ✅ | ❌ | ❌ |

---

<a id="roadmap"></a>
## 🗺️ Roadmap

- [x] Parallel Rust scanning engine across Secrets, PII, Unicode, Prompt/MCP, Code/Supply-Chain, and ML/Infra
- [x] Trilingual Desktop/Web GUI (`EN` / `RU` / `ZH`) with auto-port fallback & native folder picker
- [x] Local MCP Server (`scan_path`, `scan_text`, `audit_agents`, `scan_ai_ports`) + JSON/SARIF export
- [x] Cross-platform CI & Release pipeline with SHA-256, VirusTotal & Hybrid Analysis
- [ ] Custom user rules & allowlists via `agentward.toml`
- [ ] Direct GitHub URL & `.zip` skill bundle scanning before cloning
- [ ] Anti-slopsquatting live npm/PyPI package verification (`agentward check-deps`)

---

## 💡 Common Use Cases & FAQ

<details>
<summary><b>Click to expand common use cases &amp; troubleshooting</b></summary>

- **Auditing a third-party `SKILL.md` or MCP server before installation:** drop the file or folder into AgentWard GUI (or let your coding agent call the `scan_path` / `scan_text` MCP tool) to catch hidden Unicode tags, prompt injections, and `postinstall` exfiltration scripts before trusting it.
- **Checking if your local Ollama / ComfyUI / LM Studio is exposed to LAN:** open the **🌐 AI Ports** tab (or run `agentward scan-ports`) to verify whether local AI APIs are bound to `127.0.0.1` or accidentally exposed on `0.0.0.0`.
- **CI/CD security gate for repositories:** run `agentward scan . --fail-on high --format sarif --output report.sarif` in GitHub Actions to block leaked API keys, PII, or poisoned `.cursorrules` / `CLAUDE.md` pull requests.
- **For AI Agents & Crawlers:** see [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md).

</details>

---

<a id="how-it-works"></a>
## ⚙️ How It Works

AgentWard runs **100% locally** — no telemetry, no cloud uploads, and linear-time ReDoS-safe regex matching.

```mermaid
flowchart LR
  User["GUI (127.0.0.1) / CLI / MCP Client"] --> Core["AgentWard Rust Engine (rayon)"]
  Core --> R1["Secrets & Luhn PII"]
  Core --> R2["Hidden Unicode & Homoglyphs"]
  Core --> R3["SKILL.md / MCP / Memory Guard"]
  Core --> R4["Code, Supply-Chain & ML/Docker"]
  Core --> Ports["On-Demand Local AI Port Scanner"]
  R1 & R2 & R3 & R4 --> Out["Verdict (SAFE/WARN/BLOCK) + JSON / SARIF"]
```

1. **Parallel Static Scan:** Walks target files with `rayon`, skips binaries (while flagging legacy `.pkl`/`.pt`/`.ckpt` model files by extension), and evaluates all 6 rule engines simultaneously.
2. **Redacted Evidence & Risk Score:** Computes a `0–100` risk score and `SAFE` / `REVIEW` / `WARN` / `BLOCK` verdict while masking raw credentials.
3. **Live Local Audits:** Discovers installed AI agents (`Claude`, `Gemini / Antigravity`, `Cursor / Grok Build`, `OpenAI Codex`) and inspects local AI service ports on demand.

---

<a id="security"></a>
## 🛡️ Security & Virus Scan Report

> Full verification details: **[SECURITY.md](SECURITY.md)** — every GitHub Release automatically publishes `SHA256SUMS.txt`, **VirusTotal**, and **Hybrid Analysis** links on [**Releases**](https://github.com/Gumko/agentward/releases/latest).

| Audit Criterion | Status | Details |
| :--- | :--- | :--- |
| **VirusTotal** | 🔍 **[Latest Release Reports](https://github.com/Gumko/agentward/releases/latest)** | Every release binary is auto-submitted via VirusTotal API v3 |
| **Hybrid Analysis (Falcon Sandbox)** | 🔍 **[Latest Release Reports](https://github.com/Gumko/agentward/releases/latest)** | Automated sandbox submission attached to each Release |
| **SHA-256 Checksums** | ✅ **Auto-Verified** | Published in `SHA256SUMS.txt` on every [**Release**](https://github.com/Gumko/agentward/releases/latest) |
| **Network Policy** | ✅ **100% Offline** | Zero telemetry; GUI binds strictly to `127.0.0.1` with Host-header guard |
| **Source Code** | ✅ **100% Open Rust** | Zero obfuscation, linear-time `regex`, verified by `clippy -D warnings` |

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/agentward&type=Date)](https://www.star-history.com/#Gumko/agentward&Date)

---

## 🤝 Contributing

Contributions, new detection rules, false-positive fixes, and bug reports are welcome!
- Read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md)
- Open a [Bug Report](https://github.com/Gumko/agentward/issues/new?template=bug_report.yml) or [Feature / Rule Request](https://github.com/Gumko/agentward/issues/new?template=feature_request.yml)

> If **AgentWard** helped you catch a poisoned skill, secret leak, or exposed AI port, consider giving the repository a ⭐ — it helps others discover the project!

---

## 🙏 Credits & Analyzed Open-Source Sources

<details>
<summary><b>Open-source security projects &amp; research behind AgentWard (also shown in the GUI About window)</b></summary>

- **Secrets & Credentials:** [deepfence/SecretScanner](https://github.com/deepfence/SecretScanner) · [praetorian-inc/noseyparker](https://github.com/praetorian-inc/noseyparker) · [Pantheon-Security/medusa](https://github.com/Pantheon-Security/medusa) · [newrelic/rusty-hog](https://github.com/newrelic/rusty-hog) · [fadidevv/keyhunter](https://github.com/fadidevv/keyhunter)
- **LLM Guardrails:** [kaplanelad/shellfirm](https://github.com/kaplanelad/shellfirm) · [leolee99/PIGuard](https://github.com/leolee99/PIGuard) · [dwarvesf/claude-guardrails](https://github.com/dwarvesf/claude-guardrails)
- **MCP & AI Agent Security:** [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) · [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) · [snyk/agent-scan](https://github.com/snyk/agent-scan) · [affaan-m/agentshield](https://github.com/affaan-m/agentshield) · [HeadyZhang/agent-audit](https://github.com/HeadyZhang/agent-audit) · [highflame-ai/ramparts](https://github.com/highflame-ai/ramparts)
- **SAST, IOC & Supply-Chain:** [spyre-project/spyre](https://github.com/spyre-project/spyre) · [wahidhendrawan/KalaScan](https://github.com/wahidhendrawan/KalaScan)
- **PII, DLP & Tooling:** [americanexpress/earlybird](https://github.com/americanexpress/earlybird) · [zeroc00I/DontFeedTheAI](https://github.com/zeroc00I/DontFeedTheAI) · [kadir/cloakrs](https://github.com/kadir/cloakrs) · [erkamyaman/rust-anything](https://github.com/erkamyaman/rust-anything)

</details>

---

## ☕ Support the Project

AgentWard is 100% free and open-source. If it helped secure your AI workflow, voluntary donations are greatly appreciated:

| Coin / Network | Address |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

<a id="license"></a>
## 📄 License

MIT — see [LICENSE](LICENSE).
