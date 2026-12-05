# AGENTS.md — Architecture & Developer Guide for AI Coding Agents

## Project Overview
**AgentWard** is a single-binary Rust security scanner for the AI agent ecosystem. It provides:
1. **Desktop / Web GUI** (`agentward` / `agentward ui`) — embedded HTTP server (`127.0.0.1` with automatic busy-port fallback) serving `ui/index.html`, `assets/logo.jpg`, `assets/icon.png`, and `assets/agentward.ico`.
2. **CLI** (`scan`, `audit-agents`, `scan-ports`, `about`).
3. **MCP Server** (`agentward mcp`) — synchronous JSON-RPC 2.0 over stdio (`scan_path`, `scan_text`, `audit_agents`, `scan_ai_ports`).

## Codebase Map
- `src/main.rs` — CLI parser (`clap`) and subcommand dispatch. Default (no args) launches the GUI.
- `src/types.rs` — Core data types (`Finding`, `Severity`, `Category`, `ScanReport`, `ScanConfig`, `AgentLocation`, secret redaction).
- `src/scanner.rs` — Parallel file walker (`rayon` + `std::fs`), binary guard, and local AI agent discovery (`Claude`, `Gemini/Antigravity`, `Cursor/Grok Build`, `OpenAI Codex`).
- `src/rules/` — Rule engines:
  - `secrets.rs` (`SEC-*`) — 23+ key/token patterns + Shannon entropy.
  - `pii.rs` (`PII-*`) — Luhn-verified payment cards, SSN, IBAN, SNILS.
  - `unicode.rs` (`UNI-*`) — Unicode Tags (`U+E0000–U+E007F`) with ASCII decoding, Bidi overrides, zero-width, Cyrillic/Latin homoglyphs.
  - `prompt.rs` (`PRM-*`, `MCP-*`) — Prompt injection (EN/RU), fake `<system-reminder>` tags, memory poisoning, MCP Tool Poisoning, cross-tool shadowing, agent hooks.
  - `code.rs` (`COD-*`, `EXF-*`, `SUP-*`) — Remote shell pipes, obfuscation, reverse shells, destructive commands, infostealer IOCs, secret-to-network taint heuristic, `postinstall` hooks.
  - `infra.rs` (`MDL-*`, `INF-*`) — Unsafe `torch.load`/`pickle`, `trust_remote_code=True`, legacy `.pkl`/`.pt` files, `0.0.0.0` AI service configs, Docker escapes.
- `src/ports.rs` — Live scanner for 9 local AI service ports (`Ollama`, `LM Studio`, `ComfyUI`, `vLLM`, `Gradio`, `Open WebUI`, `Qdrant`, `ChromaDB`).
- `src/report.rs` — Terminal (colored), JSON, and SARIF 2.1.0 formatters.
- `src/mcp.rs` — Stdio JSON-RPC 2.0 MCP server (`2024-11-05`).
- `src/ui.rs` — Zero-dependency `std::net::TcpListener` HTTP server, `bind_with_fallback`, Host header guard, native Windows folder picker.
- `src/credits.rs` — Trilingual (`en`, `ru`, `zh`) About metadata & open-source attributions.
- `ui/index.html` — Single-file vanilla HTML/CSS/JS trilingual dashboard embedded via `include_str!`.
- `build.rs` — Pure-Rust x86_64 COFF `.rsrc` builder that embeds `assets/agentward.ico` into `agentward.exe` without `windres.exe`.

## Verification Commands
```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## Coding Rules
- Keep dependencies minimal — do **not** add crates that pull in `windows-sys` `raw-dylib` or heavy async runtimes unnecessarily.
- Never log or emit unredacted secrets in findings or tests.
- All UI text must support all 3 languages (`en`, `ru`, `zh`) in `ui/index.html`.
- Never use look-ahead/look-behind in `regex::Regex` patterns (Rust `regex` is strictly linear-time).
