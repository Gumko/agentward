# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | ✅ Yes |
| `< 1.0.0` | ❌ No |

## Security Architecture

AgentWard is designed to run **100% locally** with a minimal attack surface:
- **No Telemetry / No Cloud Uploads:** Scanning is performed locally on your machine. Files are never uploaded anywhere.
- **Loopback-Only GUI Server:** The embedded HTTP UI binds strictly to `127.0.0.1` and rejects non-loopback `Host` headers to prevent DNS rebinding attacks.
- **Automatic Secret Redaction:** Detected API keys, tokens, and PII are masked in terminal, GUI, JSON, and SARIF outputs so reports never re-leak raw credentials.
- **Linear-Time Regex Engine:** Built on Rust's `regex` crate (finite-automata engine), guaranteeing immunity to Regular Expression Denial of Service (ReDoS).
- **Binary & Large-File Safety:** Legacy ML checkpoints (`.pkl`, `.pt`, `.pth`, `.ckpt`) are flagged by extension without loading gigabyte-scale binary weights into memory.

## Reporting a Vulnerability

If you discover a security vulnerability in AgentWard (such as a scanner bypass, ReDoS, path traversal, or GUI server issue):

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** (Security → Advisories → Report a vulnerability) on `Gumko/agentward`.
3. Include a minimal reproduction case (sample input, command, expected vs. actual result).

We aim to acknowledge reports within 48 hours and release a fix as quickly as possible.
