# Contributing to AgentWard

Contributions are very welcome — especially new detection rules, false-positive fixes, localization improvements, and tests!

## Development Setup

1. Install [Rust](https://rustup.rs/) (stable toolchain).
2. Clone the repository:
   ```bash
   git clone https://github.com/Gumko/agentward.git
   cd agentward
   ```
3. Run linting and all tests:
   ```bash
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   ```
4. Build the release binary:
   ```bash
   cargo build --release
   ```

## Adding a New Detection Rule

1. Choose the appropriate module under `src/rules/`:
   - `secrets.rs` — API keys, tokens, private keys, DB URIs (`SEC-*`)
   - `pii.rs` — payment cards, SSN, IBAN, national IDs (`PII-*`)
   - `unicode.rs` — hidden tags, Bidi overrides, zero-width, homoglyphs (`UNI-*`)
   - `prompt.rs` — prompt injections, fake system tags, memory poisoning, MCP poisoning (`PRM-*`, `MCP-*`)
   - `code.rs` — malicious shell/script patterns, destructive commands, infostealers, supply-chain (`COD-*`, `EXF-*`, `SUP-*`)
   - `infra.rs` — ML/Pickle deserialization, `trust_remote_code`, `0.0.0.0` exposure, Docker escapes (`MDL-*`, `INF-*`)
2. Make sure your regex uses only linear-time syntax supported by Rust's `regex` crate (no look-around).
3. Add a positive **and** negative (false-positive) test case in `tests/integration.rs`.
4. Ensure `cargo clippy --all-targets -- -D warnings` and `cargo test` pass cleanly before opening a Pull Request.

## Code of Conduct
Please review and follow our [Code of Conduct](CODE_OF_CONDUCT.md).
