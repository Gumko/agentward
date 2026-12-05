## Summary
<!-- Briefly describe what this PR changes and why -->

## Type of Change
- [ ] New detection rule (`src/rules/`)
- [ ] Bug fix / False-positive fix
- [ ] GUI / Localization (`en`, `ru`, `zh`)
- [ ] CLI / MCP / Ports scanner
- [ ] Documentation / CI

## Verification Checklist
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings
- [ ] `cargo test --all-targets` passes (with new tests covering added rules/fixes)
- [ ] No real secrets or credentials included in test fixtures
- [ ] All UI changes translated across English, Russian, and Simplified Chinese
