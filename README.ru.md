# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

[English](README.md) | **Русский** | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-сервер)

<p>
  <a href="#быстрый-старт">Быстрый старт</a> •
  <a href="#что-обнаруживает-agentward">Возможности</a> •
  <a href="#режимы-работы">GUI / CLI / MCP</a> •
  <a href="#ci-и-проверка-антивирусами">CI и VirusTotal</a> •
  <a href="SECURITY.md">Безопасность</a> •
  <a href="CONTRIBUTING.md">Участие</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Быстрый сканер безопасности на Rust в одном бинарнике для экосистемы AI-агентов** — защищает разработчиков и AI-агентов (Claude Code, Gemini / Antigravity, Cursor / Grok Build, OpenAI Codex) от отравленных скиллов (`SKILL.md`), MCP Tool Poisoning, невидимых Unicode-инъекций, бэкдоров в ML-моделях (Pickle), открытых локальных AI-портов, утечек PII и API-ключей.

Всё собрано в **один нативный файл ~2.8 MB** без зависимостей и работает в **трёх режимах**:
1. **Десктопный / Веб-GUI** (`agentward` или двойной клик по `agentward.exe`) — тёмный интерфейс на **English**, **Русском** и **简体中文**, экран выбора языка при первом запуске, автоматический обход занятых портов, выбор папок, drag-and-drop, аудит локальных агентов, сканер AI-портов и экспорт в JSON/SARIF.
2. **CLI-сканер** (`agentward scan`, `agentward audit-agents`, `agentward scan-ports`) — многопоточное сканирование (`rayon`), цветной вывод, коды возврата для CI/CD, `JSON` и `SARIF 2.1.0`.
3. **Локальный MCP-сервер** (`agentward mcp`) — JSON-RPC 2.0 поверх stdio (`scan_path`, `scan_text`, `audit_agents`, `scan_ai_ports`), чтобы сам AI-агент проверял сторонние скиллы **до установки**.

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="что-обнаруживает-agentward"></a>
## Что обнаруживает AgentWard

| Модуль | Примеры угроз |
|---|---|
| **Секреты (`SEC-001..023`, `SEC-099`)** | Ключи OpenAI, Anthropic, Google/Gemini, OpenRouter, Groq, Perplexity, xAI, Replicate, GitHub, GitLab, AWS, HuggingFace, Stripe, Slack, Telegram, Discord webhooks, npm, PyPI, SendGrid, Docker Hub, PEM/SSH приватные ключи, JWT, URI баз данных с паролями + проверка энтропии Шеннона (с авто-маскированием в отчёте) |
| **Персональные данные / DLP (`PII-001..004`)** | Банковские карты с **проверкой алгоритмом Луна**, US SSN, IBAN, российский СНИЛС |
| **Скрытый Unicode (`UNI-001..004`)** | Невидимые Unicode Tags (`U+E0000–U+E007F`) с **декодированием скрытого текста**, Bidi-переопределения (Trojan Source), zero-width стеганография, омоглифы (смешивание кириллицы и латиницы) |
| **Промпты и MCP (`PRM-001..010`, `MCP-001..007`)** | Prompt injection (EN + RU), скрытые команды, кража dotfiles, скрытые HTML-комментарии, эксфильтрация через Markdown-картинки, фейковые теги `<system-reminder>`, отравление памяти (`CLAUDE.md`, `.cursorrules`, `MEMORY.md`), **MCP Tool Poisoning**, cross-tool shadowing, rug-pull риски (`npx -y`), незашифрованный HTTP MCP и компрометация хуков (`bypassPermissions`, `Bash(*)`, `PreToolUse`/`PostToolUse`) |
| **ML-модели и AI-инфраструктура (`MDL-001..003`, `INF-001..002`)** | Небезопасный `torch.load()` без `weights_only=True`, `pickle.load`, `joblib.load`, `yaml.unsafe_load`, HuggingFace `trust_remote_code=True`, бинарные чекпоинты `.pkl`/`.pt`/`.ckpt`, конфиги на `0.0.0.0` (`OLLAMA_HOST=0.0.0.0`), побег из Docker (`docker.sock`, `privileged: true`) и живой скан 9 локальных AI-портов |
| **Вредоносный код и цепочка поставок (`COD-001..008`, `EXF-001`, `SUP-001`)** | `curl \| bash`, `iwr \| iex`, base64-обфускация, reverse shells, закрепление в системе, деструктивные команды (`rm -rf /`, `git push --force`, `chmod 777`, `DROP DATABASE`), инфостилеры (браузеры, криптокошельки, keychain), связка «секреты → сеть» и вредоносные `preinstall`/`postinstall` хуки |

---

<a id="быстрый-старт"></a>
<a id="режимы-работы"></a>
## Быстрый старт

### Скачать готовый релиз
Скачай собранный бинарник в [GitHub Releases](https://github.com/Gumko/agentward/releases/latest) (Windows `.exe`, Linux, macOS — с SHA-256, VirusTotal и Hybrid Analysis).

### Или собрать из исходников
```bash
cargo build --release
```

### 1. Графический интерфейс (GUI)
```bash
# Двойной клик по agentward.exe или запуск без аргументов (сам обходит занятые порты)
./target/release/agentward
```

### 2. Команды CLI
```bash
# Проверить папку со скиллом или репозиторий
./target/release/agentward scan ./examples/poisoned_skill

# Экспорт в JSON или SARIF 2.1.0 (для GitHub Code Scanning / CI)
./target/release/agentward scan . --format sarif --output report.sarif

# Аудит установленных локально AI-агентов (Claude, Gemini/Antigravity, Cursor/Grok Build, Codex)
./target/release/agentward audit-agents

# Проверка локальных AI-портов (Ollama, LM Studio, ComfyUI, vLLM, Qdrant, ChromaDB)
./target/release/agentward scan-ports

# Информация о проекте и авторах решений (en | ru | zh)
./target/release/agentward about --lang ru
```

<a id="mcp-сервер"></a>
### 3. Подключение как MCP-сервера
Добавь AgentWard в конфиг MCP твоего агента (Claude Desktop, Cursor, Antigravity и др.):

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

<a id="ci-и-проверка-антивирусами"></a>
## CI/CD, VirusTotal и Hybrid Analysis
- **[.github/workflows/ci.yml](.github/workflows/ci.yml)** — прогон тестов, Clippy (`-D warnings`) и smoke-проверок на Windows, Linux и macOS.
- **[.github/workflows/release.yml](.github/workflows/release.yml)** — автоматическая сборка релизов по тегу `v*`, генерация `SHA256SUMS.txt` и авто-отправка бинарников в **VirusTotal** и **Hybrid Analysis (Falcon Sandbox)**.

## Благодарности
Правила и архитектура AgentWard опираются на лучшие open-source практики сообщества безопасности. Полный список авторов и репозиториев доступен в окне **«О программе»** в GUI и по команде `agentward about --lang ru`.

<a id="лицензия"></a>
## Лицензия
[MIT](LICENSE)
