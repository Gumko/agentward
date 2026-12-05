# <img src="assets/icon.png" width="36" height="36" align="absmiddle" alt="AgentWard" /> AgentWard

[English](README.md) | **Русский** | [简体中文](README.zh.md)

[![Release](https://img.shields.io/github/v/release/Gumko/agentward?style=flat-square&color=38bdf8)](https://github.com/Gumko/agentward/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Gumko/agentward/total?style=flat-square&color=0ea5e9&label=downloads)](https://github.com/Gumko/agentward/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Gumko/agentward/ci.yml?style=flat-square&label=CI)](https://github.com/Gumko/agentward/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Single%20Binary-f97316?style=flat-square&logo=rust)](Cargo.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-8b5cf6?style=flat-square)](#mcp-сервер)

<p>
  <a href="#быстрый-старт">Быстрый старт</a> •
  <a href="#возможности">Возможности</a> •
  <a href="#сравнение">Почему AgentWard</a> •
  <a href="#как-это-работает">Как это работает</a> •
  <a href="#безопасность">Безопасность</a> •
  <a href="#дорожная-карта">Roadmap</a> •
  <a href="llms.txt">llms.txt</a>
</p>

**Быстрый сканер безопасности на Rust в одном бинарнике для экосистемы AI-агентов** — защищает разработчиков и AI-агентов (Claude Code, Gemini / Antigravity, Cursor / Grok Build, OpenAI Codex) от отравленных скиллов (`SKILL.md`), MCP Tool Poisoning, невидимых Unicode-инъекций, бэкдоров в ML-моделях (Pickle), открытых локальных AI-портов, утечек PII и API-ключей.

![AgentWard Dashboard](docs/screenshot-dashboard.png)

---

<a id="быстрый-старт"></a>
## 🚀 Быстрый старт (меньше 30 секунд)

### Вариант 1: Одна команда в PowerShell (портативный `.exe`)
Скачай последний релиз с GitHub и сразу запусти GUI (Rust и рантаймы не нужны):
```powershell
irm https://github.com/Gumko/agentward/releases/latest/download/agentward-windows-x86_64.exe -OutFile agentward.exe; .\agentward.exe
```
Или скачай вручную для **Windows / Linux / macOS** в [**Releases**](https://github.com/Gumko/agentward/releases/latest) и сверь `SHA256SUMS.txt`.

<details>
<summary><b>Вариант 2: Сборка из исходников, CLI и MCP-сервер (Rust)</b></summary>

```bash
git clone https://github.com/Gumko/agentward.git
cd agentward
cargo build --release
```

```bash
# 1. Запустить GUI (сам обходит занятые порты)
./target/release/agentward

# 2. Проверить папку со скиллом или репозиторий через CLI
./target/release/agentward scan ./examples/poisoned_skill

# 3. Экспорт в JSON или SARIF 2.1.0 (для GitHub Code Scanning / CI)
./target/release/agentward scan . --format sarif --output report.sarif

# 4. Аудит локальных AI-агентов (Claude, Gemini/Antigravity, Cursor/Grok Build, Codex)
./target/release/agentward audit-agents

# 5. Сканирование локальных AI-портов (Ollama, LM Studio, ComfyUI, vLLM, Qdrant, ChromaDB)
./target/release/agentward scan-ports
```

<a id="mcp-сервер"></a>
**Подключение как локального MCP-сервера** (Claude Desktop, Cursor, Antigravity и др.):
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

<a id="возможности"></a>
## ✨ Возможности

- **Поиск секретов и энтропия (`SEC-001..023`, `SEC-099`):**
  - Обнаруживает ключи OpenAI, Anthropic, Google/Gemini, OpenRouter, Groq, Perplexity, xAI, Replicate, GitHub, GitLab, AWS, HuggingFace, Stripe, Slack, Telegram, Discord webhooks, npm, PyPI, SendGrid, Docker Hub, PEM/SSH приватные ключи, JWT и URI баз данных с паролями + проверка энтропии Шеннона с автоматическим маскированием в отчёте.
- **Защита персональных данных / DLP (`PII-001..004`):**
  - Ловит банковские карты с **проверкой алгоритмом Луна**, US SSN, IBAN и российский СНИЛС до того, как они попадут в промпты или Git.
- **Скрытый Unicode и омоглифы (`UNI-001..004`):**
  - Находит невидимые Unicode Tags (`U+E0000–U+E007F`) и **декодирует скрытый ASCII-текст прямо в отчёте**, а также Bidi-переопределения (Trojan Source), zero-width стеганографию и смешивание кириллицы с латиницей.
- **Prompt Injection и MCP Tool Poisoning (`PRM-001..010`, `MCP-001..007`):**
  - Проверяет `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules` и MCP-манифесты на обход инструкций (EN + RU), скрытые директивы, кражу dotfiles, скрытые HTML-комментарии, эксфильтрацию через Markdown-картинки, фейковые теги `<system-reminder>`, отравление памяти агента, cross-tool shadowing, rug-pull риски (`npx -y`), незашифрованный HTTP MCP и компрометацию хуков (`bypassPermissions`, `Bash(*)`, `PreToolUse`/`PostToolUse`).
- **ML-модели и AI-инфраструктура (`MDL-001..003`, `INF-001..002`, Сканер AI-портов):**
  - Выявляет небезопасный `torch.load()` без `weights_only=True`, `pickle.load`, `joblib.load`, `yaml.unsafe_load`, HuggingFace `trust_remote_code=True`, устаревшие чекпоинты `.pkl`/`.pt`/`.ckpt` (без чтения гигабайтных весов), конфиги на `0.0.0.0` (`OLLAMA_HOST=0.0.0.0`) и побег из Docker (`docker.sock`, `privileged: true`).
  - Встроенный **сканер локальных AI-портов** проверяет 9 сервисов (`Ollama`, `LM Studio`, `ComfyUI`, `vLLM`, `Gradio`, `Open WebUI`, `Qdrant`, `ChromaDB`) на случайную публикацию на `0.0.0.0`.
- **Вредоносный код и цепочка поставок (`COD-001..008`, `EXF-001`, `SUP-001`):**
  - Ловит `curl | bash`, `iwr | iex`, base64-обфускацию, reverse shells, закрепление в системе, деструктивные команды (`rm -rf /`, `git push --force`, `chmod 777`, `DROP DATABASE`), инфостилеры (браузеры, криптокошельки, keychain), связку «секреты → сеть» и вредоносные `preinstall`/`postinstall` хуки.
- **3-в-1 на чистом Rust:**
  - Один файл ~2.8 MB с **GUI**, **CLI** и **MCP-сервером**, трёхъязычный интерфейс (**English**, **Русский**, **简体中文**), автоматический обход занятых портов, нативный выбор папок Windows и экспорт в `JSON` / `SARIF 2.1.0`.

---

<a id="сравнение"></a>
## ⚖️ Почему AgentWard?

| Возможность | AgentWard | Обычные сканеры секретов | Python/Node-сканеры скиллов |
| :--- | :---: | :---: | :---: |
| **Один нативный Rust-бинарник (~2.8 MB, без рантайма)** | ✅ | ⚠️ Не все | ❌ Нужен Python/Node |
| **Встроенный GUI + CLI + MCP-сервер** | ✅ | ❌ Только CLI | ⚠️ Только CLI или MCP |
| **Скиллы (`SKILL.md`), MCP Poisoning и Memory Poisoning** | ✅ | ❌ | ✅ |
| **Декодирование скрытых Unicode-тегов + омоглифы** | ✅ | ❌ | ⚠️ Частично |
| **Секреты + Луна PII + ML/Pickle + Docker + AI-порты** | ✅ | ⚠️ Только секреты | ⚠️ Частично |
| **3 языка интерфейса (`EN` / `RU` / `ZH`) + SARIF 2.1.0** | ✅ | ❌ | ❌ |

---

<a id="дорожная-карта"></a>
## 🗺️ Roadmap

- [x] Многопоточный Rust-движок: Secrets, PII, Unicode, Prompt/MCP, Code/Supply-Chain и ML/Infra
- [x] Трёхъязычный GUI (`EN` / `RU` / `ZH`) с обходом занятых портов и выбором папок
- [x] Локальный MCP-сервер (`scan_path`, `scan_text`, `audit_agents`, `scan_ai_ports`) + JSON/SARIF
- [x] Кроссплатформенный CI/Release с SHA-256, VirusTotal и Hybrid Analysis
- [ ] Кастомные правила и исключения через `agentward.toml`
- [ ] Сканирование GitHub URL и `.zip` архивов скиллов до клонирования
- [ ] Онлайн-проверка на slopsquatting в реестрах npm/PyPI (`agentward check-deps`)

---

## 💡 Типичные сценарии и FAQ

<details>
<summary><b>Раскрыть сценарии использования и ответы на частые вопросы</b></summary>

- **Проверка стороннего `SKILL.md` или MCP-сервера до установки:** перетащи файл в окно AgentWard (или подключи `agentward mcp`, чтобы агент сам вызывал `scan_path`/`scan_text`) — сканер заранее поймает невидимый Unicode, prompt injection и вредоносный `postinstall`.
- **Проверка, не торчит ли Ollama / ComfyUI / LM Studio в сеть:** открой вкладку **🌐 AI-порты** (или выполни `agentward scan-ports`), чтобы убедиться, что локальные AI-сервисы слушают только `127.0.0.1`, а не `0.0.0.0`.
- **Защита CI/CD:** добавь `agentward scan . --fail-on high --format sarif --output report.sarif` в GitHub Actions, чтобы блокировать PR с утёкшими ключами, PII или отравленными `.cursorrules`/`CLAUDE.md`.
- **Для AI-агентов и краулеров:** см. [llms.txt](llms.txt) и [AGENTS.md](AGENTS.md).

</details>

---

<a id="как-это-работает"></a>
## ⚙️ Как это работает

AgentWard работает **100% локально** — без телеметрии, без отправки файлов в облако и на линейном ReDoS-безопасном движке `regex`.

```mermaid
flowchart LR
  User["GUI (127.0.0.1) / CLI / MCP-клиент"] --> Core["Rust-движок AgentWard (rayon)"]
  Core --> R1["Секреты и PII (Луна)"]
  Core --> R2["Скрытый Unicode и омоглифы"]
  Core --> R3["SKILL.md / MCP / Память"]
  Core --> R4["Код, Supply-Chain и ML/Docker"]
  Core --> Ports["Сканер локальных AI-портов"]
  R1 & R2 & R3 & R4 --> Out["Вердикт (SAFE/WARN/BLOCK) + JSON / SARIF"]
```

1. **Многопоточный статический анализ:** параллельно обходит файлы через `rayon`, пропускает бинарники (но ловит `.pkl`/`.pt`/`.ckpt` по расширению) и прогоняет 6 модулей правил.
2. **Маскирование и скоринг:** считает индекс риска `0–100` и выносит вердикт `SAFE` / `REVIEW` / `WARN` / `BLOCK`, скрывая сырые ключи.
3. **Локальный аудит по запросу:** находит установленных AI-агентов (`Claude`, `Gemini / Antigravity`, `Cursor / Grok Build`, `OpenAI Codex`) и проверяет локальные AI-порты только по твоему нажатию.

---

<a id="безопасность"></a>
## 🛡️ Безопасность и отчёты антивирусов

> Подробнее: **[SECURITY.md](SECURITY.md)** — каждый GitHub Release автоматически публикует `SHA256SUMS.txt` и ссылки **VirusTotal** и **Hybrid Analysis** в [**Releases**](https://github.com/Gumko/agentward/releases/latest).

| Критерий | Статус | Подробности |
| :--- | :--- | :--- |
| **VirusTotal** | 🔍 **[Отчёты последнего релиза](https://github.com/Gumko/agentward/releases/latest)** | Автоматическая загрузка бинарников через VirusTotal API v3 |
| **Hybrid Analysis (Falcon Sandbox)** | 🔍 **[Отчёты последнего релиза](https://github.com/Gumko/agentward/releases/latest)** | Автоматическая отправка в песочницу для каждого релиза |
| **Контрольные суммы SHA-256** | ✅ **Авто-проверка** | Публикуются в `SHA256SUMS.txt` в каждом [**релизе**](https://github.com/Gumko/agentward/releases/latest) |
| **Сетевая политика** | ✅ **100% оффлайн** | Ноль телеметрии; GUI слушает только `127.0.0.1` с защитой `Host` |
| **Исходный код** | ✅ **100% открытый Rust** | Без обфускации, линейный `regex`, проверка `clippy -D warnings` |

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Gumko/agentward&type=Date)](https://www.star-history.com/#Gumko/agentward&Date)

---

## 🤝 Участие в разработке

Будем рады новым правилам детекции, исправлению ложных срабатываний и баг-репортам!
- Прочитай [CONTRIBUTING.md](CONTRIBUTING.md) и [Code of Conduct](CODE_OF_CONDUCT.md)
- Создай [Bug Report](https://github.com/Gumko/agentward/issues/new?template=bug_report.yml) или [Запрос правила / фичи](https://github.com/Gumko/agentward/issues/new?template=feature_request.yml)

> Если **AgentWard** помог поймать вредоносный скилл, утечку ключей или открытый AI-порт — поставь ⭐ репозиторию, это помогает другим найти проект!

---

## 🙏 Авторы и проанализированные Open-Source источники

<details>
<summary><b>Open-source проекты безопасности, решения которых вдохновили AgentWard (также доступны в окне «О программе»)</b></summary>

- **Секреты и ключи:** [deepfence/SecretScanner](https://github.com/deepfence/SecretScanner) · [praetorian-inc/noseyparker](https://github.com/praetorian-inc/noseyparker) · [Pantheon-Security/medusa](https://github.com/Pantheon-Security/medusa) · [newrelic/rusty-hog](https://github.com/newrelic/rusty-hog) · [fadidevv/keyhunter](https://github.com/fadidevv/keyhunter)
- **LLM Guardrails:** [kaplanelad/shellfirm](https://github.com/kaplanelad/shellfirm) · [leolee99/PIGuard](https://github.com/leolee99/PIGuard) · [dwarvesf/claude-guardrails](https://github.com/dwarvesf/claude-guardrails)
- **MCP и безопасность агентов:** [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) · [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) · [snyk/agent-scan](https://github.com/snyk/agent-scan) · [affaan-m/agentshield](https://github.com/affaan-m/agentshield) · [HeadyZhang/agent-audit](https://github.com/HeadyZhang/agent-audit) · [highflame-ai/ramparts](https://github.com/highflame-ai/ramparts)
- **SAST, IOC и Supply-Chain:** [spyre-project/spyre](https://github.com/spyre-project/spyre) · [wahidhendrawan/KalaScan](https://github.com/wahidhendrawan/KalaScan)
- **PII, DLP и инструменты:** [americanexpress/earlybird](https://github.com/americanexpress/earlybird) · [zeroc00I/DontFeedTheAI](https://github.com/zeroc00I/DontFeedTheAI) · [kadir/cloakrs](https://github.com/kadir/cloakrs) · [erkamyaman/rust-anything](https://github.com/erkamyaman/rust-anything)

</details>

---

## ☕ Поддержать проект

AgentWard на 100% бесплатный и с открытым исходным кодом. Если проект оказался полезным, вы можете добровольно поддержать его развитие:

| Монета / Сеть | Адрес |
| :--- | :--- |
| **USDT (TRC-20)** | `TATdZicvZd18KQ3L8MqtNuw2t9cLL4WmKu` |
| **TON / GRAM** | `UQApB3sRWs_IygkQLdPznIDHQcECTC6AC2oW_wUp1YZPibsx` |
| **Bitcoin (BTC)** | `bc1qa9p2t2fckj7u2ld22yk6xye5du0pg9r80c6n43` |
| **Ethereum (ETH)** | `0xCF6d5504aBb02763bc150011015baDCcfd70FBbd` |

---

<a id="лицензия"></a>
## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).
