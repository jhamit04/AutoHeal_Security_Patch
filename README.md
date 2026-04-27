# 🔐 AutoHeal — Autonomous AI Security Patching Pipeline

<div align="center">

![AutoHeal Banner](https://img.shields.io/badge/AutoHeal-AI%20Security%20Patcher-7c3aed?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111+-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![Claude](https://img.shields.io/badge/Claude-Sonnet%204.5-D97706?style=for-the-badge&logo=anthropic&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)

**AutoHeal** automatically detects security vulnerabilities, generates AI-powered fixes, validates them, and creates GitHub Pull Requests — closing the loop between detection and remediation.

[📖 Documentation](#-documentation) · [🚀 Quick Start](#-quick-start) · [🏗️ Architecture](#️-architecture) · [🤖 LLM Strategy](#-llm-strategy) · [🔍 Scanners](#-scanners)

</div>

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Multi-Scanner** | SonarQube, Snyk, Blackduck, Skan (open-source), Mock (demo) — all pluggable |
| 🤖 **Multi-LLM** | Claude Sonnet 4.5 (primary), GPT-4o (secondary), Gemini 2.0 Flash (triage) |
| 🧠 **Extended Thinking** | Claude reasons step-by-step for CRITICAL vulnerabilities |
| 📡 **Real-time Dashboard** | Dark glassmorphism UI with WebSocket live job updates |
| 🌿 **GitHub Auto-PR** | Auto-creates branches + PRs for human review and one-click merge |
| 🔄 **Hot-reload Config** | Switch LLM strategy without restart via `PATCH /config/llm` |
| ✅ **Fix Validation** | Syntax check + Bandit SAST + dangerous pattern detection before PR |
| 🧩 **Plugin Architecture** | Add any scanner or LLM in < 30 lines of code |

---

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+ (for dashboard)
- Git

### 1 · Clone & Configure

```bash
git clone https://github.com/jhamit04/AutoHeal_Security_Patch.git
cd AutoHeal_Security_Patch
cp .env.example .env
# Edit .env with your API keys (see Configuration section)
```

### 2 · Install Backend

```bash
pip install -e ".[dev]"
```

### 3 · Start API Server

```bash
uvicorn autoheal.api.main:app --reload --port 8000
# Swagger UI → http://localhost:8000/docs
# ReDoc      → http://localhost:8000/redoc
```

### 4 · Start Dashboard

```bash
cd dashboard
npm install
npm run dev
# Dashboard  → http://localhost:3000
```

### 5 · Run a Scan (CLI)

```bash
# Demo mode — no API keys needed
autoheal scan --scanner mock --severity HIGH

# With real LLM
autoheal scan --scanner sonarqube --llm-mode ensemble

# Start API server via CLI
autoheal serve
```

### 6 · Docker (one command)

```bash
cp .env.example .env  # fill in your keys
docker-compose up
```

---

## ⚙️ Configuration

Copy `.env.example` to `.env` and set:

```env
# ── LLM Strategy ──────────────────────────────────
LLM_PRIMARY=claude          # claude | openai | gemini
LLM_SECONDARY=openai        # fallback if primary fails
LLM_TRIAGE=gemini           # cheap/fast for severity triage
LLM_MODE=single             # single | ensemble | cost_aware

# ── API Keys ──────────────────────────────────────
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
GOOGLE_API_KEY=AIza...

# ── GitHub (for auto-PR) ──────────────────────────
GITHUB_TOKEN=github_pat_...
GITHUB_OWNER=jhamit04
GITHUB_REPO=your-target-repo

# ── Scanner ───────────────────────────────────────
SCANNER=mock   # mock | sonarqube | snyk | blackduck | skan | multi

# SonarQube
SONARQUBE_URL=https://sonarcloud.io
SONARQUBE_TOKEN=...
SONARQUBE_PROJECT_KEY=...

# Snyk
SNYK_TOKEN=...
SNYK_ORG_ID=...

# Blackduck
BLACKDUCK_URL=https://your-instance.blackduck.com
BLACKDUCK_TOKEN=...

# Skan (open-source SAST)
SKAN_SOURCE_DIR=./target_repo
```

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                       AutoHeal Platform                          │
│                                                                  │
│  ┌──────────┐   ┌──────────────┐   ┌───────────────────────┐   │
│  │  Scanner │──▶│ Orchestrator │──▶│      LLM Router       │   │
│  │  Layer   │   │  (FastAPI)   │   │  Claude → GPT-4o      │   │
│  │          │   │              │◀──│  → Gemini → Mock      │   │
│  │ SonarQube│   └──────────────┘   └───────────────────────┘   │
│  │ Snyk     │          │                                        │
│  │ Blackduck│   ┌──────┴───────┐   ┌───────────────────────┐   │
│  │ Skan     │   │  Validator   │   │    Git Manager         │   │
│  │ Mock     │   │  (Bandit +   │   │  branch → commit → PR  │   │
│  └──────────┘   │   Syntax)    │   └───────────────────────┘   │
│                 └──────────────┘                                 │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │            React Dashboard (Vite + WebSocket)            │    │
│  │  Dashboard | Vulnerabilities | Jobs | Patch Viewer | Config   │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

### Pipeline Flow

```
Trigger ──▶ Scan ──▶ Explain ──▶ Fix (LLM) ──▶ Validate ──▶ PR
                                                    │
                                              (failed) ──▶ SKIPPED
```

---

## 🤖 LLM Strategy

| Mode | Behaviour |
|------|-----------|
| `single` | Primary LLM → fallback to secondary on error |
| `ensemble` | All configured LLMs generate fixes in parallel; longest/best wins |
| `cost_aware` | Cheap triage LLM for LOW/MEDIUM; best LLM for HIGH/CRITICAL |

**Hot-reload** (no restart needed):
```bash
curl -X PATCH http://localhost:8000/config/llm \
  -H "Content-Type: application/json" \
  -d '{"mode": "ensemble", "primary": "claude"}'
```

**Extended Thinking**: When Claude is primary and severity is `CRITICAL`, AutoHeal automatically enables Claude's extended thinking — the full reasoning chain is captured and displayed in the dashboard's "AI Reasoning" tab.

---

## 🔍 Scanners

| Scanner | Type | Credentials Needed |
|---------|------|-------------------|
| `mock` | Built-in simulator | None |
| `sonarqube` | SonarQube / SonarCloud REST | `SONARQUBE_TOKEN`, `PROJECT_KEY` |
| `snyk` | Snyk Cloud API | `SNYK_TOKEN`, `SNYK_ORG_ID` |
| `blackduck` | Synopsys Black Duck | `BLACKDUCK_URL`, `BLACKDUCK_TOKEN` |
| `skan` | Open-source SAST (AppThreat) | None (local CLI) |
| `multi` | Aggregates all configured scanners | Per-scanner above |

**Adding a new scanner** — implement one method:
```python
from autoheal.scanners.base_scanner import BaseScanner, Vulnerability

class MyScanner(BaseScanner):
    name = "myscanner"

    async def get_issues(self) -> list[Vulnerability]:
        # your logic here
        return [...]
```
Register it in `scanner_factory.py` — done.

---

## 📊 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/scan/trigger` | Start a full scan pipeline run |
| `GET` | `/runs` | List all scan runs |
| `GET` | `/runs/{run_id}` | Get run details |
| `GET` | `/jobs` | List all jobs (filterable by status) |
| `GET` | `/jobs/{job_id}` | Get full job detail |
| `POST` | `/jobs/{job_id}/approve` | Approve or reject a fix |
| `GET` | `/config/llm` | Get current LLM strategy |
| `PATCH` | `/config/llm` | Update LLM strategy (hot-reload) |
| `GET` | `/config/scanners` | Scanner availability |
| `WS` | `/ws` | All job updates stream |
| `WS` | `/ws/jobs/{job_id}` | Single job real-time stream |

Full interactive docs at **`http://localhost:8000/docs`**

---

## 🧪 Testing

```bash
# Run all tests
pytest autoheal/tests/ -v

# With coverage
pytest autoheal/tests/ --cov=autoheal --cov-report=html
```

**Test Results:**
```
14 passed in 0.39s
✓ MockScanner returns vulnerabilities
✓ Severity filter works
✓ Max issues limit respected
✓ Vulnerability fields populated
✓ Health check passes
✓ Scanner factory creates correct type
✓ Unknown scanner defaults to mock
✓ SonarQube without token falls back to mock
✓ MultiScanner includes mock
✓ MockLLM generates fix response
✓ MockLLM generates explanation
✓ Valid fix passes validation
✓ Empty fix fails validation
✓ Identical fix flagged
```

---

## 📁 Project Structure

```
AutoHeal_Security_Patch/
├── autoheal/                    # Python backend package
│   ├── config.py                # Pydantic Settings — all config in one place
│   ├── orchestrator.py          # Pipeline coordinator
│   ├── cli.py                   # CLI (autoheal scan / serve / status)
│   ├── scanners/
│   │   ├── base_scanner.py      # Abstract interface + Vulnerability dataclass
│   │   ├── mock_scanner.py      # 10 realistic vulnerability types
│   │   ├── sonarqube_scanner.py # SonarQube REST API
│   │   ├── snyk_scanner.py      # Snyk cloud scanner
│   │   ├── blackduck_scanner.py # Synopsys Black Duck
│   │   ├── skan_scanner.py      # Open-source SAST
│   │   └── scanner_factory.py   # Plugin factory + MultiScanner
│   ├── llm/
│   │   ├── base_llm.py          # Abstract LLM + LLMResponse
│   │   ├── claude_llm.py        # Claude Sonnet 4.5 (extended thinking)
│   │   ├── openai_llm.py        # GPT-4o
│   │   ├── gemini_llm.py        # Gemini 2.0 Flash
│   │   ├── mock_llm.py          # Demo mode
│   │   ├── llm_router.py        # Strategy router
│   │   └── prompt_templates.py  # All prompts
│   ├── git/
│   │   └── git_manager.py       # GitHub: fetch, branch, commit, PR
│   ├── validator/
│   │   └── validator.py         # Fix validation pipeline
│   ├── api/
│   │   ├── main.py              # FastAPI app + WebSocket
│   │   ├── models.py            # Pydantic API models
│   │   └── job_store.py         # Async job store (memory + SQLite)
│   └── tests/                   # 14 unit tests
├── dashboard/                   # Vite + React + TypeScript
│   └── src/
│       ├── pages/               # 5 pages
│       ├── components/          # Sidebar, badges, JobCard
│       ├── hooks/               # useWebSocket (auto-reconnect)
│       └── api/client.ts        # Typed API client
├── docs/
│   ├── architecture.md          # Mermaid diagrams
│   ├── api_reference.md         # Full API docs
│   ├── llm_strategy.md          # LLM switching guide
│   └── CHANGELOG.md             # Change history
├── .env.example                 # Config template
├── pyproject.toml               # Python packaging
├── docker-compose.yml           # One-command deploy
├── Dockerfile                   # API container
└── README.md                    # This file
```

---

## 🔒 Vulnerability Types Detected

The mock scanner (and mapped from real scanners) covers:

| # | Type | CWE | CVSS |
|---|------|-----|------|
| 1 | SQL Injection | CWE-89 | 9.8 |
| 2 | Cross-Site Scripting (XSS) | CWE-79 | 7.4 |
| 3 | Path Traversal | CWE-22 | 7.5 |
| 4 | Hardcoded Credentials | CWE-798 | 9.1 |
| 5 | OS Command Injection | CWE-78 | 9.8 |
| 6 | Server-Side Request Forgery | CWE-918 | 8.6 |
| 7 | Insecure Random | CWE-338 | 5.9 |
| 8 | Open Redirect | CWE-601 | 6.1 |
| 9 | Insecure Deserialization | CWE-502 | 9.8 |
| 10 | XML External Entity (XXE) | CWE-611 | 8.2 |

---

## 🗺️ Roadmap

- [ ] Slack / Teams notification on PR creation
- [ ] Scheduled auto-scan (cron)
- [ ] JIRA ticket creation for unresolvable issues
- [ ] Support for Java, JavaScript, Go vulnerability fixing
- [ ] LLM confidence scoring and retry logic
- [ ] Audit log and compliance export (PDF)

---

## 🤝 Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Add your scanner/LLM (see plugin guides in `docs/`)
4. Add tests in `autoheal/tests/`
5. Open a PR

---

## 📄 License

MIT © [jhamit04](https://github.com/jhamit04)

---

<div align="center">
Built with ❤️ using Claude Sonnet 4.5, FastAPI, and React
</div>
