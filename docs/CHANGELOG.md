# AutoHeal — Full Change Log & Documentation

## Version 1.0.0 — Initial Release

**Release Date:** April 26, 2026  
**Author:** jhamit04  
**Repository:** https://github.com/jhamit04/AutoHeal_Security_Patch

---

## Overview

This document records every component built, every design decision made, and every change applied in the AutoHeal v1.0.0 release.

---

## Table of Contents

1. [What Was Built](#what-was-built)
2. [Backend Changes](#backend-changes)
3. [Scanner Plugin Layer](#scanner-plugin-layer)
4. [LLM Layer](#llm-layer)
5. [Pipeline Orchestrator](#pipeline-orchestrator)
6. [Git Manager & GitHub Integration](#git-manager--github-integration)
7. [Fix Validator](#fix-validator)
8. [FastAPI REST + WebSocket API](#fastapi-rest--websocket-api)
9. [Job Store](#job-store)
10. [CLI](#cli)
11. [React Dashboard](#react-dashboard)
12. [Tests](#tests)
13. [Infrastructure](#infrastructure)
14. [Design Decisions](#design-decisions)
15. [Known Limitations](#known-limitations)
16. [How to Extend](#how-to-extend)

---

## What Was Built

AutoHeal is a production-ready **Autonomous Security Patching Pipeline** that:

1. **Scans** code/dependencies for vulnerabilities (via pluggable scanners)
2. **Explains** each vulnerability using an AI model
3. **Generates a fix** using the best available LLM (Claude Sonnet 4.5 with extended thinking for CRITICAL issues)
4. **Validates** the fix (syntax check + Bandit SAST + dangerous pattern scan)
5. **Creates a GitHub PR** on the target repo with full vulnerability metadata
6. **Streams all progress** in real-time to a dark glassmorphism React dashboard via WebSocket

---

## Backend Changes

### `autoheal/__init__.py`
- Package marker with version `1.0.0`

### `autoheal/config.py`
- **Pydantic `BaseSettings`** — reads all config from `.env` / environment
- **Fields**: LLM strategy (`LLM_PRIMARY`, `LLM_SECONDARY`, `LLM_TRIAGE`, `LLM_MODE`), API keys (Anthropic, OpenAI, Google), GitHub (token, owner, repo), scanner selection, all scanner credentials
- **`@model_validator`**: Warns (does not raise) when primary LLM key is missing — allows demo mode
- **`available_llms()`**: Returns list of LLMs that have keys configured
- Singleton `settings` object imported everywhere

---

## Scanner Plugin Layer

All scanners live in `autoheal/scanners/` and implement the same interface.

### `autoheal/scanners/base_scanner.py`

**New types introduced:**
- `Severity` enum: `CRITICAL | HIGH | MEDIUM | LOW | INFO`
- `VulnType` enum: 15 vulnerability categories (SQL_INJECTION, XSS, PATH_TRAVERSAL, COMMAND_INJECTION, SSRF, XXE, INSECURE_DESERIALIZATION, HARDCODED_SECRET, INSECURE_RANDOM, OPEN_REDIRECT, BROKEN_AUTH, SENSITIVE_DATA_EXPOSURE, DEPENDENCY_VULNERABILITY, INSECURE_CRYPTOGRAPHY, GENERIC)
- `Vulnerability` dataclass: normalised record with `vuln_id`, `title`, `description`, `severity`, `vuln_type`, `file_path`, `line_start`, `line_end`, `code_snippet`, `full_file_content`, `scanner_name`, `rule_id`, `cwe_ids`, `cvss_score`, `fix_effort`, `detected_at`
- `BaseScanner` abstract class: any scanner must implement `async get_issues() → list[Vulnerability]`

**Design decision:** All scanners return the same `Vulnerability` shape regardless of source — this is what makes `MultiScanner` and the LLM layer source-agnostic.

### `autoheal/scanners/mock_scanner.py`

- 10 pre-written realistic vulnerability samples covering all major OWASP Top-10 categories
- Each sample includes actual vulnerable Python code snippets (used by the LLM for real fix generation)
- Configurable `severity_filter` and `max_issues`
- No credentials needed — primary choice for demos and testing

**Vulnerabilities included:**
| # | Type | File | CVSS |
|---|------|------|------|
| 1 | SQL Injection | `app/db/queries.py` | 9.8 |
| 2 | XSS | `app/views/search.py` | 7.4 |
| 3 | Path Traversal | `app/utils/files.py` | 7.5 |
| 4 | Hardcoded Secret | `app/config/settings.py` | 9.1 |
| 5 | Command Injection | `app/utils/shell_helper.py` | 9.8 |
| 6 | SSRF | `app/api/proxy.py` | 8.6 |
| 7 | Insecure Random | `app/auth/tokens.py` | 5.9 |
| 8 | Open Redirect | `app/auth/login.py` | 6.1 |
| 9 | Insecure Deserialization | `app/cache/session_store.py` | 9.8 |
| 10 | XXE | `app/parsers/xml_parser.py` | 8.2 |

### `autoheal/scanners/sonarqube_scanner.py`

- Integrates with **SonarQube / SonarCloud REST API** (`/api/issues/search`)
- Supports **pagination** (fetches all pages automatically)
- Maps SonarQube severity (`BLOCKER → CRITICAL`, `MAJOR → HIGH`, etc.)
- Guesses `VulnType` from issue message + rule ID using keyword matching
- Falls back to mock if `SONARQUBE_TOKEN` or `SONARQUBE_PROJECT_KEY` is missing

### `autoheal/scanners/snyk_scanner.py`

- Integrates with **Snyk REST API v1** (`/org/{id}/project/{id}/issues`)
- Fetches all projects for the org, then issues per project
- All Snyk issues map to `VulnType.DEPENDENCY_VULNERABILITY` (correct — Snyk is primarily an SCA tool)
- Falls back to mock if `SNYK_TOKEN` or `SNYK_ORG_ID` is missing

### `autoheal/scanners/blackduck_scanner.py`

- Integrates with **Synopsys Black Duck REST API**
- Fetches projects → versions → vulnerable BOM components
- Limits to first 10 projects × 3 versions to avoid rate limits
- Falls back to mock if `BLACKDUCK_URL` or `BLACKDUCK_TOKEN` is missing

### `autoheal/scanners/skan_scanner.py`

- Integrates with **AppThreat skan** — a free, open-source SAST tool
- Invoked as an **async subprocess** (not imported as a library)
- Parses skan's JSON report output
- Maps CWE IDs to `VulnType` enum
- Falls back gracefully if `skan` is not installed

### `autoheal/scanners/scanner_factory.py`

- `create_scanner(settings) → BaseScanner` — factory function
- `MultiScanner` — aggregates N scanners, deduplicates by `(file_path, line_start, title[:40])`
- All builders lazy-import their respective modules (no import-time crash if a library is missing)

---

## LLM Layer

All LLM integrations live in `autoheal/llm/`.

### `autoheal/llm/base_llm.py`

- `LLMResponse` dataclass: `model_name`, `provider`, `fixed_code`, `explanation`, `reasoning_trace`, `prompt_tokens`, `completion_tokens`, `latency_ms`, `confidence`
- `BaseLLM` abstract class: `generate_fix(system, user)`, `explain(system, user)`, `triage_severity(system, user)`

### `autoheal/llm/claude_llm.py` — PRIMARY

- Uses **`claude-sonnet-4-5`** (latest Claude Sonnet)
- Standard `generate_fix()` for HIGH and below
- `generate_fix_with_thinking()` for CRITICAL vulnerabilities — uses Claude's `thinking` API to enable extended reasoning; captures the `thinking` block as `reasoning_trace`
- `MAX_TOKENS = 8192`
- Falls back from extended thinking to standard if the thinking API raises an error

### `autoheal/llm/openai_llm.py` — SECONDARY

- Uses **`gpt-4o`**
- `temperature=0.1` for fix generation (low creativity, high accuracy)
- `temperature=0.2` for explanations
- `max_tokens=4096`

### `autoheal/llm/gemini_llm.py` — TRIAGE

- Uses **`gemini-2.0-flash`**
- System prompt prepended to user prompt (Gemini doesn't have a separate system role)
- Used for fast, cheap severity triage and as tertiary fallback

### `autoheal/llm/mock_llm.py` — DEMO

- Returns pre-written correct fixes for all 10 vulnerability types
- Active when no API keys are configured
- Used in all unit tests

### `autoheal/llm/prompt_templates.py`

Templates for:
- `SYSTEM_SECURITY_EXPERT` — strict rules for fix generation (no markdown fences, preserve logic, use idiomatic patterns, add comments)
- `SYSTEM_EXPLAINER` — explanation prompt system
- `build_fix_prompt(vuln)` — user prompt including vulnerability metadata + code snippet
- `build_explain_prompt(vuln)` — explanation prompt
- `build_severity_triage_prompt(vuln)` — returns JSON `{severity, reasoning}`
- `build_pr_description(vuln, patched_code)` — full markdown PR body with tables, CWE links, review checklist

### `autoheal/llm/llm_router.py`

Three routing strategies:

| Mode | Description |
|------|-------------|
| `single` | Try primary → secondary → first available → raise |
| `ensemble` | All LLMs run concurrently via `asyncio.gather`; pick response with most code content |
| `cost_aware` | LOW/MEDIUM → triage LLM; HIGH/CRITICAL → primary with extended thinking |

- `update_config()` — hot-reloads strategy without restart
- `status()` — returns current config as dict (used by `/config/llm` endpoint)
- Falls back to `MockLLM` if no API keys are available

---

## Pipeline Orchestrator

### `autoheal/orchestrator.py`

Main `Orchestrator` class with one public method: `run_scan_pipeline()`.

**Pipeline steps per vulnerability (each tracked as a `Job`):**

1. **SCANNING** — fetch file content from GitHub (if configured); otherwise use code snippet from scanner
2. **FIXING** — generate explanation via LLM, then generate fix via LLM router
3. **VALIDATING** — run `Validator.validate()` on original vs fixed code
4. **CREATING_PR** — if validation passed and `auto_pr=True`: create branch → apply patch → push → create PR
5. **COMPLETED** / **SKIPPED** / **FAILED** — update job store with final status

- Max **3 concurrent jobs** (controlled by `asyncio.Semaphore(3)`) to avoid LLM rate limits
- Full log of timestamped messages per job, streamed to WebSocket
- Graceful error handling — one job failing never crashes others

---

## Git Manager & GitHub Integration

### `autoheal/git/git_manager.py`

Uses **PyGithub** for all GitHub API operations:

| Method | Description |
|--------|-------------|
| `get_file_content(path, branch)` | Fetch current file from GitHub |
| `apply_fix(original, snippet, fixed, line_start, line_end)` | Apply fix — tries exact snippet match first, falls back to line-range replacement |
| `create_branch(name, base)` | Create `autoheal/fix-<vuln_id>` branch |
| `push_fix(branch, path, content, message)` | Commit patched file |
| `create_pull_request(vuln, branch, base)` | Open PR with full vulnerability metadata; adds labels `security`, `autoheal`, `ai-generated` |

**Branch naming:** `autoheal/fix-<vuln_id>` (all non-alphanumeric chars replaced with `-`)

**Commit message format:**
```
fix(security): AutoHeal patch for SQL_INJECTION in app/db/queries.py [MOCK-ABC12345]
```

---

## Fix Validator

### `autoheal/validator/validator.py`

Runs 5 checks on every AI-generated fix before PR creation:

| Check | Description | Blocks PR? |
|-------|-------------|-----------|
| `non_empty` | Fix must not be empty | Yes |
| `different_from_original` | Fix must change something | No (warning) |
| `syntax_valid` | Python AST parse — no syntax errors | Yes |
| `dangerous_patterns_removed` | Regex scan for `shell=True`, `pickle.loads`, f-string SQL | Yes |
| `bandit_clean` | Bandit finds no HIGH/MEDIUM issues | No (warning) |

- **Pass threshold:** all `[Yes]` checks must pass **AND** overall score ≥ 0.6
- Bandit run as async subprocess with 30s timeout
- Gracefully skips if bandit not installed
- Non-Python files skip syntax and bandit checks

---

## FastAPI REST + WebSocket API

### `autoheal/api/main.py`

**Endpoints:**

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Returns `{"status":"ok"}` |
| `GET` | `/status` | System status: version, scanner, LLM config, GitHub, uptime |
| `POST` | `/scan/trigger` | Start scan pipeline (async background task) |
| `GET` | `/runs` | List scan runs |
| `GET` | `/runs/{run_id}` | Get run detail |
| `GET` | `/jobs` | List jobs (status filter, pagination) |
| `GET` | `/jobs/{job_id}` | Full job detail |
| `POST` | `/jobs/{job_id}/approve` | Approve or reject a fix |
| `GET` | `/config/llm` | Current LLM strategy |
| `PATCH` | `/config/llm` | Update LLM strategy (hot-reload) |
| `GET` | `/config/scanners` | Scanner availability |
| `WS` | `/ws` | All job update stream |
| `WS` | `/ws/jobs/{job_id}` | Per-job real-time stream |

**WebSocket events:** `job_created`, `job_update`

**CORS:** All origins allowed (configure to restrict in production)

### `autoheal/api/models.py`

Pydantic models for all request/response bodies including:
- `ScanTriggerRequest` — scanner, severity filter, max issues, auto_pr, llm_mode override
- `JobModel` — full job state including vulnerability, llm_response, validation_result, pr_url, logs
- `WSMessage` — WebSocket event envelope
- `SystemStatusModel` — full system status

---

## Job Store

### `autoheal/api/job_store.py`

- **In-memory dict** — O(1) reads, no DB roundtrip for hot paths
- **SQLite** (via `aiosqlite`) — persists jobs/runs across server restarts; loads last 500 jobs on startup
- **`asyncio.Queue`** — decoupled WebSocket broadcaster; `job_store.subscribe()` is an async generator that yields messages
- `asyncio.Lock` for thread-safe in-memory writes
- Singleton `job_store` imported by orchestrator and API

---

## CLI

### `autoheal/cli.py`

Using **Typer** + **Rich**:

| Command | Description |
|---------|-------------|
| `autoheal scan` | Full pipeline: scan → fix → validate → PR |
| `autoheal serve` | Start FastAPI server |
| `autoheal status` | Query running server status |

Options for `scan`: `--scanner`, `--severity`, `--max`, `--no-pr`, `--llm-mode`, `--repo`

---

## React Dashboard

Built with **Vite + React 18 + TypeScript**.

### Design System (`src/index.css`)

- Dark glassmorphism theme (`#06060f` base, frosted glass cards)
- Custom CSS variables for all colors, severity, status
- Inter font (UI) + JetBrains Mono (code)
- Animated pipeline step indicators, pulse dot for live connection
- Severity color palette: CRITICAL red → HIGH orange → MEDIUM yellow → LOW green
- Responsive grid layout with `--sidebar-width: 240px`

### Pages

| Page | Path | Features |
|------|------|---------|
| Dashboard | `/` | Scan trigger, system status bar, stats cards, severity pie chart, recent jobs |
| Vulnerabilities | `/vulnerabilities` | Filterable/sortable table, CWE links, CVSS scores, clickable severity cards |
| Jobs | `/jobs` | Status filter pills, live WebSocket updates, JobCard with pipeline steps |
| Patch Viewer | `/patch` | Side-by-side code diff, AI reasoning chain, validation check grid |
| Configuration | `/config` | LLM strategy switcher (hot-reload), API key status, scanner cards |

### Components

| Component | Description |
|-----------|-------------|
| `Sidebar` | Navigation with live WebSocket indicator dot |
| `StatusBadge` | Severity + Status + Score badges |
| `JobCard` | Full job card with animated 5-step pipeline, progress bar, log panel, PR link |

### Hooks

| Hook | Description |
|------|-------------|
| `useWebSocket` | Auto-reconnecting WebSocket with 3s retry |
| `useJobWebSocket` | Per-job WebSocket polling |

### API Client (`src/api/client.ts`)

Full TypeScript interfaces for all backend models. `api` object with typed methods for every endpoint.

---

## Tests

### `autoheal/tests/test_scanner.py` — 9 tests

- MockScanner returns correct number of vulnerabilities
- Severity filter correctly excludes lower-severity items
- Max issues limit respected
- All required fields populated on Vulnerability objects
- Health check returns True
- ScannerFactory creates correct scanner type
- Unknown scanner name falls back to mock
- SonarQube without credentials falls back to mock
- MultiScanner includes mock scanner

### `autoheal/tests/test_llm_router.py` — 5 tests

- MockLLM generates fix with correct LLMResponse shape
- MockLLM generates explanation
- Valid fix passes all validation checks
- Empty fix fails validation
- Fix identical to original is flagged (different_from_original = False)

**All 14 tests pass** (`pytest autoheal/tests/ -v`).

---

## Infrastructure

### `.env.example`
Full template with every environment variable documented with inline comments.

### `pyproject.toml`
- Package: `autoheal 1.0.0`
- Entry point: `autoheal` CLI
- All dependencies with minimum version pins
- `pytest.ini_options`: `asyncio_mode = "auto"`

### `docker-compose.yml`
- `autoheal-api`: Python container, port 8000, health check
- `autoheal-dashboard`: Node 20 alpine, port 3000, mounts dashboard volume

### `Dockerfile`
- `python:3.12-slim` base
- Installs system deps (git, curl)
- Installs Python package
- Runs uvicorn on port 8000

### `docs/architecture.md`
Full Mermaid diagrams:
- Flowchart: all components and data flow
- Sequence diagram: full pipeline from trigger to PR creation
- ER diagram: data model relationships
- Technology stack table

---

## Design Decisions

### Why Claude Sonnet 4.5 as Primary?

Claude Sonnet 4.5 has the best code reasoning capability of the three major LLM families, and uniquely supports **extended thinking** — where the model produces a full reasoning trace before the answer. For CRITICAL security vulnerabilities, this reasoning depth significantly improves fix quality and provides an audit trail.

### Why Pydantic Settings?

Single source of truth for all configuration. Type-safe, validated at startup, supports `.env` files natively. The `model_validator` allows graceful degradation (warn but don't crash) when keys are missing.

### Why SQLite + in-memory?

The in-memory dict gives O(1) reads for hot WebSocket paths. SQLite gives durability with zero infrastructure overhead (no Redis, no Postgres needed for a single-instance deployment).

### Why asyncio.Semaphore(3) for parallel jobs?

LLM APIs have rate limits. Running more than 3 concurrent LLM requests typically triggers 429 errors. Semaphore(3) is a safe default that can be made configurable.

### Why not use the skan Python library?

The PyPI package named `skan` is a skeleton analysis library, not AppThreat's security scanner. AutoHeal invokes the AppThreat skan CLI as a subprocess to avoid this naming collision.

---

## Known Limitations

1. **No authentication on the API** — add OAuth2 / API key middleware before production exposure
2. **Git manager requires file to already exist in repo** — cannot create new files from scratch
3. **Python-only syntax/bandit checks** — validator skips non-Python files
4. **SQLite not suitable for multi-instance** — use PostgreSQL for horizontal scaling
5. **Skan scanner requires manual CLI install** (`pip install skan` installs wrong package; install from AppThreat GitHub)

---

## How to Extend

### Add a new scanner (< 30 lines)

```python
# autoheal/scanners/my_scanner.py
from autoheal.scanners.base_scanner import BaseScanner, Vulnerability, Severity, VulnType

class MyScanner(BaseScanner):
    name = "myscanner"

    async def get_issues(self) -> list[Vulnerability]:
        # call your scanner API / CLI
        raw = await my_api.fetch_issues()
        return [
            Vulnerability(
                vuln_id=item["id"],
                title=item["title"],
                # ... map your fields
                severity=Severity.HIGH,
                vuln_type=VulnType.SQL_INJECTION,
                file_path=item["file"],
                line_start=item["line"],
                line_end=item["line"],
                scanner_name=self.name,
            )
            for item in raw
        ]
```

Then in `scanner_factory.py`, add `"myscanner": _make_my_scanner` to the builders dict.

### Add a new LLM (< 50 lines)

```python
# autoheal/llm/my_llm.py
from autoheal.llm.base_llm import BaseLLM, LLMResponse

class MyLLM(BaseLLM):
    provider = "myprovider"
    model_name = "my-model-v1"

    async def generate_fix(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        response = await my_client.complete(system_prompt + user_prompt)
        return LLMResponse(
            model_name=self.model_name,
            provider=self.provider,
            fixed_code=response.text,
        )

    async def explain(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        # similar
```

Then in `llm_router.py`, add `"myllm": MyLLM(settings)` to `_get_factories()`.
