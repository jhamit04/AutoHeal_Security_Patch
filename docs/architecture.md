# AutoHeal — Architecture Documentation

## Overview

AutoHeal is an end-to-end, AI-powered **Autonomous Security Patching Pipeline**. It closes the loop between vulnerability *detection* and *remediation* — automatically generating, validating, and submitting code fixes as pull requests for human review.

---

## High-Level Architecture

```mermaid
flowchart TD
    subgraph Trigger["⚡ Trigger Layer"]
        T1[Dashboard UI]
        T2[REST API]
        T3[CLI]
        T4[Scheduled / Webhook]
    end

    subgraph Scanner["🔍 Scanner Plugin Layer"]
        S0[ScannerFactory]
        S1[MockScanner]
        S2[SonarQubeScanner]
        S3[SnykScanner]
        S4[BlackduckScanner]
        S5[SkanScanner]
        S6[MultiScanner]
        S0 --> S1 & S2 & S3 & S4 & S5
        S0 --> S6
        S6 --> S1 & S2 & S3 & S4 & S5
    end

    subgraph Orchestrator["⚙ Orchestrator"]
        O1[run_scan_pipeline]
        O2[_process_job]
        O1 --> O2
    end

    subgraph LLM["🤖 LLM Router"]
        L0[LLMRouter]
        L1[ClaudeLLM\nSonnet 4.5]
        L2[OpenAILLM\nGPT-4o]
        L3[GeminiLLM\nFlash 2.0]
        L4[MockLLM\nDemo mode]
        L0 -->|single / ensemble\n/ cost_aware| L1 & L2 & L3
        L0 --> L4
    end

    subgraph Git["🌿 Git Manager"]
        G1[get_file_content]
        G2[create_branch]
        G3[push_fix]
        G4[create_pull_request]
        G1 --> G2 --> G3 --> G4
    end

    subgraph Validator["✅ Validator"]
        V1[syntax_check]
        V2[bandit_scan]
        V3[pattern_check]
        V4[diff_sanity]
    end

    subgraph Store["💾 Job Store"]
        DB[(SQLite DB)]
        MEM[In-memory cache]
        WS[WebSocket queue]
    end

    T1 & T2 & T3 --> O1
    O1 --> Scanner
    Scanner --> O2
    O2 --> LLM
    LLM --> O2
    O2 --> Validator
    Validator --> O2
    O2 --> Git
    Git --> O2
    O2 --> Store
    Store --> WS --> T1

    classDef box fill:#1a1a2e,stroke:#7c3aed,color:#fff
    classDef llmbox fill:#1a1a2e,stroke:#06b6d4,color:#fff
    classDef scanbox fill:#1a1a2e,stroke:#10b981,color:#fff
    class O1,O2 box
    class L0,L1,L2,L3,L4 llmbox
    class S0,S1,S2,S3,S4,S5,S6 scanbox
```

---

## Pipeline Sequence

```mermaid
sequenceDiagram
    actor User
    participant API as FastAPI
    participant Orch as Orchestrator
    participant Scan as Scanner
    participant LLM as LLM Router
    participant Val as Validator
    participant Git as GitHub

    User->>API: POST /scan/trigger
    API->>Orch: run_scan_pipeline()
    API-->>User: { "message": "Scan started" }

    Orch->>Scan: get_issues()
    Scan-->>Orch: [Vulnerability, ...]

    loop For each vulnerability (max 3 parallel)
        Orch->>API: update job → SCANNING
        Orch->>Git: get_file_content(file_path)
        Git-->>Orch: original_code

        Orch->>API: update job → FIXING
        Orch->>LLM: explain(vuln)
        LLM-->>Orch: LLMResponse(explanation)

        Orch->>LLM: generate_fix(vuln)
        Note over LLM: Claude extended thinking<br/>for CRITICAL vulns
        LLM-->>Orch: LLMResponse(fixed_code)

        Orch->>API: update job → VALIDATING
        Orch->>Val: validate(original, fixed)
        Val-->>Orch: ValidationResult

        alt Validation passed
            Orch->>API: update job → CREATING_PR
            Orch->>Git: create_branch(autoheal/fix-xxx)
            Orch->>Git: push_fix(branch, patched_code)
            Orch->>Git: create_pull_request()
            Git-->>Orch: pr_url
            Orch->>API: update job → COMPLETED
        else Validation failed
            Orch->>API: update job → SKIPPED
        end

        API->>User: WebSocket broadcast (real-time)
    end
```

---

## Component Descriptions

### Scanner Plugin Layer

| Scanner | Type | Description |
|---------|------|-------------|
| `MockScanner` | Built-in | 10 realistic vulnerability types, no credentials. For demo/testing. |
| `SonarQubeScanner` | REST API | SonarQube / SonarCloud issues API. Requires token + project key. |
| `SnykScanner` | REST API | Snyk v1 API — dependency vulnerability scanning. |
| `BlackduckScanner` | REST API | Synopsys Black Duck — open source risk management. |
| `SkanScanner` | Local SAST | AppThreat skan — open-source static analysis, free. |
| `MultiScanner` | Aggregator | Runs all configured scanners, deduplicates results. |

All scanners implement `BaseScanner.get_issues() → List[Vulnerability]`.
**Adding a new scanner**: subclass `BaseScanner`, implement `get_issues()`, register in `scanner_factory.py`.

### LLM Router

```
LLM_MODE=single      → Primary → Secondary (on error) → MockLLM (last resort)
LLM_MODE=ensemble    → All LLMs in parallel → pick longest/best fix
LLM_MODE=cost_aware  → Triage for LOW/MEDIUM → Primary for HIGH/CRITICAL
```

**Extended thinking**: When `LLM_PRIMARY=claude` and severity is CRITICAL,
Claude Sonnet 4.5 is invoked with `thinking` enabled — the reasoning trace is
captured and displayed in the dashboard's "AI Reasoning" tab.

**Hot reload**: `PATCH /config/llm` updates the strategy without restart.

### Job Store

- **In-memory dict** for O(1) reads
- **SQLite** for persistence across restarts
- **asyncio Queue** feeding WebSocket broadcaster

### Validator

| Check | Description |
|-------|-------------|
| `non_empty` | Fixed code must not be empty |
| `different_from_original` | Fix must actually change something |
| `syntax_valid` | AST parse confirms valid Python |
| `dangerous_patterns_removed` | Regex checks for known bad patterns (shell=True, pickle.loads, f-string SQL, etc.) |
| `bandit_clean` | Bandit SAST finds no HIGH/MEDIUM issues |

### Git Manager

Uses `PyGithub` for all GitHub API interactions:
1. `get_file_content()` — fetches current file from default branch
2. `create_branch()` — creates `autoheal/fix-<vuln_id>` branch
3. `push_fix()` — commits patched file with structured message
4. `create_pull_request()` — opens draft PR with full vulnerability metadata

---

## Data Model

```mermaid
erDiagram
    ScanRun {
        string run_id PK
        string scanner
        string status
        int total_vulns
        list job_ids
        datetime started_at
        datetime completed_at
    }
    Job {
        string job_id PK
        string status
        int progress_pct
        string branch_name
        string pr_url
        string error
        float duration_ms
        datetime created_at
    }
    Vulnerability {
        string vuln_id PK
        string title
        string severity
        string vuln_type
        string file_path
        int line_start
        int line_end
        string code_snippet
        string scanner_name
        list cwe_ids
        float cvss_score
    }
    LLMResponse {
        string model_name
        string provider
        string fixed_code
        string explanation
        string reasoning_trace
        int prompt_tokens
        int completion_tokens
        float latency_ms
    }
    ValidationResult {
        bool passed
        float score
        dict checks
        list messages
    }

    ScanRun ||--o{ Job : "contains"
    Job ||--o| Vulnerability : "has"
    Job ||--o| LLMResponse : "has"
    Job ||--o| ValidationResult : "has"
```

---

## Technology Stack

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| Primary LLM | Claude Sonnet 4.5 | latest | Security code reasoning + extended thinking |
| Secondary LLM | GPT-4o | latest | Fallback fix generation |
| Triage LLM | Gemini 2.0 Flash | latest | Fast severity classification |
| API Framework | FastAPI | 0.111+ | REST + WebSocket server |
| Database | SQLite + aiosqlite | 0.20+ | Job persistence |
| Config | Pydantic Settings | 2.x | Type-safe env loading |
| Git | PyGithub | 2.3+ | GitHub API integration |
| Frontend | Vite + React 18 | latest | Dashboard SPA |
| Charts | Recharts | 2.12+ | Severity pie charts |
| SAST | Bandit + Skan | latest | Fix validation |
| Container | Docker Compose | 3.9 | One-command deploy |
