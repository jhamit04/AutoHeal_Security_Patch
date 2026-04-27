"""Pydantic models for the AutoHeal REST API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    PENDING = "PENDING"
    SCANNING = "SCANNING"
    FIXING = "FIXING"
    VALIDATING = "VALIDATING"
    CREATING_PR = "CREATING_PR"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class SeverityModel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# ── Request models ──────────────────────────────────────────────────────────

class ScanTriggerRequest(BaseModel):
    scanner: Optional[str] = Field(None, description="Override SCANNER setting for this run")
    severity_filter: SeverityModel = Field(SeverityModel.LOW, description="Minimum severity")
    max_issues: Optional[int] = Field(None, ge=1, le=100)
    github_repo: Optional[str] = Field(None, description="Override GITHUB_REPO for this run")
    auto_pr: bool = Field(True, description="Automatically create PR after validation")
    llm_mode: Optional[str] = Field(None, description="Override LLM_MODE for this run")


class LLMConfigUpdate(BaseModel):
    primary: Optional[str] = Field(None, pattern="^(claude|openai|gemini)$")
    secondary: Optional[str] = Field(None, pattern="^(claude|openai|gemini)$")
    triage: Optional[str] = Field(None, pattern="^(claude|openai|gemini)$")
    mode: Optional[str] = Field(None, pattern="^(single|ensemble|cost_aware)$")


class JobApprovalRequest(BaseModel):
    approve: bool
    comment: Optional[str] = None


# ── Response models ──────────────────────────────────────────────────────────

class VulnerabilityModel(BaseModel):
    vuln_id: str
    title: str
    description: str
    severity: SeverityModel
    vuln_type: str
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str
    scanner_name: str
    rule_id: str
    cwe_ids: list[str]
    cvss_score: Optional[float]
    fix_effort: str
    detected_at: datetime


class LLMResponseModel(BaseModel):
    model_name: str
    provider: str
    fixed_code: str
    explanation: str
    reasoning_trace: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    confidence: float


class ValidationResultModel(BaseModel):
    passed: bool
    score: float
    checks: dict[str, bool]
    messages: list[str]
    bandit_issues_count: int


class JobModel(BaseModel):
    job_id: str
    status: JobStatus
    vulnerability: Optional[VulnerabilityModel] = None
    llm_response: Optional[LLMResponseModel] = None
    validation_result: Optional[ValidationResultModel] = None
    branch_name: Optional[str] = None
    pr_url: Optional[str] = None
    error: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    duration_ms: Optional[float] = None
    progress_pct: int = 0
    log_messages: list[str] = Field(default_factory=list)


class ScanRunModel(BaseModel):
    run_id: str
    scanner: str
    status: str
    total_vulns: int
    jobs: list[str]  # job_ids
    started_at: datetime
    completed_at: Optional[datetime] = None


class SystemStatusModel(BaseModel):
    status: str
    version: str
    scanner: str
    llm_status: dict
    github_connected: bool
    active_jobs: int
    total_jobs: int
    uptime_seconds: float


class WSMessage(BaseModel):
    """WebSocket real-time update message."""
    event: str  # job_update | scan_complete | error
    job_id: Optional[str] = None
    run_id: Optional[str] = None
    data: dict = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
