"""Core AutoHeal pipeline orchestrator."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime
from typing import Optional

from autoheal.api.job_store import JobStore
from autoheal.api.models import (
    JobModel,
    JobStatus,
    LLMResponseModel,
    ScanRunModel,
    ValidationResultModel,
    VulnerabilityModel,
)
from autoheal.config import Settings
from autoheal.git.git_manager import GitManager
from autoheal.llm.llm_router import LLMRouter
from autoheal.scanners.base_scanner import Vulnerability
from autoheal.scanners.scanner_factory import create_scanner
from autoheal.validator.validator import Validator

logger = logging.getLogger(__name__)


class Orchestrator:
    """
    Coordinates the full AutoHeal pipeline:

        SCAN → TRIAGE → FIX → VALIDATE → CREATE_PR

    Each vulnerability gets its own async Job tracked in the JobStore.
    Progress is streamed to WebSocket subscribers in real-time.
    """

    def __init__(self, settings: Settings, job_store: JobStore):
        self.settings = settings
        self.job_store = job_store
        self.llm_router = LLMRouter(settings)
        self.validator = Validator()
        self._git: Optional[GitManager] = None

    def _get_git(self, repo: Optional[str] = None) -> Optional[GitManager]:
        """Lazily construct GitManager (allows per-request repo override)."""
        repo_name = repo or self.settings.GITHUB_REPO
        if not repo_name or not self.settings.GITHUB_TOKEN:
            return None
        return GitManager(
            token=self.settings.GITHUB_TOKEN,
            owner=self.settings.GITHUB_OWNER,
            repo=repo_name,
        )

    async def run_scan_pipeline(
        self,
        scanner_override: Optional[str] = None,
        severity_filter: str = "LOW",
        max_issues: Optional[int] = None,
        github_repo: Optional[str] = None,
        auto_pr: bool = True,
        llm_mode: Optional[str] = None,
    ) -> ScanRunModel:
        """
        Full pipeline run:
        1. Scan for vulnerabilities
        2. Create a Job for each
        3. Process all jobs concurrently (max 3 at a time to avoid rate limits)
        """
        # Override LLM mode if requested
        if llm_mode:
            self.llm_router.update_config(mode=llm_mode)

        # Override scanner if requested
        if scanner_override:
            from autoheal.config import Settings as S
            tmp_settings = S(SCANNER=scanner_override)
            scanner = create_scanner(tmp_settings)
        else:
            scanner = create_scanner(self.settings)

        logger.info(f"Starting scan with scanner={scanner.name}")

        # Run the scan
        from autoheal.scanners.base_scanner import Severity
        vulns = await scanner.get_issues()

        # Apply filters
        sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        min_sev = sev_order.get(severity_filter.upper(), 0)
        vulns = [v for v in vulns if sev_order.get(v.severity.value, 0) >= min_sev]

        if max_issues:
            vulns = vulns[:max_issues]

        logger.info(f"Scan found {len(vulns)} vulnerabilities after filtering")

        # Create jobs for each vuln
        jobs = []
        for vuln in vulns:
            job = await self.job_store.create_job(
                vuln_data=VulnerabilityModel(**vuln.to_dict())
            )
            jobs.append((job.job_id, vuln))

        # Create a scan run record
        run = await self.job_store.create_run(
            scanner=scanner.name,
            job_ids=[j[0] for j in jobs],
        )

        # Process jobs concurrently with semaphore (max 3 parallel)
        sem = asyncio.Semaphore(3)
        git_manager = self._get_git(github_repo)

        async def process(job_id: str, vuln: Vulnerability):
            async with sem:
                await self._process_job(job_id, vuln, git_manager, auto_pr)

        await asyncio.gather(*(process(jid, v) for jid, v in jobs))

        # Mark run complete
        completed_run = await self.job_store.update_run(
            run.run_id,
            status="COMPLETED",
            completed_at=datetime.utcnow(),
        )
        return completed_run

    async def _process_job(
        self,
        job_id: str,
        vuln: Vulnerability,
        git_manager: Optional[GitManager],
        auto_pr: bool,
    ):
        """Process a single vulnerability through the full fix pipeline."""
        start = time.monotonic()
        log: list[str] = []

        def _log(msg: str):
            log.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] {msg}")
            logger.info(f"[{job_id[:8]}] {msg}")

        try:
            # ── 1. SCANNING phase ──────────────────────────────────────────
            await self.job_store.update_job(
                job_id,
                status=JobStatus.SCANNING,
                progress_pct=10,
                log_messages=log,
            )
            _log(f"Analysing vulnerability: {vuln.title}")

            # Fetch full file content from GitHub (if available)
            original_code = vuln.code_snippet
            if git_manager and vuln.file_path:
                try:
                    original_code = await git_manager.get_file_content(vuln.file_path)
                    _log(f"Fetched {len(original_code)} chars from {vuln.file_path}")
                    vuln.full_file_content = original_code
                except Exception as e:
                    _log(f"Could not fetch file from GitHub ({e}) — using snippet")

            # ── 2. LLM FIXING phase ────────────────────────────────────────
            await self.job_store.update_job(
                job_id,
                status=JobStatus.FIXING,
                progress_pct=30,
                log_messages=log,
            )

            # Get explanation
            _log(f"Generating explanation via {self.llm_router._primary}...")
            try:
                explain_resp = await self.llm_router.explain(vuln)
                _log(f"Explanation ready ({explain_resp.completion_tokens} tokens)")
            except Exception as e:
                _log(f"Explanation failed: {e}")
                explain_resp = None

            # Generate fix
            _log(f"Generating fix via {self.llm_router._primary} [mode={self.llm_router._mode}]...")
            fix_resp = await self.llm_router.generate_fix(vuln)
            _log(
                f"Fix generated by {fix_resp.model_name} "
                f"({fix_resp.completion_tokens} tokens, {fix_resp.latency_ms:.0f}ms)"
            )

            if explain_resp:
                fix_resp.explanation = explain_resp.explanation

            llm_model = LLMResponseModel(**fix_resp.to_dict())
            await self.job_store.update_job(
                job_id,
                llm_response=llm_model,
                progress_pct=55,
                log_messages=log,
            )

            # ── 3. VALIDATION phase ────────────────────────────────────────
            await self.job_store.update_job(
                job_id,
                status=JobStatus.VALIDATING,
                progress_pct=65,
                log_messages=log,
            )
            _log("Validating fix...")

            val_result = await self.validator.validate(
                original_code=vuln.code_snippet,
                fixed_code=fix_resp.fixed_code,
                file_path=vuln.file_path,
            )
            _log(
                f"Validation {'PASSED' if val_result.passed else 'FAILED'} "
                f"(score={val_result.score:.2f})"
            )
            if val_result.messages:
                for m in val_result.messages:
                    _log(f"  ↳ {m}")

            val_model = ValidationResultModel(**val_result.to_dict())
            await self.job_store.update_job(
                job_id,
                validation_result=val_model,
                progress_pct=75,
                log_messages=log,
            )

            if not val_result.passed:
                _log("Fix did not pass validation — skipping PR creation")
                elapsed = (time.monotonic() - start) * 1000
                await self.job_store.update_job(
                    job_id,
                    status=JobStatus.SKIPPED,
                    progress_pct=100,
                    duration_ms=elapsed,
                    log_messages=log,
                )
                return

            # ── 4. PR CREATION phase ───────────────────────────────────────
            pr_url = None
            branch_name = None

            if auto_pr and git_manager:
                await self.job_store.update_job(
                    job_id,
                    status=JobStatus.CREATING_PR,
                    progress_pct=80,
                    log_messages=log,
                )
                try:
                    branch_name = git_manager.branch_name(vuln.vuln_id)
                    _log(f"Creating branch: {branch_name}")
                    await git_manager.create_branch(branch_name)

                    # Apply fix to file
                    patched = git_manager.apply_fix(
                        original_content=original_code,
                        vulnerable_snippet=vuln.code_snippet,
                        fixed_code=fix_resp.fixed_code,
                        line_start=vuln.line_start,
                        line_end=vuln.line_end,
                    )

                    commit_msg = (
                        f"fix(security): AutoHeal patch for {vuln.vuln_type.value} "
                        f"in {vuln.file_path} [{vuln.vuln_id}]"
                    )
                    await git_manager.push_fix(branch_name, vuln.file_path, patched, commit_msg)
                    _log(f"Pushed fix to branch {branch_name}")

                    pr_url = await git_manager.create_pull_request(vuln, branch_name)
                    _log(f"PR created: {pr_url}")

                except Exception as e:
                    _log(f"PR creation failed: {e}")
                    logger.error(f"PR creation error for {job_id}: {e}", exc_info=True)
            elif not git_manager:
                _log("GitHub not configured — skipping PR creation")

            # ── 5. COMPLETE ────────────────────────────────────────────────
            elapsed = (time.monotonic() - start) * 1000
            await self.job_store.update_job(
                job_id,
                status=JobStatus.COMPLETED,
                branch_name=branch_name,
                pr_url=pr_url,
                progress_pct=100,
                duration_ms=elapsed,
                log_messages=log,
            )
            _log(f"Job completed in {elapsed:.0f}ms")

        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            _log(f"FATAL: {e}")
            logger.error(f"Job {job_id} failed: {e}", exc_info=True)
            await self.job_store.update_job(
                job_id,
                status=JobStatus.FAILED,
                error=str(e),
                progress_pct=100,
                duration_ms=elapsed,
                log_messages=log,
            )
