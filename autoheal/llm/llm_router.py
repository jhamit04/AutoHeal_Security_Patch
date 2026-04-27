"""LLM Router — strategy pattern for multi-LLM orchestration.

Three modes:
  single      → primary LLM, auto-fallback to secondary on error
  ensemble    → all configured LLMs generate fixes; best one chosen by confidence/length
  cost_aware  → triage LLM for LOW/MEDIUM, primary for HIGH/CRITICAL
"""

from __future__ import annotations

import asyncio
import logging
from typing import Callable

from autoheal.config import Settings
from autoheal.llm.base_llm import BaseLLM, LLMResponse
from autoheal.llm.prompt_templates import (
    SYSTEM_EXPLAINER,
    SYSTEM_SECURITY_EXPERT,
    build_explain_prompt,
    build_fix_prompt,
    build_severity_triage_prompt,
)
from autoheal.scanners.base_scanner import Severity, Vulnerability

logger = logging.getLogger(__name__)

_LLM_FACTORY: dict[str, Callable[[Settings], BaseLLM]] = {}


def _get_factories(settings: Settings) -> dict[str, BaseLLM]:
    """Lazy-import and instantiate LLMs that have API keys."""
    instances: dict[str, BaseLLM] = {}

    if settings.ANTHROPIC_API_KEY:
        from autoheal.llm.claude_llm import ClaudeLLM
        instances["claude"] = ClaudeLLM(api_key=settings.ANTHROPIC_API_KEY)

    if settings.OPENAI_API_KEY:
        from autoheal.llm.openai_llm import OpenAILLM
        instances["openai"] = OpenAILLM(api_key=settings.OPENAI_API_KEY)

    if settings.GOOGLE_API_KEY:
        from autoheal.llm.gemini_llm import GeminiLLM
        instances["gemini"] = GeminiLLM(api_key=settings.GOOGLE_API_KEY)

    if not instances:
        # No API keys set — use mock responses for development
        logger.warning("No LLM API keys configured — using MockLLM (demo mode)")
        from autoheal.llm.mock_llm import MockLLM
        instances["mock"] = MockLLM()

    return instances


class LLMRouter:
    """
    Routes vulnerability fix requests to the right LLM(s) based on strategy.

    Config (all via .env):
        LLM_PRIMARY      → preferred LLM for fix generation
        LLM_SECONDARY    → fallback if primary fails
        LLM_TRIAGE       → fast LLM for severity triage
        LLM_MODE         → single | ensemble | cost_aware
    """

    def __init__(self, settings: Settings):
        self._settings = settings
        self._llms = _get_factories(settings)
        self._primary = settings.LLM_PRIMARY
        self._secondary = settings.LLM_SECONDARY
        self._triage = settings.LLM_TRIAGE
        self._mode = settings.LLM_MODE
        logger.info(
            f"LLMRouter init: mode={self._mode}, primary={self._primary}, "
            f"available={list(self._llms.keys())}"
        )

    def _resolve(self, name: str) -> BaseLLM:
        """Resolve LLM name → instance, fallback to first available."""
        if name in self._llms:
            return self._llms[name]
        available = list(self._llms.values())
        if available:
            logger.warning(f"LLM '{name}' not available, using {list(self._llms.keys())[0]}")
            return available[0]
        raise RuntimeError("No LLM instances available")

    async def generate_fix(self, vuln: Vulnerability) -> LLMResponse:
        """Generate a security fix for the given vulnerability."""
        system = SYSTEM_SECURITY_EXPERT
        user = build_fix_prompt(vuln)

        if self._mode == "ensemble":
            return await self._ensemble_fix(system, user, vuln)
        elif self._mode == "cost_aware":
            return await self._cost_aware_fix(system, user, vuln)
        else:
            return await self._single_fix(system, user, vuln)

    async def explain(self, vuln: Vulnerability) -> LLMResponse:
        """Generate human-readable explanation of a vulnerability."""
        primary = self._resolve(self._primary)
        return await primary.explain(SYSTEM_EXPLAINER, build_explain_prompt(vuln))

    async def triage_severity(self, vuln: Vulnerability) -> LLMResponse:
        """Quick severity triage using the cheap/fast LLM."""
        triage_llm = self._resolve(self._triage)
        return await triage_llm.triage_severity(
            SYSTEM_EXPLAINER, build_severity_triage_prompt(vuln)
        )

    # ── Private strategy implementations ───────────────────────────────────

    async def _single_fix(
        self, system: str, user: str, vuln: Vulnerability
    ) -> LLMResponse:
        """Try primary, fall back to secondary."""
        chain = [self._primary, self._secondary]
        # For CRITICAL vulns, use Claude extended thinking if available
        if vuln.severity == Severity.CRITICAL and "claude" in self._llms:
            from autoheal.llm.claude_llm import ClaudeLLM
            claude = self._llms["claude"]
            if isinstance(claude, ClaudeLLM):
                logger.info("Using Claude extended thinking for CRITICAL vulnerability")
                return await claude.generate_fix_with_thinking(system, user)

        for name in chain:
            if name in self._llms:
                try:
                    resp = await self._llms[name].generate_fix(system, user)
                    logger.info(f"Fix generated by {name} ({resp.completion_tokens} tokens)")
                    return resp
                except Exception as e:
                    logger.warning(f"LLM {name} failed: {e}")

        # Last resort: first available LLM
        for llm in self._llms.values():
            try:
                return await llm.generate_fix(system, user)
            except Exception:
                continue

        raise RuntimeError("All LLMs failed to generate a fix")

    async def _ensemble_fix(
        self, system: str, user: str, vuln: Vulnerability
    ) -> LLMResponse:
        """
        Ask all available LLMs concurrently, pick the response with the most
        code content (heuristic: longer = more complete fix).
        """
        tasks = {
            name: asyncio.create_task(llm.generate_fix(system, user))
            for name, llm in self._llms.items()
        }
        responses: list[LLMResponse] = []
        for name, task in tasks.items():
            try:
                resp = await task
                responses.append(resp)
                logger.info(f"Ensemble: {name} → {len(resp.fixed_code)} chars")
            except Exception as e:
                logger.warning(f"Ensemble: {name} failed: {e}")

        if not responses:
            raise RuntimeError("Ensemble: all LLMs failed")

        # Pick the longest non-empty fix as the "best"
        best = max(responses, key=lambda r: len(r.fixed_code))
        best.reasoning_trace = "\n---\n".join(
            f"[{r.model_name}]\n{r.fixed_code[:200]}" for r in responses
        )
        return best

    async def _cost_aware_fix(
        self, system: str, user: str, vuln: Vulnerability
    ) -> LLMResponse:
        """
        Route by severity:
          LOW / MEDIUM  → triage (cheap) LLM
          HIGH / CRITICAL → primary (best) LLM with extended thinking if Claude
        """
        if vuln.severity in (Severity.LOW, Severity.MEDIUM):
            triage = self._resolve(self._triage)
            logger.info(f"Cost-aware: using {self._triage} for {vuln.severity.value} vuln")
            return await triage.generate_fix(system, user)
        else:
            logger.info(f"Cost-aware: using {self._primary} for {vuln.severity.value} vuln")
            return await self._single_fix(system, user, vuln)

    def update_config(
        self,
        primary: str | None = None,
        secondary: str | None = None,
        triage: str | None = None,
        mode: str | None = None,
    ) -> None:
        """Hot-reload LLM strategy without restarting the server."""
        if primary:
            self._primary = primary
        if secondary:
            self._secondary = secondary
        if triage:
            self._triage = triage
        if mode:
            self._mode = mode
        logger.info(
            f"LLMRouter config updated: mode={self._mode}, primary={self._primary}"
        )

    def status(self) -> dict:
        return {
            "mode": self._mode,
            "primary": self._primary,
            "secondary": self._secondary,
            "triage": self._triage,
            "available_llms": list(self._llms.keys()),
        }
