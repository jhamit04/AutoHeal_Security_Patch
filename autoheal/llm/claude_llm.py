"""Claude (Anthropic) LLM integration — PRIMARY model."""

from __future__ import annotations

import logging
import time

import anthropic

from autoheal.llm.base_llm import BaseLLM, LLMResponse

logger = logging.getLogger(__name__)

# Claude Sonnet 4.5 — best balance of reasoning depth and speed for code tasks
DEFAULT_MODEL = "claude-sonnet-4-5"
MAX_TOKENS = 8192


class ClaudeLLM(BaseLLM):
    """
    Anthropic Claude integration.

    Uses Claude Sonnet 4.5 by default — the best available model for
    security-focused code reasoning. Extended thinking is enabled for
    CRITICAL vulnerabilities to get deeper analysis.
    """

    provider = "anthropic"
    model_name = DEFAULT_MODEL

    def __init__(self, api_key: str, model: str = DEFAULT_MODEL):
        self.model_name = model
        self._client = anthropic.AsyncAnthropic(api_key=api_key)

    async def generate_fix(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            response = await self._client.messages.create(
                model=self.model_name,
                max_tokens=MAX_TOKENS,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            elapsed = (time.monotonic() - start) * 1000
            content = response.content[0].text if response.content else ""

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                fixed_code=content.strip(),
                prompt_tokens=response.usage.input_tokens,
                completion_tokens=response.usage.output_tokens,
                latency_ms=elapsed,
            )
        except anthropic.APIError as e:
            logger.error(f"Claude API error: {e}")
            raise

    async def explain(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            response = await self._client.messages.create(
                model=self.model_name,
                max_tokens=1024,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            elapsed = (time.monotonic() - start) * 1000
            content = response.content[0].text if response.content else ""

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                explanation=content.strip(),
                prompt_tokens=response.usage.input_tokens,
                completion_tokens=response.usage.output_tokens,
                latency_ms=elapsed,
            )
        except anthropic.APIError as e:
            logger.error(f"Claude explain error: {e}")
            raise

    async def generate_fix_with_thinking(
        self, system_prompt: str, user_prompt: str, thinking_budget: int = 4000
    ) -> LLMResponse:
        """
        Extended thinking variant — for CRITICAL vulnerabilities.
        Returns both the reasoning trace and the fixed code.
        """
        start = time.monotonic()
        try:
            response = await self._client.messages.create(
                model=self.model_name,
                max_tokens=MAX_TOKENS + thinking_budget,
                system=system_prompt,
                thinking={"type": "enabled", "budget_tokens": thinking_budget},
                messages=[{"role": "user", "content": user_prompt}],
            )
            elapsed = (time.monotonic() - start) * 1000

            reasoning = ""
            fixed_code = ""
            for block in response.content:
                if block.type == "thinking":
                    reasoning = block.thinking
                elif block.type == "text":
                    fixed_code = block.text.strip()

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                fixed_code=fixed_code,
                reasoning_trace=reasoning,
                prompt_tokens=response.usage.input_tokens,
                completion_tokens=response.usage.output_tokens,
                latency_ms=elapsed,
            )
        except (anthropic.APIError, AttributeError) as e:
            logger.warning(f"Claude extended thinking failed ({e}), falling back to standard")
            return await self.generate_fix(system_prompt, user_prompt)
