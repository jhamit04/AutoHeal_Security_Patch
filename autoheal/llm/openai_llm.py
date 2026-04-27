"""OpenAI GPT-4o LLM integration — SECONDARY model."""

from __future__ import annotations

import logging
import time

from openai import AsyncOpenAI

from autoheal.llm.base_llm import BaseLLM, LLMResponse

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "gpt-4o"


class OpenAILLM(BaseLLM):
    """
    OpenAI GPT-4o integration.
    Used as secondary / fallback LLM.
    """

    provider = "openai"
    model_name = DEFAULT_MODEL

    def __init__(self, api_key: str, model: str = DEFAULT_MODEL):
        self.model_name = model
        self._client = AsyncOpenAI(api_key=api_key)

    async def generate_fix(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            response = await self._client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
                max_tokens=4096,
            )
            elapsed = (time.monotonic() - start) * 1000
            content = response.choices[0].message.content or ""
            usage = response.usage

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                fixed_code=content.strip(),
                prompt_tokens=usage.prompt_tokens if usage else 0,
                completion_tokens=usage.completion_tokens if usage else 0,
                latency_ms=elapsed,
            )
        except Exception as e:
            logger.error(f"OpenAI generate_fix error: {e}")
            raise

    async def explain(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            response = await self._client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.2,
                max_tokens=512,
            )
            elapsed = (time.monotonic() - start) * 1000
            content = response.choices[0].message.content or ""
            usage = response.usage

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                explanation=content.strip(),
                prompt_tokens=usage.prompt_tokens if usage else 0,
                completion_tokens=usage.completion_tokens if usage else 0,
                latency_ms=elapsed,
            )
        except Exception as e:
            logger.error(f"OpenAI explain error: {e}")
            raise
