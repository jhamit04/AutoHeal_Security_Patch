"""Google Gemini LLM integration — TRIAGE / TERTIARY model."""

from __future__ import annotations

import logging
import time

import google.generativeai as genai

from autoheal.llm.base_llm import BaseLLM, LLMResponse

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "gemini-2.0-flash"


class GeminiLLM(BaseLLM):
    """
    Google Gemini integration.
    Used for fast, cheap triage operations (severity classification, quick analysis).
    Also serves as tertiary fallback for fix generation.
    """

    provider = "google"
    model_name = DEFAULT_MODEL

    def __init__(self, api_key: str, model: str = DEFAULT_MODEL):
        self.model_name = model
        genai.configure(api_key=api_key)
        self._model = genai.GenerativeModel(
            model_name=model,
            generation_config=genai.GenerationConfig(
                temperature=0.1,
                max_output_tokens=4096,
            ),
        )

    async def generate_fix(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            full_prompt = f"{system_prompt}\n\n---\n\n{user_prompt}"
            response = await self._model.generate_content_async(full_prompt)
            elapsed = (time.monotonic() - start) * 1000
            content = response.text or ""
            usage = response.usage_metadata

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                fixed_code=content.strip(),
                prompt_tokens=getattr(usage, "prompt_token_count", 0),
                completion_tokens=getattr(usage, "candidates_token_count", 0),
                latency_ms=elapsed,
            )
        except Exception as e:
            logger.error(f"Gemini generate_fix error: {e}")
            raise

    async def explain(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        start = time.monotonic()
        try:
            full_prompt = f"{system_prompt}\n\n---\n\n{user_prompt}"
            response = await self._model.generate_content_async(full_prompt)
            elapsed = (time.monotonic() - start) * 1000
            content = response.text or ""
            usage = response.usage_metadata

            return LLMResponse(
                model_name=self.model_name,
                provider=self.provider,
                explanation=content.strip(),
                prompt_tokens=getattr(usage, "prompt_token_count", 0),
                completion_tokens=getattr(usage, "candidates_token_count", 0),
                latency_ms=elapsed,
            )
        except Exception as e:
            logger.error(f"Gemini explain error: {e}")
            raise
