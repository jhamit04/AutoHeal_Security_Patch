"""Abstract base class for all LLM integrations."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class LLMResponse:
    """Standardised LLM response — same shape regardless of provider."""

    model_name: str
    provider: str

    # Core outputs
    fixed_code: str = ""
    explanation: str = ""
    reasoning_trace: str = ""  # Extended thinking / chain-of-thought

    # Meta
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    timestamp: datetime = field(default_factory=datetime.utcnow)

    # Confidence 0.0–1.0 (self-reported by model or heuristic)
    confidence: float = 1.0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def to_dict(self) -> dict:
        return {
            "model_name": self.model_name,
            "provider": self.provider,
            "fixed_code": self.fixed_code,
            "explanation": self.explanation,
            "reasoning_trace": self.reasoning_trace,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "latency_ms": self.latency_ms,
            "confidence": self.confidence,
            "timestamp": self.timestamp.isoformat(),
        }


class BaseLLM(abc.ABC):
    """
    All LLM providers implement this interface.

    Each method should be idempotent and return an LLMResponse.
    Providers must handle their own retries internally.
    """

    provider: str = "base"
    model_name: str = "unknown"

    @abc.abstractmethod
    async def generate_fix(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> LLMResponse:
        """Generate a security fix given the prompts."""

    @abc.abstractmethod
    async def explain(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> LLMResponse:
        """Generate a human-readable explanation of a vulnerability."""

    async def triage_severity(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> LLMResponse:
        """Quick severity triage — default delegates to explain()."""
        return await self.explain(system_prompt, user_prompt)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} provider={self.provider!r} model={self.model_name!r}>"
