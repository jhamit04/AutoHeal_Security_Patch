"""Central configuration — all settings loaded from environment / .env file."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="allow",
        case_sensitive=False,
    )

    # ── App ────────────────────────────────────────────────────────
    APP_NAME: str = "AutoHeal"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # ── LLM Strategy ───────────────────────────────────────────────
    LLM_PRIMARY: Literal["claude", "openai", "gemini"] = "claude"
    LLM_SECONDARY: Literal["claude", "openai", "gemini"] = "openai"
    LLM_TRIAGE: Literal["claude", "openai", "gemini"] = "gemini"
    LLM_MODE: Literal["single", "ensemble", "cost_aware"] = "single"

    # ── API Keys ────────────────────────────────────────────────────
    ANTHROPIC_API_KEY: str = Field(default="", description="Anthropic Claude API key")
    OPENAI_API_KEY: str = Field(default="", description="OpenAI API key")
    GOOGLE_API_KEY: str = Field(default="", description="Google AI Studio API key")

    # ── GitHub ──────────────────────────────────────────────────────
    GITHUB_TOKEN: str = Field(default="", description="GitHub fine-grained PAT")
    GITHUB_OWNER: str = "jhamit04"
    GITHUB_REPO: str = ""

    # ── Scanner ─────────────────────────────────────────────────────
    SCANNER: Literal["mock", "sonarqube", "snyk", "blackduck", "skan", "multi"] = "mock"

    # SonarQube
    SONARQUBE_URL: str = "https://sonarcloud.io"
    SONARQUBE_TOKEN: str = ""
    SONARQUBE_PROJECT_KEY: str = ""

    # Snyk
    SNYK_TOKEN: str = ""
    SNYK_ORG_ID: str = ""

    # Blackduck
    BLACKDUCK_URL: str = ""
    BLACKDUCK_TOKEN: str = ""

    # Skan (open source SAST)
    SKAN_SOURCE_DIR: str = "./target_repo"

    # ── Database ────────────────────────────────────────────────────
    DATABASE_URL: str = "sqlite+aiosqlite:///./autoheal.db"

    # ── Computed helpers ────────────────────────────────────────────
    @model_validator(mode="after")
    def _check_primary_key(self) -> "Settings":
        """Warn if primary LLM key is missing (don't raise — allow mock usage)."""
        key_map = {
            "claude": self.ANTHROPIC_API_KEY,
            "openai": self.OPENAI_API_KEY,
            "gemini": self.GOOGLE_API_KEY,
        }
        if not key_map.get(self.LLM_PRIMARY):
            import warnings
            warnings.warn(
                f"LLM_PRIMARY={self.LLM_PRIMARY!r} but its API key is empty. "
                "Set the key in .env or the system will fall back to mock responses.",
                stacklevel=2,
            )
        return self

    def available_llms(self) -> list[str]:
        """Return list of LLMs that have keys configured."""
        result = []
        if self.ANTHROPIC_API_KEY:
            result.append("claude")
        if self.OPENAI_API_KEY:
            result.append("openai")
        if self.GOOGLE_API_KEY:
            result.append("gemini")
        return result


# Singleton — import this everywhere
settings = Settings()
