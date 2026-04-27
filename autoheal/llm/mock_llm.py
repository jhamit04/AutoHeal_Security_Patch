"""Mock LLM — used when no API keys are configured (dev/demo mode)."""

from __future__ import annotations

from autoheal.llm.base_llm import BaseLLM, LLMResponse
from autoheal.scanners.base_scanner import VulnType

_MOCK_FIXES: dict[str, str] = {
    VulnType.SQL_INJECTION.value: '''\
def get_user(username: str):
    query = "SELECT * FROM users WHERE username = ?"  # Parameterised — safe
    conn = get_db_connection()
    return conn.execute(query, (username,)).fetchone()
''',
    VulnType.XSS.value: '''\
import html

@app.route("/search")
def search():
    query = request.args.get("q", "")
    safe_query = html.escape(query)  # Escape HTML entities — safe
    results = search_db(query)
    return f"<h1>Results for: {safe_query}</h1><ul>{''.join(results)}</ul>"
''',
    VulnType.PATH_TRAVERSAL.value: '''\
import os
from pathlib import Path

def read_report(filename: str) -> str:
    base_dir = Path("/app/reports").resolve()
    file_path = (base_dir / filename).resolve()
    # Prevent path traversal — ensure resolved path stays inside base_dir
    if not str(file_path).startswith(str(base_dir)):
        raise ValueError("Invalid filename: path traversal detected")
    with open(file_path) as f:
        return f.read()
''',
    VulnType.HARDCODED_SECRET.value: '''\
import os

DATABASE_HOST = os.environ["DATABASE_HOST"]      # Read from environment
DATABASE_USER = os.environ["DATABASE_USER"]      # Never hardcode credentials
DATABASE_PASSWORD = os.environ["DATABASE_PASSWORD"]
SECRET_KEY = os.environ["SECRET_KEY"]
''',
    VulnType.COMMAND_INJECTION.value: '''\
import subprocess
import shlex

def ping_host(hostname: str) -> str:
    # Use list form — no shell=True, no injection possible
    result = subprocess.run(
        ["ping", "-c", "1", hostname],
        capture_output=True,
        timeout=10,
    )
    return result.stdout.decode()
''',
    VulnType.INSECURE_RANDOM.value: '''\
import secrets
import string

def generate_token(length: int = 32) -> str:
    # Use secrets module — cryptographically secure
    return secrets.token_urlsafe(length)
''',
}


class MockLLM(BaseLLM):
    """Returns pre-written fixes — used when no API keys are set."""

    provider = "mock"
    model_name = "mock-v1"

    async def generate_fix(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        # Try to match vuln type from prompt
        fixed_code = "# AUTOHEAL: Mock fix — configure an LLM API key for real fixes\npass"
        for vuln_type, code in _MOCK_FIXES.items():
            if vuln_type in user_prompt:
                fixed_code = code
                break
        return LLMResponse(
            model_name=self.model_name,
            provider=self.provider,
            fixed_code=fixed_code,
            explanation="Mock LLM response — add ANTHROPIC_API_KEY for real AI-generated fixes.",
            prompt_tokens=0,
            completion_tokens=0,
            latency_ms=50.0,
        )

    async def explain(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        return LLMResponse(
            model_name=self.model_name,
            provider=self.provider,
            explanation="Mock explanation — configure an LLM API key for real analysis.",
            latency_ms=10.0,
        )
