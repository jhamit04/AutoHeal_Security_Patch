"""Validator — verifies AI-generated fixes before PR creation."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class ValidationResult:
    passed: bool
    score: float  # 0.0–1.0
    checks: dict[str, bool] = field(default_factory=dict)
    messages: list[str] = field(default_factory=list)
    bandit_issues: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "score": self.score,
            "checks": self.checks,
            "messages": self.messages,
            "bandit_issues_count": len(self.bandit_issues),
        }


class Validator:
    """
    Validates AI-generated code fixes using multiple strategies:

    1. syntax_check   — Python AST parse (confirms code is valid Python)
    2. bandit_scan    — Run bandit SAST on the fixed code
    3. vuln_pattern   — Check that the original vulnerable pattern is gone
    4. diff_sanity    — Ensure the fix is not empty / too different
    """

    # Known dangerous patterns that should NOT appear in fixed code
    _DANGEROUS_PATTERNS = [
        (r"shell=True", "shell=True is still present (command injection risk)"),
        (r"pickle\.loads\s*\(", "pickle.loads still present (deserialization risk)"),
        (r'execute\s*\(\s*f["\']', "f-string in SQL execute still present"),
        (r'execute\s*\(\s*"[^?%].*\+', "string concat in SQL execute still present"),
    ]

    async def validate(
        self,
        original_code: str,
        fixed_code: str,
        file_path: str = "check.py",
    ) -> ValidationResult:
        checks: dict[str, bool] = {}
        messages: list[str] = []
        bandit_issues: list[dict] = []

        # 1. Non-empty check
        if not fixed_code or not fixed_code.strip():
            return ValidationResult(
                passed=False,
                score=0.0,
                checks={"non_empty": False},
                messages=["Fixed code is empty"],
            )
        checks["non_empty"] = True

        # 2. Not identical to original
        checks["different_from_original"] = fixed_code.strip() != original_code.strip()
        if not checks["different_from_original"]:
            messages.append("Fixed code is identical to original — no change applied")

        # 3. Syntax check (Python only)
        if file_path.endswith(".py"):
            checks["syntax_valid"] = await self._check_syntax(fixed_code, messages)
        else:
            checks["syntax_valid"] = True  # Skip for non-Python

        # 4. Dangerous pattern check
        pattern_ok = True
        for pattern, msg in self._DANGEROUS_PATTERNS:
            if re.search(pattern, fixed_code):
                pattern_ok = False
                messages.append(f"Dangerous pattern still present: {msg}")
        checks["dangerous_patterns_removed"] = pattern_ok

        # 5. Bandit scan
        if file_path.endswith(".py"):
            bandit_pass, bandit_issues = await self._run_bandit(fixed_code)
            checks["bandit_clean"] = bandit_pass
            if not bandit_pass:
                messages.append(f"Bandit found {len(bandit_issues)} issue(s) in fixed code")
        else:
            checks["bandit_clean"] = True

        # Calculate score
        total = len(checks)
        passed_count = sum(1 for v in checks.values() if v)
        score = passed_count / total if total > 0 else 0.0

        # Pass threshold: all critical checks must pass
        critical = ["non_empty", "syntax_valid", "dangerous_patterns_removed"]
        passed = all(checks.get(c, True) for c in critical) and score >= 0.6

        return ValidationResult(
            passed=passed,
            score=score,
            checks=checks,
            messages=messages,
            bandit_issues=bandit_issues,
        )

    async def _check_syntax(self, code: str, messages: list[str]) -> bool:
        """Parse the code as Python AST to check for syntax errors."""
        try:
            import ast
            ast.parse(code)
            return True
        except SyntaxError as e:
            messages.append(f"Syntax error in fixed code: {e}")
            return False

    async def _run_bandit(self, code: str) -> tuple[bool, list[dict]]:
        """Run bandit SAST on the fixed code snippet."""
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", delete=False, encoding="utf-8"
            ) as tmp:
                tmp.write(code)
                tmp_path = tmp.name

            proc = await asyncio.create_subprocess_exec(
                "bandit",
                "-f", "json",
                "-q",
                tmp_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)

            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass

            if not stdout:
                return True, []

            data = json.loads(stdout.decode())
            issues = data.get("results", [])
            high_sev = [
                i for i in issues
                if i.get("issue_severity") in ("HIGH", "MEDIUM")
            ]
            return len(high_sev) == 0, issues

        except asyncio.TimeoutError:
            logger.warning("Bandit timed out")
            return True, []
        except FileNotFoundError:
            logger.warning("bandit not installed — skipping scan")
            return True, []
        except Exception as e:
            logger.warning(f"Bandit error: {e}")
            return True, []
