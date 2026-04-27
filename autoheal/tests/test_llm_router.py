"""Tests for the LLM router."""

import asyncio
import pytest
from autoheal.llm.mock_llm import MockLLM
from autoheal.llm.base_llm import LLMResponse
from autoheal.scanners.base_scanner import Vulnerability, Severity, VulnType
from autoheal.llm.prompt_templates import SYSTEM_SECURITY_EXPERT, build_fix_prompt


def make_vuln(severity=Severity.HIGH, vuln_type=VulnType.SQL_INJECTION):
    return Vulnerability(
        vuln_id='TEST-001',
        title='Test SQL Injection',
        description='SQL injection via user input',
        severity=severity,
        vuln_type=vuln_type,
        file_path='app/db/queries.py',
        line_start=42,
        line_end=45,
        code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
        scanner_name='mock',
    )


class TestMockLLM:
    def test_generate_fix_returns_response(self):
        async def _run():
            llm = MockLLM()
            vuln = make_vuln()
            resp = await llm.generate_fix(SYSTEM_SECURITY_EXPERT, build_fix_prompt(vuln))
            assert isinstance(resp, LLMResponse)
            assert resp.fixed_code
            assert resp.provider == 'mock'
        asyncio.run(_run())

    def test_explain_returns_response(self):
        async def _run():
            llm = MockLLM()
            vuln = make_vuln()
            resp = await llm.explain('', f'Explain: {vuln.description}')
            assert isinstance(resp, LLMResponse)
            assert resp.explanation
        asyncio.run(_run())


class TestValidator:
    def test_valid_fix_passes(self):
        async def _run():
            from autoheal.validator.validator import Validator
            val = Validator()
            original = 'query = f"SELECT * FROM users WHERE id = {user_id}"'
            fixed = 'query = "SELECT * FROM users WHERE id = ?"\nconn.execute(query, (user_id,))'
            result = await val.validate(original, fixed, 'test.py')
            assert result.checks['non_empty'] is True
            assert result.checks['different_from_original'] is True
        asyncio.run(_run())

    def test_empty_fix_fails(self):
        async def _run():
            from autoheal.validator.validator import Validator
            val = Validator()
            result = await val.validate('original code', '', 'test.py')
            assert result.passed is False
        asyncio.run(_run())

    def test_identical_fix_flagged(self):
        async def _run():
            from autoheal.validator.validator import Validator
            val = Validator()
            code = 'print("hello world")'
            result = await val.validate(code, code, 'test.py')
            assert result.checks['different_from_original'] is False
        asyncio.run(_run())
