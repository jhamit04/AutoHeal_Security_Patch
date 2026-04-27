"""Tests for the scanner plugin layer."""

import asyncio
import pytest
from autoheal.scanners.mock_scanner import MockScanner
from autoheal.scanners.base_scanner import Severity, VulnType
from autoheal.scanners.scanner_factory import create_scanner
from autoheal.config import Settings


class TestMockScanner:
    def test_returns_vulnerabilities(self):
        async def _run():
            scanner = MockScanner()
            vulns = await scanner.get_issues()
            assert len(vulns) > 0
        asyncio.run(_run())

    def test_severity_filter(self):
        async def _run():
            scanner = MockScanner(severity_filter=Severity.CRITICAL)
            vulns = await scanner.get_issues()
            for v in vulns:
                assert v.severity == Severity.CRITICAL
        asyncio.run(_run())

    def test_max_issues(self):
        async def _run():
            scanner = MockScanner(max_issues=3)
            vulns = await scanner.get_issues()
            assert len(vulns) <= 3
        asyncio.run(_run())

    def test_vulnerability_fields(self):
        async def _run():
            scanner = MockScanner(max_issues=1)
            vulns = await scanner.get_issues()
            v = vulns[0]
            assert v.vuln_id
            assert v.title
            assert v.description
            assert v.file_path
            assert v.line_start > 0
            assert v.code_snippet
            assert v.scanner_name == 'mock'
        asyncio.run(_run())

    def test_health_check(self):
        async def _run():
            scanner = MockScanner()
            assert await scanner.health_check() is True
        asyncio.run(_run())


class TestScannerFactory:
    def test_creates_mock_scanner(self):
        settings = Settings(SCANNER='mock')
        scanner = create_scanner(settings)
        assert scanner.name == 'mock'

    def test_unknown_scanner_defaults_to_mock(self):
        # Factory directly with an invalid type falls back to mock
        from autoheal.scanners.scanner_factory import create_scanner
        settings = Settings(SCANNER='mock')
        # Simulate unknown type by patching
        settings.SCANNER = 'nonexistent_scanner_xyz'  # type: ignore[assignment]
        scanner = create_scanner(settings)
        assert scanner.name == 'mock'

    def test_sonarqube_without_token_falls_back(self):
        settings = Settings(SCANNER='sonarqube', SONARQUBE_TOKEN='', SONARQUBE_PROJECT_KEY='')
        scanner = create_scanner(settings)
        assert scanner.name == 'mock'

    def test_multi_scanner_includes_mock(self):
        settings = Settings(SCANNER='multi')
        scanner = create_scanner(settings)
        assert scanner.name == 'multi'
