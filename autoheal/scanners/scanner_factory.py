"""Scanner factory — creates the right scanner(s) based on config."""

from __future__ import annotations

import logging

from autoheal.config import Settings
from autoheal.scanners.base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)


class MultiScanner(BaseScanner):
    """Runs multiple scanners and merges deduplicated results."""

    name = "multi"

    def __init__(self, scanners: list[BaseScanner]):
        self._scanners = scanners

    async def get_issues(self) -> list[Vulnerability]:
        all_vulns: list[Vulnerability] = []
        for scanner in self._scanners:
            try:
                vulns = await scanner.get_issues()
                logger.info(f"[{scanner.name}] found {len(vulns)} issues")
                all_vulns.extend(vulns)
            except Exception as e:
                logger.error(f"Scanner {scanner.name} failed: {e}")
        # Deduplicate by (file_path, line_start, title)
        seen: set[tuple] = set()
        unique: list[Vulnerability] = []
        for v in all_vulns:
            key = (v.file_path, v.line_start, v.title[:40])
            if key not in seen:
                seen.add(key)
                unique.append(v)
        logger.info(f"MultiScanner total unique issues: {len(unique)}")
        return unique

    async def health_check(self) -> bool:
        results = []
        for s in self._scanners:
            results.append(await s.health_check())
        return any(results)


def create_scanner(settings: Settings) -> BaseScanner:
    """
    Factory function — instantiate the correct scanner(s) from settings.

    Scanner selection via SCANNER env var:
        mock        → MockScanner (no credentials needed)
        sonarqube   → SonarQubeScanner
        snyk        → SnykScanner
        blackduck   → BlackduckScanner
        skan        → SkanScanner (local SAST)
        multi       → All configured scanners merged
    """
    scanner_type = settings.SCANNER.lower()

    def _make_mock():
        from autoheal.scanners.mock_scanner import MockScanner
        return MockScanner()

    def _make_sonarqube():
        from autoheal.scanners.sonarqube_scanner import SonarQubeScanner
        if not (settings.SONARQUBE_TOKEN and settings.SONARQUBE_PROJECT_KEY):
            logger.warning("SonarQube token/project key missing — falling back to mock")
            return _make_mock()
        return SonarQubeScanner(
            url=settings.SONARQUBE_URL,
            token=settings.SONARQUBE_TOKEN,
            project_key=settings.SONARQUBE_PROJECT_KEY,
        )

    def _make_snyk():
        from autoheal.scanners.snyk_scanner import SnykScanner
        if not (settings.SNYK_TOKEN and settings.SNYK_ORG_ID):
            logger.warning("Snyk token/org missing — falling back to mock")
            return _make_mock()
        return SnykScanner(token=settings.SNYK_TOKEN, org_id=settings.SNYK_ORG_ID)

    def _make_blackduck():
        from autoheal.scanners.blackduck_scanner import BlackduckScanner
        if not (settings.BLACKDUCK_URL and settings.BLACKDUCK_TOKEN):
            logger.warning("Blackduck URL/token missing — falling back to mock")
            return _make_mock()
        return BlackduckScanner(url=settings.BLACKDUCK_URL, token=settings.BLACKDUCK_TOKEN)

    def _make_skan():
        from autoheal.scanners.skan_scanner import SkanScanner
        return SkanScanner(source_dir=settings.SKAN_SOURCE_DIR)

    builders = {
        "mock": _make_mock,
        "sonarqube": _make_sonarqube,
        "snyk": _make_snyk,
        "blackduck": _make_blackduck,
        "skan": _make_skan,
    }

    if scanner_type == "multi":
        active: list[BaseScanner] = []
        for name, builder in builders.items():
            try:
                active.append(builder())
            except Exception as e:
                logger.warning(f"Could not init {name} scanner: {e}")
        if not active:
            active = [_make_mock()]
        return MultiScanner(active)

    builder = builders.get(scanner_type)
    if builder is None:
        logger.warning(f"Unknown scanner '{scanner_type}' — defaulting to mock")
        return _make_mock()

    return builder()
