"""Blackduck (Synopsys) scanner integration via REST API."""

from __future__ import annotations

import logging
import uuid
from typing import Any

import requests

from autoheal.scanners.base_scanner import BaseScanner, Severity, Vulnerability, VulnType

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "OK": Severity.INFO,
}


class BlackduckScanner(BaseScanner):
    """
    Fetches vulnerabilities from Synopsys Black Duck REST API.

    Required config:
        BLACKDUCK_URL    base URL of your Black Duck instance
        BLACKDUCK_TOKEN  API token (bearer)
    """

    name = "blackduck"

    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self.token = token
        self._session = requests.Session()
        self._session.headers.update(
            {"Authorization": f"token {token}", "Accept": "application/vnd.blackducksoftware.bill-of-materials-6+json"}
        )

    async def health_check(self) -> bool:
        try:
            resp = self._session.get(f"{self.url}/api/current-version", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    async def get_issues(self) -> list[Vulnerability]:
        """Fetch all vulnerable components across all projects."""
        vulns: list[Vulnerability] = []

        # List projects
        projects_resp = self._session.get(f"{self.url}/api/projects", timeout=30)
        projects_resp.raise_for_status()
        projects = projects_resp.json().get("items", [])

        for project in projects[:10]:  # Limit to first 10 projects
            project_name = project.get("name", "unknown")
            project_href = project.get("_meta", {}).get("href", "")
            try:
                versions_resp = self._session.get(f"{project_href}/versions", timeout=30)
                versions = versions_resp.json().get("items", [])
                for version in versions[:3]:  # Latest 3 versions
                    version_href = version.get("_meta", {}).get("href", "")
                    vulns.extend(self._get_version_vulns(version_href, project_name))
            except Exception as e:
                logger.warning(f"Blackduck: failed fetching {project_name}: {e}")

        logger.info(f"Blackduck returned {len(vulns)} vulnerabilities")
        return vulns

    def _get_version_vulns(self, version_href: str, project_name: str) -> list[Vulnerability]:
        try:
            resp = self._session.get(
                f"{version_href}/vulnerable-bom-components",
                params={"limit": 100},
                timeout=30,
            )
            resp.raise_for_status()
            items = resp.json().get("items", [])
            return [self._to_vulnerability(item, project_name) for item in items]
        except Exception as e:
            logger.warning(f"Blackduck vuln fetch error: {e}")
            return []

    def _to_vulnerability(self, item: dict[str, Any], project_name: str) -> Vulnerability:
        component = item.get("componentName", "unknown")
        version = item.get("componentVersionName", "")
        vuln = item.get("vulnerabilityWithRemediation", {})
        cve_id = vuln.get("vulnerabilityName", uuid.uuid4().hex[:8])

        return Vulnerability(
            vuln_id=f"BD-{cve_id}",
            title=vuln.get("description", f"Vulnerability in {component} {version}"),
            description=vuln.get("description", ""),
            severity=_SEVERITY_MAP.get(vuln.get("severity", "MEDIUM"), Severity.MEDIUM),
            vuln_type=VulnType.DEPENDENCY_VULNERABILITY,
            file_path=f"{project_name}/{component}@{version}",
            line_start=1,
            line_end=1,
            code_snippet=f"Component: {component} version {version}",
            scanner_name=self.name,
            rule_id=cve_id,
            cvss_score=vuln.get("overallScore"),
            fix_effort="MEDIUM",
        )
