"""Snyk REST API scanner integration."""

from __future__ import annotations

import logging
import uuid
from typing import Any

import requests

from autoheal.scanners.base_scanner import BaseScanner, Severity, Vulnerability, VulnType

logger = logging.getLogger(__name__)

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


class SnykScanner(BaseScanner):
    """
    Fetches vulnerabilities from Snyk REST API v1.

    Required config:
        SNYK_TOKEN   your Snyk API token
        SNYK_ORG_ID  your Snyk organisation ID
    """

    name = "snyk"
    BASE_URL = "https://snyk.io/api/v1"

    def __init__(self, token: str, org_id: str):
        self.token = token
        self.org_id = org_id
        self._session = requests.Session()
        self._session.headers.update(
            {"Authorization": f"token {token}", "Content-Type": "application/json"}
        )

    async def health_check(self) -> bool:
        try:
            resp = self._session.get(f"{self.BASE_URL}/user/me", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    async def get_issues(self) -> list[Vulnerability]:
        """Fetch all project vulnerabilities for the org."""
        # 1. List projects
        projects_resp = self._session.get(
            f"{self.BASE_URL}/org/{self.org_id}/projects", timeout=30
        )
        projects_resp.raise_for_status()
        projects = projects_resp.json().get("projects", [])

        vulns: list[Vulnerability] = []
        for project in projects:
            project_id = project["id"]
            project_name = project.get("name", "unknown")
            try:
                issues = self._get_project_issues(project_id, project_name)
                vulns.extend(issues)
            except Exception as e:
                logger.warning(f"Failed to fetch Snyk issues for {project_name}: {e}")

        logger.info(f"Snyk returned {len(vulns)} vulnerabilities")
        return vulns

    def _get_project_issues(self, project_id: str, project_name: str) -> list[Vulnerability]:
        resp = self._session.post(
            f"{self.BASE_URL}/org/{self.org_id}/project/{project_id}/issues",
            json={"filters": {"severities": ["critical", "high", "medium", "low"]}},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()

        results = []
        for issue in data.get("issues", {}).get("vulnerabilities", []):
            results.append(self._to_vulnerability(issue, project_name))
        return results

    def _to_vulnerability(self, issue: dict[str, Any], project_name: str) -> Vulnerability:
        from_ = issue.get("from", [])
        return Vulnerability(
            vuln_id=f"SNYK-{issue.get('id', uuid.uuid4().hex[:8])}",
            title=issue.get("title", "Unknown"),
            description=issue.get("description", ""),
            severity=_SEVERITY_MAP.get(issue.get("severity", "medium"), Severity.MEDIUM),
            vuln_type=VulnType.DEPENDENCY_VULNERABILITY,
            file_path=project_name,
            line_start=1,
            line_end=1,
            code_snippet=" > ".join(from_),
            scanner_name=self.name,
            rule_id=issue.get("id", ""),
            cwe_ids=issue.get("identifiers", {}).get("CWE", []),
            cvss_score=issue.get("cvssScore"),
            fix_effort="MEDIUM",
        )
