"""SonarQube / SonarCloud scanner integration."""

from __future__ import annotations

import logging
import uuid
from typing import Any

import requests

from autoheal.scanners.base_scanner import BaseScanner, Severity, Vulnerability, VulnType

logger = logging.getLogger(__name__)

_SEVERITY_MAP: dict[str, Severity] = {
    "BLOCKER": Severity.CRITICAL,
    "CRITICAL": Severity.CRITICAL,
    "MAJOR": Severity.HIGH,
    "MINOR": Severity.MEDIUM,
    "INFO": Severity.INFO,
}

_TYPE_MAP: dict[str, VulnType] = {
    "sql": VulnType.SQL_INJECTION,
    "xss": VulnType.XSS,
    "path": VulnType.PATH_TRAVERSAL,
    "command": VulnType.COMMAND_INJECTION,
    "ssrf": VulnType.SSRF,
    "xxe": VulnType.XXE,
    "deserializ": VulnType.INSECURE_DESERIALIZATION,
    "secret": VulnType.HARDCODED_SECRET,
    "hardcode": VulnType.HARDCODED_SECRET,
    "random": VulnType.INSECURE_RANDOM,
    "redirect": VulnType.OPEN_REDIRECT,
}


def _guess_vuln_type(message: str, rule: str) -> VulnType:
    combined = (message + " " + rule).lower()
    for keyword, vtype in _TYPE_MAP.items():
        if keyword in combined:
            return vtype
    return VulnType.GENERIC


class SonarQubeScanner(BaseScanner):
    """
    Fetches VULNERABILITY issues from SonarQube / SonarCloud REST API.

    Required config:
        SONARQUBE_URL          e.g. https://sonarcloud.io
        SONARQUBE_TOKEN        your API token
        SONARQUBE_PROJECT_KEY  project key in SonarQube
    """

    name = "sonarqube"

    def __init__(self, url: str, token: str, project_key: str, page_size: int = 100):
        self.url = url.rstrip("/")
        self.token = token
        self.project_key = project_key
        self.page_size = page_size
        self._session = requests.Session()
        self._session.auth = (token, "")
        self._session.headers["Accept"] = "application/json"

    async def health_check(self) -> bool:
        try:
            resp = self._session.get(f"{self.url}/api/system/status", timeout=5)
            resp.raise_for_status()
            return resp.json().get("status") == "UP"
        except Exception as e:
            logger.warning(f"SonarQube health check failed: {e}")
            return False

    async def get_issues(self) -> list[Vulnerability]:
        issues: list[dict[str, Any]] = []
        page = 1

        while True:
            params = {
                "componentKeys": self.project_key,
                "types": "VULNERABILITY",
                "ps": self.page_size,
                "p": page,
            }
            resp = self._session.get(f"{self.url}/api/issues/search", params=params, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            batch = data.get("issues", [])
            issues.extend(batch)
            total = data.get("total", 0)
            if len(issues) >= total or not batch:
                break
            page += 1

        logger.info(f"SonarQube returned {len(issues)} vulnerabilities for {self.project_key}")
        return [self._to_vulnerability(i) for i in issues]

    def _to_vulnerability(self, issue: dict[str, Any]) -> Vulnerability:
        location = issue.get("textRange", {})
        component = issue.get("component", "")
        # Strip project key prefix from component to get file path
        file_path = component.replace(f"{self.project_key}:", "", 1)

        return Vulnerability(
            vuln_id=f"SQ-{issue.get('key', uuid.uuid4().hex[:8])}",
            title=issue.get("message", "Unknown vulnerability"),
            description=issue.get("message", ""),
            severity=_SEVERITY_MAP.get(issue.get("severity", ""), Severity.MEDIUM),
            vuln_type=_guess_vuln_type(
                issue.get("message", ""), issue.get("rule", "")
            ),
            file_path=file_path,
            line_start=location.get("startLine", 1),
            line_end=location.get("endLine", 1),
            scanner_name=self.name,
            rule_id=issue.get("rule", ""),
            fix_effort=issue.get("effort", "MEDIUM"),
        )
