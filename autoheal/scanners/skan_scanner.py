"""Skan — open-source SAST scanner integration.

Skan (https://github.com/AppThreat/skan) is a free, open-source static
analysis tool. This scanner runs skan as a subprocess and parses its JSON
output.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path

from autoheal.scanners.base_scanner import BaseScanner, Severity, Vulnerability, VulnType

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "NOTE": Severity.INFO,
}

_CWE_TO_TYPE: dict[str, VulnType] = {
    "89": VulnType.SQL_INJECTION,
    "79": VulnType.XSS,
    "22": VulnType.PATH_TRAVERSAL,
    "78": VulnType.COMMAND_INJECTION,
    "918": VulnType.SSRF,
    "611": VulnType.XXE,
    "502": VulnType.INSECURE_DESERIALIZATION,
    "798": VulnType.HARDCODED_SECRET,
    "338": VulnType.INSECURE_RANDOM,
    "601": VulnType.OPEN_REDIRECT,
}


class SkanScanner(BaseScanner):
    """
    Runs skan (ShiftLeft/AppThreat open-source SAST) against a local source directory.

    Install:  pip install skan
    Required config:
        SKAN_SOURCE_DIR  path to the source code directory to scan
    """

    name = "skan"

    def __init__(self, source_dir: str):
        self.source_dir = Path(source_dir).resolve()

    async def health_check(self) -> bool:
        """Check that skan is installed."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "skan", "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.wait()
            return proc.returncode == 0
        except FileNotFoundError:
            logger.warning("skan not found — install with: pip install skan")
            return False

    async def get_issues(self) -> list[Vulnerability]:
        if not self.source_dir.exists():
            logger.error(f"Skan source dir does not exist: {self.source_dir}")
            return []

        output_file = self.source_dir / ".skan_results.json"
        cmd = [
            "skan",
            "--src", str(self.source_dir),
            "--type", "python",
            "--out_file_prefix", str(output_file.with_suffix("")),
            "--output", "json",
        ]
        logger.info(f"Running skan: {' '.join(cmd)}")

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()

        if proc.returncode not in (0, 1):  # skan exits 1 if issues found
            logger.error(f"skan failed (rc={proc.returncode}): {stderr.decode()}")
            return []

        # skan writes JSON to <prefix>-report.json
        report_file = output_file.with_name(output_file.stem + "-report.json")
        if not report_file.exists():
            # Try inline JSON
            try:
                data = json.loads(stdout.decode())
                return self._parse_results(data)
            except json.JSONDecodeError:
                logger.warning("skan did not produce parsable JSON output")
                return []

        with open(report_file) as f:
            data = json.load(f)

        return self._parse_results(data)

    def _parse_results(self, data: dict | list) -> list[Vulnerability]:
        """Parse skan JSON report into Vulnerability objects."""
        if isinstance(data, dict):
            findings = data.get("findings", data.get("results", []))
        else:
            findings = data

        vulns = []
        for finding in findings:
            issue_severity = finding.get("issue_severity", finding.get("severity", "MEDIUM")).upper()
            cwe_raw = str(finding.get("issue_cwe", {}).get("id", "") or finding.get("cwe", ""))
            vuln_type = _CWE_TO_TYPE.get(cwe_raw, VulnType.GENERIC)

            vuln = Vulnerability(
                vuln_id=f"SKAN-{uuid.uuid4().hex[:8].upper()}",
                title=finding.get("issue_text", finding.get("title", "Security issue")),
                description=finding.get("issue_text", finding.get("description", "")),
                severity=_SEVERITY_MAP.get(issue_severity, Severity.MEDIUM),
                vuln_type=vuln_type,
                file_path=finding.get("filename", "unknown"),
                line_start=int(finding.get("line_number", finding.get("line_from", 1))),
                line_end=int(finding.get("line_number", finding.get("line_to", 1))),
                code_snippet=finding.get("code", ""),
                scanner_name=self.name,
                rule_id=finding.get("test_id", finding.get("rule_id", "")),
                cwe_ids=[f"CWE-{cwe_raw}"] if cwe_raw else [],
                fix_effort="MEDIUM",
            )
            vulns.append(vuln)

        logger.info(f"Skan parsed {len(vulns)} vulnerabilities")
        return vulns
