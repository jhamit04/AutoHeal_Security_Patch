"""Abstract base class for all security scanners."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VulnType(str, Enum):
    SQL_INJECTION = "SQL_INJECTION"
    XSS = "XSS"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    SSRF = "SSRF"
    XXE = "XXE"
    INSECURE_DESERIALIZATION = "INSECURE_DESERIALIZATION"
    HARDCODED_SECRET = "HARDCODED_SECRET"
    INSECURE_RANDOM = "INSECURE_RANDOM"
    OPEN_REDIRECT = "OPEN_REDIRECT"
    BROKEN_AUTH = "BROKEN_AUTH"
    SENSITIVE_DATA_EXPOSURE = "SENSITIVE_DATA_EXPOSURE"
    DEPENDENCY_VULNERABILITY = "DEPENDENCY_VULNERABILITY"
    INSECURE_CRYPTOGRAPHY = "INSECURE_CRYPTOGRAPHY"
    GENERIC = "GENERIC"


@dataclass
class Vulnerability:
    """Normalised vulnerability record — same shape regardless of scanner source."""

    vuln_id: str
    title: str
    description: str
    severity: Severity
    vuln_type: VulnType

    # Location
    file_path: str
    line_start: int
    line_end: int

    # The actual vulnerable code snippet (populated by scanner or fetched later)
    code_snippet: str = ""

    # Full file content (populated by orchestrator from git)
    full_file_content: str = ""

    # Scanner metadata
    scanner_name: str = ""
    rule_id: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    fix_effort: str = "MEDIUM"  # LOW | MEDIUM | HIGH

    # Timestamps
    detected_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "vuln_id": self.vuln_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "vuln_type": self.vuln_type.value,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "code_snippet": self.code_snippet,
            "scanner_name": self.scanner_name,
            "rule_id": self.rule_id,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "fix_effort": self.fix_effort,
            "detected_at": self.detected_at.isoformat(),
        }


class BaseScanner(abc.ABC):
    """
    All scanners must implement this interface.

    Usage:
        scanner = MyScannerImpl(config)
        vulnerabilities = await scanner.get_issues()
    """

    name: str = "base"

    @abc.abstractmethod
    async def get_issues(self) -> list[Vulnerability]:
        """Scan and return a list of normalised Vulnerability objects."""

    async def health_check(self) -> bool:
        """Return True if the scanner backend is reachable."""
        return True

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name!r}>"
