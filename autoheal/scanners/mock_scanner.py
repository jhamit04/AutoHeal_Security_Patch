"""Mock scanner — generates realistic vulnerability findings for demo & testing."""

from __future__ import annotations

import uuid
from datetime import datetime

from autoheal.scanners.base_scanner import BaseScanner, Severity, Vulnerability, VulnType


# ---------------------------------------------------------------------------
# Realistic vulnerable code snippets (what a real scanner would detect)
# ---------------------------------------------------------------------------

_VULNERABILITIES: list[dict] = [
    {
        "title": "SQL Injection via unsanitised user input",
        "description": (
            "User-controlled data is directly concatenated into an SQL query without "
            "parameterisation. An attacker can manipulate the query to read, modify, "
            "or delete arbitrary data."
        ),
        "severity": Severity.CRITICAL,
        "vuln_type": VulnType.SQL_INJECTION,
        "file_path": "app/db/queries.py",
        "line_start": 42,
        "line_end": 45,
        "cwe_ids": ["CWE-89"],
        "cvss_score": 9.8,
        "rule_id": "python:S3649",
        "fix_effort": "LOW",
        "code_snippet": '''\
def get_user(username: str):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    conn = get_db_connection()
    return conn.execute(query).fetchone()
''',
    },
    {
        "title": "Cross-Site Scripting (XSS) — reflected user input",
        "description": (
            "User input is rendered directly into an HTML response without escaping. "
            "An attacker can inject malicious scripts that execute in a victim's browser."
        ),
        "severity": Severity.HIGH,
        "vuln_type": VulnType.XSS,
        "file_path": "app/views/search.py",
        "line_start": 18,
        "line_end": 23,
        "cwe_ids": ["CWE-79"],
        "cvss_score": 7.4,
        "rule_id": "python:S5131",
        "fix_effort": "LOW",
        "code_snippet": '''\
@app.route("/search")
def search():
    query = request.args.get("q", "")
    results = search_db(query)
    return f"<h1>Results for: {query}</h1><ul>{''.join(results)}</ul>"
''',
    },
    {
        "title": "Path Traversal — arbitrary file read",
        "description": (
            "Filename derived from user input is used in a file-system operation without "
            "sanitisation. An attacker can traverse directories and read sensitive files."
        ),
        "severity": Severity.HIGH,
        "vuln_type": VulnType.PATH_TRAVERSAL,
        "file_path": "app/utils/files.py",
        "line_start": 31,
        "line_end": 35,
        "cwe_ids": ["CWE-22"],
        "cvss_score": 7.5,
        "rule_id": "python:S2083",
        "fix_effort": "LOW",
        "code_snippet": '''\
def read_report(filename: str) -> str:
    base_dir = "/app/reports"
    file_path = os.path.join(base_dir, filename)
    with open(file_path) as f:
        return f.read()
''',
    },
    {
        "title": "Hardcoded credentials in source code",
        "description": (
            "A password / secret key is hardcoded directly in the source code. "
            "Anyone with repository access can retrieve and abuse this credential."
        ),
        "severity": Severity.CRITICAL,
        "vuln_type": VulnType.HARDCODED_SECRET,
        "file_path": "app/config/settings.py",
        "line_start": 8,
        "line_end": 11,
        "cwe_ids": ["CWE-798"],
        "cvss_score": 9.1,
        "rule_id": "python:S2068",
        "fix_effort": "LOW",
        "code_snippet": '''\
DATABASE_HOST = "db.internal.example.com"
DATABASE_USER = "admin"
DATABASE_PASSWORD = "SuperSecret123!"
SECRET_KEY = "hardcoded-jwt-secret-do-not-share"
''',
    },
    {
        "title": "OS Command Injection via subprocess",
        "description": (
            "User-controlled input is passed to a shell command without sanitisation. "
            "An attacker can execute arbitrary OS commands on the server."
        ),
        "severity": Severity.CRITICAL,
        "vuln_type": VulnType.COMMAND_INJECTION,
        "file_path": "app/utils/shell_helper.py",
        "line_start": 12,
        "line_end": 16,
        "cwe_ids": ["CWE-78"],
        "cvss_score": 9.8,
        "rule_id": "python:S4721",
        "fix_effort": "MEDIUM",
        "code_snippet": '''\
import subprocess

def ping_host(hostname: str) -> str:
    result = subprocess.run(f"ping -c 1 {hostname}", shell=True, capture_output=True)
    return result.stdout.decode()
''',
    },
    {
        "title": "Server-Side Request Forgery (SSRF)",
        "description": (
            "The application fetches a user-supplied URL without restricting the target. "
            "An attacker can cause the server to make requests to internal services."
        ),
        "severity": Severity.HIGH,
        "vuln_type": VulnType.SSRF,
        "file_path": "app/api/proxy.py",
        "line_start": 22,
        "line_end": 27,
        "cwe_ids": ["CWE-918"],
        "cvss_score": 8.6,
        "rule_id": "python:S5144",
        "fix_effort": "MEDIUM",
        "code_snippet": '''\
import requests

@app.route("/fetch")
def fetch_url():
    target_url = request.args.get("url")
    response = requests.get(target_url, timeout=5)
    return response.content
''',
    },
    {
        "title": "Insecure use of cryptographically weak random",
        "description": (
            "random.random() / random.randint() are used for security-sensitive values "
            "(tokens, nonces). These are not cryptographically secure."
        ),
        "severity": Severity.MEDIUM,
        "vuln_type": VulnType.INSECURE_RANDOM,
        "file_path": "app/auth/tokens.py",
        "line_start": 7,
        "line_end": 11,
        "cwe_ids": ["CWE-338"],
        "cvss_score": 5.9,
        "rule_id": "python:S2245",
        "fix_effort": "LOW",
        "code_snippet": '''\
import random
import string

def generate_token(length: int = 32) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))
''',
    },
    {
        "title": "Open Redirect — unvalidated redirect target",
        "description": (
            "The redirect URL is taken directly from user input. "
            "An attacker can redirect victims to malicious sites."
        ),
        "severity": Severity.MEDIUM,
        "vuln_type": VulnType.OPEN_REDIRECT,
        "file_path": "app/auth/login.py",
        "line_start": 34,
        "line_end": 38,
        "cwe_ids": ["CWE-601"],
        "cvss_score": 6.1,
        "rule_id": "python:S5146",
        "fix_effort": "LOW",
        "code_snippet": '''\
@app.route("/login", methods=["POST"])
def login():
    user = authenticate(request.form["username"], request.form["password"])
    next_url = request.args.get("next", "/dashboard")
    return redirect(next_url)
''',
    },
    {
        "title": "Insecure deserialization with pickle",
        "description": (
            "Deserializing untrusted data with pickle can lead to arbitrary code execution. "
            "An attacker who controls the serialised payload can run any Python code."
        ),
        "severity": Severity.CRITICAL,
        "vuln_type": VulnType.INSECURE_DESERIALIZATION,
        "file_path": "app/cache/session_store.py",
        "line_start": 19,
        "line_end": 24,
        "cwe_ids": ["CWE-502"],
        "cvss_score": 9.8,
        "rule_id": "python:S5135",
        "fix_effort": "MEDIUM",
        "code_snippet": '''\
import pickle
import base64

def load_session(session_data: str):
    raw = base64.b64decode(session_data)
    return pickle.loads(raw)   # noqa: S301
''',
    },
    {
        "title": "XML External Entity (XXE) injection",
        "description": (
            "The XML parser is configured to resolve external entities. "
            "An attacker can read local files or perform SSRF via crafted XML."
        ),
        "severity": Severity.HIGH,
        "vuln_type": VulnType.XXE,
        "file_path": "app/parsers/xml_parser.py",
        "line_start": 5,
        "line_end": 11,
        "cwe_ids": ["CWE-611"],
        "cvss_score": 8.2,
        "rule_id": "python:S2755",
        "fix_effort": "LOW",
        "code_snippet": '''\
from lxml import etree

def parse_xml(xml_content: bytes):
    parser = etree.XMLParser()   # external entities enabled by default in lxml
    tree = etree.fromstring(xml_content, parser)
    return tree
''',
    },
]


class MockScanner(BaseScanner):
    """
    Simulates a real security scanner.

    Returns a configurable subset of pre-defined vulnerabilities so the full
    AutoHeal pipeline can be exercised without a live scanner installation.

    Args:
        severity_filter: Only return vulns at or above this severity.
        max_issues: Maximum number of issues to return (None = all).
    """

    name = "mock"

    def __init__(
        self,
        severity_filter: Severity = Severity.LOW,
        max_issues: int | None = None,
    ):
        self.severity_filter = severity_filter
        self.max_issues = max_issues

    _SEVERITY_ORDER = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }

    async def get_issues(self) -> list[Vulnerability]:
        min_level = self._SEVERITY_ORDER[self.severity_filter]

        results: list[Vulnerability] = []
        for raw in _VULNERABILITIES:
            if self._SEVERITY_ORDER[raw["severity"]] < min_level:
                continue
            results.append(
                Vulnerability(
                    vuln_id=f"MOCK-{uuid.uuid4().hex[:8].upper()}",
                    title=raw["title"],
                    description=raw["description"],
                    severity=raw["severity"],
                    vuln_type=raw["vuln_type"],
                    file_path=raw["file_path"],
                    line_start=raw["line_start"],
                    line_end=raw["line_end"],
                    code_snippet=raw["code_snippet"],
                    scanner_name=self.name,
                    rule_id=raw["rule_id"],
                    cwe_ids=raw["cwe_ids"],
                    cvss_score=raw["cvss_score"],
                    fix_effort=raw["fix_effort"],
                    detected_at=datetime.utcnow(),
                )
            )

        if self.max_issues is not None:
            results = results[: self.max_issues]

        return results

    async def health_check(self) -> bool:
        return True
