"""LLM prompt templates for AutoHeal pipeline."""

from __future__ import annotations

from autoheal.scanners.base_scanner import Vulnerability


SYSTEM_SECURITY_EXPERT = """\
You are AutoHeal, an expert AI security engineer and code reviewer.
Your specialty is identifying security vulnerabilities and producing
minimal, safe, well-commented patches.

Rules you MUST follow:
1. Return ONLY valid code — no markdown fences, no commentary outside the code.
2. Preserve all existing logic and functionality not related to the vulnerability.
3. Use language-idiomatic security patterns (parameterised queries, html.escape, secrets module, etc.)
4. Add a one-line comment on the changed line explaining WHY it is safer.
5. Never introduce new dependencies unless absolutely necessary.
6. If the vulnerability cannot be fixed without deeper context, return the original code
   and add a comment: # AUTOHEAL: manual review required — <reason>
"""

SYSTEM_EXPLAINER = """\
You are AutoHeal, an expert security analyst.
Explain vulnerabilities clearly, concisely, and accurately.
Your audience is a senior software engineer who understands security concepts.
Always include: what, why it's dangerous, attack scenario, and remediation hint.
"""


def build_fix_prompt(vuln: Vulnerability) -> str:
    """
    Build the user-turn prompt asking the LLM to fix the vulnerability.
    """
    cwe_str = ", ".join(vuln.cwe_ids) if vuln.cwe_ids else "N/A"
    return f"""\
## Security Vulnerability Report

**Type**: {vuln.vuln_type.value}
**Severity**: {vuln.severity.value}
**CWE**: {cwe_str}
**File**: {vuln.file_path} (lines {vuln.line_start}–{vuln.line_end})

### Description
{vuln.description}

### Vulnerable Code
```
{vuln.code_snippet}
```

### Task
Rewrite the vulnerable code above to fix the {vuln.vuln_type.value} vulnerability.
Return ONLY the corrected code — no markdown code fences, no extra text.
Preserve all existing functionality. The fix should be minimal and precise.
"""


def build_explain_prompt(vuln: Vulnerability) -> str:
    """
    Build a prompt asking the LLM to explain the vulnerability in detail.
    """
    return f"""\
Explain the following security vulnerability clearly and concisely:

**Type**: {vuln.vuln_type.value}
**Severity**: {vuln.severity.value}
**File**: {vuln.file_path}:{vuln.line_start}

### Vulnerable Code
```
{vuln.code_snippet}
```

Provide:
1. What this vulnerability is
2. Why it is dangerous (impact, attack scenario)
3. How it can be exploited (brief example)
4. How to fix it (in 2-3 sentences)

Be concise and technical. No more than 200 words.
"""


def build_severity_triage_prompt(vuln: Vulnerability) -> str:
    """
    Quick triage prompt — asks the model to confirm or adjust severity.
    """
    return f"""\
Rate the severity of this security finding and return JSON only.

Finding: {vuln.title}
Description: {vuln.description[:500]}
File: {vuln.file_path}

Return JSON: {{"severity": "CRITICAL|HIGH|MEDIUM|LOW", "reasoning": "<one sentence>"}}
"""


def build_pr_description(vuln: Vulnerability, patched_code: str) -> str:
    """Generate a GitHub PR description for the automated fix."""
    cwe_str = " ".join(f"[{c}](https://cwe.mitre.org/data/definitions/{c.replace('CWE-','')}.html)" for c in vuln.cwe_ids)
    return f"""\
## 🔐 AutoHeal Security Patch

### Vulnerability Fixed
| Field | Value |
|-------|-------|
| **Type** | `{vuln.vuln_type.value}` |
| **Severity** | `{vuln.severity.value}` |
| **File** | `{vuln.file_path}` |
| **Lines** | {vuln.line_start}–{vuln.line_end} |
| **CWE** | {cwe_str or "N/A"} |
| **CVSS** | {vuln.cvss_score or "N/A"} |
| **Detected by** | `{vuln.scanner_name}` |
| **Rule** | `{vuln.rule_id}` |

### Description
{vuln.description}

### Changes Made
The AI-generated patch replaces the vulnerable pattern with a secure alternative.
All existing functionality has been preserved.

### Review Checklist
- [ ] Patch is correct and complete
- [ ] No regressions in surrounding logic
- [ ] Tests pass
- [ ] Security team sign-off (if required)

---
*Generated automatically by [AutoHeal](https://github.com/jhamit04) · Do not merge without review.*
"""
