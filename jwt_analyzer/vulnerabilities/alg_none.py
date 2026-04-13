"""
alg:none vulnerability.

The JWT spec originally allowed "none" as an algorithm, meaning no
signature required. Some libraries still accept it if not explicitly
disabled — so you can take a valid JWT, change the alg to "none",
strip the signature, and the server accepts it as authentic.

CVE examples: CVE-2015-9235 (jsonwebtoken), CVE-2016-10555
"""

from __future__ import annotations
from dataclasses import dataclass


@dataclass
class Finding:
    vuln_id: str
    title: str
    description: str
    severity: str
    evidence: str
    recommendation: str


def check_alg_none(decoded: dict) -> list[Finding]:
    findings = []
    header = decoded.get("header", {})
    alg = header.get("alg", "")

    if isinstance(alg, str) and alg.lower() in ("none", "null", ""):
        findings.append(Finding(
            vuln_id="ALG-001",
            title="Algorithm set to 'none' — signature not verified",
            description=(
                "The token uses alg=none, meaning no signature is required. "
                "If the server accepts this, an attacker can forge arbitrary tokens "
                "by crafting any payload and omitting the signature entirely. "
                "This is one of the most critical JWT vulnerabilities."
            ),
            severity="CRITICAL",
            evidence=f"alg: {alg!r}",
            recommendation=(
                "Explicitly reject tokens with alg=none on the server. "
                "Never use algorithm whitelists that include 'none'. "
                "Use a library that disables none by default."
            ),
        ))

    return findings
