"""
Header injection checks — jku, x5u, kid.

These are attacks where the attacker controls where the server fetches
its verification key from. If the server blindly follows the URL in the
token header to get the public key, the attacker can point it to their
own JWKS endpoint and sign with their own key.

kid (Key ID) can also be used for SQL injection or path traversal
if the server uses it to query a database or load a file.
"""

from __future__ import annotations
import re
from .alg_none import Finding


# Patterns that shouldn't appear in kid values
KID_SQLI_PATTERNS = [
    re.compile(r"(?i)(\bUNION\b|\bSELECT\b|\bDROP\b|\bINSERT\b|--|#|;)"),
    re.compile(r"['\"]\s*(OR|AND)\s*['\"]?\d"),
]

KID_TRAVERSAL_PATTERN = re.compile(r"\.\./|\.\.\\|%2e%2e")


def check_header_injection(decoded: dict) -> list[Finding]:
    findings = []
    header = decoded.get("header", {})

    # --- jku (JWK Set URL) ---
    jku = header.get("jku")
    if jku:
        findings.append(Finding(
            vuln_id="HDR-001",
            title="'jku' header present — server may fetch keys from attacker-controlled URL",
            description=(
                f"The 'jku' header ({jku!r}) tells the server where to fetch the JWK Set "
                "used to verify the token. If the server follows this URL without validating "
                "it against a whitelist, an attacker can point it to their own JWKS endpoint "
                "and forge tokens signed with their own key."
            ),
            severity="CRITICAL",
            evidence=f"jku={jku!r}",
            recommendation=(
                "Never follow 'jku' URLs from the token itself. "
                "Pin the JWKS URL server-side and ignore any 'jku' claim in incoming tokens."
            ),
        ))

    # --- x5u (X.509 Certificate URL) ---
    x5u = header.get("x5u")
    if x5u:
        findings.append(Finding(
            vuln_id="HDR-002",
            title="'x5u' header present — SSRF / key confusion risk",
            description=(
                f"The 'x5u' header ({x5u!r}) provides a URL to fetch the X.509 certificate "
                "used to verify the token. Same attack surface as 'jku' — attacker-controlled "
                "certificate fetching leads to token forgery."
            ),
            severity="CRITICAL",
            evidence=f"x5u={x5u!r}",
            recommendation=(
                "Ignore 'x5u' in incoming tokens. Use pinned certificates or JWKS endpoints "
                "configured server-side."
            ),
        ))

    # --- jwk (embedded public key) ---
    jwk = header.get("jwk")
    if jwk:
        findings.append(Finding(
            vuln_id="HDR-003",
            title="'jwk' header present — embedded key may be attacker-supplied",
            description=(
                "The token embeds a public key in the 'jwk' header. If the server uses this "
                "embedded key to verify the token instead of a trusted key store, an attacker "
                "can generate their own key pair, sign a forged token, and embed the public key."
            ),
            severity="CRITICAL",
            evidence=f"jwk keys: {list(jwk.keys()) if isinstance(jwk, dict) else jwk}",
            recommendation=(
                "Never use keys embedded in the token itself. "
                "Always verify against a server-side trusted key store."
            ),
        ))

    # --- kid checks ---
    kid = header.get("kid")
    if kid and isinstance(kid, str):
        # SQL injection in kid
        for pattern in KID_SQLI_PATTERNS:
            if pattern.search(kid):
                findings.append(Finding(
                    vuln_id="HDR-004",
                    title="Possible SQL injection in 'kid' header",
                    description=(
                        f"The 'kid' value ({kid!r}) contains patterns typical of SQL injection. "
                        "If the server uses 'kid' to query a database for the verification key "
                        "without parameterized queries, this could bypass authentication entirely."
                    ),
                    severity="CRITICAL",
                    evidence=f"kid={kid!r}",
                    recommendation=(
                        "Never use 'kid' directly in SQL queries. "
                        "Validate 'kid' against an allowlist of known key IDs."
                    ),
                ))
                break

        # Path traversal in kid
        if KID_TRAVERSAL_PATTERN.search(kid):
            findings.append(Finding(
                vuln_id="HDR-005",
                title="Path traversal pattern in 'kid' header",
                description=(
                    f"The 'kid' value ({kid!r}) contains directory traversal sequences. "
                    "If the server uses 'kid' as a filename to load a verification key, "
                    "an attacker could point it to a predictable file (e.g. /dev/null for an empty key, "
                    "or a known public file as the HMAC secret)."
                ),
                severity="CRITICAL",
                evidence=f"kid={kid!r}",
                recommendation=(
                    "Sanitize 'kid' values. Use an ID → key mapping table rather than "
                    "treating 'kid' as a file path."
                ),
            ))

        # kid with suspiciously simple value used as HMAC secret
        if kid in ("", "0", "1", "null", "undefined", "test", "dev"):
            findings.append(Finding(
                vuln_id="HDR-006",
                title=f"Suspicious 'kid' value: {kid!r}",
                description=(
                    f"The 'kid' value is {kid!r}, which is trivially guessable. "
                    "If this value is used as the HMAC secret or to look up a key, "
                    "an attacker can predict or control the verification key."
                ),
                severity="MEDIUM",
                evidence=f"kid={kid!r}",
                recommendation="Use unpredictable, UUIDs or hashed key identifiers.",
            ))

    return findings
