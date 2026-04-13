"""
Claims inspection and validation.

Most JWT vulnerabilities aren't exotic attacks — they're just
misconfigured tokens. Missing exp, absurdly long lifetimes,
sensitive data in the payload, overly broad permissions.
"""

from __future__ import annotations
import time
from .alg_none import Finding

# Sensitive field names that shouldn't be in a JWT payload
SENSITIVE_FIELDS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "access_token", "refresh_token", "credit_card", "card_number",
    "ssn", "social_security", "cvv", "pin", "private_key",
}

# How long is "too long" for a token lifetime (seconds)
# 24h for access tokens is already generous, 7 days is a red flag
ACCESS_TOKEN_WARN  = 24 * 3600       # 24 hours
ACCESS_TOKEN_HIGH  = 7  * 24 * 3600  # 7 days

# Privileged role/scope values
PRIVILEGED_ROLES = {
    "admin", "superuser", "root", "administrator", "super_admin",
    "system", "god", "owner", "master",
}


def check_claims(decoded: dict) -> list[Finding]:
    findings = []
    payload = decoded.get("payload", {})
    now = time.time()

    # --- exp (expiration) ---
    if "exp" not in payload:
        findings.append(Finding(
            vuln_id="CLAIM-001",
            title="Missing 'exp' claim — token never expires",
            description=(
                "The token has no expiration time. A stolen token remains valid forever. "
                "RFC 7519 strongly recommends including 'exp' in all tokens."
            ),
            severity="HIGH",
            evidence="exp claim not present",
            recommendation="Always set a short expiration. Use refresh tokens for long-lived sessions.",
        ))
    else:
        exp = payload["exp"]
        if exp < now:
            findings.append(Finding(
                vuln_id="CLAIM-002",
                title="Token is expired",
                description=(
                    f"Token expired at {_fmt_ts(exp)}. "
                    "If a server is accepting this token, it's not validating 'exp'."
                ),
                severity="INFO",
                evidence=f"exp={exp} ({_fmt_ts(exp)}), now={_fmt_ts(now)}",
                recommendation="Verify the server rejects expired tokens.",
            ))
        else:
            lifetime = exp - payload.get("iat", now)
            if lifetime > ACCESS_TOKEN_HIGH:
                findings.append(Finding(
                    vuln_id="CLAIM-003",
                    title=f"Excessively long token lifetime: {_fmt_duration(lifetime)}",
                    description=(
                        "Token lifetime exceeds 7 days. Long-lived tokens increase the window of "
                        "exposure if stolen. A compromised token stays valid for an unreasonable amount of time."
                    ),
                    severity="MEDIUM",
                    evidence=f"lifetime={_fmt_duration(lifetime)}",
                    recommendation=(
                        "Access tokens should expire in minutes to hours. "
                        "Use short-lived access tokens + refresh token rotation instead."
                    ),
                ))
            elif lifetime > ACCESS_TOKEN_WARN:
                findings.append(Finding(
                    vuln_id="CLAIM-004",
                    title=f"Long token lifetime: {_fmt_duration(lifetime)}",
                    description=(
                        "Token lifetime exceeds 24 hours. Consider shorter-lived tokens with refresh rotation."
                    ),
                    severity="LOW",
                    evidence=f"lifetime={_fmt_duration(lifetime)}",
                    recommendation="Consider reducing access token lifetime to 15–60 minutes.",
                ))

    # --- nbf ---
    nbf = payload.get("nbf")
    if nbf and nbf > now:
        findings.append(Finding(
            vuln_id="CLAIM-005",
            title="Token not yet valid (nbf is in the future)",
            description=(
                f"Token becomes valid at {_fmt_ts(nbf)}, which is in the future. "
                "If a server is accepting it now, it's not checking 'nbf'."
            ),
            severity="INFO",
            evidence=f"nbf={nbf} ({_fmt_ts(nbf)})",
            recommendation="Verify the server enforces 'nbf'.",
        ))

    # --- iat far in the past ---
    iat = payload.get("iat")
    if iat and (now - iat) > (365 * 24 * 3600):
        findings.append(Finding(
            vuln_id="CLAIM-006",
            title="Token issued more than a year ago",
            description=(
                f"Token was issued on {_fmt_ts(iat)}, over a year ago. "
                "This is almost certainly a long-lived or static token that was never rotated."
            ),
            severity="MEDIUM",
            evidence=f"iat={iat} ({_fmt_ts(iat)})",
            recommendation="Rotate tokens regularly. Static tokens are high-risk if leaked.",
        ))

    # --- sensitive data in payload ---
    sensitive_found = [k for k in payload if k.lower() in SENSITIVE_FIELDS]
    if sensitive_found:
        findings.append(Finding(
            vuln_id="CLAIM-007",
            title=f"Sensitive fields in payload: {sensitive_found}",
            description=(
                "JWT payloads are base64url-encoded, not encrypted. Anyone with the token "
                "can read the payload. Sensitive data should never be stored in a JWT unless "
                "using JWE (JSON Web Encryption)."
            ),
            severity="HIGH",
            evidence=f"fields={sensitive_found}",
            recommendation=(
                "Remove sensitive data from JWT payloads. "
                "Use opaque tokens + server-side session lookup, or JWE if encryption is required."
            ),
        ))

    # --- missing iss ---
    if "iss" not in payload:
        findings.append(Finding(
            vuln_id="CLAIM-008",
            title="Missing 'iss' (issuer) claim",
            description=(
                "Without an issuer claim, the server can't verify where the token came from. "
                "An attacker could present a token from one service to another."
            ),
            severity="LOW",
            evidence="iss claim not present",
            recommendation="Always include 'iss' and validate it on the server.",
        ))

    # --- missing aud ---
    if "aud" not in payload:
        findings.append(Finding(
            vuln_id="CLAIM-009",
            title="Missing 'aud' (audience) claim",
            description=(
                "Without an audience claim, a token issued for service A could be replayed "
                "against service B. This is an audience confusion attack."
            ),
            severity="LOW",
            evidence="aud claim not present",
            recommendation="Set 'aud' to the intended recipient and validate it on every service.",
        ))

    # --- privileged roles ---
    role_fields = ["role", "roles", "scope", "scopes", "permissions", "groups"]
    for field in role_fields:
        value = payload.get(field)
        if value:
            values = [value] if isinstance(value, str) else (value if isinstance(value, list) else [])
            found_priv = [v for v in values if isinstance(v, str) and v.lower() in PRIVILEGED_ROLES]
            if found_priv:
                findings.append(Finding(
                    vuln_id="CLAIM-010",
                    title=f"Privileged role/scope in token: {found_priv}",
                    description=(
                        f"The '{field}' claim contains privileged values {found_priv}. "
                        "If this token was obtained through a privilege escalation bug, "
                        "or if the server doesn't properly validate roles, this is critical."
                    ),
                    severity="INFO",
                    evidence=f"{field}={value}",
                    recommendation=(
                        "Verify this level of access is intentional. "
                        "Ensure role claims are validated server-side on every request."
                    ),
                ))

    return findings


def _fmt_ts(ts: float) -> str:
    import datetime
    return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_duration(seconds: float) -> str:
    if seconds >= 86400:
        return f"{seconds / 86400:.1f} days"
    if seconds >= 3600:
        return f"{seconds / 3600:.1f} hours"
    return f"{seconds / 60:.0f} minutes"
