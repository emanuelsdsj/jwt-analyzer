"""
Algorithm confusion (RS256 → HS256).

When a server uses RS256, it signs with a private key and verifies
with the public key. The public key is often available (JWKS endpoint,
source code, etc.).

The attack: take the public key, craft a token with alg=HS256, and
sign it using the public key AS the HMAC secret. A vulnerable server
that doesn't pin the expected algorithm will accept it because:
  - It sees alg=HS256
  - It uses its "public key" as the HMAC secret
  - The signature matches (because we signed with it)

This catches the indicators, not the full exploit.
"""

from __future__ import annotations
from .alg_none import Finding


def check_alg_confusion(decoded: dict) -> list[Finding]:
    findings = []
    header = decoded.get("header", {})
    alg = header.get("alg", "")

    # Flag if HMAC token has a key ID that looks like it references a public key
    kid = header.get("kid", "")
    if alg in ("HS256", "HS384", "HS512") and kid:
        if any(hint in kid.lower() for hint in ("public", "rsa", "cert", "x509", "pub")):
            findings.append(Finding(
                vuln_id="CONF-001",
                title="Possible algorithm confusion: HMAC token references public key via 'kid'",
                description=(
                    f"Token uses {alg} (symmetric) but the 'kid' header ({kid!r}) suggests "
                    "it may reference a public key. This could indicate an algorithm confusion attack "
                    "where the public RSA key is being used as the HMAC secret."
                ),
                severity="HIGH",
                evidence=f"alg={alg}, kid={kid!r}",
                recommendation=(
                    "Pin the expected algorithm on the server side — never derive it from the token header. "
                    "Use separate keys for HMAC and asymmetric algorithms."
                ),
            ))

    # Flag tokens that switched from asymmetric to symmetric
    if alg in ("HS256", "HS384", "HS512"):
        # Check if payload contains claims typical of RS256 flows (like azp, at_hash)
        payload = decoded.get("payload", {})
        if "at_hash" in payload or "c_hash" in payload:
            findings.append(Finding(
                vuln_id="CONF-002",
                title="HMAC token with OpenID Connect claims (at_hash/c_hash)",
                description=(
                    "Token uses a symmetric algorithm but contains 'at_hash' or 'c_hash' claims, "
                    "which are typically produced by asymmetric (RS256/ES256) OpenID Connect flows. "
                    "This is unusual and may indicate algorithm confusion or token manipulation."
                ),
                severity="MEDIUM",
                evidence=f"alg={alg}, claims={[k for k in ('at_hash','c_hash') if k in payload]}",
                recommendation=(
                    "Verify the algorithm used matches what the identity provider advertises "
                    "in its discovery document (/.well-known/openid-configuration)."
                ),
            ))

    return findings
