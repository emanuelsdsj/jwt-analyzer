"""
Weak HMAC secret brute force.

If the token uses HS256/HS384/HS512, the signature is just
HMAC(header.payload, secret). We can try a wordlist of common
secrets and verify each one. If we find a match, the attacker
can forge tokens with any payload.

The wordlist here is intentionally small — top weak secrets seen
in real breaches and CTF challenges. Point being to demonstrate
the attack, not replace a full cracker like hashcat.
"""

from __future__ import annotations
import hmac
import hashlib
import base64
from .alg_none import Finding

# Common weak secrets — pulled from real incident reports and CTF writeups
WEAK_SECRETS = [
    "secret", "password", "123456", "qwerty", "admin", "test",
    "jwt_secret", "your-256-bit-secret", "your-secret-key",
    "supersecret", "changeme", "private", "key", "token",
    "HS256", "HS384", "HS512", "jwt", "auth", "access",
    "secret123", "password123", "admin123", "pass", "12345678",
    "mysecret", "mypassword", "secretkey", "jwtkey", "authsecret",
    "development", "dev", "prod", "production", "staging",
    "app_secret", "app_key", "flask_secret", "django_secret",
    "rails_secret", "express_secret", "node_secret",
    "", "null", "undefined", "none", "0", "1",
    "aaaa", "bbbb", "xxxx", "test123", "abc123",
]

HMAC_ALGOS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _verify(signing_input: str, signature_b64: str, secret: str, algo) -> bool:
    expected = hmac.new(
        secret.encode("utf-8"),
        signing_input.encode("utf-8"),
        algo,
    ).digest()
    expected_b64 = _b64url_encode(expected)
    return hmac.compare_digest(expected_b64, signature_b64)


def check_weak_secret(decoded: dict) -> list[Finding]:
    findings = []
    alg = decoded.get("header", {}).get("alg", "")

    if alg not in HMAC_ALGOS:
        return []

    algo = HMAC_ALGOS[alg]
    raw = decoded.get("raw", {})
    signing_input = f"{raw['header']}.{raw['payload']}"
    sig_b64 = raw.get("signature", "")

    if not sig_b64:
        return []

    for secret in WEAK_SECRETS:
        try:
            if _verify(signing_input, sig_b64, secret, algo):
                findings.append(Finding(
                    vuln_id="HMAC-001",
                    title=f"Weak secret cracked: {secret!r}",
                    description=(
                        f"The token's {alg} signature was verified using the weak secret {secret!r}. "
                        "Anyone who discovers this secret can forge valid tokens with arbitrary payloads. "
                        "HMAC-based JWTs are only as secure as the secret used to sign them."
                    ),
                    severity="CRITICAL",
                    evidence=f"alg={alg}, secret={secret!r}",
                    recommendation=(
                        "Use a cryptographically random secret of at least 256 bits. "
                        "Never use human-readable strings as JWT secrets. "
                        "Consider switching to RS256/ES256 (asymmetric) if the secret must be shared."
                    ),
                ))
                break  # No need to keep trying once we found it
        except Exception:
            continue

    return findings
