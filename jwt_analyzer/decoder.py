"""
JWT decoder — no verification, just structure.

Splits the token into header/payload/signature and base64url-decodes
each part. The point is to read what's in there regardless of whether
the signature is valid or not — that's what an attacker would do first.
"""

from __future__ import annotations
import base64
import json


class JWTDecodeError(Exception):
    pass


def _b64url_decode(data: str) -> bytes:
    """base64url decode with padding fix."""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def decode(token: str) -> dict:
    """
    Decode a JWT into its three parts.

    Returns:
        {
          "header":    {...},
          "payload":   {...},
          "signature": "<hex>",
          "raw": {
            "header":    "<base64url>",
            "payload":   "<base64url>",
            "signature": "<base64url>",
          }
        }
    """
    token = token.strip()

    parts = token.split(".")
    if len(parts) != 3:
        raise JWTDecodeError(
            f"Expected 3 parts separated by '.', got {len(parts)}. "
            "Make sure the token is complete."
        )

    raw_header, raw_payload, raw_sig = parts

    try:
        header = json.loads(_b64url_decode(raw_header))
    except Exception as e:
        raise JWTDecodeError(f"Failed to decode header: {e}")

    try:
        payload = json.loads(_b64url_decode(raw_payload))
    except Exception as e:
        raise JWTDecodeError(f"Failed to decode payload: {e}")

    try:
        sig_bytes = _b64url_decode(raw_sig)
        sig_hex = sig_bytes.hex().upper() if sig_bytes else "(empty)"
    except Exception:
        sig_hex = "(invalid base64url)"

    return {
        "header":    header,
        "payload":   payload,
        "signature": sig_hex,
        "raw": {
            "header":    raw_header,
            "payload":   raw_payload,
            "signature": raw_sig,
        },
    }
