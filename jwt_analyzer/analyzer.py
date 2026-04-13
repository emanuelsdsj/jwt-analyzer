from .decoder import decode, JWTDecodeError
from .vulnerabilities import ALL_CHECKS


def analyze(token: str) -> dict:
    """
    Decode and run all vulnerability checks on a JWT.

    Returns:
        {
          "decoded": { header, payload, signature, raw },
          "findings": [ Finding, ... ],
          "error": str | None
        }
    """
    try:
        decoded = decode(token)
    except JWTDecodeError as e:
        return {"decoded": None, "findings": [], "error": str(e)}

    findings = []
    for check in ALL_CHECKS:
        try:
            findings.extend(check(decoded))
        except Exception:
            pass

    return {"decoded": decoded, "findings": findings, "error": None}
