"""
Sample tokens for testing jwt-analyzer.
All tokens here are synthetic and intentionally vulnerable.
"""

# alg:none — no signature required
ALG_NONE = (
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
    ".eyJzdWIiOiJ1c2VyMTIzIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzEzMDAwMDAwfQ"
    "."
)

# HS256 with weak secret "secret"
WEAK_SECRET = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJ1c2VyNDU2IiwibmFtZSI6IkVtYW51ZWwiLCJpYXQiOjE3MTMwMDAwMDB9"
    ".RphcyPdMPyUN_F-4pfVnXrT6Z6zeNvmW4532x86jOxw"
)

# Missing exp + sensitive data
NO_EXP_SENSITIVE = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJ1c2VyNzg5IiwiZW1haWwiOiJ1c2VyQGV4YW1wbGUuY29tIiwicGFzc3dvcmQiOiJteXNlY3JldHBhc3MiLCJpYXQiOjE3MTMwMDAwMDB9"
    ".placeholder"
)

# jku injection
JKU_INJECTION = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImprdeI6Imh0dHA6Ly9hdHRhY2tlci5jb20vandrcyJ9"
    ".eyJzdWIiOiJ1c2VyMTIzIiwiaWF0IjoxNzEzMDAwMDAwfQ"
    ".placeholder"
)

if __name__ == "__main__":
    import sys
    import os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

    from jwt_analyzer import analyze
    from jwt_analyzer.reporter import generate_html
    from pathlib import Path

    tokens = {
        "alg_none":       ALG_NONE,
        "weak_secret":    WEAK_SECRET,
        "no_exp":         NO_EXP_SENSITIVE,
    }

    for name, token in tokens.items():
        print(f"\n{'='*50}")
        print(f"Token: {name}")
        print(f"{'='*50}")
        result = analyze(token)
        if result["error"]:
            print(f"  Error: {result['error']}")
            continue
        for f in result["findings"]:
            print(f"  [{f.severity}] {f.vuln_id}: {f.title}")
