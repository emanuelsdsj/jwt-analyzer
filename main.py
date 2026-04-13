#!/usr/bin/env python3
"""
jwt-analyzer — decode and analyze JWTs for security issues.

Usage:
    python main.py <token>
    python main.py <token> --output report.html
    echo <token> | python main.py -
"""

import argparse
import sys
from pathlib import Path
from jwt_analyzer import analyze
from jwt_analyzer.reporter import generate_html

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def main():
    parser = argparse.ArgumentParser(prog="jwt-analyzer", description="Analyze a JWT for security issues.")
    parser.add_argument("token", help="JWT token string, or '-' to read from stdin")
    parser.add_argument("--output", "-o", default="jwt-report.html", help="Output HTML report (default: jwt-report.html)")
    parser.add_argument("--no-report", action="store_true", help="Print findings to stdout only, skip HTML")
    args = parser.parse_args()

    token = sys.stdin.read().strip() if args.token == "-" else args.token.strip()

    result = analyze(token)

    if result["error"]:
        print(f"[!] {result['error']}", file=sys.stderr)
        sys.exit(1)

    decoded  = result["decoded"]
    findings = result["findings"]
    header   = decoded["header"]
    payload  = decoded["payload"]

    print(f"\n  alg : {header.get('alg', 'N/A')}")
    print(f"  typ : {header.get('typ', 'N/A')}")
    if "kid" in header:
        print(f"  kid : {header['kid']}")
    print()

    if findings:
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
            print(f"  [{f.severity:<8}] {f.vuln_id}  {f.title}")
        print()

    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    summary = "  ".join(f"{s}: {counts[s]}" for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] if s in counts)
    print(f"  {len(findings)} finding(s)  —  {summary or 'none'}")

    if not args.no_report:
        preview = token[:40] + "..." if len(token) > 40 else token
        report = generate_html(result, preview)
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"\n  report → {args.output}")

    critical = counts.get("CRITICAL", 0)
    high     = counts.get("HIGH", 0)
    sys.exit(1 if (critical + high) > 0 else 0)


if __name__ == "__main__":
    main()
