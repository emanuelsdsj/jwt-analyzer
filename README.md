# jwt-analyzer

Decode and analyze JWTs for security vulnerabilities — alg:none, weak secrets, algorithm confusion, dangerous claims, header injection.

I've seen a lot of JWT misconfigurations in payment systems and APIs. Most of them aren't exotic — missing `exp`, secrets that are literally the word "secret", tokens that live for 30 days. This tool catches those plus the more interesting attacks.

## what it checks

| ID | Severity | Check |
|---|---|---|
| ALG-001 | CRITICAL | `alg: none` — signature bypass |
| HMAC-001 | CRITICAL | Weak HMAC secret (brute force wordlist) |
| CONF-001 | HIGH | Algorithm confusion indicators (RS256 → HS256) |
| HDR-001 | CRITICAL | `jku` header — attacker-controlled JWKS URL |
| HDR-002 | CRITICAL | `x5u` header — attacker-controlled cert URL |
| HDR-003 | CRITICAL | `jwk` header — embedded attacker-supplied key |
| HDR-004 | CRITICAL | SQL injection pattern in `kid` |
| HDR-005 | CRITICAL | Path traversal in `kid` |
| CLAIM-001 | HIGH | Missing `exp` — token never expires |
| CLAIM-002 | INFO | Token is expired (server may not be checking) |
| CLAIM-003 | MEDIUM | Lifetime > 7 days |
| CLAIM-006 | MEDIUM | Token issued over a year ago |
| CLAIM-007 | HIGH | Sensitive data in payload (password, api_key, etc.) |
| CLAIM-008 | LOW | Missing `iss` (issuer) |
| CLAIM-009 | LOW | Missing `aud` (audience) |
| CLAIM-010 | INFO | Privileged role/scope (admin, root, superuser) |

## usage

```bash
# analyze a token and generate HTML report
python main.py <token>

# custom output path
python main.py <token> --output results.html

# terminal output only
python main.py <token> --no-report

# read from stdin
echo "<token>" | python main.py -
```

**Exit code 1** if any CRITICAL or HIGH findings — CI-friendly.

## example output

```
  alg : HS256
  typ : JWT

  [CRITICAL ] HMAC-001  Weak secret cracked: 'secret'
  [HIGH     ] CLAIM-001  Missing 'exp' claim — token never expires
  [LOW      ] CLAIM-008  Missing 'iss' (issuer) claim

  3 finding(s)  —  CRITICAL: 1  HIGH: 1  LOW: 1
```

The HTML report shows the decoded header/payload alongside all findings.

## requirements

Python 3.10+. No external dependencies — stdlib only.

## run the examples

```bash
PYTHONPATH=. python3 examples/sample_tokens.py
```

## notes on the weak secret check

The wordlist is intentionally small — it's meant to catch obvious mistakes (the word "secret", "password", "changeme", common framework defaults), not replace hashcat. If you want serious offline cracking, export the token and use a proper tool with rockyou.

## what's next

- [ ] JWKS endpoint fetcher to verify key rotation
- [ ] `--wordlist` flag for custom secret lists  
- [ ] Batch mode: scan multiple tokens from a file
- [ ] JWE (encrypted JWT) detection
