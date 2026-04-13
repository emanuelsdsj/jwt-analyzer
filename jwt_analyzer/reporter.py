import html
import json
from datetime import datetime

SEVERITY_COLOR = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e74c3c",
    "MEDIUM":   "#e67e22",
    "LOW":      "#f1c40f",
    "INFO":     "#3498db",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _badge(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, "#888")
    return f'<span class="badge" style="background:{color}">{html.escape(severity)}</span>'


def generate_html(result: dict, token_preview: str) -> str:
    decoded = result.get("decoded") or {}
    findings = result.get("findings", [])
    error = result.get("error")

    header  = decoded.get("header", {})
    payload = decoded.get("payload", {})
    sig     = decoded.get("signature", "")

    by_sev = {}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    counts = {s: len(by_sev.get(s, [])) for s in SEVERITY_ORDER}
    total  = len(findings)
    now    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Findings table rows
    rows = ""
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.vuln_id)):
        rows += f"""
        <tr>
            <td>{_badge(f.severity)}</td>
            <td><code class="vid">{html.escape(f.vuln_id)}</code></td>
            <td>
                <strong>{html.escape(f.title)}</strong>
                <small class="desc">{html.escape(f.description)}</small>
            </td>
            <td><code class="evidence">{html.escape(f.evidence)}</code></td>
            <td><small>{html.escape(f.recommendation)}</small></td>
        </tr>"""

    header_json  = html.escape(json.dumps(header,  indent=2))
    payload_json = html.escape(json.dumps(payload, indent=2))

    summary_cards = ""
    for sev, color in SEVERITY_COLOR.items():
        c = counts.get(sev, 0)
        summary_cards += f"""
        <div class="summary-card">
            <div class="count" style="color:{color}">{c}</div>
            <div class="label">{sev}</div>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>jwt-analyzer report</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #c9d1d9; padding: 2rem; }}
    header {{ border-bottom: 1px solid #30363d; padding-bottom: 1.5rem; margin-bottom: 2rem; }}
    header h1 {{ font-size: 1.6rem; color: #58a6ff; }}
    header p  {{ color: #8b949e; font-size: 0.85rem; margin-top: 0.3rem; }}
    .summary {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
    .summary-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem 1.5rem; min-width: 100px; text-align: center; }}
    .summary-card .count {{ font-size: 2rem; font-weight: 700; line-height: 1; }}
    .summary-card .label {{ font-size: 0.72rem; color: #8b949e; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 0.3rem; }}
    .count-total {{ color: #c9d1d9; }}
    .section-title {{ color: #8b949e; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.5px; margin: 2rem 0 0.75rem; }}
    .token-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 2rem; }}
    @media (max-width: 800px) {{ .token-grid {{ grid-template-columns: 1fr; }} }}
    .token-box {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem; }}
    .token-box h3 {{ font-size: 0.78rem; color: #8b949e; text-transform: uppercase; letter-spacing: 0.4px; margin-bottom: 0.5rem; }}
    pre {{ font-family: 'Cascadia Code','Fira Code',Consolas,monospace; font-size: 0.8rem; white-space: pre-wrap; word-break: break-all; color: #e6edf3; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.875rem; }}
    thead th {{ background: #161b22; border: 1px solid #30363d; padding: 0.6rem 1rem; text-align: left; color: #8b949e; font-weight: 600; text-transform: uppercase; font-size: 0.72rem; letter-spacing: 0.4px; }}
    tbody tr {{ border: 1px solid #21262d; }}
    tbody tr:hover {{ background: #161b22; }}
    tbody td {{ padding: 0.75rem 1rem; vertical-align: top; border: 1px solid #21262d; }}
    .badge {{ display: inline-block; padding: 0.2rem 0.55rem; border-radius: 4px; font-size: 0.72rem; font-weight: 700; color: #fff; letter-spacing: 0.3px; }}
    .vid {{ font-size: 0.72rem; color: #58a6ff; background: #0d1117; padding: 0.1rem 0.4rem; border-radius: 3px; border: 1px solid #30363d; font-family: monospace; }}
    .evidence {{ font-size: 0.75rem; color: #79c0ff; background: #0d1117; padding: 0.2rem 0.4rem; border-radius: 3px; font-family: monospace; display: block; margin-top: 0.3rem; }}
    .desc {{ color: #8b949e; display: block; margin-top: 0.3rem; line-height: 1.5; font-size: 0.82rem; }}
    .no-findings {{ text-align: center; padding: 3rem; color: #3fb950; font-size: 1.1rem; }}
    .error-box {{ background: #2d1b1b; border: 1px solid #c0392b; border-radius: 8px; padding: 1rem; color: #e74c3c; margin-bottom: 1.5rem; }}
    footer {{ margin-top: 2rem; color: #484f58; font-size: 0.75rem; border-top: 1px solid #21262d; padding-top: 1rem; }}
  </style>
</head>
<body>
  <header>
    <h1>jwt-analyzer</h1>
    <p>Token: <code>{html.escape(token_preview)}</code> &nbsp;&middot;&nbsp; {now}</p>
  </header>

  {'<div class="error-box">Decode error: ' + html.escape(error) + '</div>' if error else ''}

  <div class="summary">
    <div class="summary-card">
      <div class="count count-total">{total}</div>
      <div class="label">Total</div>
    </div>
    {summary_cards}
  </div>

  <p class="section-title">Token structure</p>
  <div class="token-grid">
    <div class="token-box">
      <h3>Header</h3>
      <pre>{header_json}</pre>
    </div>
    <div class="token-box">
      <h3>Payload</h3>
      <pre>{payload_json}</pre>
    </div>
    <div class="token-box" style="grid-column: 1 / -1">
      <h3>Signature (hex)</h3>
      <pre>{html.escape(sig)}</pre>
    </div>
  </div>

  <p class="section-title">Findings</p>
  {'<table><thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>' + rows + '</tbody></table>' if findings else '<div class="no-findings">No findings.</div>'}

  <footer>jwt-analyzer &nbsp;&middot;&nbsp; github.com/emanuelsdsj</footer>
</body>
</html>"""
