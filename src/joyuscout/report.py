from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .config import NAME, SEVERITY_ORDER, VERSION


def _esc(s: Any) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def _summary(findings: list[dict]) -> dict[str, int]:
    s = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        s[sev] = s.get(sev, 0) + 1
    return s


def write_json(findings: list[dict], report_base: Path, meta: dict) -> Path:
    path = report_base.with_suffix(".json")
    payload = {"meta": meta, "summary": _summary(findings), "total": len(findings), "findings": findings}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def write_md(findings: list[dict], report_base: Path, meta: dict) -> Path:
    path = report_base.with_suffix(".md")
    summary = _summary(findings)
    lines = [
        f"# {NAME} - Vulnerability Report",
        "",
        f"- **Generated**: {meta.get('generated_at','')}",
        f"- **Target**: {meta.get('target','')}",
        f"- **Version**: {VERSION}",
        f"- **Total findings**: {len(findings)}",
        "",
        "## Severity summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {summary.get(sev,0)} |")
    lines += ["", "## Findings", ""]
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER.get(x.get("severity","INFO"), 9), x.get("title",""))):
        lines.append(f"### [{f.get('severity')}] {f.get('title')}")
        lines.append("")
        lines.append(f"- **ID**: `{f.get('fid','')}`")
        lines.append(f"- **Target**: `{f.get('target','')}`")
        lines.append(f"- **Source**: {f.get('source','')}")
        lines.append(f"- **Time**: {f.get('timestamp','')}")
        lines.append(f"- **Description**: {f.get('description','')}")
        if f.get("impact"):
            lines.append(f"- **Impact**: {f.get('impact')}")
        if f.get("evidence"):
            lines.append(f"- **Evidence**: `{f.get('evidence')}`")
        if f.get("remediation"):
            lines.append(f"- **Remediation**: {f.get('remediation')}")
        refs = f.get("refs") or []
        if refs:
            lines.append("- **References**:")
            for r in refs:
                lines.append(f"  - {r}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_html(findings: list[dict], report_base: Path, meta: dict) -> Path:
    path = report_base.with_suffix(".html")
    summary = _summary(findings)
    rows = []
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER.get(x.get("severity","INFO"), 9), x.get("timestamp",""))):
        sev = _esc(f.get("severity", "INFO"))
        refs = f.get("refs") or []
        refs_html = "".join(f'<li><a href="{_esc(r)}" target="_blank" rel="noopener">{_esc(r)}</a></li>' for r in refs)
        refs_block = f'<ul class="refs">{refs_html}</ul>' if refs else '<span class="muted">-</span>'
        rows.append(f"""
        <article class="card sev-{sev}" data-severity="{sev}">
          <div class="card-head">
            <span class="badge badge-{sev}">{sev}</span>
            <h3>{_esc(f.get('title'))}</h3>
          </div>
          <div class="meta">
            <div><span class="k">ID</span><span class="v"><code>{_esc(f.get('fid'))}</code></span></div>
            <div><span class="k">Target</span><span class="v"><code>{_esc(f.get('target'))}</code></span></div>
            <div><span class="k">Source</span><span class="v">{_esc(f.get('source'))}</span></div>
            <div><span class="k">Time</span><span class="v">{_esc(f.get('timestamp'))}</span></div>
          </div>
          <div class="section"><div class="k">Description</div><div class="v">{_esc(f.get('description'))}</div></div>
          <div class="section"><div class="k">Impact</div><div class="v">{_esc(f.get('impact') or 'Not specified')}</div></div>
          <div class="section"><div class="k">Evidence</div><pre>{_esc(f.get('evidence') or '-')}</pre></div>
          <div class="section"><div class="k">Remediation</div><div class="v">{_esc(f.get('remediation') or '-')}</div></div>
          <div class="section"><div class="k">References</div><div class="v">{refs_block}</div></div>
        </article>""")

    cards = []
    for sev in SEVERITY_ORDER:
        n = summary.get(sev, 0)
        cards.append(f'<div class="sum sum-{sev}"><div class="n">{n}</div><div class="l">{sev}</div></div>')

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(NAME)} Report</title>
<style>
:root{{--bg:#0b1220;--panel:#121b2f;--panel2:#18233d;--text:#e6edf7;--muted:#93a4bf;--border:#24324f;
--CRITICAL:#dc2626;--HIGH:#ea580c;--MEDIUM:#d97706;--LOW:#0891b2;--INFO:#16a34a}}
*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,Segoe UI,Arial,sans-serif;background:linear-gradient(180deg,#09101d,#0f172a);color:var(--text)}}
.wrap{{max-width:1200px;margin:0 auto;padding:24px}}
header{{background:linear-gradient(135deg,#13203a,#1e293b);border:1px solid var(--border);border-radius:16px;padding:24px;margin-bottom:18px}}
h1{{margin:0 0 6px;font-size:28px}} .sub{{color:var(--muted)}}
.grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0}}
.sum{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px;text-align:center}}
.sum .n{{font-size:28px;font-weight:800}} .sum .l{{font-size:12px;color:var(--muted);letter-spacing:.5px}}
.sum-CRITICAL .n{{color:var(--CRITICAL)}} .sum-HIGH .n{{color:var(--HIGH)}} .sum-MEDIUM .n{{color:var(--MEDIUM)}} .sum-LOW .n{{color:var(--LOW)}} .sum-INFO .n{{color:var(--INFO)}}
.toolbar{{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 18px}}
button{{background:var(--panel2);color:var(--text);border:1px solid var(--border);padding:8px 12px;border-radius:8px;cursor:pointer}}
button.active{{outline:2px solid #60a5fa}}
.meta-box{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:14px}}
.meta-box div{{background:rgba(255,255,255,.03);padding:10px;border-radius:8px;border:1px solid var(--border)}}
.meta-box .k{{display:block;color:var(--muted);font-size:11px;text-transform:uppercase}} .meta-box .v{{font-size:13px;word-break:break-word}}
.card{{background:var(--panel);border:1px solid var(--border);border-left:5px solid var(--INFO);border-radius:14px;padding:18px;margin:14px 0}}
.sev-CRITICAL{{border-left-color:var(--CRITICAL)}} .sev-HIGH{{border-left-color:var(--HIGH)}} .sev-MEDIUM{{border-left-color:var(--MEDIUM)}} .sev-LOW{{border-left-color:var(--LOW)}} .sev-INFO{{border-left-color:var(--INFO)}}
.card-head{{display:flex;gap:12px;align-items:center;margin-bottom:12px}} .card-head h3{{margin:0;font-size:18px}}
.badge{{font-size:11px;font-weight:800;padding:4px 8px;border-radius:999px;color:#fff}}
.badge-CRITICAL{{background:var(--CRITICAL)}} .badge-HIGH{{background:var(--HIGH)}} .badge-MEDIUM{{background:var(--MEDIUM)}} .badge-LOW{{background:var(--LOW)}} .badge-INFO{{background:var(--INFO)}}
.meta{{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:10px}}
.meta .k,.section .k{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.4px;margin-bottom:4px}}
.meta .v{{font-size:13px;word-break:break-word}} .section{{margin-top:10px}}
pre{{margin:0;white-space:pre-wrap;word-break:break-word;background:#0b1220;border:1px solid var(--border);padding:10px;border-radius:8px;color:#cbd5e1;font-size:12px}}
.refs{{margin:0;padding-left:18px}} a{{color:#7dd3fc}} .muted{{color:var(--muted)}} code{{background:#0b1220;padding:1px 5px;border-radius:4px}}
.footer{{color:var(--muted);font-size:12px;margin:24px 0 8px;text-align:center}}
@media (max-width:900px){{.grid{{grid-template-columns:repeat(2,1fr)}} .meta-box,.meta{{grid-template-columns:1fr 1fr}}}}
@media (max-width:600px){{.grid,.meta-box,.meta{{grid-template-columns:1fr}}}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{_esc(NAME)} — Vulnerability Report</h1>
    <div class="sub">Non-destructive security checks with clear alerts and reports</div>
    <div class="meta-box">
      <div><span class="k">Generated</span><div class="v">{_esc(meta.get('generated_at',''))}</div></div>
      <div><span class="k">Target</span><div class="v">{_esc(meta.get('target',''))}</div></div>
      <div><span class="k">Version</span><div class="v">{_esc(VERSION)}</div></div>
      <div><span class="k">Total findings</span><div class="v">{len(findings)}</div></div>
    </div>
  </header>
  <div class="grid">{''.join(cards)}</div>
  <div class="toolbar">
    <button class="active" data-filter="ALL" onclick="filter('ALL',this)">All</button>
    <button data-filter="CRITICAL" onclick="filter('CRITICAL',this)">Critical</button>
    <button data-filter="HIGH" onclick="filter('HIGH',this)">High</button>
    <button data-filter="MEDIUM" onclick="filter('MEDIUM',this)">Medium</button>
    <button data-filter="LOW" onclick="filter('LOW',this)">Low</button>
    <button data-filter="INFO" onclick="filter('INFO',this)">Info</button>
  </div>
  <div id="findings">{''.join(rows) if rows else '<p class="muted">No findings recorded.</p>'}</div>
  <div class="footer">{_esc(NAME)} { _esc(VERSION) } — Authorized use only. Validate findings before reporting.</div>
</div>
<script>
function filter(sev, btn){{
  document.querySelectorAll('button[data-filter]').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c=>{{
    c.style.display = (sev==='ALL' || c.dataset.severity===sev) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""
    path.write_text(html_doc, encoding="utf-8")
    return path


def write_reports(findings: list[dict], report_base: Path, meta: dict, formats: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    fmts = {f.lower().strip() for f in formats}
    if "json" in fmts:
        out["json"] = str(write_json(findings, report_base, meta))
    if "md" in fmts or "markdown" in fmts:
        out["md"] = str(write_md(findings, report_base, meta))
    if "html" in fmts:
        out["html"] = str(write_html(findings, report_base, meta))
    return out
