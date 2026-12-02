from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import SEVERITY_COLORS, SEVERITY_ICONS, SEVERITY_ORDER


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class Finding:
    fid: str
    severity: str
    title: str
    description: str
    impact: str = ""
    evidence: str = ""
    remediation: str = ""
    source: str = "local-check"
    target: str = ""
    timestamp: str = field(default_factory=now_iso)
    refs: list[str] = field(default_factory=list)

    def key(self) -> str:
        raw = f"{self.fid}|{self.title}|{self.target}|{self.evidence}"
        return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()


def _c(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


class Alerter:
    def __init__(self, settings: Any):
        self.settings = settings
        self.use_color = sys.stdout.isatty() and not getattr(settings, "no_color", False)
        self.quiet = bool(getattr(settings, "quiet", False)) and not bool(getattr(settings, "verbose", False))
        self.out = Path(settings.output_dir).expanduser().resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_path = Path(settings.log_file) if settings.log_file else self.out / f"joyuscout_{stamp}.log"
        self.jsonl_path = Path(settings.jsonl_file) if settings.jsonl_file else self.out / f"joyuscout_{stamp}.jsonl"
        self.report_base = Path(settings.report_file).with_suffix("") if settings.report_file else self.out / f"joyuscout_{stamp}"
        for p in [self.log_path, self.jsonl_path]:
            p.parent.mkdir(parents=True, exist_ok=True)
        self.findings: list[Finding] = []
        self.seen: set[str] = set()
        self._progress_last = -1

    def _write(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(text)

    def log(self, msg: str, level: str = "INFO") -> None:
        ts = now_iso()
        line = f"[{ts}] [{level}] {msg}"
        self._write(self.log_path, line + "\n")
        if not self.quiet:
            print(line)

    def progress(self, current: int, total: int, label: str = "") -> None:
        if not self.quiet:
            return
        total = max(total, 1)
        pct = min(max(int(current * 100 / total), 0), 100)
        if pct == self._progress_last and current != total:
            return
        self._progress_last = pct
        width = 28
        filled = int(width * pct / 100)
        bar = "#" * filled + "-" * (width - filled)
        msg = f"\r  [{bar}] {pct:3d}% {label[:45]:<45}"
        sys.stdout.write(msg)
        sys.stdout.flush()
        if current >= total:
            sys.stdout.write("\n")
            sys.stdout.flush()

    def alert(self, finding: Finding) -> None:
        finding.severity = finding.severity.upper()
        if finding.severity not in SEVERITY_ORDER:
            finding.severity = "MEDIUM"
        k = finding.key()
        if k in self.seen and not self.settings.repeat_alerts:
            return
        self.seen.add(k)
        self.findings.append(finding)

        sev = finding.severity
        icon = SEVERITY_ICONS.get(sev, "[! ]")
        label = _c(f" {icon} ALERT {sev} ", SEVERITY_COLORS.get(sev, "1;95"), self.use_color)
        border = _c("─" * 78, "1;90", self.use_color)
        lines = [
            border,
            f"{label} {finding.title}",
            f"  ID:          {finding.fid}",
            f"  Time:        {finding.timestamp}",
            f"  Target:      {finding.target}",
            f"  Source:      {finding.source}",
            f"  Description: {finding.description}",
        ]
        if finding.impact:
            lines.append(f"  Impact:      {finding.impact}")
        if finding.evidence:
            lines.append(f"  Evidence:    {finding.evidence}")
        if finding.remediation:
            lines.append(f"  Remediation: {finding.remediation}")
        if finding.refs:
            lines.append("  References:")
            for r in finding.refs:
                lines.append(f"    - {r}")
        lines.append(border)
        block = "\n".join(lines)
        self._write(self.log_path, block + "\n")
        self._write(self.jsonl_path, json.dumps(asdict(finding), ensure_ascii=False) + "\n")
        if not self.quiet:
            print(block)

        if self.settings.notify and shutil.which("notify-send"):
            urgency = "critical" if sev in {"CRITICAL", "HIGH"} else "normal"
            subprocess.run(
                ["notify-send", "-u", urgency, f"[{sev}] JoyuScout: {finding.title[:80]}", finding.description[:240]],
                check=False,
            )

    def summary_counts(self) -> dict[str, int]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def print_summary(self) -> None:
        counts = self.summary_counts()
        border = _c("=" * 78, "1;90", self.use_color)
        print(border)
        print(_c(" FINDINGS SUMMARY ", "1;97;44", self.use_color))
        total = len(self.findings)
        for sev in SEVERITY_ORDER:
            n = counts.get(sev, 0)
            label = _c(f"{sev:<8}", SEVERITY_COLORS.get(sev, "1;37"), self.use_color)
            print(f"  {label}: {n}")
        print(f"  {'TOTAL':<8}: {total}")
        print(border)
