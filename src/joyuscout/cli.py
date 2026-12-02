from __future__ import annotations

import argparse
import datetime as dt
import signal
import sys
import time
from dataclasses import asdict

from .alerts import Alerter, Finding
from .config import BANNER, NAME, VERSION
from .report import write_reports
from .scanner import run_scan

STOP = False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="joyuscout",
        description=f"{NAME} - generic PHP/web vulnerability watch with alerts and clear reports",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog="Authorized use only. JoyuScout performs non-destructive checks and does not exploit targets.",
    )
    p.add_argument("command", nargs="?", choices=["scan", "monitor"], help="scan = single cycle, monitor = continuous loop")
    p.add_argument("-t", "--target", default=None, help="Target base URL (e.g. https://example.com)")
    p.add_argument("-i", "--interval", type=float, default=15, help="Minutes between scans in monitor mode")
    p.add_argument("--intel-interval", type=float, default=360, help="Minutes between threat-intelligence refreshes")
    p.add_argument("--timeout", type=int, default=15, help="HTTP/TLS timeout in seconds")
    p.add_argument("--intel-timeout", type=int, default=20, help="Threat-intelligence timeout in seconds")
    p.add_argument("--once", action="store_true", help="Run a single scan cycle and exit")
    p.add_argument("--skip-intel", action="store_true", help="Skip external threat-intelligence sources")
    p.add_argument("--insecure", action="store_true", default=True, help="Do not verify TLS certificates (useful in labs)")
    p.add_argument("--verify-tls", action="store_false", dest="insecure", help="Verify TLS certificates")
    p.add_argument("--notify", action="store_true", help="Send desktop notifications via notify-send")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p.add_argument("-v", "--verbose", action="store_true", help="Show detailed live output (default: progress bar + summary)")
    p.add_argument("--repeat-alerts", action="store_true", help="Repeat alerts already seen in this run")
    p.add_argument("-o", "--output-dir", default="./reports", help="Output directory for reports/logs")
    p.add_argument("--formats", default="html,json,md", help="Comma-separated report formats: html,json,md")
    p.add_argument("--log-file", default=None, help="Custom log file path")
    p.add_argument("--jsonl-file", default=None, help="Custom JSONL findings path")
    p.add_argument("--report-file", default=None, help="Custom report base path (without extension)")
    p.add_argument("--version", action="store_true", help="Show version and exit")
    return p


def print_banner() -> None:
    print(BANNER)
    print(f"  by joyu  |  {NAME} v{VERSION}")
    print("  Authorized use only. Non-destructive security checks.\n")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()

    # Suppress noisy urllib3 insecure warnings in lab/default mode
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except Exception:
        pass

    if not argv:
        print_banner()
        parser.print_help()
        print("\nQuick examples:")
        print("  joyuscout scan -t https://example.com --once")
        print("  joyuscout monitor -t https://example.com -i 15 --intel-interval 360")
        print("  joyuscout scan -t https://example.com --once --skip-intel -o ./reports")
        return 0

    args = parser.parse_args(argv)
    if args.version:
        print(f"{NAME} {VERSION}")
        return 0

    args.quiet = not args.verbose
    print_banner()

    if not args.target:
        parser.error("You must provide --target URL (e.g. -t https://example.com)")

    if args.command == "scan":
        args.once = True
    elif args.command == "monitor":
        args.once = False

    args.formats_list = [f.strip().lower() for f in args.formats.split(",") if f.strip()]

    alerter = Alerter(args)
    alerter.log(f"{NAME} v{VERSION} started")
    alerter.log(f"Target: {args.target} | interval: {args.interval} min | intel: {args.intel_interval} min | once: {args.once}")
    alerter.log(f"Report formats: {', '.join(args.formats_list)} | output: {alerter.out}")

    def handle_sig(_sig, _frm):
        global STOP
        STOP = True
        alerter.log("Signal received, finishing after current cycle...", "WARN")

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    intel_state = {"last": 0.0}
    while not STOP:
        started = time.time()
        try:
            run_scan(args, alerter, intel_state)
            meta = {
                "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                "target": args.target,
                "tool": NAME,
                "version": VERSION,
            }
            findings = [asdict(f) for f in alerter.findings]
            paths = write_reports(findings, alerter.report_base, meta, args.formats_list)
            msg = "Reports generated: " + ", ".join(f"{k}={v}" for k, v in paths.items())
            alerter.log(msg)
            if alerter.quiet:
                print(f"  {msg}")
        except Exception as e:
            alerter.alert(Finding(
                fid="JOYU-RUNTIME-ERR", severity="HIGH", title="Unhandled error during scan",
                description="The scan cycle failed with an unhandled exception.",
                impact="Partial scan visibility may have been lost.",
                evidence=str(e)[:500], remediation="Check logs, parameters, and connectivity; run with --once -v to debug.",
                target=args.target, source="runtime",
            ))
        if args.once or STOP:
            break
        sleep_s = max(5, int(args.interval * 60 - (time.time() - started)))
        alerter.log(f"Waiting {sleep_s}s until next scan...")
        for _ in range(sleep_s):
            if STOP:
                break
            time.sleep(1)

    meta = {"generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"), "target": args.target, "tool": NAME, "version": VERSION}
    findings = [asdict(f) for f in alerter.findings]
    paths = write_reports(findings, alerter.report_base, meta, args.formats_list)
    alerter.print_summary()
    final_msg = "Done. Reports: " + ", ".join(f"{k}={v}" for k, v in paths.items())
    alerter.log(final_msg)
    if alerter.quiet:
        print(f"  {final_msg}")
        print(f"  Detailed log: {alerter.log_path}")
        print(f"  Findings JSONL: {alerter.jsonl_path}")
    return 0
