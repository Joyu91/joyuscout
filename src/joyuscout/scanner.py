from __future__ import annotations

import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from html import unescape
from typing import Any

from .alerts import Alerter, Finding
from .config import USER_AGENT
from .intel import check_intel

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None


def http_get(url: str, timeout: int, headers: dict[str, str] | None = None, insecure: bool = True) -> tuple[int, dict[str, str], str, bytes]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    if requests is not None:
        r = requests.get(url, headers=hdrs, timeout=timeout, verify=not insecure, allow_redirects=True)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text, r.content
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    ctx = None
    if insecure and url.lower().startswith("https://"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body.decode("utf-8", "replace"), body
    except urllib.error.HTTPError as e:
        body = e.read() if hasattr(e, "read") else b""
        hs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, hs, body.decode("utf-8", "replace"), body


def normalize_target(target: str) -> str:
    t = target.strip()
    if not re.match(r"^https?://", t, re.I):
        t = "https://" + t
    return t.rstrip("/")


def _run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, ((p.stdout or "") + ("\n" + p.stderr if p.stderr else "")).strip()
    except Exception as e:
        return 127, str(e)


def check_reachability(target: str, alerter: Alerter, args: Any) -> dict[str, Any]:
    ctx: dict[str, Any] = {"reachable": False}
    try:
        status, headers, text, _ = http_get(target + "/", args.timeout, insecure=args.insecure)
        ctx.update({"reachable": True, "status": status, "headers": headers, "body": text})
        alerter.log(f"Target reachable: {target} (HTTP {status})")
        if status >= 500:
            alerter.alert(Finding(
                fid="WEB-HTTP-500", severity="MEDIUM", target=target,
                title="Target returns server error",
                description="The main page returns a 5xx status code.",
                impact="May indicate misconfiguration, instability, or information leakage through error handling.",
                evidence=f"GET {target}/ -> HTTP {status}",
                remediation="Review server/app logs and disable verbose error output in production.",
            ))
    except Exception as e:
        alerter.alert(Finding(
            fid="WEB-NET-001", severity="HIGH", target=target,
            title="Target unreachable",
            description="Could not connect to the target during the scan.",
            impact="Security posture cannot be verified; may indicate outage or network filtering.",
            evidence=str(e),
            remediation="Verify DNS, network connectivity, firewall/WAF, and service availability.",
        ))
    return ctx


def detect_tech(target: str, headers: dict[str, str], body: str, alerter: Alerter, args: Any) -> dict[str, Any]:
    detected: dict[str, Any] = {"php_version": None, "server": headers.get("server")}
    candidates: list[str] = []

    # Headers
    xpb = headers.get("x-powered-by", "")
    if xpb:
        m = re.search(r"PHP/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", xpb, re.I)
        if m:
            candidates.append(m.group(1))
        alerter.alert(Finding(
            fid="PHP-XPOWEREDBY", severity="LOW", target=target,
            title="X-Powered-By header exposes technology",
            description="The server reveals technology details via X-Powered-By.",
            impact="Helps attackers fingerprint the stack and select targeted exploits.",
            evidence=f"X-Powered-By: {xpb}",
            remediation="Disable expose_php / remove X-Powered-By in PHP and web server config.",
            refs=["https://www.php.net/manual/en/ini.core.php#ini.expose-php"],
        ))

    server = headers.get("server", "")
    if server and re.search(r"[0-9]", server):
        alerter.alert(Finding(
            fid="WEB-SERVER-VERSION", severity="LOW", target=target,
            title="Server header exposes version information",
            description="The Server header appears to include version details.",
            impact="Facilitates targeted reconnaissance.",
            evidence=f"Server: {server}",
            remediation="Configure the web server to minimize version disclosure.",
        ))

    # Body hints
    for m in re.finditer(r"PHP/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", body, re.I):
        candidates.append(m.group(1))

    # Common probe
    for path in ["/phpinfo.php", "/info.php"]:
        try:
            s, _, text, _ = http_get(target + path, args.timeout, insecure=args.insecure)
            if s == 200 and "php version" in text.lower():
                m = re.search(r"PHP Version\s*</td>\s*<td[^>]*>\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.I)
                if m:
                    candidates.append(m.group(1))
        except Exception:
            pass

    if candidates:
        # pick most frequent
        counts: dict[str, int] = {}
        for v in candidates:
            counts[v] = counts.get(v, 0) + 1
        phpv = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        detected["php_version"] = phpv
        alerter.alert(Finding(
            fid="PHP-VERSION-DETECTED", severity="INFO", target=target,
            title="PHP version detected (heuristic)",
            description="A possible PHP version was detected from public responses.",
            impact="Outdated PHP versions may contain known vulnerabilities.",
            evidence=f"Possible PHP version: {phpv}",
            remediation="Verify manually and keep PHP on a supported, patched version.",
            refs=["https://www.php.net/supported-versions.php", "https://www.php.net/releases/"],
        ))
    else:
        alerter.log("PHP version not detected from public signals.")

    return detected


def check_security_headers(target: str, headers: dict[str, str], alerter: Alerter) -> None:
    required = {
        "strict-transport-security": ("MEDIUM", "Missing HSTS header", "Without HSTS, browsers may allow downgrade/HTTP scenarios.", "Harden transport security; may enable downgrade attacks in some scenarios.", "Enable HTTPS and configure Strict-Transport-Security with an appropriate max-age."),
        "content-security-policy": ("LOW", "Missing Content-Security-Policy", "No CSP header found.", "Increases impact of XSS/content injection.", "Define a restrictive CSP adapted to the application."),
        "x-frame-options": ("LOW", "Missing X-Frame-Options", "No X-Frame-Options header found.", "May increase clickjacking risk if frame-ancestors is not set.", "Set X-Frame-Options: SAMEORIGIN or use CSP frame-ancestors."),
        "x-content-type-options": ("LOW", "Missing X-Content-Type-Options", "No X-Content-Type-Options header found.", "Browsers may MIME-sniff responses.", "Set X-Content-Type-Options: nosniff."),
        "referrer-policy": ("LOW", "Missing Referrer-Policy", "No Referrer-Policy header found.", "Sensitive URLs may leak via Referer.", "Set an appropriate Referrer-Policy (e.g., strict-origin-when-cross-origin)."),
        "permissions-policy": ("INFO", "Missing Permissions-Policy", "No Permissions-Policy header found.", "Browser capabilities not explicitly restricted.", "Set Permissions-Policy to disable unused browser features."),
    }
    for h, (sev, title, desc, impact, rem) in required.items():
        if h not in headers:
            alerter.alert(Finding(fid=f"WEB-HDR-{h.upper().replace('-', '_')}", severity=sev, target=target, title=title, description=desc, impact=impact, evidence=f"Missing header in response from {target}/: {h}", remediation=rem))


def check_cookie_flags(headers: dict[str, str], target: str, alerter: Alerter) -> None:
    sc = headers.get("set-cookie", "")
    if not sc:
        return
    low = sc.lower()
    if "httponly" not in low:
        alerter.alert(Finding(fid="WEB-COOKIE-HTTPONLY", severity="MEDIUM", target=target, title="Cookie missing HttpOnly flag", description="A Set-Cookie header lacks HttpOnly.", impact="Cookie theft is easier if XSS exists.", evidence=f"Set-Cookie: {sc[:180]}", remediation="Set HttpOnly, Secure, and appropriate SameSite on session cookies."))
    if target.startswith("https://") and "secure" not in low:
        alerter.alert(Finding(fid="WEB-COOKIE-SECURE", severity="MEDIUM", target=target, title="Cookie missing Secure flag over HTTPS", description="A Set-Cookie header lacks Secure on an HTTPS site.", impact="Cookie may be sent over HTTP in downgrade/mixed scenarios.", evidence=f"Set-Cookie: {sc[:180]}", remediation="Set the Secure flag on cookies over HTTPS."))
    if "samesite" not in low:
        alerter.alert(Finding(fid="WEB-COOKIE-SAMESITE", severity="LOW", target=target, title="Cookie missing SameSite attribute", description="A Set-Cookie header lacks SameSite.", impact="May increase CSRF exposure in some scenarios.", evidence=f"Set-Cookie: {sc[:180]}", remediation="Set SameSite=Lax or Strict depending on compatibility."))


def check_sensitive_paths(target: str, alerter: Alerter, args: Any) -> None:
    checks = [
        ("/.env", "HIGH", "Exposed .env file", "Environment files often contain secrets and credentials.", "Credential/API key compromise.", "Block dotfiles in web server config; never store .env in docroot."),
        ("/.git/config", "HIGH", "Exposed Git repository config", "May leak source repository structure and remotes.", "Source code disclosure and recon.", "Block /.git access and do not deploy VCS metadata to docroot."),
        ("/composer.json", "MEDIUM", "Exposed composer.json", "Reveals PHP dependencies and project metadata.", "Dependency fingerprinting for known-vuln targeting.", "Block access to composer files if not required publicly."),
        ("/composer.lock", "MEDIUM", "Exposed composer.lock", "Reveals exact dependency versions.", "Precise dependency vulnerability mapping.", "Block access to composer.lock in production."),
        ("/phpinfo.php", "HIGH", "Exposed phpinfo()", "phpinfo exposes detailed PHP configuration.", "Full environment disclosure (paths, modules, config).", "Remove phpinfo files from production."),
        ("/info.php", "HIGH", "Exposed PHP info page", "Info pages often expose phpinfo().", "Environment/config disclosure.", "Remove debug/info pages from production."),
        ("/server-status", "MEDIUM", "Server status endpoint exposed", "May reveal request and server internals.", "Operational information leakage.", "Restrict server-status to trusted IPs or disable."),
        ("/.DS_Store", "LOW", "Exposed .DS_Store file", "May leak directory/file names.", "Reconnaissance aid.", "Remove .DS_Store files and block them in web server config."),
        ("/error_log", "MEDIUM", "Exposed error_log file", "Application/server logs may leak sensitive info.", "Information disclosure, credentials/paths leakage.", "Store logs outside docroot and block access."),
        ("/config.php.bak", "HIGH", "Exposed config backup", "Backup config files may contain secrets.", "Credential/config compromise.", "Remove backup files from docroot; block backup extensions."),
        ("/backup.zip", "HIGH", "Exposed backup archive", "Backup archives may contain source code or data.", "Full source/data disclosure.", "Do not store backups in web root; restrict access."),
        ("/.htaccess", "INFO", "Exposed .htaccess readable check", ".htaccess can reveal rewrite/security rules.", "Reconnaissance aid.", "Ensure sensitive config files are not readable publicly."),
    ]
    for path, sev, title, desc, impact, rem in checks:
        url = target + path
        try:
            status, _, text, body = http_get(url, args.timeout, insecure=args.insecure)
        except Exception as e:
            alerter.alert(Finding(fid=f"WEB-PATH-ERR-{re.sub(r'[^A-Za-z0-9]+','_',path).strip('_')}", severity="INFO", target=target, title=f"Error checking sensitive path {path}", description="Could not check a sensitive path.", impact="Incomplete check for that path.", evidence=str(e)[:300], remediation="Check manually from an authorized network."))
            continue
        if status not in {200, 206, 401, 403}:
            continue
        low = text.lower()
        if status == 200 and ("not found" in low[:500] or "<title>404" in low[:800]):
            continue
        eff_sev = sev
        desc2 = desc
        if status in {401, 403} and sev in {"CRITICAL", "HIGH", "MEDIUM"}:
            eff_sev = "INFO" if path in {"/.env", "/.git/config"} else "LOW"
            desc2 += " Server returned access control response; verify no bypass exists."
        evidence = f"GET {path} -> HTTP {status}, {len(body)} bytes"
        if status == 200:
            evidence += f", snippet: {re.sub(r'\\s+', ' ', unescape(text))[:180]!r}"
        alerter.alert(Finding(fid=f"WEB-PATH-{re.sub(r'[^A-Za-z0-9]+','_',path).strip('_')}", severity=eff_sev, target=target, title=title, description=desc2, impact=impact, evidence=evidence, remediation=rem, refs=["https://owasp.org/www-project-web-security-testing-guide/"]))


def check_cors(target: str, headers: dict[str, str], alerter: Alerter) -> None:
    aco = headers.get("access-control-allow-origin", "")
    acc = headers.get("access-control-allow-credentials", "").lower()
    if aco == "*":
        sev = "HIGH" if acc == "true" else "LOW"
        alerter.alert(Finding(
            fid="WEB-CORS-STAR", severity=sev, target=target,
            title="Permissive CORS policy",
            description="Access-Control-Allow-Origin is set to '*'.",
            impact="Cross-origin data access may be possible depending on context." if sev == "HIGH" else "Broad cross-origin reads may be possible for public resources.",
            evidence=f"ACAO: {aco}, ACAC: {acc or 'not set'}",
            remediation="Restrict CORS origins to trusted domains; avoid '*' with credentials.",
            refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
        ))


def check_tls(target: str, alerter: Alerter, args: Any) -> None:
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme != "https":
        alerter.alert(Finding(fid="WEB-TLS-NOHTTPS", severity="HIGH", target=target, title="Target not using HTTPS", description="The target is served over plain HTTP.", impact="Credentials and sessions can be intercepted or modified.", evidence=f"Scheme: {parsed.scheme}", remediation="Enforce HTTPS with a valid certificate and HSTS."))
        return
    host = parsed.hostname
    port = parsed.port or 443
    if not host:
        return
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=args.timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
        if not cert:
            rc, out = _run_cmd(["openssl", "s_client", "-servername", host, "-connect", f"{host}:{port}", "-brief"], timeout=args.timeout)
            if rc == 0:
                alerter.alert(Finding(fid="WEB-TLS-INFO", severity="INFO", target=target, title="TLS active", description="TLS connection established.", impact="Review certificate validity, chain, and cipher configuration.", evidence=" | ".join(out.splitlines()[:6]), remediation="Use TLS 1.2+, strong ciphers, and a valid certificate."))
            return
        not_after = cert.get("notAfter")
        evidence = f"proto={proto}, notAfter={not_after}"
        sev, desc, impact = "INFO", "TLS certificate retrieved.", "Verify validity and strong configuration."
        if not_after:
            exp = __import__("datetime").datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=__import__("datetime").timezone.utc)
            days = (exp - __import__("datetime").datetime.now(__import__("datetime").timezone.utc)).days
            evidence += f", days_left={days}"
            if days < 0:
                sev, desc, impact = "HIGH", "TLS certificate expired.", "Users may be exposed to MITM or service trust failures."
            elif days < 15:
                sev, desc, impact = "MEDIUM", "TLS certificate expiring soon.", "Risk of service disruption and trust warnings."
        alerter.alert(Finding(fid="WEB-TLS-CERT", severity=sev, target=target, title="TLS certificate status", description=desc, impact=impact, evidence=evidence, remediation="Renew certificates before expiry and automate renewal."))
    except Exception as e:
        alerter.alert(Finding(fid="WEB-TLS-ERR", severity="LOW", target=target, title="Could not fully verify TLS", description="Failed to retrieve TLS/certificate details.", impact="Incomplete TLS assessment.", evidence=str(e)[:300], remediation="Check manually with openssl s_client or sslyze."))


def run_scan(args: Any, alerter: Alerter, intel_state: dict[str, Any]) -> None:
    target = normalize_target(args.target)
    steps_total = 7
    step = 0
    alerter.log(f"Starting non-destructive scan against {target}")
    alerter.progress(step, steps_total, "Connecting...")

    step += 1; alerter.progress(step, steps_total, "Checking connectivity")
    ctx = check_reachability(target, alerter, args)
    if not ctx.get("reachable"):
        alerter.progress(steps_total, steps_total, "Target unreachable")
        return

    headers = ctx.get("headers", {})
    body = ctx.get("body", "")

    step += 1; alerter.progress(step, steps_total, "Headers and cookies")
    check_security_headers(target, headers, alerter)
    check_cookie_flags(headers, target, alerter)
    check_cors(target, headers, alerter)

    step += 1; alerter.progress(step, steps_total, "Detecting technology")
    detected = detect_tech(target, headers, body, alerter, args)

    step += 1; alerter.progress(step, steps_total, "Sensitive paths")
    check_sensitive_paths(target, alerter, args)

    step += 1; alerter.progress(step, steps_total, "TLS checks")
    check_tls(target, alerter, args)

    step += 1; alerter.progress(step, steps_total, "Threat intelligence")
    import time
    now = time.time()
    last_intel = float(intel_state.get("last", 0))
    if args.skip_intel:
        alerter.log("Threat intelligence skipped (--skip-intel).")
    elif now - last_intel >= args.intel_interval * 60:
        alerter.log("Querying threat intelligence sources...")
        check_intel(target, detected, alerter, args)
        intel_state["last"] = now
    else:
        remaining = int(args.intel_interval * 60 - (now - last_intel))
        alerter.log(f"Threat intelligence cached; next update in ~{remaining}s")

    step += 1; alerter.progress(step, steps_total, "Generating reports")
    alerter.log(f"Scan complete. Total findings: {len(alerter.findings)}")
