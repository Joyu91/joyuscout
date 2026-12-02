from __future__ import annotations

import json
import re
import ssl
import urllib.request
from typing import Any

from .alerts import Finding


def _http_get(url: str, timeout: int, headers: dict[str, str] | None = None) -> tuple[int, str]:
    hdrs = {"User-Agent": "JoyuScout/1.0 (+authorized-security-audit)"}
    if headers:
        hdrs.update(headers)
    try:
        req = urllib.request.Request(url, headers=hdrs)
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, str(e)


def _post_json(url: str, payload: dict, timeout: int) -> tuple[int, str]:
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "JoyuScout/1.0"}, method="POST")
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, str(e)


def check_intel(target: str, detected: dict[str, Any], alerter: Any, args: Any) -> None:
    php_version = detected.get("php_version")
    server = detected.get("server")

    _check_php_net(target, php_version, alerter, args)
    _check_php_src_advisories(target, php_version, alerter, args)
    _check_nvd(target, php_version, alerter, args)
    _check_osv(target, php_version, alerter, args)
    _check_friendsofphp(target, alerter, args)


def _check_php_net(target: str, php_version: str | None, alerter: Any, args: Any) -> None:
    # Official PHP releases feed
    url = "https://www.php.net/releases/feed.php"
    status, text = _http_get(url, args.intel_timeout)
    if status != 200:
        alerter.alert(Finding(fid="JOYU-INTEL-PHPNET-HTTP", severity="INFO", target=target, source="php.net", title="PHP.net releases feed unavailable", description="Could not fetch the official PHP releases feed.", evidence=f"GET {url} -> HTTP {status}", remediation="Retry later or check manually.", refs=[url]))
        return
    # Extract recent release titles/versions
    titles = re.findall(r"<title>(?:PHP )?([0-9]+\.[0-9]+\.[0-9]+)[^<]*</title>", text, re.I)
    titles = list(dict.fromkeys(titles))[:8]
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)))[:12]
    evidence = f"Recent releases: {', '.join(titles) if titles else 'none parsed'}"
    if cves:
        evidence += f" | CVEs mentioned: {', '.join(cves[:8])}"
    if php_version:
        evidence += f" | Detected PHP: {php_version}"
    alerter.alert(Finding(
        fid="JOYU-INTEL-PHPNET", severity="INFO", target=target, source="php.net",
        title="Official PHP.net releases feed checked",
        description="Fetched official PHP release information. Compare your PHP version against latest stable/security releases.",
        impact="Running outdated PHP may expose known vulnerabilities.",
        evidence=evidence,
        remediation="Keep PHP updated to a supported, patched release. Subscribe to php.net security announcements.",
        refs=[url, "https://www.php.net/supported-versions.php"],
    ))


def _check_php_src_advisories(target: str, php_version: str | None, alerter: Any, args: Any) -> None:
    url = "https://github.com/php/php-src/security/advisories"
    status, text = _http_get(url, args.intel_timeout)
    if status != 200:
        alerter.alert(Finding(fid="JOYU-INTEL-PHPSRC-HTTP", severity="INFO", target=target, source="php-src", title="php-src security advisories unavailable", description="Could not fetch php-src security advisories page.", evidence=f"GET {url} -> HTTP {status}", remediation="Check manually.", refs=[url]))
        return
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)))[:15]
    ids = sorted(set(re.findall(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", text, re.I)))[:10]
    evidence = f"CVEs: {', '.join(cves[:8]) if cves else 'none parsed'}"
    if ids:
        evidence += f" | GHSA: {', '.join(ids[:5])}"
    if php_version:
        evidence += f" | Detected PHP: {php_version}"
    alerter.alert(Finding(
        fid="JOYU-INTEL-PHPSRC", severity="INFO", target=target, source="php-src",
        title="Official php-src security advisories checked",
        description="Checked official PHP source repository security advisories.",
        impact="php-src advisories may directly affect the deployed PHP runtime.",
        evidence=evidence,
        remediation="Review advisories affecting your PHP version and patch/upgrade accordingly.",
        refs=[url],
    ))


def _check_nvd(target: str, php_version: str | None, alerter: Any, args: Any) -> None:
    keyword = f"PHP {php_version}" if php_version else "PHP"
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=" + urllib.request.quote(keyword) + "&resultsPerPage=15"
    status, text = _http_get(url, args.intel_timeout)
    if status != 200:
        alerter.alert(Finding(fid="JOYU-INTEL-NVD-HTTP", severity="INFO", target=target, source="NVD", title="NVD query unavailable", description="NVD API did not return 200; may be rate-limited.", evidence=f"GET NVD -> HTTP {status}", remediation="Retry later or query NVD manually.", refs=["https://nvd.nist.gov/"]))
        return
    try:
        data = json.loads(text)
    except Exception as e:
        alerter.alert(Finding(fid="JOYU-INTEL-NVD-PARSE", severity="INFO", target=target, source="NVD", title="NVD response parse error", description="Could not parse NVD JSON.", evidence=str(e)[:200], remediation="Retry later."))
        return
    for item in data.get("vulnerabilities", [])[:12]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "CVE-UNKNOWN")
        descs = cve.get("descriptions", [])
        desc = next((d.get("value") for d in descs if d.get("lang") == "en"), (descs[0].get("value") if descs else "No description"))
        metrics = cve.get("metrics", {})
        sev, score = "MEDIUM", ""
        for k in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            arr = metrics.get(k) or []
            if arr:
                cv = arr[0].get("cvssData", {})
                sev = str(cv.get("baseSeverity", "MEDIUM")).upper()
                score = str(cv.get("baseScore", ""))
                break
        refs = [r.get("url") for r in cve.get("references", [])[:3] if r.get("url")]
        alerter.alert(Finding(
            fid=f"JOYU-CVE-{cve_id}", severity=sev if sev in {"CRITICAL","HIGH","MEDIUM","LOW","INFO"} else "MEDIUM",
            target=target, source="NVD", title=f"{cve_id} - PHP-related CVE (NVD)",
            description=str(desc)[:600], impact="May affect PHP runtime or related components depending on version/configuration.",
            evidence=f"CVSS: {score or 'N/A'} | Detected PHP: {php_version or 'unknown'}",
            remediation="Verify applicability to your PHP version and deployed stack; patch/upgrade as needed.",
            refs=refs,
        ))


def _check_osv(target: str, php_version: str | None, alerter: Any, args: Any) -> None:
    query = {"package": {"ecosystem": "Packagist", "name": "php/php"}, "version": php_version} if php_version else {"query": "PHP"}
    # OSV supports package queries; fallback to keyword query via simple POST
    if php_version:
        status, text = _post_json("https://api.osv.dev/v1/query", query, args.intel_timeout)
    else:
        status, text = _post_json("https://api.osv.dev/v1/query", {"query": "php"}, args.intel_timeout)
    if status != 200:
        alerter.alert(Finding(fid="JOYU-INTEL-OSV-HTTP", severity="INFO", target=target, source="OSV", title="OSV query unavailable", description="Could not query OSV.", evidence=f"POST osv.dev -> HTTP {status}", remediation="Retry later or check osv.dev manually.", refs=["https://osv.dev/"]))
        return
    try:
        data = json.loads(text)
    except Exception:
        return
    for v in data.get("vulns", [])[:12]:
        vid = v.get("id", "OSV-UNKNOWN")
        desc = v.get("summary") or v.get("details") or "No description"
        refs = [r.get("url") for r in v.get("references", [])[:3] if r.get("url")]
        sev = "MEDIUM"
        for s in v.get("severity", []):
            score = s.get("score", "")
            # try to map CVSS score if present as number
            m = re.search(r"(\d+\.\d+)", score)
            if m and "CVSS" in score.upper():
                try:
                    sc = float(m.group(1))
                    sev = "CRITICAL" if sc >= 9 else "HIGH" if sc >= 7 else "MEDIUM" if sc >= 4 else "LOW"
                except Exception:
                    pass
        alerter.alert(Finding(
            fid=f"JOYU-OSV-{vid}", severity=sev, target=target, source="OSV",
            title=f"{vid} - OSV advisory",
            description=str(desc)[:600], impact="May affect PHP packages/runtime depending on version range.",
            evidence=f"Detected PHP: {php_version or 'unknown'}",
            remediation="Check affected ranges and upgrade/patch as needed.",
            refs=refs,
        ))


def _check_friendsofphp(target: str, alerter: Any, args: Any) -> None:
    url = "https://github.com/FriendsOfPHP/security-advisories"
    status, text = _http_get(url, args.intel_timeout)
    if status != 200:
        alerter.alert(Finding(fid="JOYU-INTEL-FOP-HTTP", severity="INFO", target=target, source="FriendsOfPHP", title="FriendsOfPHP advisories unavailable", description="Could not fetch FriendsOfPHP security advisories repo page.", evidence=f"GET {url} -> HTTP {status}", remediation="Check manually.", refs=[url]))
        return
    alerter.alert(Finding(
        fid="JOYU-INTEL-FOP", severity="INFO", target=target, source="FriendsOfPHP",
        title="FriendsOfPHP security advisories source checked",
        description="FriendsOfPHP/security-advisories is a community-maintained PHP security advisory database. Use it to audit Composer dependencies.",
        impact="Vulnerable PHP dependencies can lead to application compromise.",
        evidence=f"Source reachable (HTTP 200). Detected PHP context: see local checks.",
        remediation="Audit composer.lock with local tools (e.g., composer audit / symfony security:check) and monitor this database.",
        refs=[url, "https://github.com/FriendsOfPHP/security-advisories"],
    ))
