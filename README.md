# JoyuScout

```text
     _                   ____                  _   
    | | ___  _   _ _   _/ ___|  ___ ___  _   _| |_ 
 _  | |/ _ \| | | | | | \___ \ / __/ _ \| | | | __|
| |_| | (_) | |_| | |_| |___) | (_| (_) | |_| | |_ 
 \___/ \___/ \__, |\__,_|____/ \___\___/ \__,_|\__|
             |___/                                 
        Vulnerability Watch & Alerts
```

<p align="center">
  <b>Generic PHP/web vulnerability watch with alerts, progress UI, and clear reports.</b><br/>
  <sub>Non-destructive checks · Scheduled scans · Threat intel · HTML/JSON/MD reports</sub>
</p>

<p align="center">
  <a href="#english">English</a> · <a href="#espa%C3%B1ol">Español</a>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-green.svg">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux%20%7C%20Kali-informational">
  <img alt="Mode" src="https://img.shields.io/badge/Scan-Non--destructive-blue">
  <img alt="Reports" src="https://img.shields.io/badge/Reports-HTML%20%7C%20JSON%20%7C%20MD-orange">
</p>

---

## English

### Why JoyuScout?

Security checks often produce noisy output and hard-to-share results. **JoyuScout** gives you a clean terminal experience by default (progress bar + final summary), while writing detailed evidence to reports you can actually use.

- **Clean by default**: progress bar in terminal, no alert spam.
- **Detailed when needed**: `-v/--verbose` for live finding output.
- **Actionable reports**: HTML dashboard, JSON for automation, Markdown for sharing.
- **Built for monitoring**: configurable scan and intel intervals.
- **Generic PHP/web focus**: security headers, TLS, cookies, exposed files, PHP version signals, CORS, and threat-intelligence correlation.

> **Authorized use only.** Run JoyuScout only against systems you own or have explicit written permission to test.

### Features

| Area | What you get |
|---|---|
| CLI UX | ASCII banner, help on no args, scan/monitor commands |
| Execution | Progress bar by default, final severity summary, `--verbose` mode |
| Checks | Non-destructive web/PHP checks (headers, TLS, cookies, sensitive paths, CORS, tech disclosure) |
| Threat intel | PHP.net releases feed, php-src advisories, NVD, OSV, FriendsOfPHP advisories |
| Alerts | Per finding: severity, ID, description, impact, evidence, remediation, references |
| Reports | HTML, JSON, Markdown, JSONL, log file |
| Scheduling | `--interval` and `--intel-interval` (minutes), `--once`, cron/systemd friendly |

### Quick Start

```bash
# 1) Install
git clone https://github.com/Joyu91/joyuscout.git
cd joyuscout
python3 -m pip install -e . --no-deps --no-build-isolation --break-system-packages

# 2) Run (banner + help)
joyuscout

# 3) Single scan
joyuscout scan -t https://example.com --once -o ./reports

# 4) Continuous monitoring
joyuscout monitor -t https://example.com -i 15 --intel-interval 360 -o ./reports
```

If `joyuscout` is not found:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### Terminal Output (default)

```text
  [############################] 100% Generating reports
  Reports generated: json=.../joyuscout_....json, md=.../joyuscout_....md, html=.../joyuscout_....html
==============================================================================
 FINDINGS SUMMARY 
  CRITICAL: 0
  HIGH    : 1
  MEDIUM  : 2
  LOW     : 3
  INFO    : 4
  TOTAL   : 10
==============================================================================
  Done. Reports: ...
  Detailed log: .../joyuscout_....log
  Findings JSONL: .../joyuscout_....jsonl
```

### CLI Options

| Option | Default | Description |
|---|---:|---|
| `command` | - | `scan` (single cycle) or `monitor` (continuous) |
| `-t, --target` | - | Target base URL (required for scanning) |
| `-i, --interval` | `15` | Minutes between scans |
| `--intel-interval` | `360` | Minutes between threat-intel refreshes |
| `--timeout` | `15` | HTTP/TLS timeout (seconds) |
| `--intel-timeout` | `20` | Threat-intel timeout (seconds) |
| `--once` | `false` | Run one cycle and exit |
| `--skip-intel` | `false` | Skip external intel sources |
| `--insecure` | `true` | Do not verify TLS certs (lab-friendly) |
| `--verify-tls` | - | Verify TLS certificates |
| `--notify` | `false` | Desktop notifications via `notify-send` |
| `--no-color` | `false` | Disable ANSI colors |
| `-v, --verbose` | `false` | Live detailed terminal output |
| `-o, --output-dir` | `./reports` | Output directory |
| `--formats` | `html,json,md` | Report formats |

### What It Checks

#### Local non-destructive checks
- Reachability and HTTP status anomalies.
- Security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
- Cookie flags (`HttpOnly`, `Secure`, `SameSite`).
- TLS/HTTPS status and certificate expiry.
- Technology disclosure (Server/X-Powered-By, PHP version hints).
- Common sensitive exposures (`.env`, `.git/config`, `composer.json`, `composer.lock`, `phpinfo.php`, backup files, logs, etc.).
- Basic CORS misconfiguration signal.

#### Threat intelligence sources
- **PHP.net releases feed** (official)
- **php-src GitHub security advisories** (official)
- **NVD** (CVE correlation)
- **OSV** (advisory aggregation)
- **FriendsOfPHP/security-advisories** (PHP ecosystem advisories)

Sources are queried on a configurable interval and failures are handled gracefully.

### Reports

Generated per run in `--output-dir`:

- `joyuscout_YYYYMMDD_HHMMSS.html` — visual dashboard (recommended)
- `joyuscout_YYYYMMDD_HHMMSS.json` — machine-readable
- `joyuscout_YYYYMMDD_HHMMSS.md` — shareable summary
- `joyuscout_YYYYMMDD_HHMMSS.jsonl` — live findings stream
- `joyuscout_YYYYMMDD_HHMMSS.log` — detailed log

Each finding includes: **severity, description, impact, evidence, remediation, references**.

### Run as a Service

#### Cron (every 15 min)

```cron
*/15 * * * * /home/user/.local/bin/joyuscout scan -t https://example.com --once -o /home/user/joyuscout/reports >> /home/user/joyuscout/reports/cron.log 2>&1
```

#### systemd

```ini
[Unit]
Description=JoyuScout Vulnerability Watch
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=user
WorkingDirectory=/home/user/joyuscout
ExecStart=/home/user/.local/bin/joyuscout monitor -t https://example.com -i 15 --intel-interval 360 -o /home/user/joyuscout/reports
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

### Project Structure

```text
joyuscout/
  pyproject.toml
  README.md
  LICENSE
  src/joyuscout/
    cli.py       # CLI, banner, progress, scheduling
    scanner.py   # non-destructive checks
    intel.py     # PHP/NVD/OSV/advisory sources
    alerts.py    # alerts, log, JSONL
    report.py    # HTML/JSON/MD reports
    config.py    # branding/defaults
```

### Limitations

- Version detection is heuristic; validate manually.
- No exploitation, brute force, or state-changing actions.
- External intel sources may rate-limit or be temporarily unavailable.
- Findings should be validated in context before reporting as vulnerabilities.

### Contributing

Contributions are welcome!

1. Fork the repo
2. Create a branch: `git checkout -b feat/my-improvement`
3. Commit changes: `git commit -m "feat: add ..."`
4. Open a Pull Request

Ideas that help the project: new non-destructive checks, better intel correlation, report improvements, tests, docs.

### Support the Project

If JoyuScout is useful to you, consider giving it a ⭐ on GitHub — it helps a lot.

[![Star History Chart](https://api.star-history.com/svg?repos=Joyu91/joyuscout&type=Date)](https://star-history.com/#Joyu91/joyuscout&Date)

---

## Español

### ¿Qué es JoyuScout?

**JoyuScout** es una herramienta CLI para monitorizar vulnerabilidades y fallos de configuración en aplicaciones **PHP/web** de forma **no destructiva**, con alertas claras y reportes útiles.

Por defecto muestra una **barra de progreso** y un **resumen final** en terminal; el detalle completo se guarda en reportes.

> **Solo uso autorizado.** Úsalo únicamente en sistemas propios o con permiso explícito por escrito.

### Características

- Banner ASCII + ayuda al ejecutar sin argumentos.
- Ejecución limpia por defecto: barra de progreso + resumen; `-v` para detalle en vivo.
- Checks no destructivos: cabeceras de seguridad, cookies, TLS, exposición de archivos sensibles, señales de versión PHP, CORS básico.
- Inteligencia de amenazas: PHP.net (oficial), advisories php-src (oficial), NVD, OSV, FriendsOfPHP.
- Alertas por hallazgo con severidad, descripción, impacto, evidencia, remediación y referencias.
- Reportes HTML/JSON/MD + JSONL/log.
- Intervalos configurables: `--interval` y `--intel-interval`.

### Inicio rápido

```bash
git clone https://github.com/Joyu91/joyuscout.git
cd joyuscout
python3 -m pip install -e . --no-deps --no-build-isolation --break-system-packages

joyuscout                                 # banner + ayuda
joyuscout scan -t https://ejemplo.com --once -o ./reports
joyuscout monitor -t https://ejemplo.com -i 15 --intel-interval 360 -o ./reports
```

### Opciones principales

| Opción | Por defecto | Descripción |
|---|---:|---|
| `-t, --target` | - | URL objetivo (requerida para escanear) |
| `-i, --interval` | `15` | Minutos entre escaneos |
| `--intel-interval` | `360` | Minutos entre actualización de inteligencia |
| `--once` | `false` | Ejecuta un ciclo y sale |
| `--skip-intel` | `false` | Omite fuentes externas |
| `-v, --verbose` | `false` | Salida detallada en terminal |
| `--verify-tls` | - | Verifica certificado TLS estrictamente |
| `-o, --output-dir` | `./reports` | Directorio de salida |
| `--formats` | `html,json,md` | Formatos de reporte |

### Reportes

Se generan en `--output-dir`:

- **HTML**: dashboard visual con filtros por severidad.
- **JSON**: para automatización/SIEM.
- **MD**: resumen para compartir.
- **JSONL/log**: trazabilidad completa.

### Fuentes de inteligencia

- PHP.net releases/feed (oficial)
- GitHub Security Advisories de php-src (oficial)
- NVD
- OSV
- FriendsOfPHP/security-advisories

### Limitaciones

- La detección de versión es heurística; validar manualmente.
- No explota ni modifica el objetivo.
- Las fuentes externas pueden tener rate limits o caídas temporales.
- Validar hallazgos antes de reportarlos como vulnerabilidades.

### Contribuir

¡Las PRs son bienvenidas! Si te resulta útil, deja una ⭐ en GitHub.

---

## License

MIT © [Joyu91](https://github.com/Joyu91)
