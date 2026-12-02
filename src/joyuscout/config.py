from __future__ import annotations

VERSION = "1.0.0"
NAME = "JoyuScout"
USER_AGENT = f"{NAME}/{VERSION} (+authorized-security-audit)"

BANNER = r"""
     _                   ____                  _   
    | | ___  _   _ _   _/ ___|  ___ ___  _   _| |_ 
 _  | |/ _ \| | | | | | \___ \ / __/ _ \| | | | __|
| |_| | (_) | |_| | |_| |___) | (_| (_) | |_| | |_ 
 \___/ \___/ \__, |\__,_|____/ \___\___/ \__,_|\__|
             |___/                                 
        Vulnerability Watch & Alerts  v{version}
""".format(version=VERSION)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": "1;97;41",
    "HIGH": "1;91",
    "MEDIUM": "1;93",
    "LOW": "1;96",
    "INFO": "1;92",
}
SEVERITY_ICONS = {
    "CRITICAL": "[!!!]",
    "HIGH": "[!! ]",
    "MEDIUM": "[!  ]",
    "LOW": "[i  ]",
    "INFO": "[ok ]",
}

DEFAULT_INTEL_SOURCES = [
    "php.net",
    "php-src-advisories",
    "nvd",
    "osv",
    "friendsofphp",
]
