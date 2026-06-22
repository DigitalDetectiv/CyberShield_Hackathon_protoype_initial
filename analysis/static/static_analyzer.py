"""
analysis/static/static_analyzer.py  —  MODULE 2: Static Analysis
═════════════════════════════════════════════════════════════════
Tool used: Androguard (pure Python, zero cost, no subprocess needed)

Extracts:
  - Permissions with risk weighting
  - Activities, Services, Receivers, Providers
  - Sensitive API calls
  - Hardcoded URLs, IPs, domains (IOCs)
  - Certificate information
  - Obfuscation signal (Shannon entropy on class names)
  - Static risk score 0-100

Test this module alone:
  python -c "
  from analysis.static.static_analyzer import run_static_analysis
  import json
  r = run_static_analysis('suspicious.apk')
  print(json.dumps(r, indent=2))
  "
"""
import math
import re
from pathlib import Path
from typing import Any

from loguru import logger

# ── Dangerous permissions with risk weights (1-10) ────────────
DANGEROUS_PERMISSIONS: dict[str, int] = {
    "READ_SMS": 9,
    "RECEIVE_SMS": 9,
    "SEND_SMS": 9,
    "BIND_ACCESSIBILITY_SERVICE": 10,
    "SYSTEM_ALERT_WINDOW": 9,
    "REQUEST_INSTALL_PACKAGES": 9,
    "READ_CONTACTS": 7,
    "READ_CALL_LOG": 8,
    "RECORD_AUDIO": 8,
    "CAMERA": 7,
    "READ_EXTERNAL_STORAGE": 4,
    "WRITE_EXTERNAL_STORAGE": 4,
    "ACCESS_FINE_LOCATION": 7,
    "INTERNET": 2,
    "GET_ACCOUNTS": 7,
    "USE_BIOMETRIC": 5,
    "DISABLE_KEYGUARD": 8,
    "FOREGROUND_SERVICE": 3,
    "RECEIVE_BOOT_COMPLETED": 6,
    "READ_PHONE_STATE": 7,
    "PROCESS_OUTGOING_CALLS": 8,
    "CHANGE_NETWORK_STATE": 5,
    "KILL_BACKGROUND_PROCESSES": 4,
}

# ── Sensitive API calls — (label, severity 1-10) ─────────────
SENSITIVE_APIS: dict[str, tuple[str, int]] = {
    "SmsManager":                    ("SMS Operations",          9),
    "TelephonyManager.getDeviceId":  ("Device ID Harvest",       8),
    "TelephonyManager.getSubscriberId": ("IMSI Harvest",         8),
    "AccessibilityService":          ("Accessibility Hook",      10),
    "KeyEvent":                      ("Key Event Intercept",      9),
    "android.webkit.WebView":        ("WebView / Phishing Risk",  7),
    "java.net.URL":                  ("Network I/O",              4),
    "javax.net.ssl":                 ("TLS Operations",           4),
    "java.lang.Runtime.exec":        ("Shell Execution",         10),
    "android.app.admin.DevicePolicy":("Device Admin",             9),
    "PackageManager.installPackage": ("Silent App Install",       9),
    "ClipboardManager":              ("Clipboard Access",         8),
    "Camera":                        ("Camera Access",            7),
    "MediaRecorder":                 ("Audio/Video Recording",    8),
    "android.location.LocationManager": ("Location Tracking",    7),
    "AccountManager":                ("Account Credential Access",8),
    "ContentResolver":               ("Content Provider Access",  5),
    "android.os.Environment":        ("Filesystem Access",        4),
    "BroadcastReceiver":             ("Broadcast Listener",       4),
}

# ── IOC patterns ──────────────────────────────────────────────
IOC_PATTERNS = [
    (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "ip_address"),
    (r"https?://[^\s\"'<>]{5,}", "url"),
    (r'(?:password|passwd|pwd|secret|apikey|api_key|token)\s*[:=]\s*["\']?\S+', "credential_string"),
]


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    n = len(data)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    iocs: dict[str, list[str]] = {t: [] for _, t in IOC_PATTERNS}
    seen: set[str] = set()
    for s in strings:
        for pattern, ioc_type in IOC_PATTERNS:
            for match in re.finditer(pattern, s, re.IGNORECASE):
                val = match.group(0).strip()
                if val not in seen and len(val) > 4:
                    seen.add(val)
                    iocs[ioc_type].append(val)
    return iocs


def _static_score(permissions: list[dict], api_hits: list[dict]) -> int:
    perm_score = sum(p["risk_weight"] for p in permissions if p["is_dangerous"])
    perm_score = min(perm_score, 55)
    api_score  = sum(a["severity"] for a in api_hits)
    api_score  = min(api_score // 2, 45)
    return min(perm_score + api_score, 100)


def run_static_analysis(apk_path: str) -> dict[str, Any]:
    """
    Main entry point for static analysis.
    Returns dict written to evidence_store["static"].
    """
    logger.info(f"[STATIC] Analyzing: {apk_path}")

    try:
        from androguard.misc import AnalyzeAPK
        a, d_list, dx = AnalyzeAPK(str(apk_path))
    except Exception as e:
        logger.error(f"[STATIC] Androguard failed: {e}")
        return {"error": str(e), "static_score": 0}

    # ── 1. Permissions ────────────────────────────────────────
    raw_perms = list(a.get_permissions())
    permissions = []
    for p in raw_perms:
        short = p.replace("android.permission.", "")
        weight = DANGEROUS_PERMISSIONS.get(short, 0)
        permissions.append({
            "full_name": p,
            "short_name": short,
            "is_dangerous": weight >= 5,
            "risk_weight": weight,
        })
    permissions.sort(key=lambda x: -x["risk_weight"])

    # ── 2. Components ─────────────────────────────────────────
    components = {
        "activities": list(a.get_activities()),
        "services":   list(a.get_services()),
        "receivers":  list(a.get_receivers()),
        "providers":  list(a.get_providers()),
    }

    # ── 3. Sensitive APIs ─────────────────────────────────────
    all_methods = [str(m.full_name) for m in dx.get_methods()]
    api_hits = []
    seen_apis: set[str] = set()
    for method_name in all_methods:
        for api_key, (label, severity) in SENSITIVE_APIS.items():
            if api_key in method_name and api_key not in seen_apis:
                seen_apis.add(api_key)
                api_hits.append({
                    "api": api_key,
                    "label": label,
                    "severity": severity,
                    "example_method": method_name[:120],
                })
    api_hits.sort(key=lambda x: -x["severity"])

    # ── 4. IOCs from string constants ────────────────────────
    strings = list(a.get_strings())[:3000]
    iocs = _extract_iocs(strings)

    # ── 5. Obfuscation signal ─────────────────────────────────
    class_names = [str(c.name) for c in dx.get_classes()]
    avg_entropy = (
        sum(_shannon_entropy(c) for c in class_names) / len(class_names)
        if class_names else 0.0
    )
    obfuscation_suspected = avg_entropy > 4.5

    # ── 6. Certificate ────────────────────────────────────────
    try:
        cert = str(a.get_certificate("classes.dex"))
    except Exception:
        cert = "Could not extract certificate"

    # ── 7. Score ──────────────────────────────────────────────
    score = _static_score(permissions, api_hits)

    result = {
        "package_name":             a.get_package(),
        "version_name":             a.get_androidversion_name(),
        "version_code":             a.get_androidversion_code(),
        "min_sdk":                  a.get_min_sdk_version(),
        "target_sdk":               a.get_target_sdk_version(),
        "permissions":              permissions,
        "dangerous_permission_count": sum(1 for p in permissions if p["is_dangerous"]),
        "components":               components,
        "sensitive_api_hits":       api_hits,
        "iocs":                     iocs,
        "obfuscation_suspected":    obfuscation_suspected,
        "avg_class_entropy":        round(avg_entropy, 3),
        "certificate":              cert,
        "total_methods":            len(all_methods),
        "static_score":             score,
    }

    logger.success(f"[STATIC] Done. Score={score}/100 | "
                   f"Dangerous perms={result['dangerous_permission_count']} | "
                   f"API hits={len(api_hits)}")
    return result
