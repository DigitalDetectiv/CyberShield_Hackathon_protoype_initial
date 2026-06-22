"""
analysis/dynamic/dynamic_analyzer.py  —  MODULE 7: Dynamic Analysis
════════════════════════════════════════════════════════════════════
Tool used: MobSF REST API (free, self-hosted via Docker)

Start MobSF:
  docker run -it -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest

What this module captures:
  - All network calls made during execution
  - SMS reads / sends
  - File system writes to sensitive paths
  - Clipboard access
  - Confirmed C2 communications

Graceful fallback: If MobSF is not running, returns a stub with
dynamic_score=0 and a clear message. All other modules still run.

Test standalone:
  python -c "
  from analysis.dynamic.dynamic_analyzer import run_dynamic_analysis
  r = run_dynamic_analysis('suspicious.apk')
  print(r['status'], r.get('dynamic_score'))
  "
"""
import time
from typing import Any

import requests
from loguru import logger

from config.settings import settings

# Suspicious domain/TLD patterns
SUSPICIOUS_PATTERNS = [
    ".tk", ".ml", ".ga", ".cf",          # free TLDs abused by malware
    "ngrok.io", "serveo.net",            # tunneling services
    "duckdns.org", "no-ip.com",          # dynamic DNS
    "000webhostapp.com",                 # free hosting
]


def _is_suspicious(url: str) -> bool:
    url = url.lower()
    return any(p in url for p in SUSPICIOUS_PATTERNS)


def _dynamic_score(findings: dict) -> int:
    score = 0
    for call in findings.get("network_calls", []):
        if call.get("suspicious"):
            score += 15
    score += min(len(findings.get("sms_operations", [])) * 20, 40)
    score += min(len(findings.get("sensitive_file_ops", [])) * 8, 20)
    score += 10 if findings.get("clipboard_access") else 0
    score += 5  if findings.get("crypto_operations") else 0
    return min(score, 100)


class _MobSFClient:
    def __init__(self):
        self.base = settings.MOBSF_URL.rstrip("/")
        self.headers = {"Authorization": settings.MOBSF_API_KEY}

    def is_available(self) -> bool:
        try:
            r = requests.get(f"{self.base}/api/v1/api_docs",
                             headers=self.headers, timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    def upload(self, apk_path: str) -> str | None:
        with open(apk_path, "rb") as f:
            files = {"file": (apk_path.split("/")[-1], f, "application/octet-stream")}
            r = requests.post(f"{self.base}/api/v1/upload",
                              files=files, headers=self.headers, timeout=30)
        if r.status_code == 200:
            return r.json().get("hash")
        logger.error(f"[DYNAMIC] Upload failed: {r.status_code}")
        return None

    def start_dynamic(self, file_hash: str) -> bool:
        r = requests.post(f"{self.base}/api/v1/dynamic/start_analysis",
                          data={"hash": file_hash},
                          headers=self.headers, timeout=60)
        return r.status_code == 200

    def stop_dynamic(self, file_hash: str):
        requests.post(f"{self.base}/api/v1/dynamic/stop_analysis",
                      data={"hash": file_hash},
                      headers=self.headers, timeout=30)

    def get_report(self, file_hash: str) -> dict | None:
        r = requests.post(f"{self.base}/api/v1/dynamic/report_json",
                          data={"hash": file_hash},
                          headers=self.headers, timeout=30)
        return r.json() if r.status_code == 200 else None


def _normalise(raw: dict) -> dict:
    """Convert MobSF report JSON → our clean evidence format."""
    network_calls = []
    for entry in raw.get("network", []):
        url = entry.get("host", "") or entry.get("url", "")
        network_calls.append({
            "url":        url,
            "method":     entry.get("method", "?"),
            "suspicious": _is_suspicious(url),
        })

    sms_ops = []
    for entry in raw.get("sms_data", raw.get("sms", [])):
        sms_ops.append({
            "type":         entry.get("type", "unknown"),
            "number":       entry.get("number", "?"),
            "body_snippet": str(entry.get("body", ""))[:80],
        })

    sensitive_paths = ["/data/data/", "/sdcard/", "/proc/", "/sys/"]
    file_ops = []
    for entry in raw.get("file_analysis", raw.get("files", [])):
        p = entry if isinstance(entry, str) else entry.get("path", "")
        if any(sp in p for sp in sensitive_paths):
            file_ops.append(p)

    return {
        "network_calls":       network_calls,
        "sms_operations":      sms_ops,
        "sensitive_file_ops":  file_ops,
        "clipboard_access":    bool(raw.get("clipboard")),
        "crypto_operations":   bool(raw.get("crypto")),
        "domains_contacted":   list({c["url"] for c in network_calls}),
    }


def run_dynamic_analysis(apk_path: str) -> dict[str, Any]:
    """
    Main entry point.
    Returns dict for evidence_store["dynamic"].
    Gracefully skips if MobSF is unavailable.
    """
    logger.info(f"[DYNAMIC] Starting analysis: {apk_path}")
    client = _MobSFClient()

    if not client.is_available():
        logger.warning("[DYNAMIC] MobSF not reachable — skipping dynamic analysis")
        logger.warning("[DYNAMIC] To enable: docker run -it -p 8000:8000 "
                       "opensecurity/mobile-security-framework-mobsf:latest")
        return {
            "status": "skipped",
            "reason": "MobSF not available",
            "network_calls": [],
            "sms_operations": [],
            "sensitive_file_ops": [],
            "clipboard_access": False,
            "crypto_operations": False,
            "domains_contacted": [],
            "dynamic_score": 0,
        }

    # Upload
    file_hash = client.upload(apk_path)
    if not file_hash:
        return {"status": "error", "reason": "Upload failed", "dynamic_score": 0}

    # Run in sandbox — 90 seconds is enough for most malware to phone home
    logger.info("[DYNAMIC] Emulator started. Waiting 90s for app execution...")
    client.start_dynamic(file_hash)
    time.sleep(90)
    client.stop_dynamic(file_hash)

    raw = client.get_report(file_hash)
    if not raw:
        return {"status": "error", "reason": "Report fetch failed", "dynamic_score": 0}

    findings = _normalise(raw)
    findings["dynamic_score"] = _dynamic_score(findings)
    findings["status"] = "completed"

    suspicious_count = sum(1 for c in findings["network_calls"] if c["suspicious"])
    logger.success(f"[DYNAMIC] Done. Score={findings['dynamic_score']}/100 | "
                   f"Network calls={len(findings['network_calls'])} | "
                   f"Suspicious={suspicious_count} | "
                   f"SMS ops={len(findings['sms_operations'])}")
    return findings
