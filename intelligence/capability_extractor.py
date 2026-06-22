"""
intelligence/capability_extractor.py  —  MODULES 5 & 8
═══════════════════════════════════════════════════════
Maps behavior labels to:
  1. Investigator-language capability labels
     ("Can intercept bank OTPs")
  2. MITRE ATT&CK for Mobile technique IDs
     ("T1412 — Capture SMS Messages")

This gives the report two layers:
  - Non-technical: readable by a bank fraud manager
  - Technical: readable by a SOC analyst or threat intel team

Test standalone:
  python -c "
  import json
  from intelligence.capability_extractor import run_capability_extraction
  behaviors = json.load(open('data/samples/CASE_ID/evidence/behaviors.json'))
  r = run_capability_extraction(behaviors)
  for c in r['capabilities']:
      print(c['risk_level'], c['capability'])
  "
"""
from typing import Any
from loguru import logger

# ── Capability map ─────────────────────────────────────────────
# behavior label → (capability label, risk_level)
CAPABILITY_MAP: dict[str, tuple[str, str]] = {
    "Reads SMS inbox":                           ("OTP Interception",                   "CRITICAL"),
    "Reads or sends SMS messages":               ("OTP Interception",                   "CRITICAL"),
    "Silently sends SMS to external number":     ("Premium SMS Fraud",                  "HIGH"),
    "Intercepts incoming SMS in real-time":      ("Real-Time OTP Interception",         "CRITICAL"),
    "Confirmed SMS send to external number":     ("Premium SMS Fraud / OTP Relay",      "CRITICAL"),
    "Controls and monitors device screen":       ("Screen Hijacking",                   "CRITICAL"),
    "Hooks into screen accessibility layer":     ("Accessibility-Based Surveillance",   "CRITICAL"),
    "Draws overlays on top of other apps":       ("Credential Overlay Attack",          "CRITICAL"),
    "Intercepts keystrokes":                     ("Keylogging",                         "CRITICAL"),
    "Monitors all screen activity in real-time": ("Real-Time Screen Surveillance",      "CRITICAL"),
    "Confirmed screen monitoring":               ("Real-Time Screen Surveillance",      "CRITICAL"),
    "Confirmed keystroke interception":          ("Keylogging",                         "CRITICAL"),
    "Confirmed screen control":                  ("Screen Hijacking",                   "CRITICAL"),
    "Makes HTTP requests to external server":    ("Data Exfiltration",                  "HIGH"),
    "Communicates with external server":         ("Data Exfiltration",                  "HIGH"),
    "Confirmed data exfiltration attempt":       ("Confirmed C2 Exfiltration",          "CRITICAL"),
    "Confirmed external HTTP communication":     ("Data Exfiltration",                  "HIGH"),
    "Harvests device IMEI":                      ("Device Fingerprinting",              "HIGH"),
    "Harvests SIM IMSI":                         ("SIM Fingerprinting",                 "HIGH"),
    "Confirmed device IMEI harvest":             ("Device Fingerprinting",              "HIGH"),
    "Reads phone identity and call state":       ("Device Identity Theft",              "HIGH"),
    "Reads user contacts list":                  ("Contact Harvesting",                 "HIGH"),
    "Accesses stored account list":              ("Account Enumeration",                "HIGH"),
    "Harvests device account credentials":       ("Account Credential Theft",           "CRITICAL"),
    "Reads clipboard contents":                  ("Clipboard Spying",                   "HIGH"),
    "Reads text from clipboard":                 ("Clipboard Spying",                   "HIGH"),
    "Confirmed clipboard read":                  ("Clipboard Spying",                   "HIGH"),
    "Activates device camera":                   ("Unauthorized Camera Access",         "HIGH"),
    "Records audio or video":                    ("Audio/Video Surveillance",           "HIGH"),
    "Records microphone audio":                  ("Microphone Surveillance",            "HIGH"),
    "Tracks GPS location":                       ("Real-Time Location Tracking",        "HIGH"),
    "Accesses precise GPS location":             ("Real-Time Location Tracking",        "HIGH"),
    "Executes shell commands":                   ("Root/Shell Exploitation",            "CRITICAL"),
    "Confirmed shell command execution":         ("Root/Shell Exploitation",            "CRITICAL"),
    "Installs APKs without consent":             ("Malware Dropper Capability",         "CRITICAL"),
    "Silently installs apps":                    ("Malware Dropper Capability",         "CRITICAL"),
    "Confirmed silent app installation":         ("Malware Dropper Capability",         "CRITICAL"),
    "Launches automatically on device boot":     ("Persistence Mechanism",              "MEDIUM"),
    "Requests device administrator rights":      ("Device Administrator Takeover",      "CRITICAL"),
    "Can access the internet":                   ("Internet Connectivity",              "LOW"),
}

# ── MITRE ATT&CK for Mobile ────────────────────────────────────
MITRE_MAP: dict[str, dict] = {
    "OTP Interception":                 {"id": "T1412", "name": "Capture SMS Messages",                    "tactic": "Collection"},
    "Real-Time OTP Interception":       {"id": "T1412", "name": "Capture SMS Messages",                    "tactic": "Collection"},
    "Premium SMS Fraud":                {"id": "T1448", "name": "Carrier Billing Fraud",                   "tactic": "Impact"},
    "Premium SMS Fraud / OTP Relay":    {"id": "T1448", "name": "Carrier Billing Fraud",                   "tactic": "Impact"},
    "Credential Overlay Attack":        {"id": "T1411", "name": "Input Prompt",                            "tactic": "Credential Access"},
    "Keylogging":                       {"id": "T1417", "name": "Input Capture",                           "tactic": "Collection"},
    "Screen Hijacking":                 {"id": "T1418", "name": "Screen Capture",                          "tactic": "Collection"},
    "Real-Time Screen Surveillance":    {"id": "T1418", "name": "Screen Capture",                          "tactic": "Collection"},
    "Accessibility-Based Surveillance": {"id": "T1418", "name": "Screen Capture via Accessibility",        "tactic": "Collection"},
    "Data Exfiltration":                {"id": "T1646", "name": "Exfiltration Over C2 Channel",            "tactic": "Exfiltration"},
    "Confirmed C2 Exfiltration":        {"id": "T1646", "name": "Exfiltration Over C2 Channel",            "tactic": "Exfiltration"},
    "Device Fingerprinting":            {"id": "T1426", "name": "System Information Discovery",            "tactic": "Discovery"},
    "SIM Fingerprinting":               {"id": "T1426", "name": "System Information Discovery",            "tactic": "Discovery"},
    "Device Identity Theft":            {"id": "T1426", "name": "System Information Discovery",            "tactic": "Discovery"},
    "Contact Harvesting":               {"id": "T1432", "name": "Access Contact List",                     "tactic": "Collection"},
    "Account Enumeration":              {"id": "T1426", "name": "System Information Discovery",            "tactic": "Discovery"},
    "Account Credential Theft":         {"id": "T1414", "name": "Capture Clipboard Data",                  "tactic": "Collection"},
    "Clipboard Spying":                 {"id": "T1414", "name": "Capture Clipboard Data",                  "tactic": "Collection"},
    "Unauthorized Camera Access":       {"id": "T1512", "name": "Video Capture",                           "tactic": "Collection"},
    "Audio/Video Surveillance":         {"id": "T1429", "name": "Capture Audio",                           "tactic": "Collection"},
    "Microphone Surveillance":          {"id": "T1429", "name": "Capture Audio",                           "tactic": "Collection"},
    "Real-Time Location Tracking":      {"id": "T1430", "name": "Location Tracking",                       "tactic": "Collection"},
    "Root/Shell Exploitation":          {"id": "T1401", "name": "Device Administrator Permissions",        "tactic": "Privilege Escalation"},
    "Malware Dropper Capability":       {"id": "T1475", "name": "Deliver Malicious App via Other Means",   "tactic": "Initial Access"},
    "Persistence Mechanism":            {"id": "T1402", "name": "Broadcast Receivers",                     "tactic": "Persistence"},
    "Device Administrator Takeover":    {"id": "T1401", "name": "Device Administrator Permissions",        "tactic": "Privilege Escalation"},
}

RISK_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def run_capability_extraction(behaviors: dict) -> dict[str, Any]:
    """
    Main entry point.
    Returns dict for evidence_store["capabilities"].
    """
    logger.info("[CAPABILITY] Extracting capabilities + MITRE mapping")

    all_labels = behaviors.get("behavior_labels", [])

    capabilities = []
    seen_caps: set[str] = set()

    for label in all_labels:
        if label in CAPABILITY_MAP:
            cap_label, risk = CAPABILITY_MAP[label]
            if cap_label not in seen_caps:
                seen_caps.add(cap_label)
                mitre = MITRE_MAP.get(cap_label, {})
                capabilities.append({
                    "capability":       cap_label,
                    "risk_level":       risk,
                    "source_behavior":  label,
                    "mitre":            mitre,
                })

    capabilities.sort(key=lambda x: -RISK_ORDER.get(x["risk_level"], 0))

    # MITRE summary (dedup by technique ID)
    seen_ids: set[str] = set()
    mitre_techniques = []
    for cap in capabilities:
        m = cap.get("mitre", {})
        tid = m.get("id", "")
        if tid and tid not in seen_ids:
            seen_ids.add(tid)
            mitre_techniques.append(m)

    # Group techniques by tactic
    by_tactic: dict[str, list] = {}
    for t in mitre_techniques:
        tactic = t.get("tactic", "Unknown")
        by_tactic.setdefault(tactic, []).append(t)

    critical_count = sum(1 for c in capabilities if c["risk_level"] == "CRITICAL")
    high_count     = sum(1 for c in capabilities if c["risk_level"] == "HIGH")

    result = {
        "capabilities":              capabilities,
        "capability_summary":        [c["capability"] for c in capabilities],
        "critical_capability_count": critical_count,
        "high_capability_count":     high_count,
        "mitre_techniques":          mitre_techniques,
        "mitre_by_tactic":           by_tactic,
    }

    logger.success(f"[CAPABILITY] Done. Total={len(capabilities)} | "
                   f"CRITICAL={critical_count} | HIGH={high_count} | "
                   f"MITRE techniques={len(mitre_techniques)}")
    return result
