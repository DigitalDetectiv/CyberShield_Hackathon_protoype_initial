"""
analysis/reverse/behavior_engine.py  —  MODULE 4: Behavior Reconstruction
══════════════════════════════════════════════════════════════════════════
Translates raw code signals into human-readable attack behaviors.

Inputs  : static evidence + call_graph evidence
Output  : behaviors evidence (written to evidence_store["behaviors"])

What it does:
  1. Maps API names + permissions → plain-English behavior labels
  2. Annotates each attack chain step with a behavior label
  3. Matches observed behaviors against known attack pattern templates
  4. Produces a behavior_score 0-100

Test standalone:
  python -c "
  import json
  from analysis.reverse.behavior_engine import run_behavior_reconstruction
  static   = json.load(open('data/samples/CASE_ID/evidence/static.json'))
  callgraph= json.load(open('data/samples/CASE_ID/evidence/call_graph.json'))
  r = run_behavior_reconstruction(static, callgraph)
  for b in r['behaviors']: print(b['behavior'])
  "
"""
from typing import Any
from loguru import logger

# ── Behavior knowledge base ───────────────────────────────────
# key (API name or permission short name) → (behavior label, malice weight 1-10)
BEHAVIOR_KB: dict[str, tuple[str, int]] = {
    # SMS
    "SmsManager":             ("Reads or sends SMS messages",            9),
    "sendTextMessage":        ("Silently sends SMS to external number",  9),
    "READ_SMS":               ("Reads SMS inbox",                        9),
    "RECEIVE_SMS":            ("Intercepts incoming SMS in real-time",   9),
    "SEND_SMS":               ("Sends SMS without user confirmation",    8),
    # Accessibility / Overlay
    "AccessibilityService":       ("Controls and monitors device screen",        10),
    "BIND_ACCESSIBILITY_SERVICE": ("Hooks into screen accessibility layer",      10),
    "SYSTEM_ALERT_WINDOW":        ("Draws overlays on top of other apps",         9),
    "dispatchKeyEvent":           ("Intercepts keystrokes",                       9),
    "onAccessibilityEvent":       ("Monitors all screen activity in real-time",  10),
    "performGlobalAction":        ("Executes actions on behalf of the user",      9),
    # Network / Exfil
    "openConnection":        ("Communicates with external server",        7),
    "HttpURLConnection":     ("Makes HTTP requests to external server",   6),
    "OkHttpClient":          ("Makes HTTP requests to external server",   6),
    "getOutputStream":       ("Writes data to network stream",            7),
    "INTERNET":              ("Can access the internet",                  2),
    # Device identity
    "getDeviceId":           ("Harvests device IMEI",                    8),
    "getSubscriberId":       ("Harvests SIM IMSI",                       8),
    "READ_PHONE_STATE":      ("Reads phone identity and call state",     7),
    # Contacts / Accounts
    "READ_CONTACTS":         ("Reads user contacts list",                7),
    "GET_ACCOUNTS":          ("Accesses stored account list",            7),
    "AccountManager":        ("Harvests device account credentials",     8),
    # Camera / Audio
    "Camera":                ("Activates device camera",                 7),
    "MediaRecorder":         ("Records audio or video",                  8),
    "RECORD_AUDIO":          ("Records microphone audio",                8),
    "CAMERA":                ("Accesses camera",                         7),
    # Location
    "LocationManager":       ("Tracks GPS location",                     7),
    "ACCESS_FINE_LOCATION":  ("Accesses precise GPS location",           7),
    # Shell / Install
    "exec":                  ("Executes shell commands",                 10),
    "REQUEST_INSTALL_PACKAGES": ("Installs APKs without consent",        9),
    "installPackage":        ("Silently installs apps",                  9),
    # Clipboard
    "ClipboardManager":      ("Reads clipboard contents",                8),
    "readText":              ("Reads text from clipboard",               8),
    # Persistence
    "RECEIVE_BOOT_COMPLETED":("Launches automatically on device boot",   6),
    "DevicePolicyManager":   ("Requests device administrator rights",    9),
    # Call graph sink labels (from call_graph_builder.py)
    "SMS Send":              ("Confirmed SMS send to external number",   9),
    "Shell Execution":       ("Confirmed shell command execution",       10),
    "Network Exfil":         ("Confirmed data exfiltration attempt",     7),
    "Accessibility Monitor": ("Confirmed screen monitoring",            10),
    "Keystroke Capture":     ("Confirmed keystroke interception",        9),
    "Screen Control":        ("Confirmed screen control",               10),
    "Silent App Install":    ("Confirmed silent app installation",       9),
    "Clipboard Read":        ("Confirmed clipboard read",                8),
    "Device ID Harvest":     ("Confirmed device IMEI harvest",           8),
    "HTTP Request":          ("Confirmed external HTTP communication",   6),
}

# ── Attack pattern templates ──────────────────────────────────
# Each pattern matches a SET of behavior labels.
# If all required behaviors are observed → pattern fires.
ATTACK_PATTERNS = [
    {
        "name":        "OTP Interception Attack",
        "requires":    {"Reads SMS inbox", "Communicates with external server"},
        "description": "App reads incoming SMS messages containing bank OTPs and transmits them to an attacker server, bypassing two-factor authentication.",
        "severity":    "CRITICAL",
        "weight":      95,
    },
    {
        "name":        "Credential Overlay Attack",
        "requires":    {"Controls and monitors device screen", "Draws overlays on top of other apps"},
        "description": "App uses accessibility services and overlay permission to display a fake banking login UI on top of the real app, harvesting credentials.",
        "severity":    "CRITICAL",
        "weight":      93,
    },
    {
        "name":        "Full Banking Trojan",
        "requires":    {"Reads SMS inbox", "Controls and monitors device screen", "Communicates with external server"},
        "description": "Full banking trojan capability: overlays fake login screens, intercepts OTP, exfiltrates to C2.",
        "severity":    "CRITICAL",
        "weight":      98,
    },
    {
        "name":        "Keylogging Attack",
        "requires":    {"Intercepts keystrokes"},
        "description": "App intercepts keyboard events to capture PINs, passwords, and usernames as they are typed.",
        "severity":    "CRITICAL",
        "weight":      90,
    },
    {
        "name":        "Silent SMS Fraud",
        "requires":    {"Silently sends SMS to external number"},
        "description": "App sends SMS to premium rate numbers without user knowledge, generating fraudulent charges.",
        "severity":    "HIGH",
        "weight":      80,
    },
    {
        "name":        "Device Fingerprinting + Exfil",
        "requires":    {"Harvests device IMEI", "Communicates with external server"},
        "description": "App collects IMEI and IMSI device identifiers and uploads them to a remote server for tracking.",
        "severity":    "HIGH",
        "weight":      75,
    },
    {
        "name":        "Contact Harvesting",
        "requires":    {"Reads user contacts list", "Communicates with external server"},
        "description": "App extracts the full contacts list and uploads it — likely for phishing or spam campaigns.",
        "severity":    "HIGH",
        "weight":      70,
    },
    {
        "name":        "Persistence via Boot Receiver",
        "requires":    {"Launches automatically on device boot"},
        "description": "App registers a boot receiver to ensure it auto-restarts after device reboot.",
        "severity":    "MEDIUM",
        "weight":      50,
    },
    {
        "name":        "Audio Surveillance",
        "requires":    {"Records microphone audio", "Communicates with external server"},
        "description": "App records audio using the microphone and uploads the recordings externally.",
        "severity":    "HIGH",
        "weight":      80,
    },
    {
        "name":        "Malware Dropper",
        "requires":    {"Installs APKs without consent"},
        "description": "App can silently download and install additional malicious APKs.",
        "severity":    "CRITICAL",
        "weight":      88,
    },
]


def _behaviors_from_static(static: dict) -> list[dict]:
    behaviors = []
    seen: set[str] = set()

    for perm in static.get("permissions", []):
        key = perm.get("short_name", "")
        if key in BEHAVIOR_KB and key not in seen:
            label, weight = BEHAVIOR_KB[key]
            behaviors.append({"source": "permission", "key": key,
                               "behavior": label, "weight": weight})
            seen.add(key)

    for api in static.get("sensitive_api_hits", []):
        key = api.get("api", "")
        if key in BEHAVIOR_KB and key not in seen:
            label, weight = BEHAVIOR_KB[key]
            behaviors.append({"source": "api_call", "key": key,
                               "behavior": label, "weight": weight})
            seen.add(key)

    return behaviors


def _behaviors_from_chains(chains: list[dict]) -> list[dict]:
    behaviors = []
    seen: set[str] = set()
    for chain in chains:
        label = chain.get("sink_label", "")
        if label and label in BEHAVIOR_KB and label not in seen:
            _, weight = BEHAVIOR_KB[label]
            behaviors.append({"source": "call_graph", "key": label,
                               "behavior": BEHAVIOR_KB[label][0], "weight": weight})
            seen.add(label)
    return behaviors


def _annotate_chains(chains: list[dict]) -> list[dict]:
    """Add a human-readable behavior label to each step of each attack chain."""
    annotated = []
    for chain in chains:
        steps = []
        for method in chain.get("chain", []):
            label = method  # default = method name
            for key, (behavior, _) in BEHAVIOR_KB.items():
                if key.lower() in method.lower():
                    label = behavior
                    break
            steps.append({"method": method, "behavior_label": label})

        annotated.append({
            **chain,
            "annotated_steps": steps,
            "plain_english":   " → ".join(s["behavior_label"] for s in steps),
        })
    return annotated


def _match_patterns(behavior_set: set[str]) -> list[dict]:
    matched = []
    for pattern in ATTACK_PATTERNS:
        if pattern["requires"].issubset(behavior_set):
            matched.append(pattern)
    matched.sort(key=lambda x: -x["weight"])
    return matched


def _behavior_score(behaviors: list[dict], patterns: list[dict]) -> int:
    raw   = sum(b["weight"] for b in behaviors)
    bonus = sum(p["weight"] // 10 for p in patterns)
    return min((raw // 3) + bonus, 100)


def run_behavior_reconstruction(static: dict, call_graph: dict) -> dict[str, Any]:
    """
    Main entry point.
    Returns dict for evidence_store["behaviors"].
    """
    logger.info("[BEHAVIOR] Reconstructing behaviors")

    behaviors = _behaviors_from_static(static)
    behaviors += _behaviors_from_chains(call_graph.get("attack_chains", []))
    behaviors.sort(key=lambda x: -x["weight"])

    behavior_set = {b["behavior"] for b in behaviors}

    annotated_chains = _annotate_chains(call_graph.get("attack_chains", []))
    attack_patterns  = _match_patterns(behavior_set)
    score            = _behavior_score(behaviors, attack_patterns)

    result = {
        "behaviors":        behaviors,
        "behavior_labels":  [b["behavior"] for b in behaviors],
        "behavior_set":     list(behavior_set),
        "attack_patterns":  attack_patterns,
        "annotated_chains": annotated_chains,
        "behavior_score":   score,
        "top_pattern":      attack_patterns[0]["name"] if attack_patterns else "None detected",
    }

    logger.success(f"[BEHAVIOR] Done. Behaviors={len(behaviors)} | "
                   f"Patterns matched={len(attack_patterns)} | Score={score}")
    return result
