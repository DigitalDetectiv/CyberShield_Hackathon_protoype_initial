"""
intelligence/risk_engine.py  —  MODULE 10: Risk Engine
═══════════════════════════════════════════════════════
Combines all module scores into one weighted risk score (0-100).

Weights:
  Static  25%  — permission + API danger
  Dynamic 20%  — confirmed runtime behaviors
  ML      25%  — malware family confidence
  Intent  30%  — AI/rule-based attacker objective confidence

Severity bands:
  85-100 → CRITICAL   Block immediately
  65-84  → HIGH       Escalate to SOC
  40-64  → MEDIUM     Manual review
  0-39   → LOW        Likely benign

Test standalone:
  python -c "
  import json
  from intelligence.risk_engine import run_risk_scoring
  ev = lambda k: json.load(open(f'data/samples/CASE/evidence/{k}.json'))
  r = run_risk_scoring(ev('static'), ev('dynamic'), ev('ml_classification'),
                       ev('intent'), ev('behaviors'), ev('capabilities'))
  print(r['final_score'], r['severity'])
  "
"""
from typing import Any
from loguru import logger

WEIGHTS = {"static": 0.25, "dynamic": 0.20, "ml": 0.25, "intent": 0.30}

RECOMMENDATIONS = {
    "CRITICAL": [
        "Block installation of this APK on all managed devices immediately",
        "Blacklist all identified C2 domains and IP addresses at the network firewall",
        "Alert the SOC and escalate to the incident response team",
        "Issue fraud alerts for banking customers who may have installed this app",
        "Notify affected customers and advise them to change banking passwords",
        "Submit APK hash to threat intelligence sharing platforms (VirusTotal, etc.)",
        "Preserve all forensic evidence for potential law enforcement referral",
    ],
    "HIGH": [
        "Quarantine any devices known to have this APK installed",
        "Block identified suspicious domains at the network perimeter",
        "Escalate to Tier-2 SOC analyst for detailed manual review",
        "Monitor for fraudulent transactions from potentially affected accounts",
        "Add APK SHA-256 hash to mobile device management (MDM) block list",
        "Conduct targeted outreach if distribution to customers is confirmed",
    ],
    "MEDIUM": [
        "Flag for manual review by a security analyst within 24 hours",
        "Monitor network traffic from devices with this APK installed",
        "Add to threat watchlist for behavioral monitoring",
        "Request additional samples from the same distribution source",
    ],
    "LOW": [
        "Log and retain for trend analysis",
        "Continue passive monitoring",
        "Reanalyze if new threat intelligence emerges",
    ],
}


def run_risk_scoring(static: dict, dynamic: dict, ml: dict,
                     intent: dict, behaviors: dict,
                     capabilities: dict) -> dict[str, Any]:
    """
    Main entry point.
    Returns dict for evidence_store["risk"].
    """
    logger.info("[RISK] Computing final risk score")

    s = float(static.get("static_score", 0))
    d = float(dynamic.get("dynamic_score", 0))
    m = float(ml.get("ml_score", 0))
    i = float(intent.get("intent_score", 0))

    raw   = s * WEIGHTS["static"] + d * WEIGHTS["dynamic"] \
          + m * WEIGHTS["ml"]     + i * WEIGHTS["intent"]
    score = round(min(max(raw, 0), 100))

    if   score >= 85: severity = "CRITICAL"
    elif score >= 65: severity = "HIGH"
    elif score >= 40: severity = "MEDIUM"
    else:             severity = "LOW"

    # Risk factor bullets for the short findings card
    factors = []
    if s >= 60:
        factors.append(
            f"High-risk permission combination detected (static score {int(s)}/100)"
        )
    if d >= 50:
        factors.append(
            f"Malicious runtime behavior confirmed in sandbox (dynamic score {int(d)}/100)"
        )
    if m >= 70:
        factors.append(
            f"ML classifier identifies this as {ml.get('label','malware')} "
            f"with {int(m)}% confidence"
        )
    if i >= 70:
        factors.append(
            f"AI threat analysis: {intent.get('primary_objective','Malicious intent detected')}"
        )
    crit = capabilities.get("critical_capability_count", 0)
    if crit > 0:
        first_cap = (capabilities.get("capability_summary") or ["unknown"])[0]
        factors.append(
            f"{crit} CRITICAL capabilities confirmed (e.g. {first_cap})"
        )
    if static.get("obfuscation_suspected"):
        factors.append(
            "Code obfuscation detected — likely deliberate evasion of security tools"
        )
    top_pattern = behaviors.get("top_pattern", "")
    if top_pattern and top_pattern != "None detected":
        factors.append(f"Known attack pattern matched: {top_pattern}")

    result = {
        "final_score":      score,
        "severity":         severity,
        "component_scores": {
            "static": round(s), "dynamic": round(d),
            "ml":     round(m), "intent":  round(i),
        },
        "weights_used":     WEIGHTS,
        "risk_factors":     factors,
        "recommendations":  RECOMMENDATIONS[severity],
        "threat_category":  intent.get("threat_category", ml.get("label", "Unknown")),
        "primary_objective":intent.get("primary_objective", ""),
        "confidence":       intent.get("confidence", ml.get("confidence", 0)),
    }

    logger.success(
        f"[RISK] Final score: {score}/100 — {severity} | "
        f"Factors: {len(factors)}"
    )
    return result
