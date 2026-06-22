"""
intelligence/intent_engine.py  —  MODULE 6: Intent Inference
════════════════════════════════════════════════════════════
Multi-provider LLM intent inference. Priority order:
  1. Gemini (free — 1,500 req/day, no card needed)
  2. Groq  (free — 14,400 req/day)
  3. Ollama (local, zero cost)
  4. Anthropic Claude (~$0.002/call)
  5. Rule-based fallback (always works, no API needed)

Set ONE key in .env and the right provider activates automatically.
"""
import json
from typing import Any
from loguru import logger
from config.settings import settings

THREAT_CATEGORIES = [
    "Banking Trojan", "Spyware", "SMS Fraud", "Ransomware",
    "Remote Access Trojan (RAT)", "Credential Phishing",
    "Adware", "Dropper", "Benign", "Unknown",
]


def _build_prompt(static, behaviors, capabilities, dynamic) -> str:
    brief = {
        "package_name":                       static.get("package_name", "unknown"),
        "obfuscation_detected":               static.get("obfuscation_suspected", False),
        "dangerous_permissions":              [p["short_name"] for p in static.get("permissions", []) if p.get("is_dangerous")][:10],
        "sensitive_api_usage":                [a["label"] for a in static.get("sensitive_api_hits", [])][:8],
        "observed_behaviors":                 behaviors.get("behavior_labels", [])[:10],
        "attack_patterns_matched":            [p["name"] for p in behaviors.get("attack_patterns", [])],
        "capabilities":                       capabilities.get("capability_summary", [])[:10],
        "mitre_techniques":                   [t["id"] for t in capabilities.get("mitre_techniques", [])],
        "confirmed_suspicious_network_calls": [c["url"] for c in dynamic.get("network_calls", []) if c.get("suspicious")][:5],
        "reconstructed_attack_chains":        [c.get("plain_english", "") for c in behaviors.get("annotated_chains", [])][:3],
    }
    return f"""You are a senior malware analyst at a bank cybersecurity team.
You have structured forensic evidence extracted from a suspicious Android APK.
Reason about the attacker's objective and produce a threat assessment.

EVIDENCE:
{json.dumps(brief, indent=2)}

Respond ONLY with a valid JSON object — no markdown, no extra text:
{{
  "threat_category": "<one of: {', '.join(THREAT_CATEGORIES)}>",
  "primary_objective": "<one sentence: what is the attacker trying to achieve>",
  "confidence": <integer 0-100>,
  "reasoning": "<2-3 sentences citing specific evidence items>",
  "victim_profile": "<who is most at risk>",
  "key_evidence": ["<item1>", "<item2>", "<item3>"],
  "is_banking_threat": <true or false>
}}"""


def _parse_json(raw: str) -> dict:
    raw = raw.strip()
    if raw.startswith("```"):
        parts = raw.split("```")
        raw = parts[1].lstrip("json").strip() if len(parts) > 1 else raw
    return json.loads(raw)


def _with_gemini(prompt: str) -> dict:
    import google.generativeai as genai
    genai.configure(api_key=settings.GEMINI_API_KEY)
    model = genai.GenerativeModel("gemini-1.5-flash")
    resp  = model.generate_content(prompt)
    return _parse_json(resp.text)


def _with_groq(prompt: str) -> dict:
    from groq import Groq
    client = Groq(api_key=settings.GROQ_API_KEY)
    resp = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=800,
    )
    return _parse_json(resp.choices[0].message.content)


def _with_ollama(prompt: str) -> dict:
    import httpx
    resp = httpx.post(
        f"{settings.OLLAMA_URL}/api/generate",
        json={"model": settings.OLLAMA_MODEL, "prompt": prompt, "stream": False},
        timeout=120,
    )
    return _parse_json(resp.json()["response"])


def _with_anthropic(prompt: str) -> dict:
    import anthropic
    client = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)
    resp = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=800,
        messages=[{"role": "user", "content": prompt}],
    )
    return _parse_json(resp.content[0].text)


def run_intent_inference(static, behaviors, capabilities, dynamic) -> dict[str, Any]:
    logger.info("[INTENT] Starting intent inference")
    prompt = _build_prompt(static, behaviors, capabilities, dynamic)

    providers = []
    if settings.GEMINI_API_KEY:
        providers.append(("Gemini",    _with_gemini))
    if settings.GROQ_API_KEY:
        providers.append(("Groq",      _with_groq))
    if settings.OLLAMA_URL:
        providers.append(("Ollama",    _with_ollama))
    if settings.ANTHROPIC_API_KEY:
        providers.append(("Anthropic", _with_anthropic))

    for name, fn in providers:
        try:
            logger.info(f"[INTENT] Trying {name}...")
            result = fn(prompt)
            result["confidence"]   = max(0, min(100, int(result.get("confidence", 50))))
            result["intent_score"] = result["confidence"]
            result["method"]       = name.lower()
            logger.success(f"[INTENT] {name}: {result['threat_category']} ({result['confidence']}%)")
            return result
        except Exception as e:
            logger.warning(f"[INTENT] {name} failed: {e}")

    logger.warning("[INTENT] All providers failed — using rule-based fallback")
    return _rule_based(behaviors, capabilities)


def _rule_based(behaviors, capabilities) -> dict[str, Any]:
    caps       = set(capabilities.get("capability_summary", []))
    patterns   = [p["name"] for p in behaviors.get("attack_patterns", [])]
    crit_count = capabilities.get("critical_capability_count", 0)

    if "OTP Interception" in caps and "Credential Overlay Attack" in caps:
        cat, obj, conf = "Banking Trojan", "Intercept OTPs and overlay fake login screens to steal banking credentials", 92
    elif "OTP Interception" in caps:
        cat, obj, conf = "Banking Trojan", "Intercept SMS OTP codes to bypass two-factor authentication", 87
    elif "Keylogging" in caps and "Data Exfiltration" in caps:
        cat, obj, conf = "Spyware", "Capture keystrokes and exfiltrate sensitive data to attacker server", 82
    elif "Premium SMS Fraud" in caps:
        cat, obj, conf = "SMS Fraud", "Send SMS to premium numbers generating fraudulent charges", 85
    elif "Malware Dropper Capability" in caps:
        cat, obj, conf = "Dropper", "Install additional malicious payloads on the device silently", 80
    elif crit_count >= 3:
        cat, obj, conf = "Remote Access Trojan (RAT)", "Provide attacker with comprehensive remote access and surveillance", 72
    else:
        cat, obj, conf = "Unknown", "Insufficient evidence — manual review recommended", 35

    return {
        "threat_category":   cat,
        "primary_objective": obj,
        "confidence":        conf,
        "intent_score":      conf,
        "reasoning":         f"Rule-based classification from {len(caps)} capabilities and {len(patterns)} matched attack patterns.",
        "victim_profile":    "Mobile banking users",
        "key_evidence":      list(caps)[:3],
        "is_banking_threat": cat in ("Banking Trojan", "SMS Fraud"),
        "method":            "rule_based",
    }
