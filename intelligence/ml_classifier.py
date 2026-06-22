"""
intelligence/ml_classifier.py  —  MODULE 9: ML Classifier
══════════════════════════════════════════════════════════
XGBoost classifier for malware family labeling.
Features extracted from static analysis output only.

To train:
  python scripts/train_classifier.py  (after collecting labeled APK samples)

Without a trained model, falls back to a rule-based scorer.
Both produce the same output schema.

Test standalone:
  python -c "
  import json
  from intelligence.ml_classifier import run_ml_classification
  static = json.load(open('data/samples/CASE/evidence/static.json'))
  r = run_ml_classification(static)
  print(r['label'], r['confidence'], r['method'])
  "
"""
import json
from pathlib import Path
from typing import Any
import numpy as np
from loguru import logger
from config.settings import settings

MODEL_PATH  = settings.MODELS_DIR / "classifier.pkl"
LABELS_PATH = settings.MODELS_DIR / "labels.json"

# ── Feature specification (MUST match train_classifier.py) ────
FEATURE_PERMISSIONS = [
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
    "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "READ_CONTACTS", "READ_CALL_LOG",
    "RECORD_AUDIO", "CAMERA", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "ACCESS_FINE_LOCATION", "INTERNET",
    "GET_ACCOUNTS", "DISABLE_KEYGUARD", "RECEIVE_BOOT_COMPLETED",
    "READ_PHONE_STATE",
]
FEATURE_APIS = [
    "SmsManager", "TelephonyManager.getDeviceId", "AccessibilityService",
    "KeyEvent", "ClipboardManager", "Camera", "MediaRecorder",
    "java.lang.Runtime.exec", "android.app.admin.DevicePolicy",
    "PackageManager.installPackage",
]


def extract_features(static: dict) -> np.ndarray:
    """Fixed-length feature vector — same spec used during training."""
    perm_set = {p["short_name"] for p in static.get("permissions", [])}
    api_set  = {a["api"] for a in static.get("sensitive_api_hits", [])}

    perm_vec = [1 if p in perm_set else 0 for p in FEATURE_PERMISSIONS]
    api_vec  = [1 if a in api_set  else 0 for a in FEATURE_APIS]
    num_vec  = [
        min(static.get("dangerous_permission_count", 0) / 10, 1.0),
        min(static.get("total_methods", 0) / 10000, 1.0),
        min(len(static.get("iocs", {}).get("url", [])) / 20, 1.0),
        min(len(static.get("iocs", {}).get("ip_address", [])) / 10, 1.0),
        1.0 if static.get("obfuscation_suspected") else 0.0,
        min(static.get("static_score", 0) / 100, 1.0),
    ]
    return np.array(perm_vec + api_vec + num_vec, dtype=np.float32)


def run_ml_classification(static: dict) -> dict[str, Any]:
    """
    Main entry point.
    Returns dict for evidence_store["ml_classification"].
    """
    logger.info("[ML] Running classification")
    features = extract_features(static)

    if MODEL_PATH.exists() and LABELS_PATH.exists():
        try:
            import joblib
            model  = joblib.load(MODEL_PATH)
            labels = json.loads(LABELS_PATH.read_text())
            proba  = model.predict_proba(features.reshape(1, -1))[0]
            idx    = int(np.argmax(proba))
            label  = labels[idx]
            conf   = round(float(proba[idx]) * 100)
            all_sc = {labels[i]: round(float(p) * 100) for i, p in enumerate(proba)}
            logger.success(f"[ML] XGBoost: {label} ({conf}%)")
            return {"label": label, "confidence": conf,
                    "all_scores": all_sc, "method": "xgboost", "ml_score": conf}
        except Exception as e:
            logger.warning(f"[ML] Model load failed ({e}) — using rule-based fallback")

    return _rule_based(static)


def _rule_based(static: dict) -> dict[str, Any]:
    perm_set = {p["short_name"] for p in static.get("permissions", [])}

    s_bank = s_spy = s_sms = s_rat = 0

    if "READ_SMS"                  in perm_set: s_bank += 30; s_sms  += 20
    if "BIND_ACCESSIBILITY_SERVICE"in perm_set: s_bank += 35; s_rat  += 20
    if "SYSTEM_ALERT_WINDOW"       in perm_set: s_bank += 25
    if "SEND_SMS"                  in perm_set: s_sms  += 40
    if "RECORD_AUDIO"              in perm_set: s_spy  += 30; s_rat  += 15
    if "CAMERA"                    in perm_set: s_spy  += 20; s_rat  += 10
    if "ACCESS_FINE_LOCATION"      in perm_set: s_spy  += 25
    if "READ_CONTACTS"             in perm_set: s_spy  += 15
    if "REQUEST_INSTALL_PACKAGES"  in perm_set: s_rat  += 30
    if static.get("obfuscation_suspected"):     s_bank += 10; s_rat  += 10

    scores = {
        "Banking Trojan":               min(s_bank, 100),
        "Spyware":                      min(s_spy,  100),
        "SMS Fraud":                    min(s_sms,  100),
        "Remote Access Trojan (RAT)":   min(s_rat,  100),
        "Benign": max(0, 30 - static.get("static_score", 0) // 3),
    }
    best  = max(scores, key=scores.__getitem__)
    conf  = scores[best]
    if conf < 25:
        best = "Benign"; conf = scores["Benign"]

    logger.info(f"[ML] Rule-based: {best} ({conf}%)")
    return {"label": best, "confidence": conf,
            "all_scores": scores, "method": "rule_based", "ml_score": conf}
