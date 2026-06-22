"""
tests/test_risk.py
Test the risk scoring engine — Module 10.
Run: python -m pytest tests/test_risk.py -v
"""
import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent))


# ── Fixtures ──────────────────────────────────────────────────

STATIC_HIGH  = {"static_score": 85, "obfuscation_suspected": True}
STATIC_LOW   = {"static_score": 10, "obfuscation_suspected": False}
DYNAMIC_HIGH = {"dynamic_score": 90, "network_calls": [{"suspicious": True}],
                "sms_operations": [{}], "sensitive_file_ops": []}
DYNAMIC_SKIP = {"dynamic_score": 0,  "status": "skipped",
                "network_calls": [], "sms_operations": [], "sensitive_file_ops": []}
ML_TROJAN    = {"ml_score": 88, "label": "Banking Trojan", "confidence": 88}
ML_BENIGN    = {"ml_score": 15, "label": "Benign",         "confidence": 15}
INTENT_HIGH  = {"intent_score": 94, "threat_category": "Banking Trojan",
                "primary_objective": "Intercept OTPs and steal credentials",
                "confidence": 94}
INTENT_LOW   = {"intent_score": 20, "threat_category": "Benign",
                "primary_objective": "No malicious intent detected", "confidence": 20}

BEHAVIORS_MATCH = {
    "top_pattern": "OTP Interception Attack",
    "attack_patterns": [{"name": "OTP Interception Attack", "weight": 95}],
    "behaviors": [],
}
BEHAVIORS_EMPTY = {"top_pattern": "None detected", "attack_patterns": [], "behaviors": []}

CAPS_CRITICAL = {
    "critical_capability_count": 3,
    "high_capability_count": 2,
    "capability_summary": ["OTP Interception", "Screen Hijacking", "Data Exfiltration"],
}
CAPS_NONE = {
    "critical_capability_count": 0,
    "high_capability_count": 0,
    "capability_summary": [],
}


class TestRiskEngine:

    def test_critical_score_for_banking_trojan(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_HIGH, DYNAMIC_HIGH, ML_TROJAN,
            INTENT_HIGH, BEHAVIORS_MATCH, CAPS_CRITICAL
        )
        assert result["final_score"] >= 80
        assert result["severity"] in ("CRITICAL", "HIGH")

    def test_low_score_for_benign(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_LOW, DYNAMIC_SKIP, ML_BENIGN,
            INTENT_LOW, BEHAVIORS_EMPTY, CAPS_NONE
        )
        assert result["final_score"] < 40
        assert result["severity"] in ("LOW", "MEDIUM")

    def test_score_in_valid_range(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_HIGH, DYNAMIC_HIGH, ML_TROJAN,
            INTENT_HIGH, BEHAVIORS_MATCH, CAPS_CRITICAL
        )
        assert 0 <= result["final_score"] <= 100

    def test_severity_bands(self):
        from intelligence.risk_engine import run_risk_scoring

        # Force very high scores
        high_all = {**STATIC_HIGH, "static_score": 100}
        dyn_high = {**DYNAMIC_HIGH, "dynamic_score": 100}
        ml_high  = {**ML_TROJAN,   "ml_score": 100}
        int_high = {**INTENT_HIGH, "intent_score": 100}

        result = run_risk_scoring(high_all, dyn_high, ml_high, int_high,
                                  BEHAVIORS_MATCH, CAPS_CRITICAL)
        assert result["severity"] == "CRITICAL"

    def test_risk_factors_populated(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_HIGH, DYNAMIC_HIGH, ML_TROJAN,
            INTENT_HIGH, BEHAVIORS_MATCH, CAPS_CRITICAL
        )
        assert len(result["risk_factors"]) > 0

    def test_recommendations_present(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_HIGH, DYNAMIC_HIGH, ML_TROJAN,
            INTENT_HIGH, BEHAVIORS_MATCH, CAPS_CRITICAL
        )
        assert len(result["recommendations"]) > 0

    def test_required_output_keys(self):
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_LOW, DYNAMIC_SKIP, ML_BENIGN,
            INTENT_LOW, BEHAVIORS_EMPTY, CAPS_NONE
        )
        for key in ["final_score", "severity", "component_scores",
                    "risk_factors", "recommendations", "threat_category"]:
            assert key in result, f"Missing key: {key}"

    def test_dynamic_skip_does_not_crash(self):
        """Pipeline must work when dynamic analysis was skipped."""
        from intelligence.risk_engine import run_risk_scoring
        result = run_risk_scoring(
            STATIC_HIGH, DYNAMIC_SKIP, ML_TROJAN,
            INTENT_HIGH, BEHAVIORS_MATCH, CAPS_CRITICAL
        )
        assert result["final_score"] > 0
