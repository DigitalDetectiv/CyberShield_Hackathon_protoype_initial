"""
tests/test_behavior.py
Test behavior reconstruction engine — Module 4.
Run: python -m pytest tests/test_behavior.py -v
"""
import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent))


# ── Synthetic evidence fixtures ───────────────────────────────

STATIC_BANKING_TROJAN = {
    "permissions": [
        {"short_name": "READ_SMS",               "is_dangerous": True,  "risk_weight": 9},
        {"short_name": "BIND_ACCESSIBILITY_SERVICE","is_dangerous": True,"risk_weight": 10},
        {"short_name": "SYSTEM_ALERT_WINDOW",    "is_dangerous": True,  "risk_weight": 9},
        {"short_name": "INTERNET",               "is_dangerous": False, "risk_weight": 2},
    ],
    "sensitive_api_hits": [
        {"api": "SmsManager",         "label": "SMS Operations",    "severity": 9},
        {"api": "AccessibilityService","label": "Accessibility Hook","severity": 10},
    ],
    "static_score": 85,
    "obfuscation_suspected": True,
}

CALL_GRAPH_WITH_CHAINS = {
    "attack_chains": [
        {
            "entry":        "MainActivity.onCreate",
            "sink":         "SmsManager.sendTextMessage",
            "sink_label":   "SMS Send",
            "severity":     9,
            "chain":        ["MainActivity.onCreate", "readOTP", "SmsManager.sendTextMessage"],
            "chain_length": 3,
            "plain_english": "MainActivity.onCreate → readOTP → SmsManager.sendTextMessage",
        },
        {
            "entry":        "AccessibilityService.onAccessibilityEvent",
            "sink":         "performGlobalAction",
            "sink_label":   "Screen Control",
            "severity":     10,
            "chain":        ["AccessibilityService.onAccessibilityEvent", "performGlobalAction"],
            "chain_length": 2,
            "plain_english": "AccessibilityService.onAccessibilityEvent → performGlobalAction",
        },
    ]
}

STATIC_BENIGN = {
    "permissions": [
        {"short_name": "INTERNET", "is_dangerous": False, "risk_weight": 2},
    ],
    "sensitive_api_hits": [],
    "static_score": 5,
    "obfuscation_suspected": False,
}

CALL_GRAPH_EMPTY = {"attack_chains": []}


class TestBehaviorEngine:

    def test_detects_sms_behavior(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        labels = result["behavior_labels"]
        assert any("SMS" in l or "sms" in l.lower() for l in labels)

    def test_detects_accessibility_behavior(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        labels = result["behavior_labels"]
        assert any("screen" in l.lower() or "accessibility" in l.lower() for l in labels)

    def test_attack_patterns_matched_for_trojan(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        assert len(result["attack_patterns"]) > 0

    def test_benign_app_no_patterns(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BENIGN, CALL_GRAPH_EMPTY)
        assert len(result["attack_patterns"]) == 0

    def test_behavior_score_range(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        r1 = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        r2 = run_behavior_reconstruction(STATIC_BENIGN, CALL_GRAPH_EMPTY)
        assert 0 <= r1["behavior_score"] <= 100
        assert 0 <= r2["behavior_score"] <= 100
        assert r1["behavior_score"] > r2["behavior_score"]

    def test_chains_are_annotated(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        chains = result["annotated_chains"]
        assert len(chains) > 0
        for chain in chains:
            assert "annotated_steps" in chain
            assert "plain_english"   in chain
            assert len(chain["annotated_steps"]) > 0

    def test_required_output_keys(self):
        from analysis.reverse.behavior_engine import run_behavior_reconstruction
        result = run_behavior_reconstruction(STATIC_BANKING_TROJAN, CALL_GRAPH_WITH_CHAINS)
        for key in ["behaviors", "behavior_labels", "attack_patterns",
                    "annotated_chains", "behavior_score", "top_pattern"]:
            assert key in result, f"Missing key: {key}"
