"""
tests/test_static.py
Test static analysis with a synthetic APK.
Run: python -m pytest tests/test_static.py -v
"""
import sys
import zipfile
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent))


def _make_apk_with_manifest(path: Path, permissions: list[str]):
    """Make a fake APK with a manifest that lists given permissions."""
    manifest = '<?xml version="1.0" encoding="utf-8"?>\n'
    manifest += '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
    manifest += '    package="com.test.fake">\n'
    for p in permissions:
        manifest += f'    <uses-permission android:name="android.permission.{p}"/>\n'
    manifest += '</manifest>'

    with zipfile.ZipFile(path, 'w') as z:
        z.writestr("AndroidManifest.xml", manifest.encode())
        z.writestr("classes.dex", b"\x64\x65\x78\x0a\x00")
    return path


class TestStaticAnalyzer:

    def test_returns_static_score(self, tmp_path):
        """static_score must be in 0-100."""
        from analysis.static.static_analyzer import run_static_analysis
        apk = tmp_path / "test.apk"
        _make_apk_with_manifest(apk, ["INTERNET"])
        result = run_static_analysis(str(apk))
        assert "static_score" in result
        assert 0 <= result["static_score"] <= 100

    def test_dangerous_permissions_flagged(self, tmp_path):
        """READ_SMS and BIND_ACCESSIBILITY_SERVICE must be flagged as dangerous."""
        from analysis.static.static_analyzer import run_static_analysis
        apk = tmp_path / "evil.apk"
        _make_apk_with_manifest(apk, ["READ_SMS", "BIND_ACCESSIBILITY_SERVICE", "INTERNET"])
        result = run_static_analysis(str(apk))

        dangerous = [p["short_name"] for p in result["permissions"] if p["is_dangerous"]]
        assert "READ_SMS" in dangerous
        assert "BIND_ACCESSIBILITY_SERVICE" in dangerous
        assert result["dangerous_permission_count"] >= 2

    def test_internet_low_risk(self, tmp_path):
        """INTERNET alone should produce a low static score."""
        from analysis.static.static_analyzer import run_static_analysis
        apk = tmp_path / "benign.apk"
        _make_apk_with_manifest(apk, ["INTERNET"])
        result = run_static_analysis(str(apk))
        assert result["static_score"] < 30

    def test_high_risk_combo_scores_high(self, tmp_path):
        """Banking trojan permission combo must produce high score."""
        from analysis.static.static_analyzer import run_static_analysis
        apk = tmp_path / "trojan.apk"
        _make_apk_with_manifest(apk, [
            "READ_SMS", "BIND_ACCESSIBILITY_SERVICE",
            "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
        ])
        result = run_static_analysis(str(apk))
        assert result["static_score"] >= 60

    def test_output_has_required_keys(self, tmp_path):
        from analysis.static.static_analyzer import run_static_analysis
        apk = tmp_path / "test.apk"
        _make_apk_with_manifest(apk, ["INTERNET"])
        result = run_static_analysis(str(apk))
        required = ["permissions", "components", "sensitive_api_hits",
                    "iocs", "static_score", "package_name"]
        for key in required:
            assert key in result, f"Missing key: {key}"
