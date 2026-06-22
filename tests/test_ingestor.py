"""
tests/test_ingestor.py
Test the forensic ingestor — Module 1.
Run: python -m pytest tests/test_ingestor.py -v
"""
import stat
import tempfile
import zipfile
from pathlib import Path
import pytest
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))


def _make_fake_apk(path: Path):
    """Create a minimal valid APK (ZIP with AndroidManifest.xml)."""
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        z.writestr("classes.dex", b"\x64\x65\x78\x0a")  # dex magic


def _make_invalid_apk(path: Path):
    path.write_bytes(b"this is not a zip file at all")


class TestIngestor:

    def test_valid_apk_creates_case(self, tmp_path):
        from core.ingestor import ingest_apk
        apk = tmp_path / "test.apk"
        _make_fake_apk(apk)
        case = ingest_apk(apk, "test.apk")
        assert case.case_id
        assert case.sha256
        assert case.md5
        assert case.is_valid_apk is True
        assert case.original_filename == "test.apk"

    def test_forensic_copy_is_read_only(self, tmp_path):
        from core.ingestor import ingest_apk
        apk = tmp_path / "test.apk"
        _make_fake_apk(apk)
        case = ingest_apk(apk, "test.apk")
        copy = Path(case.forensic_copy_path)
        assert copy.exists()
        mode = copy.stat().st_mode
        # Write bits should all be off
        assert not (mode & stat.S_IWUSR)
        assert not (mode & stat.S_IWGRP)
        assert not (mode & stat.S_IWOTH)

    def test_case_manifest_written(self, tmp_path):
        from core.ingestor import ingest_apk
        import json
        apk = tmp_path / "test.apk"
        _make_fake_apk(apk)
        case    = ingest_apk(apk, "test.apk")
        manifest= Path(case.work_dir) / "case_manifest.json"
        assert manifest.exists()
        data = json.loads(manifest.read_text())
        assert data["sha256"] == case.sha256

    def test_invalid_apk_flagged(self, tmp_path):
        from core.ingestor import ingest_apk
        apk = tmp_path / "bad.apk"
        _make_invalid_apk(apk)
        case = ingest_apk(apk, "bad.apk")
        assert case.is_valid_apk is False

    def test_sha256_deterministic(self, tmp_path):
        from core.ingestor import ingest_apk
        apk1 = tmp_path / "a.apk"
        apk2 = tmp_path / "b.apk"
        _make_fake_apk(apk1)
        _make_fake_apk(apk2)
        case1 = ingest_apk(apk1, "a.apk")
        case2 = ingest_apk(apk2, "b.apk")
        # Same content → same hash
        assert case1.sha256 == case2.sha256
