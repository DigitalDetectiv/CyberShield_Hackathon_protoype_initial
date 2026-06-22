"""
core/ingestor.py  —  MODULE 1: Forensic Ingestor
══════════════════════════════════════════════════
Responsibilities:
  1. Receive uploaded APK file
  2. Compute SHA-256 + MD5 (chain of custody)
  3. Validate it is a real APK (ZIP with AndroidManifest.xml)
  4. Create a WRITE-PROTECTED forensic copy  ← original never touched again
  5. Return a ForensicCase record every other module uses

This module does ZERO analysis. It only handles chain of custody.
"""
import hashlib
import json
import shutil
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from loguru import logger
from pydantic import BaseModel

from config.settings import settings


class ForensicCase(BaseModel):
    case_id: str
    sha256: str
    md5: str
    original_filename: str
    file_size_bytes: int
    forensic_copy_path: str   # write-protected — all analysis reads from here
    work_dir: str             # scratch space for this case
    ingested_at: str          # ISO-8601 UTC
    is_valid_apk: bool
    package_name: Optional[str] = None


# ── Internal helpers ──────────────────────────────────────────

def _compute_hashes(path: Path) -> tuple[str, str]:
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def _is_valid_apk(path: Path) -> bool:
    """APK must be a ZIP containing AndroidManifest.xml."""
    try:
        with zipfile.ZipFile(path) as z:
            return "AndroidManifest.xml" in z.namelist()
    except Exception:
        return False


def _get_package_name(apk_path: Path) -> Optional[str]:
    try:
        from androguard.misc import AnalyzeAPK
        a, _, _ = AnalyzeAPK(str(apk_path))
        return a.get_package()
    except Exception:
        return None


def _make_read_only(path: Path):
    """Remove all write bits — forensic copy must not be modified."""
    path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


# ── Public API ────────────────────────────────────────────────

def ingest_apk(source_path: Path, original_filename: str) -> ForensicCase:
    """
    Create a forensic case from an uploaded APK.

    Args:
        source_path:       Temp path of the uploaded file
        original_filename: Original name from upload form

    Returns:
        ForensicCase — passed to every downstream module
    """
    logger.info(f"[INGESTOR] Ingesting: {original_filename}")

    # Step 1: Hashes on the original file
    sha256, md5 = _compute_hashes(source_path)
    logger.info(f"[INGESTOR] SHA-256: {sha256}")
    logger.info(f"[INGESTOR] MD5:    {md5}")

    # Step 2: Build case ID and working directory
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    case_id = f"{sha256[:12]}-{ts}"
    work_dir = settings.SAMPLES_DIR / case_id
    work_dir.mkdir(parents=True, exist_ok=True)

    # Step 3: Forensic copy (filename = hash for self-documentation)
    forensic_path = work_dir / f"{sha256}.apk"
    shutil.copy2(source_path, forensic_path)
    _make_read_only(forensic_path)
    logger.info(f"[INGESTOR] Forensic copy: {forensic_path} (read-only)")

    # Step 4: Validate
    valid = _is_valid_apk(forensic_path)
    if not valid:
        logger.warning("[INGESTOR] File does not appear to be a valid APK")

    # Step 5: Quick package name
    pkg = _get_package_name(forensic_path) if valid else None

    case = ForensicCase(
        case_id=case_id,
        sha256=sha256,
        md5=md5,
        original_filename=original_filename,
        file_size_bytes=source_path.stat().st_size,
        forensic_copy_path=str(forensic_path),
        work_dir=str(work_dir),
        ingested_at=datetime.now(timezone.utc).isoformat(),
        is_valid_apk=valid,
        package_name=pkg,
    )

    # Step 6: Save chain-of-custody manifest
    manifest = work_dir / "case_manifest.json"
    manifest.write_text(case.model_dump_json(indent=2))
    logger.success(f"[INGESTOR] Case ready: {case_id}  pkg={pkg}")

    return case
