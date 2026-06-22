"""
core/evidence_store.py  —  Evidence Store
══════════════════════════════════════════
File-backed key-value store for one case.
Every module writes its output here.
The report generator reads everything from here.

On disk layout:
  data/samples/<case_id>/evidence/
    static.json
    dynamic.json
    call_graph.json
    behaviors.json
    capabilities.json
    intent.json
    ml_classification.json
    risk.json
"""
import json
from pathlib import Path
from typing import Any, Optional

from loguru import logger


class EvidenceStore:

    def __init__(self, work_dir: str):
        self.work_dir = Path(work_dir)
        self.evidence_dir = self.work_dir / "evidence"
        self.evidence_dir.mkdir(exist_ok=True)

    def write(self, key: str, data: Any):
        path = self.evidence_dir / f"{key}.json"
        path.write_text(json.dumps(data, indent=2, default=str))
        logger.debug(f"[STORE] Written: {key}.json")

    def read(self, key: str) -> Optional[Any]:
        path = self.evidence_dir / f"{key}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text())

    def read_all(self) -> dict:
        result = {}
        for f in sorted(self.evidence_dir.glob("*.json")):
            result[f.stem] = json.loads(f.read_text())
        return result

    def exists(self, key: str) -> bool:
        return (self.evidence_dir / f"{key}.json").exists()

    def list_keys(self) -> list[str]:
        return [f.stem for f in sorted(self.evidence_dir.glob("*.json"))]
