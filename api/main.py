"""
api/main.py  —  FastAPI Backend
════════════════════════════════
Endpoints:
  POST /api/analyze          Upload APK, start full pipeline
  GET  /api/cases/{case_id}  Poll for results
  GET  /api/cases            List all cases
  GET  /api/cases/{case_id}/report   Download PDF report
  GET  /api/cases/{case_id}/graph    Download call graph JSON
  GET  /health               Health check

Run:
  uvicorn api.main:app --reload --port 8080
  Docs: http://localhost:8080/docs
"""
import asyncio
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, UploadFile, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from loguru import logger

from config.settings import settings
from core.ingestor import ingest_apk
from core.evidence_store import EvidenceStore
from core.pipeline import run_full_pipeline

app = FastAPI(
    title="CyberShield APK Analysis API",
    version="1.0.0",
    description="Automated forensic analysis of suspicious Android APKs",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],   # tighten in production
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory job status (use Redis/DB in production)
_job_status: dict[str, dict] = {}


# ── Background worker ─────────────────────────────────────────

def _run_pipeline_job(case_id: str, apk_path: str, original_name: str,
                      skip_dynamic: bool):
    """Runs in a background thread via BackgroundTasks."""
    try:
        _job_status[case_id] = {"status": "processing", "step": "ingesting"}

        from core.ingestor import ForensicCase
        import json
        manifest = Path(settings.SAMPLES_DIR) / case_id / "case_manifest.json"
        case     = ForensicCase(**json.loads(manifest.read_text()))

        _job_status[case_id]["step"] = "analyzing"
        result = run_full_pipeline(case, skip_dynamic=skip_dynamic)

        _job_status[case_id] = {
            "status":   "completed",
            "result":   result,
        }
        logger.success(f"[API] Job complete: {case_id}")

    except Exception as e:
        logger.error(f"[API] Pipeline failed for {case_id}: {e}")
        _job_status[case_id] = {"status": "error", "error": str(e)}


# ── Endpoints ─────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberShield"}


@app.post("/api/analyze")
async def analyze_apk(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    skip_dynamic: bool = False,
):
    """
    Upload an APK file and start the full analysis pipeline.
    Returns immediately with case_id; poll /api/cases/{case_id} for results.
    """
    if not file.filename.endswith(".apk"):
        raise HTTPException(400, "File must be an APK (.apk extension)")

    # Save upload to temp file
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = Path(tmp.name)

    # Forensic ingest (fast — just hashing + copy)
    try:
        case = ingest_apk(tmp_path, file.filename)
    except Exception as e:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(500, f"Ingest failed: {e}")

    # Clean up temp upload
    tmp_path.unlink(missing_ok=True)

    # Start pipeline in background
    _job_status[case.case_id] = {"status": "queued"}
    background_tasks.add_task(
        _run_pipeline_job,
        case.case_id, case.forensic_copy_path,
        file.filename, skip_dynamic
    )

    return {
        "case_id":   case.case_id,
        "sha256":    case.sha256,
        "package":   case.package_name,
        "status":    "processing",
        "poll_url":  f"/api/cases/{case.case_id}",
    }


@app.get("/api/cases")
def list_cases():
    """List all analyzed cases with their current status."""
    cases = []
    for case_dir in sorted(Path(settings.SAMPLES_DIR).iterdir(), reverse=True):
        manifest = case_dir / "case_manifest.json"
        if manifest.exists():
            import json
            m = json.loads(manifest.read_text())
            status = _job_status.get(m["case_id"], {})
            risk_path = case_dir / "evidence" / "risk.json"
            risk_score = None
            severity   = None
            if risk_path.exists():
                r = json.loads(risk_path.read_text())
                risk_score = r.get("final_score")
                severity   = r.get("severity")
            cases.append({
                "case_id":      m["case_id"],
                "original_file":m["original_filename"],
                "package":      m.get("package_name"),
                "sha256":       m["sha256"][:16] + "...",
                "ingested_at":  m["ingested_at"],
                "job_status":   status.get("status", "unknown"),
                "risk_score":   risk_score,
                "severity":     severity,
            })
    return {"cases": cases, "total": len(cases)}


@app.get("/api/cases/{case_id}")
def get_case(case_id: str):
    """Get the current status and result of a case."""
    job = _job_status.get(case_id)

    # If server restarted, try to load from disk
    if not job:
        evidence_dir = Path(settings.SAMPLES_DIR) / case_id / "evidence"
        if evidence_dir.exists():
            store  = EvidenceStore(str(Path(settings.SAMPLES_DIR) / case_id))
            result = store.read_all()
            return {"case_id": case_id, "status": "completed", "evidence": result}
        raise HTTPException(404, f"Case {case_id} not found")

    if job["status"] == "processing":
        return {"case_id": case_id, "status": "processing",
                "step": job.get("step", "running")}

    if job["status"] == "error":
        return {"case_id": case_id, "status": "error",
                "error": job.get("error")}

    if job["status"] == "completed":
        store = EvidenceStore(str(Path(settings.SAMPLES_DIR) / case_id))
        return {
            "case_id":  case_id,
            "status":   "completed",
            "summary":  job.get("result", {}),
            "evidence": store.read_all(),
        }

    return {"case_id": case_id, "status": job.get("status", "unknown")}


@app.get("/api/cases/{case_id}/report")
def download_report(case_id: str):
    """Download the PDF investigation report for a case."""
    report_path = Path(settings.REPORTS_DIR) / f"{case_id}_report.pdf"
    if not report_path.exists():
        raise HTTPException(404, "Report not yet generated or case not found")
    return FileResponse(
        path=str(report_path),
        media_type="application/pdf",
        filename=f"cybershield_{case_id}_report.pdf",
    )


@app.get("/api/cases/{case_id}/graph")
def download_graph(case_id: str):
    """Download the call graph JSON for visualization."""
    graph_path = Path(settings.GRAPHS_DIR) / f"{case_id}_callgraph.json"
    if not graph_path.exists():
        raise HTTPException(404, "Graph not found")
    return FileResponse(
        path=str(graph_path),
        media_type="application/json",
        filename=f"{case_id}_callgraph.json",
    )


@app.get("/api/cases/{case_id}/evidence/{key}")
def get_evidence(case_id: str, key: str):
    """Get a specific evidence file (static, dynamic, behaviors, risk, etc.)."""
    work_dir = Path(settings.SAMPLES_DIR) / case_id
    if not work_dir.exists():
        raise HTTPException(404, "Case not found")
    store = EvidenceStore(str(work_dir))
    data  = store.read(key)
    if data is None:
        raise HTTPException(404, f"Evidence key '{key}' not found for this case")
    return data
