"""
core/pipeline.py  —  Pipeline Orchestrator
═══════════════════════════════════════════
Runs all analysis modules in the correct sequence.
Each step reads from and writes to the EvidenceStore.

Call order:
  1. Static analysis
  2. Reverse engineering (call graph)
  3. Behavior reconstruction
  4. Dynamic analysis  (can run in parallel with 1-3 in production)
  5. Capability extraction
  6. Intent inference (LLM)
  7. ML classification
  8. Risk scoring
  9. Report generation

Each step is individually skippable / re-runnable.
"""
from pathlib import Path
from loguru import logger

from core.ingestor import ForensicCase
from core.evidence_store import EvidenceStore
from analysis.static.static_analyzer import run_static_analysis
from analysis.dynamic.dynamic_analyzer import run_dynamic_analysis
from analysis.reverse.call_graph_builder import run_reverse_engineering
from analysis.reverse.behavior_engine import run_behavior_reconstruction
from intelligence.capability_extractor import run_capability_extraction
from intelligence.intent_engine import run_intent_inference
from intelligence.ml_classifier import run_ml_classification
from intelligence.risk_engine import run_risk_scoring
from reporting.report_generator import generate_report


def run_full_pipeline(case: ForensicCase, skip_dynamic: bool = False) -> dict:
    """
    Run the complete analysis pipeline for a case.

    Args:
        case:          ForensicCase from ingestor
        skip_dynamic:  Set True to skip MobSF sandbox (faster, offline)

    Returns:
        Summary dict with case_id, risk score, report path
    """
    apk_path = case.forensic_copy_path
    store = EvidenceStore(case.work_dir)

    logger.info(f"═══ PIPELINE START: {case.case_id} ═══")

    # ── Step 1: Static Analysis ──────────────────────────────
    logger.info("STEP 1/8 — Static Analysis")
    static = run_static_analysis(apk_path)
    store.write("static", static)

    # ── Step 2: Reverse Engineering (Call Graph) ─────────────
    logger.info("STEP 2/8 — Reverse Engineering")
    call_graph = run_reverse_engineering(apk_path, case.case_id)
    store.write("call_graph", call_graph)

    # ── Step 3: Behavior Reconstruction ─────────────────────
    logger.info("STEP 3/8 — Behavior Reconstruction")
    behaviors = run_behavior_reconstruction(static, call_graph)
    store.write("behaviors", behaviors)

    # ── Step 4: Dynamic Analysis ─────────────────────────────
    if skip_dynamic:
        logger.info("STEP 4/8 — Dynamic Analysis SKIPPED (skip_dynamic=True)")
        dynamic = {"status": "skipped", "dynamic_score": 0,
                   "network_calls": [], "sms_operations": [],
                   "sensitive_file_ops": [], "domains_contacted": []}
    else:
        logger.info("STEP 4/8 — Dynamic Analysis")
        dynamic = run_dynamic_analysis(apk_path)
    store.write("dynamic", dynamic)

    # ── Step 5: Capability Extraction + MITRE ───────────────
    logger.info("STEP 5/8 — Capability Extraction")
    capabilities = run_capability_extraction(behaviors)
    store.write("capabilities", capabilities)

    # ── Step 6: Intent Inference (LLM) ──────────────────────
    logger.info("STEP 6/8 — Intent Inference")
    intent = run_intent_inference(static, behaviors, capabilities, dynamic)
    store.write("intent", intent)

    # ── Step 7: ML Classification ────────────────────────────
    logger.info("STEP 7/8 — ML Classification")
    ml = run_ml_classification(static)
    store.write("ml_classification", ml)

    # ── Step 8: Risk Scoring ─────────────────────────────────
    logger.info("STEP 8/8 — Risk Scoring")
    risk = run_risk_scoring(static, dynamic, ml, intent, behaviors, capabilities)
    store.write("risk", risk)

    # ── Report Generation ────────────────────────────────────
    logger.info("REPORT — Generating PDF")
    report_path = generate_report(case, store)

    logger.success(f"═══ PIPELINE COMPLETE: {case.case_id} ═══")
    logger.success(f"    Risk: {risk['final_score']}/100 ({risk['severity']})")
    logger.success(f"    Report: {report_path}")

    return {
        "case_id": case.case_id,
        "package": case.package_name,
        "sha256": case.sha256,
        "risk_score": risk["final_score"],
        "severity": risk["severity"],
        "threat_category": risk["threat_category"],
        "primary_objective": risk["primary_objective"],
        "risk_factors": risk["risk_factors"],
        "recommendations": risk["recommendations"][:3],
        "report_path": report_path,
        "evidence_keys": store.list_keys(),
    }
