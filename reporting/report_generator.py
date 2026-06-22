"""
reporting/report_generator.py  —  MODULE 12: Report Generator
══════════════════════════════════════════════════════════════
Generates a two-part PDF investigation report:

  PART A — Short Findings Card (1 page)
    - Risk score badge
    - Threat category
    - Top risk factors
    - Top 3 recommendations

  PART B — Detailed Investigation Report
    - Forensic case details
    - Static analysis findings
    - Behavior reconstruction with attack chains
    - Capabilities identified
    - MITRE ATT&CK mapping
    - Dynamic analysis results
    - Risk score breakdown
    - Full recommendations

Uses ReportLab (free, pure Python, no external services).

Output: data/reports/<case_id>_report.pdf
"""
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

from core.ingestor import ForensicCase
from core.evidence_store import EvidenceStore
from config.settings import settings

# ── Colour palette ────────────────────────────────────────────
C_RED      = colors.HexColor("#DC2626")
C_ORANGE   = colors.HexColor("#EA580C")
C_YELLOW   = colors.HexColor("#D97706")
C_GREEN    = colors.HexColor("#16A34A")
C_NAVY     = colors.HexColor("#1E3A5F")
C_LIGHT    = colors.HexColor("#F1F5F9")
C_BORDER   = colors.HexColor("#CBD5E1")
C_WHITE    = colors.white
C_DARK     = colors.HexColor("#0F172A")

SEVERITY_COLORS = {
    "CRITICAL": C_RED,
    "HIGH":     C_ORANGE,
    "MEDIUM":   C_YELLOW,
    "LOW":      C_GREEN,
}

RISK_COLORS = {
    "CRITICAL": C_RED,
    "HIGH":     C_ORANGE,
    "MEDIUM":   C_YELLOW,
    "LOW":      C_GREEN,
}


def _styles():
    base = getSampleStyleSheet()
    custom = {
        "Title": ParagraphStyle("Title", fontSize=22, textColor=C_NAVY,
                                 spaceAfter=6, fontName="Helvetica-Bold",
                                 alignment=TA_CENTER),
        "Subtitle": ParagraphStyle("Subtitle", fontSize=12, textColor=colors.grey,
                                    spaceAfter=12, alignment=TA_CENTER),
        "SectionHead": ParagraphStyle("SectionHead", fontSize=13,
                                       textColor=C_NAVY, spaceBefore=14,
                                       spaceAfter=6, fontName="Helvetica-Bold"),
        "Body": ParagraphStyle("Body", fontSize=10, spaceAfter=4,
                                leading=14, textColor=C_DARK),
        "BulletItem": ParagraphStyle("BulletItem", fontSize=10, spaceAfter=3,
                                      leftIndent=14, leading=14,
                                      textColor=C_DARK),
        "Code": ParagraphStyle("Code", fontSize=9, fontName="Courier",
                                 backColor=C_LIGHT, spaceAfter=4,
                                 leftIndent=8, leading=13),
        "SmallGrey": ParagraphStyle("SmallGrey", fontSize=8,
                                     textColor=colors.grey),
    }
    return custom


def _severity_badge_table(score: int, severity: str) -> Table:
    """Big coloured badge showing the risk score."""
    col = SEVERITY_COLORS.get(severity, C_NAVY)
    data = [[
        Paragraph(f'<font size="36" color="white"><b>{score}</b></font>', ParagraphStyle("_", alignment=TA_CENTER)),
        Paragraph(f'<font size="14" color="white"><b>/ 100</b></font><br/>'
                  f'<font size="18" color="white"><b>{severity}</b></font>',
                  ParagraphStyle("_", alignment=TA_CENTER)),
    ]]
    t = Table(data, colWidths=[5*cm, 7*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, -1), col),
        ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",  (0, 0), (-1, -1), 14),
        ("BOTTOMPADDING",(0,0), (-1, -1), 14),
        ("ROUNDEDCORNERS", [8]),
    ]))
    return t


def _two_col_table(rows: list[tuple], col_widths=(6*cm, 11*cm)) -> Table:
    data = [[Paragraph(f"<b>{k}</b>", ParagraphStyle("_", fontSize=9)),
             Paragraph(str(v),        ParagraphStyle("_", fontSize=9))]
            for k, v in rows]
    t = Table(data, colWidths=col_widths)
    t.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (0, -1), C_LIGHT),
        ("GRID",         (0, 0), (-1,-1), 0.4, C_BORDER),
        ("TOPPADDING",   (0, 0), (-1,-1), 5),
        ("BOTTOMPADDING",(0, 0), (-1,-1), 5),
        ("LEFTPADDING",  (0, 0), (-1,-1), 6),
    ]))
    return t


def _cap_table(capabilities: list[dict]) -> Table:
    header = [["Capability", "Risk Level", "MITRE ID", "Tactic"]]
    rows = []
    for cap in capabilities:
        m = cap.get("mitre", {})
        rows.append([
            cap.get("capability", ""),
            cap.get("risk_level", ""),
            m.get("id", "—"),
            m.get("tactic", "—"),
        ])
    data = header + rows
    t = Table(data, colWidths=[7*cm, 3*cm, 2.5*cm, 4.5*cm])
    style = [
        ("BACKGROUND",   (0, 0), (-1, 0), C_NAVY),
        ("TEXTCOLOR",    (0, 0), (-1, 0), C_WHITE),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1,-1), 8),
        ("GRID",         (0, 0), (-1,-1), 0.4, C_BORDER),
        ("TOPPADDING",   (0, 0), (-1,-1), 4),
        ("BOTTOMPADDING",(0, 0), (-1,-1), 4),
        ("LEFTPADDING",  (0, 0), (-1,-1), 5),
    ]
    for i, cap in enumerate(capabilities, start=1):
        risk = cap.get("risk_level", "LOW")
        col  = RISK_COLORS.get(risk, C_GREEN)
        style.append(("TEXTCOLOR", (1, i), (1, i), col))
        style.append(("FONTNAME",  (1, i), (1, i), "Helvetica-Bold"))
    t.setStyle(TableStyle(style))
    return t


def _score_breakdown_table(component_scores: dict, weights: dict) -> Table:
    header = [["Component", "Score", "Weight", "Contribution"]]
    rows = []
    for key in ("static", "dynamic", "ml", "intent"):
        sc = component_scores.get(key, 0)
        w  = weights.get(key, 0)
        rows.append([
            key.title(),
            f"{sc}/100",
            f"{int(w*100)}%",
            f"{round(sc * w, 1)}",
        ])
    data = header + rows
    t = Table(data, colWidths=[4*cm, 3*cm, 3*cm, 4*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), C_NAVY),
        ("TEXTCOLOR",    (0, 0), (-1, 0), C_WHITE),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1,-1), 9),
        ("GRID",         (0, 0), (-1,-1), 0.4, C_BORDER),
        ("TOPPADDING",   (0, 0), (-1,-1), 5),
        ("BOTTOMPADDING",(0, 0), (-1,-1), 5),
        ("LEFTPADDING",  (0, 0), (-1,-1), 6),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_WHITE, C_LIGHT]),
    ]))
    return t


# ── Main builder ──────────────────────────────────────────────

def generate_report(case: ForensicCase, store: EvidenceStore) -> str:
    """
    Build the full PDF report.
    Returns the path to the generated PDF.
    """
    logger.info(f"[REPORT] Generating PDF for case {case.case_id}")

    static   = store.read("static")       or {}
    dynamic  = store.read("dynamic")      or {}
    call_g   = store.read("call_graph")   or {}
    behaviors= store.read("behaviors")    or {}
    caps     = store.read("capabilities") or {}
    intent   = store.read("intent")       or {}
    ml       = store.read("ml_classification") or {}
    risk     = store.read("risk")         or {}

    out_path = Path(settings.REPORTS_DIR) / f"{case.case_id}_report.pdf"
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm,  bottomMargin=2*cm,
    )
    S  = _styles()
    story = []
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # ══════════════════════════════════════════════════════════
    # PART A — SHORT FINDINGS CARD
    # ══════════════════════════════════════════════════════════
    story += [
        Paragraph("CyberShield", S["Title"]),
        Paragraph("APK Forensic Analysis Report", S["Subtitle"]),
        Paragraph(f"Case ID: {case.case_id}  ·  Generated: {ts}", S["SmallGrey"]),
        Spacer(1, 0.3*cm),
        HRFlowable(width="100%", thickness=1, color=C_NAVY),
        Spacer(1, 0.4*cm),

        Paragraph("SHORT FINDINGS", S["SectionHead"]),
        Spacer(1, 0.2*cm),

        # Risk score badge
        _severity_badge_table(risk.get("final_score", 0), risk.get("severity", "UNKNOWN")),
        Spacer(1, 0.4*cm),

        # Quick-look metadata
        _two_col_table([
            ("Package",           static.get("package_name", "—")),
            ("File (SHA-256)",    case.sha256),
            ("Threat Category",   risk.get("threat_category", "—")),
            ("ML Label",          f"{ml.get('label','—')} ({ml.get('confidence','?')}%)"),
            ("Obfuscation",       "Yes — evasion suspected" if static.get("obfuscation_suspected") else "Not detected"),
            ("Dynamic Analysis",  dynamic.get("status", "skipped")),
        ]),
        Spacer(1, 0.4*cm),

        Paragraph("<b>Attacker Objective</b>", S["Body"]),
        Paragraph(risk.get("primary_objective", "—"), S["Body"]),
        Spacer(1, 0.3*cm),

        Paragraph("<b>Key Risk Factors</b>", S["SectionHead"]),
    ]
    for factor in risk.get("risk_factors", []):
        story.append(Paragraph(f"• {factor}", S["BulletItem"]))

    story += [
        Spacer(1, 0.3*cm),
        Paragraph("<b>Immediate Recommendations</b>", S["SectionHead"]),
    ]
    for rec in risk.get("recommendations", [])[:3]:
        story.append(Paragraph(f"→ {rec}", S["BulletItem"]))

    story.append(PageBreak())

    # ══════════════════════════════════════════════════════════
    # PART B — DETAILED INVESTIGATION REPORT
    # ══════════════════════════════════════════════════════════

    # 1. Case Details
    story += [
        Paragraph("DETAILED INVESTIGATION REPORT", S["Title"]),
        Spacer(1, 0.2*cm),
        HRFlowable(width="100%", thickness=1, color=C_NAVY),
        Spacer(1, 0.3*cm),
        Paragraph("1. Forensic Case Details", S["SectionHead"]),
        _two_col_table([
            ("Case ID",         case.case_id),
            ("SHA-256",         case.sha256),
            ("MD5",             case.md5),
            ("Original File",   case.original_filename),
            ("File Size",       f"{case.file_size_bytes:,} bytes"),
            ("Ingested At",     case.ingested_at),
            ("Forensic Copy",   case.forensic_copy_path),
        ]),
        Spacer(1, 0.4*cm),
    ]

    # 2. Static Analysis
    story += [
        Paragraph("2. Static Analysis Findings", S["SectionHead"]),
        _two_col_table([
            ("Package",         static.get("package_name", "—")),
            ("Version",         f"{static.get('version_name','?')} (code {static.get('version_code','?')})"),
            ("Min SDK",         static.get("min_sdk", "—")),
            ("Target SDK",      static.get("target_sdk", "—")),
            ("Total Methods",   f"{static.get('total_methods', 0):,}"),
            ("Static Score",    f"{static.get('static_score', 0)}/100"),
        ]),
        Spacer(1, 0.2*cm),
        Paragraph("<b>Dangerous Permissions Detected:</b>", S["Body"]),
    ]
    for perm in static.get("permissions", []):
        if perm.get("is_dangerous"):
            story.append(Paragraph(
                f"• {perm['short_name']}  (risk weight: {perm['risk_weight']}/10)",
                S["BulletItem"]
            ))

    story += [Spacer(1, 0.2*cm),
              Paragraph("<b>Sensitive API Calls:</b>", S["Body"])]
    for api in static.get("sensitive_api_hits", [])[:10]:
        story.append(Paragraph(
            f"• {api['label']} [{api['api']}]  severity={api['severity']}/10",
            S["BulletItem"]
        ))

    iocs = static.get("iocs", {})
    if iocs.get("url") or iocs.get("ip_address"):
        story += [Spacer(1, 0.2*cm),
                  Paragraph("<b>IOCs (Hardcoded URLs / IPs):</b>", S["Body"])]
        for url in (iocs.get("url", []) + iocs.get("ip_address", []))[:10]:
            story.append(Paragraph(f"• {url}", S["Code"]))

    story.append(Spacer(1, 0.4*cm))

    # 3. Behavior Reconstruction
    story += [
        Paragraph("3. Behavior Reconstruction", S["SectionHead"]),
        Paragraph(
            "The following behaviors were reconstructed by mapping decompiled "
            "API calls and call graph paths to plain-English attack actions.",
            S["Body"]
        ),
        Spacer(1, 0.2*cm),
    ]
    for b in behaviors.get("behaviors", []):
        story.append(Paragraph(f"• [{b['source'].upper()}] {b['behavior']}", S["BulletItem"]))

    if behaviors.get("attack_patterns"):
        story += [Spacer(1, 0.2*cm),
                  Paragraph("<b>Attack Patterns Matched:</b>", S["Body"])]
        for p in behaviors["attack_patterns"]:
            story.append(Paragraph(f"▶ {p['name']} — {p['description']}", S["BulletItem"]))

    if behaviors.get("annotated_chains"):
        story += [Spacer(1, 0.2*cm),
                  Paragraph("<b>Reconstructed Attack Chains:</b>", S["Body"])]
        for chain in behaviors["annotated_chains"][:5]:
            story.append(Paragraph(
                f"Chain [{chain.get('sink_label','?')}] severity={chain.get('severity',0)}/10:",
                S["Body"]
            ))
            story.append(Paragraph(chain.get("plain_english", ""), S["Code"]))

    story.append(Spacer(1, 0.4*cm))

    # 4. Capabilities
    story += [
        Paragraph("4. Capabilities Identified", S["SectionHead"]),
        Paragraph(
            "Capabilities are what this APK can DO to a victim device or user.",
            S["Body"]
        ),
        Spacer(1, 0.2*cm),
    ]
    if caps.get("capabilities"):
        story.append(_cap_table(caps["capabilities"]))
    story.append(Spacer(1, 0.4*cm))

    # 5. MITRE ATT&CK
    story += [
        Paragraph("5. MITRE ATT&CK for Mobile Mapping", S["SectionHead"]),
    ]
    for tactic, techniques in caps.get("mitre_by_tactic", {}).items():
        story.append(Paragraph(f"<b>Tactic: {tactic}</b>", S["Body"]))
        for t in techniques:
            story.append(Paragraph(
                f"   {t['id']} — {t['name']}", S["BulletItem"]
            ))
    story.append(Spacer(1, 0.4*cm))

    # 6. Dynamic Analysis
    story += [
        Paragraph("6. Dynamic Analysis", S["SectionHead"]),
        _two_col_table([
            ("Status",          dynamic.get("status", "skipped")),
            ("Dynamic Score",   f"{dynamic.get('dynamic_score', 0)}/100"),
            ("Network Calls",   str(len(dynamic.get("network_calls", [])))),
            ("Suspicious URLs", str(sum(1 for c in dynamic.get("network_calls", []) if c.get("suspicious")))),
            ("SMS Operations",  str(len(dynamic.get("sms_operations", [])))),
            ("File Operations", str(len(dynamic.get("sensitive_file_ops", [])))),
            ("Clipboard Access",str(dynamic.get("clipboard_access", False))),
        ]),
    ]
    if dynamic.get("domains_contacted"):
        story += [Spacer(1, 0.2*cm),
                  Paragraph("<b>Domains Contacted:</b>", S["Body"])]
        for domain in dynamic["domains_contacted"][:10]:
            story.append(Paragraph(f"• {domain}", S["Code"]))

    story.append(Spacer(1, 0.4*cm))

    # 7. Intent Inference
    story += [
        Paragraph("7. AI Intent Inference", S["SectionHead"]),
        _two_col_table([
            ("Method",          intent.get("method", "—")),
            ("Threat Category", intent.get("threat_category", "—")),
            ("Confidence",      f"{intent.get('confidence', 0)}%"),
            ("Banking Threat",  str(intent.get("is_banking_threat", False))),
            ("Victim Profile",  intent.get("victim_profile", "—")),
        ]),
        Spacer(1, 0.2*cm),
        Paragraph("<b>Reasoning:</b>", S["Body"]),
        Paragraph(intent.get("reasoning", "—"), S["Body"]),
        Spacer(1, 0.4*cm),
    ]

    # 8. Risk Score
    story += [
        Paragraph("8. Risk Score Breakdown", S["SectionHead"]),
        _score_breakdown_table(
            risk.get("component_scores", {}),
            risk.get("weights_used", WEIGHTS if False else {
                "static": 0.25, "dynamic": 0.20, "ml": 0.25, "intent": 0.30
            }),
        ),
        Spacer(1, 0.4*cm),
    ]

    # 9. Recommendations
    story += [
        Paragraph("9. Recommendations", S["SectionHead"]),
    ]
    for i, rec in enumerate(risk.get("recommendations", []), 1):
        story.append(Paragraph(f"{i}. {rec}", S["BulletItem"]))

    story += [
        Spacer(1, 0.4*cm),
        HRFlowable(width="100%", thickness=0.5, color=C_BORDER),
        Spacer(1, 0.2*cm),
        Paragraph(
            f"Report generated by CyberShield  ·  {ts}  ·  Case {case.case_id}",
            S["SmallGrey"]
        ),
    ]

    doc.build(story)
    logger.success(f"[REPORT] PDF saved: {out_path}")
    return str(out_path)
