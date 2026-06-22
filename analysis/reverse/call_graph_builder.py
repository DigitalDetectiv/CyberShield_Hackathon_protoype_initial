"""
analysis/reverse/call_graph_builder.py  —  MODULE 3: Call Graph Builder
════════════════════════════════════════════════════════════════════════
This is our custom reverse engineering engine — not MobSF.

What it does:
  1. Decompiles APK using JADX → readable Java source
  2. Parses Java source to build a directed call graph
     (node = method, edge = "A calls B")
  3. Finds all paths from entry points (onCreate, onReceive, etc.)
     to dangerous sinks (SMS send, HTTP POST, exec, etc.)
  4. Exports graph as:
       - JSON       (always — used by behavior engine + frontend)
       - GraphML    (always — open in Gephi or Cytoscape)
       - Neo4j      (optional — if USE_NEO4J=true)

Fallback: If JADX is not installed, uses Androguard's internal
call graph (less readable method names, but always works).

Test standalone:
  python -c "
  from analysis.reverse.call_graph_builder import run_reverse_engineering
  import json
  r = run_reverse_engineering('suspicious.apk', 'test-case-001')
  print('Nodes:', r['node_count'])
  print('Attack chains:', r['attack_chain_count'])
  for c in r['attack_chains'][:2]:
      print(' ->', c['plain_english'])
  "
"""
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import networkx as nx
from loguru import logger

from config.settings import settings

# ── Dangerous sinks — methods we trace paths TO ───────────────
DANGEROUS_SINKS: dict[str, tuple[str, int]] = {
    "sendTextMessage":      ("SMS Send",                9),
    "getDeviceId":          ("Device ID Harvest",       8),
    "getSubscriberId":      ("IMSI Harvest",            8),
    "exec":                 ("Shell Execution",         10),
    "openConnection":       ("Network Exfil",           7),
    "HttpURLConnection":    ("HTTP Request",             6),
    "OkHttpClient":         ("HTTP Request",             6),
    "getRunningTasks":      ("Process Monitor",          7),
    "readText":             ("Clipboard Read",           8),
    "installPackage":       ("Silent App Install",       9),
    "setOnKeyListener":     ("Keystroke Capture",        9),
    "onAccessibilityEvent": ("Accessibility Monitor",   10),
    "dispatchKeyEvent":     ("Key Event Hook",           9),
    "performGlobalAction":  ("Screen Control",          10),
    "getInputStream":       ("Network Read",             5),
    "getOutputStream":      ("Network Write / Exfil",    7),
}

# ── Entry point method name patterns ─────────────────────────
ENTRY_PATTERNS = [
    "onCreate", "onStart", "onResume", "onReceive",
    "onBind", "onStartCommand", "main", "run", "execute",
    "onHandleIntent", "doInBackground",
]


# ── JADX decompilation ────────────────────────────────────────

def _decompile_jadx(apk_path: str, out_dir: Path) -> bool:
    jadx = settings.JADX_PATH
    try:
        result = subprocess.run(
            [jadx, "-d", str(out_dir), "--no-res", "--deobf", apk_path],
            capture_output=True, text=True, timeout=300
        )
        java_files = list(out_dir.rglob("*.java"))
        logger.info(f"[CALLGRAPH] JADX produced {len(java_files)} Java files")
        return len(java_files) > 0
    except FileNotFoundError:
        logger.warning(f"[CALLGRAPH] JADX not found at '{jadx}' — using Androguard fallback")
        return False
    except subprocess.TimeoutExpired:
        logger.warning("[CALLGRAPH] JADX timed out — using Androguard fallback")
        return False


# ── Parse Java source → NetworkX graph ───────────────────────

def _parse_java(java_dir: Path) -> nx.DiGraph:
    """
    Build call graph from decompiled Java.
    Regex-based — simple and fast enough for our purposes.
    """
    G = nx.DiGraph()

    METHOD_PAT = re.compile(
        r"(?:public|private|protected|static|final|synchronized)"
        r"(?:\s+(?:public|private|protected|static|final|synchronized))*"
        r"\s+[\w<>\[\],.?\s]+\s+(\w+)\s*\("
    )
    CLASS_PAT = re.compile(r"(?:class|interface|enum)\s+(\w+)")
    CALL_PAT  = re.compile(r"\b(\w{3,})\s*\(")

    NOISE = {
        "if", "for", "while", "switch", "catch", "new", "return",
        "throw", "super", "this", "try", "else", "case", "void",
        "int", "long", "boolean", "float", "double", "String",
        "Object", "List", "Map", "Set", "null", "true", "false",
    }

    java_files = list(java_dir.rglob("*.java"))[:400]

    for java_file in java_files:
        try:
            source = java_file.read_text(errors="ignore")
        except Exception:
            continue

        cm = CLASS_PAT.search(source)
        current_class = cm.group(1) if cm else java_file.stem
        current_method = None

        for line in source.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            mm = METHOD_PAT.search(stripped)
            if mm and "{" in stripped:
                current_method = f"{current_class}.{mm.group(1)}"
                G.add_node(current_method, class_name=current_class,
                           is_entry=any(ep in mm.group(1) for ep in ENTRY_PATTERNS),
                           is_sink=any(sk in mm.group(1) for sk in DANGEROUS_SINKS))
                continue

            if current_method:
                for call_m in CALL_PAT.finditer(stripped):
                    callee = call_m.group(1)
                    if callee not in NOISE:
                        G.add_edge(current_method, callee)

    logger.info(f"[CALLGRAPH] Java parse: {G.number_of_nodes()} nodes, "
                f"{G.number_of_edges()} edges")
    return G


# ── Androguard fallback ───────────────────────────────────────

def _build_from_androguard(apk_path: str) -> nx.DiGraph:
    logger.info("[CALLGRAPH] Building via Androguard...")
    from androguard.misc import AnalyzeAPK
    _, _, dx = AnalyzeAPK(apk_path)

    G = nx.DiGraph()
    for method in dx.get_methods():
        caller = str(method.full_name)
        G.add_node(caller)
        for _, call, _ in method.get_xref_to():
            G.add_edge(caller, str(call.full_name))

    # Simplify names for readability
    mapping = {n: n.split(";->")[-1].split("(")[0] if ";->" in n else n
               for n in G.nodes}
    G = nx.relabel_nodes(G, mapping)
    logger.info(f"[CALLGRAPH] Androguard: {G.number_of_nodes()} nodes, "
                f"{G.number_of_edges()} edges")
    return G


# ── Attack chain finder ───────────────────────────────────────

def _find_attack_chains(G: nx.DiGraph) -> list[dict]:
    entry_nodes = [n for n in G.nodes
                   if any(ep.lower() in str(n).lower() for ep in ENTRY_PATTERNS)]
    sink_nodes  = {n: meta for n in G.nodes
                   for sink, meta in DANGEROUS_SINKS.items()
                   if sink.lower() in str(n).lower()}

    logger.info(f"[CALLGRAPH] Entry points: {len(entry_nodes)}, "
                f"Dangerous sinks: {len(sink_nodes)}")

    chains = []
    for entry in entry_nodes[:30]:
        for sink, (label, severity) in sink_nodes.items():
            try:
                path = nx.shortest_path(G, entry, sink)
                if len(path) >= 2:
                    chains.append({
                        "entry":        str(entry),
                        "sink":         str(sink),
                        "sink_label":   label,
                        "severity":     severity,
                        "chain":        [str(n) for n in path],
                        "chain_length": len(path),
                        "plain_english": " → ".join(str(n) for n in path),
                    })
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue

    # Dedup by sink label, keep highest severity
    chains.sort(key=lambda x: -x["severity"])
    seen_sinks: set[str] = set()
    deduped = []
    for c in chains:
        if c["sink_label"] not in seen_sinks:
            seen_sinks.add(c["sink_label"])
            deduped.append(c)

    return deduped


# ── Graph export ──────────────────────────────────────────────

def _export_graph(G: nx.DiGraph, graphs_dir: Path, case_id: str) -> dict[str, str]:
    paths = {}

    # Trim if huge
    if G.number_of_nodes() > 5000:
        top = sorted(G.nodes, key=lambda n: G.degree(n), reverse=True)[:5000]
        G = G.subgraph(top).copy()

    # JSON (used by frontend + behavior engine)
    json_path = graphs_dir / f"{case_id}_callgraph.json"
    json_path.write_text(json.dumps(nx.node_link_data(G), default=str))
    paths["json"] = str(json_path)

    # GraphML (open in Gephi / Cytoscape)
    gml_path = graphs_dir / f"{case_id}_callgraph.graphml"
    nx.write_graphml(G, str(gml_path))
    paths["graphml"] = str(gml_path)

    return paths


# ── Optional Neo4j push ───────────────────────────────────────

def _push_neo4j(G: nx.DiGraph, attack_chains: list[dict]) -> bool:
    try:
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )
        with driver.session() as s:
            s.run("MATCH (n:Method) DETACH DELETE n")
            for node in G.nodes:
                is_sink  = any(sk.lower() in str(node).lower() for sk in DANGEROUS_SINKS)
                is_entry = any(ep.lower() in str(node).lower() for ep in ENTRY_PATTERNS)
                s.run("MERGE (m:Method {name:$n, is_sink:$s, is_entry:$e})",
                      n=str(node), s=is_sink, e=is_entry)
            edges = list(G.edges)[:50000]
            for i in range(0, len(edges), 500):
                batch = [[str(a), str(b)] for a, b in edges[i:i+500]]
                s.run("""
                    UNWIND $edges AS e
                    MATCH (a:Method {name:e[0]}),(b:Method {name:e[1]})
                    MERGE (a)-[:CALLS]->(b)
                """, edges=batch)
            for chain in attack_chains:
                for node in chain["chain"]:
                    s.run("MATCH (m:Method {name:$n}) SET m.in_attack_chain=true",
                          n=node)
        driver.close()
        logger.success("[CALLGRAPH] Call graph pushed to Neo4j")
        return True
    except Exception as e:
        logger.warning(f"[CALLGRAPH] Neo4j push failed: {e}")
        return False


# ── Main entry point ──────────────────────────────────────────

def run_reverse_engineering(apk_path: str, case_id: str) -> dict[str, Any]:
    """
    Returns dict for evidence_store["call_graph"].
    """
    logger.info(f"[CALLGRAPH] Starting reverse engineering: {apk_path}")
    graphs_dir = Path(settings.GRAPHS_DIR)
    graphs_dir.mkdir(exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        jadx_out = Path(tmp) / "jadx"
        jadx_out.mkdir()
        jadx_ok = _decompile_jadx(apk_path, jadx_out)

        if jadx_ok:
            G = _parse_java(jadx_out)
            method = "jadx"
        else:
            G = _build_from_androguard(apk_path)
            method = "androguard"

    attack_chains  = _find_attack_chains(G)
    export_paths   = _export_graph(G, graphs_dir, case_id)
    neo4j_pushed   = _push_neo4j(G, attack_chains) if settings.USE_NEO4J else False

    result = {
        "method":              method,
        "node_count":          G.number_of_nodes(),
        "edge_count":          G.number_of_edges(),
        "attack_chains":       attack_chains,
        "attack_chain_count":  len(attack_chains),
        "export_paths":        export_paths,
        "neo4j_pushed":        neo4j_pushed,
        "top_nodes": [
            {"method": str(n), "degree": G.degree(n)}
            for n in sorted(G.nodes, key=lambda x: G.degree(x), reverse=True)[:100]
        ],
    }

    logger.success(f"[CALLGRAPH] Done. Method={method} | "
                   f"Nodes={result['node_count']} | "
                   f"Attack chains={len(attack_chains)}")
    return result
