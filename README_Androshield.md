# AndroShield
### Network Evidence eXamination and Understanding System

> A forensic-grade Android APK analysis platform for digital investigators.  
> Upload a suspicious APK. Get a full threat assessment in under 4 minutes.

---

## What AndroShield does

An investigator drops in a suspicious APK — one being distributed via WhatsApp, SMS, or phishing links to steal banking credentials. AndroShield runs a full forensic pipeline automatically:

1. Creates a **write-protected forensic copy** (chain of custody preserved)
2. **Static analysis** — permissions, APIs, hardcoded URLs, obfuscation detection
3. **Reverse engineering** — decompiles to Java, builds a call graph, traces exact attack chains
4. **Dynamic analysis** — runs the APK in a sandbox, captures network calls and runtime behavior
5. **Behavior reconstruction** — translates code into plain-English attack sequences
6. **Capability extraction** — maps to MITRE ATT&CK for Mobile
7. **AI intent inference** — reasons about attacker objective (free Gemini API)
8. **Risk scoring** — weighted 0–100 score with CRITICAL / HIGH / MEDIUM / LOW band
9. **Report generation** — short findings card + full PDF investigation report

---

## Cost

| Component | Cost |
|-----------|------|
| Androguard (static analysis) | Free |
| JADX (decompiler) | Free |
| NetworkX (call graph) | Free |
| MobSF (dynamic sandbox) | Free, self-hosted |
| Neo4j (graph storage) | Free, self-hosted |
| XGBoost (ML classifier) | Free |
| **Gemini API (AI inference)** | **Free — 1,500 req/day, no card needed** |
| ReportLab (PDF reports) | Free |

**Total ongoing cost: $0** for personal/hackathon use.

---

## Quick start (5 minutes)

### Prerequisites

```bash
# Python 3.11+
python --version

# JADX — APK decompiler (for call graph)
# Download from: https://github.com/skylot/jadx/releases
# Extract and add to PATH, or set JADX_PATH in .env

# MobSF — dynamic sandbox (optional but recommended)
docker pull opensecurity/mobile-security-framework-mobsf:latest
```

### Install

```bash
git clone https://github.com/YOUR_USERNAME/androshield
cd andorshield
pip install -r requirements.txt
```

### Configure

```bash
cp .env.example .env
```

Open `.env` and fill in:

```env
# Get free API key from: https://aistudio.google.com
GEMINI_API_KEY=your_key_here

# Only needed if running MobSF (optional)
MOBSF_API_KEY=your_mobsf_key
```

That is all that is required. Everything else has sensible defaults.

### Run

**Terminal 1 — backend:**
```bash
uvicorn api.main:app --reload --port 8080
```

**Terminal 2 — frontend:**
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` — drag and drop an APK.

---

## Using AndroShield without any external tools

AndroShield degrades gracefully. You can run it with just Python installed:

| Missing tool | What happens |
|---|---|
| No JADX | Call graph built via Androguard (built-in fallback) |
| No MobSF / Docker | Dynamic analysis skipped — all other steps still run |
| No Gemini API key | Rule-based intent classification used as fallback |
| No Neo4j | Call graph saved as JSON + GraphML files |
| No trained ML model | Rule-based classifier used as fallback |

**Minimum working setup:**
```bash
pip install androguard fastapi uvicorn reportlab networkx loguru pydantic python-dotenv
uvicorn api.main:app --port 8080
```

Static analysis + behavior reconstruction + risk scoring + PDF report — all working with zero external dependencies beyond pip.

---

## CLI usage (test without the web UI)

```bash
# Full pipeline
python scripts/test_single_apk.py suspicious.apk

# Skip dynamic analysis (faster)
python scripts/test_single_apk.py suspicious.apk --no-dynamic

# Static analysis only (instant results)
python scripts/test_single_apk.py suspicious.apk --static-only
```

---

## API usage

```bash
# Upload APK and start analysis
curl -X POST http://localhost:8080/api/analyze \
  -F "file=@suspicious.apk" \
  -F "skip_dynamic=true"

# Returns: {"case_id": "abc123-20240101T120000Z", "status": "processing"}

# Poll for results
curl http://localhost:8080/api/cases/abc123-20240101T120000Z

# Download PDF report
curl http://localhost:8080/api/cases/abc123-20240101T120000Z/report -o report.pdf
```

Full API docs at `http://localhost:8080/docs` when running.

---

## Testing individual modules

Each module is independently testable:

```bash
# Run all tests
python -m pytest tests/ -v

# Test specific modules
python -m pytest tests/test_ingestor.py -v    # forensic copy + hashing
python -m pytest tests/test_static.py -v     # permission analysis
python -m pytest tests/test_behavior.py -v   # attack pattern matching
python -m pytest tests/test_risk.py -v       # risk scoring logic

# Test a single module from CLI
python -c "
from analysis.static.static_analyzer import run_static_analysis
import json
result = run_static_analysis('path/to/suspicious.apk')
print(json.dumps(result, indent=2))
"
```

---

## Deployment

### Option 1 — Demo via ngrok (instant, free)
```bash
# Run locally, share public URL
uvicorn api.main:app --port 8080 &
ngrok http 8080
# Share the https://xxxx.ngrok.io URL
```

### Option 2 — Railway + Vercel (free tier, permanent URL)

1. Push to GitHub
2. Connect repo to [railway.app](https://railway.app) — select Python, it auto-detects FastAPI
3. Add environment variables in Railway dashboard (`GEMINI_API_KEY` etc.)
4. Connect frontend folder to [vercel.com](https://vercel.com)
5. Set `VITE_API_URL` in Vercel to your Railway backend URL

Add these two files to the project root:

```
# Procfile
web: uvicorn api.main:app --host 0.0.0.0 --port $PORT

# runtime.txt
python-3.11.0
```

### Option 3 — Docker Compose (self-hosted server)

Create `docker-compose.yml` in project root:

```yaml
services:
  backend:
    build: .
    ports:
      - "8080:8080"
    env_file: .env
    volumes:
      - ./data:/app/data

  frontend:
    build: ./frontend
    ports:
      - "80:80"
    depends_on:
      - backend

  neo4j:
    image: neo4j:5
    ports:
      - "7474:7474"
      - "7687:7687"
    environment:
      NEO4J_AUTH: neo4j/password
    profiles:
      - full
```

```bash
docker compose up          # backend + frontend
docker compose --profile full up  # + Neo4j for call graph exploration
```

Free hosting: [Oracle Cloud Always Free](https://www.oracle.com/cloud/free/) gives you a permanent VM with 1GB RAM — enough to run the backend.

---

## Output per analysis

```
data/samples/<case_id>/
  case_manifest.json          ← chain of custody record
  evidence/
    static.json               ← permissions, APIs, IOCs, static score
    dynamic.json              ← network calls, SMS ops, runtime behavior
    call_graph.json           ← full call graph (node-link format)
    behaviors.json            ← behavior reconstruction + attack chains
    capabilities.json         ← capability labels + MITRE ATT&CK mapping
    intent.json               ← AI intent inference result
    ml_classification.json    ← malware family + confidence
    risk.json                 ← final score, severity, recommendations

data/graphs/<case_id>_callgraph.graphml   ← open in Gephi or Cytoscape
data/reports/<case_id>_report.pdf         ← full investigation report
```

---

## Switching AI providers

AndroShield uses Gemini by default (free). To switch:

**Groq (also free, faster):**
```bash
pip install groq
# in .env: GROQ_API_KEY=your_key
```
Then in `intelligence/intent_engine.py`, uncomment the Groq section.

**Ollama (local, zero cost, no internet):**
```bash
# Install from ollama.ai
ollama pull mistral
# in .env: OLLAMA_URL=http://localhost:11434
```

**Anthropic Claude (best reasoning, ~$0.002/analysis):**
```bash
# in .env: ANTHROPIC_API_KEY=sk-ant-...
```

All four providers have the same fallback chain — if the configured one fails, rule-based classification runs automatically.

---

## Project structure

```
AndroShield/
├── config/settings.py          ← all config in one place
├── core/
│   ├── ingestor.py             ← forensic copy + hashing
│   ├── evidence_store.py       ← central JSON store
│   └── pipeline.py             ← orchestrates all modules
├── analysis/
│   ├── static/static_analyzer.py
│   ├── dynamic/dynamic_analyzer.py
│   └── reverse/
│       ├── call_graph_builder.py
│       └── behavior_engine.py
├── intelligence/
│   ├── capability_extractor.py
│   ├── intent_engine.py        ← swap AI provider here
│   ├── ml_classifier.py
│   └── risk_engine.py
├── reporting/report_generator.py
├── api/main.py                 ← FastAPI server
├── frontend/                   ← React + Vite + Tailwind
├── scripts/
│   ├── test_single_apk.py      ← CLI runner
│   └── train_classifier.py     ← train ML model
└── tests/                      ← pytest suite
```

---

## Built with

- [Androguard](https://github.com/androguard/androguard) — APK static analysis
- [JADX](https://github.com/skylot/jadx) — APK decompiler
- [NetworkX](https://networkx.org) — call graph construction
- [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) — dynamic sandbox
- [Google Gemini](https://aistudio.google.com) — AI intent inference (free)
- [XGBoost](https://xgboost.readthedocs.io) — malware classification
- [ReportLab](https://www.reportlab.com) — PDF generation
- [FastAPI](https://fastapi.tiangolo.com) — backend API
- [React](https://react.dev) + [Vite](https://vitejs.dev) + [Tailwind](https://tailwindcss.com) — frontend

---

*AndroShield — built for the forensic investigator, not the black box.*
