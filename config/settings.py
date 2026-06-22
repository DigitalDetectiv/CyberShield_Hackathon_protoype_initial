"""
config/settings.py
Single settings object. Every module imports from here.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

_root = Path(__file__).parent.parent
load_dotenv(_root / ".env")


class Settings:
    # ── LLM providers (priority: Gemini → Groq → Ollama → Anthropic) ──
    GEMINI_API_KEY:    str = os.getenv("GEMINI_API_KEY", "")
    GROQ_API_KEY:      str = os.getenv("GROQ_API_KEY", "")
    OLLAMA_URL:        str = os.getenv("OLLAMA_URL", "")
    OLLAMA_MODEL:      str = os.getenv("OLLAMA_MODEL", "mistral")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")

    # ── MobSF ──────────────────────────────────────────────────────────
    MOBSF_URL:     str = os.getenv("MOBSF_URL", "http://localhost:8000")
    MOBSF_API_KEY: str = os.getenv("MOBSF_API_KEY", "")

    # ── Tool paths ─────────────────────────────────────────────────────
    JADX_PATH:    str = os.getenv("JADX_PATH", "jadx")
    APKTOOL_PATH: str = os.getenv("APKTOOL_PATH", "apktool")

    # ── Neo4j (optional) ───────────────────────────────────────────────
    NEO4J_URI:      str  = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    NEO4J_USER:     str  = os.getenv("NEO4J_USER", "neo4j")
    NEO4J_PASSWORD: str  = os.getenv("NEO4J_PASSWORD", "password")
    USE_NEO4J:      bool = os.getenv("USE_NEO4J", "false").lower() == "true"

    # ── Storage ────────────────────────────────────────────────────────
    DATA_DIR:     Path = Path(os.getenv("DATA_DIR",     "./data"))
    SAMPLES_DIR:  Path = Path(os.getenv("SAMPLES_DIR",  "./data/samples"))
    REPORTS_DIR:  Path = Path(os.getenv("REPORTS_DIR",  "./data/reports"))
    GRAPHS_DIR:   Path = Path(os.getenv("GRAPHS_DIR",   "./data/graphs"))
    MODELS_DIR:   Path = _root / "data" / "models"

    # ── Server ─────────────────────────────────────────────────────────
    HOST:  str  = os.getenv("HOST",  "0.0.0.0")
    PORT:  int  = int(os.getenv("PORT", "8080"))
    DEBUG: bool = os.getenv("DEBUG", "true").lower() == "true"

    def ensure_dirs(self):
        for d in [self.DATA_DIR, self.SAMPLES_DIR,
                  self.REPORTS_DIR, self.GRAPHS_DIR, self.MODELS_DIR]:
            Path(d).mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()
