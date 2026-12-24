"""CoreFind configuration constants and environment loading."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
ENVIRONMENT_DIR = DATA_DIR / "environment"
LOGS_DIR = ENVIRONMENT_DIR / "logs"
DB_PATH = DATA_DIR / "corefind.db"
SAMPLE_DATA_DIR = DATA_DIR / "samples"

load_dotenv(BASE_DIR / ".env")

APP_NAME = "CoreFind"
APP_TAGLINE = "AI-Powered Incident Intelligence Platform"
HACKATHON_LABEL = "SHAASTRA 2027 · Self-Healing Platform · Level 1 (READ-ONLY)"
READ_ONLY_MODE = True

MONITORED_COMPONENTS = [
    "app_service",
    "database",
    "api_service",
    "pipeline",
    "monitoring",
]

COMPONENT_DISPLAY_NAMES = {
    "app_service": "Application Service",
    "database": "Primary Database",
    "api_service": "API Gateway Service",
    "pipeline": "Data Processing Pipeline",
    "monitoring": "Monitoring & Alerting",
}

def get_gemini_api_key() -> str:
    """Return configured Gemini API key if present, else empty string."""
    return (os.getenv("GEMINI_API_KEY") or "").strip()

def get_gemini_model() -> str:
    """Return configured Gemini model name."""
    model = (os.getenv("GEMINI_MODEL") or "gemini-2.5-flash").strip()
    return model or "gemini-2.5-flash"

def has_gemini_key() -> bool:
    """Return True when a non-empty Gemini API key is configured."""
    return bool(get_gemini_api_key())
