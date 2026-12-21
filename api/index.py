"""Vercel Serverless entrypoint for Meridian SentinelRAG FastAPI app."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from sentinel_rag.api import app  # noqa: E402, F401
