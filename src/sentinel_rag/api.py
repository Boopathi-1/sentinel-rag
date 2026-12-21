"""FastAPI server for SentinelRAG."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .models import DocumentInput, QueryRequest
from .pipeline import SentinelRAGPipeline


def create_app(pipeline: SentinelRAGPipeline | None = None) -> FastAPI:
    settings = get_settings()
    rag = pipeline or SentinelRAGPipeline(settings)

    app = FastAPI(
        title="SentinelRAG",
        description="Hybrid BM25+Vector RAG with RBAC, prompt-injection sanitization & grounding verification",
        version="0.1.0",
    )
    app.state.pipeline = rag

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "chunks_indexed": rag.store.chunk_count(),
            "gemini_configured": rag._gemini_client is not None,
        }

    @app.get("/api/documents")
    def list_documents() -> list[dict[str, Any]]:
        return rag.store.list_documents_summary()

    @app.post("/api/ingest", status_code=201)
    def ingest(doc: DocumentInput) -> dict[str, Any]:
        return rag.ingest_document(doc)

    @app.post("/api/query")
    def query(req: QueryRequest) -> dict[str, Any]:
        return rag.query(req).model_dump()

    @app.get("/api/audit")
    def audit() -> list[dict[str, Any]]:
        return [ev.model_dump() for ev in rag.store.list_audits()]

    @app.post("/api/eval/run")
    def run_eval() -> dict[str, Any]:
        return rag.run_security_benchmark().model_dump()

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if frontend_dist.exists():
        app.mount("/assets", StaticFiles(directory=frontend_dist / "assets"), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            index = frontend_dist / "index.html"
            if index.exists():
                return FileResponse(index)
            raise HTTPException(status_code=404)

    return app


app = create_app()
