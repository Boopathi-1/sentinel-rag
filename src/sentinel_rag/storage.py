"""SQLite repository for documents, chunks, embeddings, and security audit trails."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import ChunkRecord, Role, SecurityAuditEvent


class RagStore:
    """Persists chunk vectors, RBAC metadata, and security audit events."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chunks (
                    chunk_id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    department TEXT NOT NULL,
                    allowed_roles_json TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    text TEXT NOT NULL,
                    vector_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )

    def upsert_chunk(self, chunk: ChunkRecord, vector: list[float]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO chunks (
                    chunk_id, doc_id, title, department, allowed_roles_json,
                    chunk_index, text, vector_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chunk_id) DO UPDATE SET
                    title = excluded.title,
                    department = excluded.department,
                    allowed_roles_json = excluded.allowed_roles_json,
                    text = excluded.text,
                    vector_json = excluded.vector_json;
                """,
                (
                    chunk.chunk_id,
                    chunk.doc_id,
                    chunk.title,
                    chunk.department,
                    json.dumps([r.value for r in chunk.allowed_roles]),
                    chunk.chunk_index,
                    chunk.text,
                    json.dumps(vector),
                ),
            )

    def load_all_chunks(self) -> list[tuple[ChunkRecord, list[float]]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM chunks ORDER BY doc_id, chunk_index;").fetchall()
        out: list[tuple[ChunkRecord, list[float]]] = []
        for r in rows:
            roles = [Role(val) for val in json.loads(r["allowed_roles_json"])]
            chunk = ChunkRecord(
                chunk_id=r["chunk_id"],
                doc_id=r["doc_id"],
                title=r["title"],
                department=r["department"],
                allowed_roles=roles,
                chunk_index=r["chunk_index"],
                text=r["text"],
            )
            vec = json.loads(r["vector_json"])
            out.append((chunk, vec))
        return out

    def chunk_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM chunks;").fetchone()
        return int(row["cnt"])

    def list_documents_summary(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT doc_id, title, department, allowed_roles_json, COUNT(*) AS chunks
                FROM chunks
                GROUP BY doc_id, title, department, allowed_roles_json
                ORDER BY doc_id;
                """
            ).fetchall()
        return [
            {
                "doc_id": r["doc_id"],
                "title": r["title"],
                "department": r["department"],
                "allowed_roles": json.loads(r["allowed_roles_json"]),
                "chunks": r["chunks"],
            }
            for r in rows
        ]

    def log_audit(self, event: SecurityAuditEvent) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (event_id, timestamp, payload_json) VALUES (?, ?, ?);",
                (event.event_id, event.timestamp, event.model_dump_json()),
            )

    def list_audits(self, limit: int = 50) -> list[SecurityAuditEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM audit_events ORDER BY timestamp DESC LIMIT ?;",
                (limit,),
            ).fetchall()
        return [SecurityAuditEvent.model_validate_json(r["payload_json"]) for r in rows]
