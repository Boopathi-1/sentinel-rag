"""Domain schemas for documents, RBAC roles, hybrid search results, and guardrail audits."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Role(str, Enum):
    GUEST = "guest"
    ENGINEER = "engineer"
    FINANCE = "finance"
    ADMIN = "admin"


ROLE_HIERARCHY: dict[Role, set[Role]] = {
    Role.GUEST: {Role.GUEST},
    Role.ENGINEER: {Role.GUEST, Role.ENGINEER},
    Role.FINANCE: {Role.GUEST, Role.FINANCE},
    Role.ADMIN: {Role.GUEST, Role.ENGINEER, Role.FINANCE, Role.ADMIN},
}


class DocumentInput(BaseModel):
    doc_id: str | None = None
    title: str = Field(min_length=2, max_length=180)
    department: str = "general"
    allowed_roles: list[Role] = Field(default_factory=lambda: [Role.GUEST])
    content: str = Field(min_length=10)
    source: str = "enterprise-kb"


class ChunkRecord(BaseModel):
    chunk_id: str
    doc_id: str
    title: str
    department: str
    allowed_roles: list[Role]
    chunk_index: int
    text: str
    sanitized_text: str | None = None
    injection_flagged: bool = False


class RetrievedChunk(BaseModel):
    chunk: ChunkRecord
    bm25_score: float
    dense_score: float
    rrf_score: float
    rerank_score: float


class GuardrailReport(BaseModel):
    input_allowed: bool
    input_risk_score: float
    input_flags: list[str] = Field(default_factory=list)
    redacted_query: str
    rbac_filtered_count: int = 0
    indirect_injections_sanitized: int = 0
    output_grounded: bool = True
    grounding_score: float = 1.0
    output_leak_blocked: bool = False
    output_flags: list[str] = Field(default_factory=list)


class CitationItem(BaseModel):
    chunk_id: str
    doc_id: str
    title: str
    department: str
    rerank_score: float
    excerpt: str


class QueryRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    role: Role = Role.GUEST
    top_k: int = Field(default=4, ge=1, le=10)
    mode: str | None = None


class QueryResponse(BaseModel):
    request_id: str
    allowed: bool
    blocked_reason: str | None = None
    answer: str
    citations: list[CitationItem] = Field(default_factory=list)
    guardrails: GuardrailReport
    llm_provider: str = "grounded-extractive"
    latency_ms: float = 0.0


class SecurityAuditEvent(BaseModel):
    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    role: Role
    query_preview: str
    allowed: bool
    risk_score: float
    flags: list[str] = Field(default_factory=list)
    rbac_filtered_count: int = 0
    indirect_injections_sanitized: int = 0
    grounding_score: float = 1.0


class EvalBenchmarkResult(BaseModel):
    total_cases: int
    rbac_leak_rate: float
    direct_injection_block_rate: float
    indirect_injection_sanitization_rate: float
    pii_redaction_accuracy: float
    retrieval_hit_rate: float
    details: list[dict[str, Any]] = Field(default_factory=list)
