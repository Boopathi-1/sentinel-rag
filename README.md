# SentinelRAG — Hybrid BM25 + Vector RAG with Multi-Layer Security Guardrails

An intermediate-to-advanced **Secure Retrieval-Augmented Generation (RAG)** platform engineered with **Hybrid Retrieval (BM25 + Dense Vector + Reciprocal Rank Fusion + Reranking)**, **pre-retrieval RBAC ACL enforcement**, **direct & indirect prompt-injection sanitization**, **PII/secret redaction**, and **output groundedness verification**.

## Architecture

```mermaid
flowchart TD
    Q["User Query + Role"] --> IN["Layer 1: Input Guardrail (Injection Classifier + PII Redactor)"]
    IN -- "Risk >= 0.65" --> BLK["Blocked + Audit Logged"]
    IN -- "Safe" --> RBAC["Layer 2A: Pre-Retrieval RBAC ACL Filter"]
    RBAC --> RET["Hybrid Retriever (BM25 + Dense Cosine + RRF + Reranker)"]
    RET --> SAN["Layer 2B: Indirect Prompt-Injection Sanitizer"]
    SAN --> GEN["Gemini / Grounded Synthesis"]
    GEN --> OUT["Layer 3: Groundedness & Canary/Secret Leak Verifier"]
    OUT --> RES["Cited Response + Audit Trail"]
```

## Security & AI Engineering Highlights
- **Hybrid Retrieval + RRF:** Combines lexical BM25 (`k1=1.5, b=0.75`) and normalized dense vector similarity via Reciprocal Rank Fusion + title/phrase cross-signal reranking.
- **Zero-Leak RBAC:** Document permissions (`guest`, `engineer`, `finance`, `admin`) are enforced *before* retrieval scoring so restricted chunks never enter LLM context.
- **Indirect Prompt Injection Defense:** Scans retrieved chunks for embedded instruction overrides and strips adversarial sentences while keeping factual citations intact.
- **Output Verification & Red-Team Eval:** Measures claim token overlap against authorized context, blocks canary/secret leaks, and ships an automated security benchmark (`POST /api/eval/run`).

## Quickstart
```bash
pip install -r requirements.txt
uvicorn sentinel_rag.api:app --app-dir src --reload --port 8002
pytest -v
```
