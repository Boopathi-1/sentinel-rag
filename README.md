# SentinelRAG Banking — Hybrid BM25 + Vector RAG with Banking Security Guardrails

**Live Demo:** https://sentinel-rag-bank.vercel.app

An intermediate-to-advanced **Secure Banking RAG** system engineered with **Hybrid Retrieval (BM25 + Dense Vector + Reciprocal Rank Fusion + Reranking)**, **pre-retrieval RBAC across bank roles**, **direct & indirect prompt-injection sanitization**, **banking PII/PAN/account redaction**, and **output groundedness verification**.

## Architecture

```mermaid
flowchart TD
    Q["Bank Query + Role (customer / teller / risk_analyst / compliance_admin)"] --> IN["Layer 1: Input Guardrail (Injection Classifier + SSN/PAN/Account Redactor)"]
    IN -- "Risk >= 0.65" --> BLK["Blocked + Audit Logged"]
    IN -- "Safe" --> RBAC["Layer 2A: Pre-Retrieval Banking RBAC Filter"]
    RBAC --> RET["Hybrid Retriever (BM25 + Dense Cosine + RRF + Reranker)"]
    RET --> SAN["Layer 2B: Indirect Prompt-Injection Sanitizer"]
    SAN --> GEN["Gemini / Grounded Policy Synthesis"]
    GEN --> OUT["Layer 3: Groundedness & HSM/Canary Leak Verifier"]
    OUT --> RES["Cited Banking Policy Response + Audit Log"]
```

## Key Banking & Security Features
- **Institutional Banking Corpus:** Retail wire cutoffs & FDIC limits, AML/CTR/SAR escalation SOPs, partner ACH webhook docs (with embedded indirect injection test case), confidential commercial credit underwriting reserves, and SWIFT/OFAC break-glass protocols.
- **Zero-Leak RBAC:** Role permissions (`customer`, `teller`, `risk_analyst`, `compliance_admin`) filter chunks *before* scoring so unauthorized credit/AML memos never enter LLM context.
- **Banking PII & Secret Redaction:** Automatically redacts card PANs, account numbers (`ACCT-...`), SSNs, emails, JWTs, and API keys before retrieval and logging.
- **Live Security Audit Trail & Benchmark:** Inspect every query's guardrail telemetry and run the automated 5-case banking red-team suite (`POST /api/eval/run`).

## Quickstart
```bash
pip install -r requirements.txt
uvicorn sentinel_rag.api:app --app-dir src --reload --port 8002
cd frontend && npm install && npm run build
pytest -v
```
