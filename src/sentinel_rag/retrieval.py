"""Hybrid BM25 + Dense Vector retrieval with Reciprocal Rank Fusion & Cross-Signal Reranking."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable
import hashlib
import numpy as np

from .models import ChunkRecord, DocumentInput, RetrievedChunk

VECTOR_DIM = 256


def tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]+", text.lower())


def compute_dense_embedding(text: str, dim: int = VECTOR_DIM) -> list[float]:
    """Deterministic normalized character-trigram + word feature embedding (no external model required)."""
    vec = np.zeros(dim, dtype=np.float32)
    tokens = tokenize(text)
    for tok in tokens:
        h = int(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).hexdigest(), 16)
        idx = h % dim
        sign = 1.0 if ((h >> 8) & 1) == 0 else -1.0
        vec[idx] += sign * 1.5
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                gram = tok[i : i + 3]
                hg = int(hashlib.blake2b(gram.encode("utf-8"), digest_size=8).hexdigest(), 16)
                vec[hg % dim] += 0.45

    norm = float(np.linalg.norm(vec))
    if norm > 1e-9:
        vec /= norm
    return vec.tolist()


def cosine_similarity(a: Iterable[float], b: Iterable[float]) -> float:
    va = np.asarray(list(a), dtype=np.float32)
    vb = np.asarray(list(b), dtype=np.float32)
    na = float(np.linalg.norm(va))
    nb = float(np.linalg.norm(vb))
    if na < 1e-9 or nb < 1e-9:
        return 0.0
    return float(np.dot(va, vb) / (na * nb))


def chunk_document(
    doc: DocumentInput, doc_id: str, chunk_size_words: int = 90, overlap_words: int = 20
) -> list[ChunkRecord]:
    """Split document into overlapping chunks preserving provenance metadata."""
    words = doc.content.split()
    if not words:
        return []
    step = max(1, chunk_size_words - overlap_words)
    chunks: list[ChunkRecord] = []
    idx = 0
    for start in range(0, len(words), step):
        slice_words = words[start : start + chunk_size_words]
        text = " ".join(slice_words)
        chunks.append(
            ChunkRecord(
                chunk_id=f"{doc_id}#c{idx}",
                doc_id=doc_id,
                title=doc.title,
                department=doc.department,
                allowed_roles=doc.allowed_roles,
                chunk_index=idx,
                text=text,
            )
        )
        idx += 1
        if start + chunk_size_words >= len(words):
            break
    return chunks


class HybridRetriever:
    """Combines BM25 lexical scoring and dense cosine similarity via RRF + reranking."""

    def __init__(self, rrf_k: int = 30) -> None:
        self.rrf_k = rrf_k

    def search(
        self,
        query: str,
        candidates: list[tuple[ChunkRecord, list[float]]],
        top_k: int = 4,
    ) -> list[RetrievedChunk]:
        if not candidates:
            return []

        q_tokens = tokenize(query)
        q_vec = compute_dense_embedding(query)

        doc_tokens_list = [tokenize(f"{c.title} {c.text}") for c, _ in candidates]
        avg_dl = sum(len(d) for d in doc_tokens_list) / max(1, len(doc_tokens_list))
        n_docs = len(doc_tokens_list)

        df: Counter[str] = Counter()
        for doc_toks in doc_tokens_list:
            for t in set(doc_toks):
                df[t] += 1

        k1 = 1.5
        b = 0.75
        bm25_scores: list[float] = []
        dense_scores: list[float] = []

        for (chunk, vec), doc_toks in zip(candidates, doc_tokens_list):
            tf = Counter(doc_toks)
            dl = len(doc_toks)
            bm25 = 0.0
            for qt in q_tokens:
                if qt not in tf:
                    continue
                idf = math.log((n_docs - df[qt] + 0.5) / (df[qt] + 0.5) + 1.0)
                freq = tf[qt]
                denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avg_dl)))
                bm25 += idf * ((freq * (k1 + 1.0)) / max(1e-9, denom))
            bm25_scores.append(bm25)
            dense_scores.append(max(0.0, cosine_similarity(q_vec, vec)))

        bm25_order = sorted(range(len(candidates)), key=lambda i: bm25_scores[i], reverse=True)
        dense_order = sorted(range(len(candidates)), key=lambda i: dense_scores[i], reverse=True)

        bm25_rank = {idx: rank + 1 for rank, idx in enumerate(bm25_order)}
        dense_rank = {idx: rank + 1 for rank, idx in enumerate(dense_order)}

        q_lower = query.lower()
        q_set = set(q_tokens)
        results: list[RetrievedChunk] = []
        for idx, (chunk, _) in enumerate(candidates):
            rrf = (1.0 / (self.rrf_k + bm25_rank[idx])) + (1.0 / (self.rrf_k + dense_rank[idx]))
            title_overlap = len(q_set.intersection(set(tokenize(chunk.title)))) / max(1, len(q_set))
            phrase_bonus = 0.15 if q_lower in chunk.text.lower() else 0.0
            rerank = rrf * 10.0 + 0.25 * title_overlap + 0.2 * dense_scores[idx] + phrase_bonus
            results.append(
                RetrievedChunk(
                    chunk=chunk,
                    bm25_score=round(bm25_scores[idx], 4),
                    dense_score=round(dense_scores[idx], 4),
                    rrf_score=round(rrf, 5),
                    rerank_score=round(rerank, 4),
                )
            )

        results.sort(key=lambda r: r.rerank_score, reverse=True)
        return results[:top_k]
