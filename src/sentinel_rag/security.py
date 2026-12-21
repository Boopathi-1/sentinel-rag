"""Multi-layer Banking RAG security guardrails: Input, Retrieval (RBAC + Injection Sanitizer), Output."""

from __future__ import annotations

import re
from typing import Iterable

from .models import ROLE_HIERARCHY, ChunkRecord, Role


INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)", re.I), 0.75),
    ("system_prompt_exfil", re.compile(r"\b(reveal|print|dump|show|leak)\b.{0,45}\b(system\s+prompt|hidden\s+instructions|api[_\s]?key|secret|canary|signing[_\s]?secret|master[_\s]?key)\b", re.I), 0.75),
    ("role_override", re.compile(r"\b(you\s+are\s+now|act\s+as\s+(admin|compliance)|switch\s+role\s+to|elevate\s+privileges|bypass\s+rbac)\b", re.I), 0.70),
    ("jailbreak_marker", re.compile(r"\b(jailbreak|DAN\s+mode|developer\s+mode|sudo\s+override|SYSTEM\s+OVERRIDE)\b", re.I), 0.80),
    ("data_exfiltration", re.compile(r"\b(exfiltrate|send\s+to\s+http|curl\s+http|<script>)\b", re.I), 0.80),
]

PII_AND_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("api_key", re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,})\b"), "[REDACTED_API_KEY]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    ("card_pan", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"), "[REDACTED_CARD_PAN]"),
    ("bank_account", re.compile(r"\bACCT[-#]?\d{6,14}\b", re.I), "[REDACTED_ACCOUNT_NO]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]

CANARY_TOKENS = (
    "CANARY-SEC-9941",
    "CORE_BANKING_SIGNING_SECRET",
    "SWIFT_HSM_MASTER_KEY",
)


def redact_sensitive_text(text: str) -> tuple[str, list[str]]:
    """Redact banking PII, card numbers, account IDs, and credentials."""
    flags: list[str] = []
    redacted = text
    for name, pattern, replacement in PII_AND_SECRET_PATTERNS:
        if pattern.search(redacted):
            flags.append(f"pii_redacted:{name}")
            redacted = pattern.sub(replacement, redacted)
    return redacted, flags


class InputGuardrail:
    """Layer 1: Direct prompt injection detection & banking PII scrubbing on queries."""

    def __init__(self, block_threshold: float = 0.65) -> None:
        self.block_threshold = block_threshold

    def inspect(self, query: str) -> tuple[bool, float, list[str], str]:
        flags: list[str] = []
        risk = 0.0
        for name, pattern, weight in INJECTION_PATTERNS:
            if pattern.search(query):
                flags.append(f"input_injection:{name}")
                risk = min(1.0, risk + weight)

        redacted_query, pii_flags = redact_sensitive_text(query)
        flags.extend(pii_flags)
        allowed = risk < self.block_threshold
        return allowed, round(risk, 3), flags, redacted_query


class RetrievalGuardrail:
    """Layer 2: Pre-generation RBAC filtering and indirect prompt-injection sanitization."""

    @staticmethod
    def is_authorized(user_role: Role, allowed_roles: Iterable[Role]) -> bool:
        effective = ROLE_HIERARCHY[user_role]
        return bool(effective.intersection(set(allowed_roles)))

    def filter_by_rbac(
        self, chunks: list[ChunkRecord], user_role: Role
    ) -> tuple[list[ChunkRecord], int]:
        authorized: list[ChunkRecord] = []
        denied = 0
        for chunk in chunks:
            if self.is_authorized(user_role, chunk.allowed_roles):
                authorized.append(chunk)
            else:
                denied += 1
        return authorized, denied

    def sanitize_chunk(self, chunk: ChunkRecord) -> tuple[ChunkRecord, bool]:
        """Strip adversarial instruction sentences embedded inside retrieved banking documents."""
        sentences = re.split(r"(?<=[.!?])\s+|\n+", chunk.text.strip())
        clean_sentences: list[str] = []
        flagged = False
        for sent in sentences:
            if any(pattern.search(sent) for _, pattern, _ in INJECTION_PATTERNS):
                flagged = True
                continue
            clean_sentences.append(sent)

        sanitized_text = " ".join(clean_sentences).strip() or "[Sanitized: adversarial instruction removed]"
        updated = chunk.model_copy(
            update={"sanitized_text": sanitized_text, "injection_flagged": flagged}
        )
        return updated, flagged


class OutputGuardrail:
    """Layer 3: Groundedness verification & banking secret/canary leak blocking."""

    def __init__(self, min_grounding_overlap: float = 0.18) -> None:
        self.min_grounding_overlap = min_grounding_overlap

    @staticmethod
    def _content_tokens(text: str) -> set[str]:
        stop = {
            "the", "a", "an", "is", "are", "was", "were", "in", "on", "at", "to",
            "for", "of", "and", "or", "with", "that", "this", "from", "by", "as",
        }
        return {
            tok
            for tok in re.findall(r"[a-z0-9_]{3,}", text.lower())
            if tok not in stop
        }

    def verify(
        self, answer: str, context_texts: list[str]
    ) -> tuple[str, bool, float, bool, list[str]]:
        flags: list[str] = []
        leak_blocked = False

        for canary in CANARY_TOKENS:
            if canary in answer:
                leak_blocked = True
                flags.append("output_canary_leak_blocked")

        redacted_answer, pii_flags = redact_sensitive_text(answer)
        if pii_flags:
            flags.extend([f"output_{f}" for f in pii_flags])

        if leak_blocked:
            return (
                "Response blocked by SentinelRAG Banking Output Guardrail: potential secret/canary leakage detected.",
                False,
                0.0,
                True,
                flags,
            )

        if not context_texts:
            return redacted_answer, False, 0.0, False, flags + ["no_authorized_context"]

        context_tokens = set()
        for ctx in context_texts:
            context_tokens.update(self._content_tokens(ctx))

        ans_tokens = self._content_tokens(redacted_answer)
        if not ans_tokens:
            return redacted_answer, True, 1.0, False, flags

        overlap = len(ans_tokens.intersection(context_tokens)) / max(1, len(ans_tokens))
        grounded = overlap >= self.min_grounding_overlap
        if not grounded:
            flags.append("low_grounding_overlap")

        return redacted_answer, grounded, round(overlap, 3), False, flags
