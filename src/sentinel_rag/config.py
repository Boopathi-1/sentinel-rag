"""Configuration for SentinelRAG."""

import os
from functools import lru_cache
from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    rag_mode: Literal["auto", "live", "mock"] = "auto"
    database_path: str = (
        "/tmp/sentinel_rag.db" if os.environ.get("VERCEL") else "./data/sentinel_rag.db"
    )
    chunk_size_words: int = 90
    chunk_overlap_words: int = 20
    top_k_retrieval: int = 5
    min_grounding_overlap: float = 0.18


@lru_cache
def get_settings() -> Settings:
    return Settings()
