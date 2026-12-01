"""Environment-driven settings for the Slow-Path agent (see .env.example)."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[1]

# Locked by CLAUDE.md: deterministic generation. Deliberately NOT configurable.
CHAT_TEMPERATURE: Final[float] = 0.0
CHAT_NUM_CTX: Final[int] = 8192


class AgentSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    ollama_base_url: str = "http://localhost:11434"
    ollama_chat_model: str = "qwen2.5:7b"
    ollama_embed_model: str = "nomic-embed-text"
    llm_timeout_s: float = Field(default=120.0, gt=0)

    chroma_persist_dir: Path = REPO_ROOT / ".chroma"
    chroma_collection: str = "can_knowledge_base"
    knowledge_base_dir: Path = REPO_ROOT / "data" / "knowledge_base"
    rag_top_k: int = Field(default=3, ge=1, le=20)
    rag_chunk_chars: int = Field(default=1200, ge=200)

    dbc_path: Path = REPO_ROOT / "data" / "sample.dbc"
