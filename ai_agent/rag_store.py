"""Local RAG store: ``data/knowledge_base/*.md`` -> chunks -> OllamaEmbeddings -> ChromaDB (persistent).

``init_knowledge_base()`` is idempotent. Chunk IDs are deterministic and each chunk records a content
hash plus the embedding model, so re-running only embeds new or changed chunks and deletes chunks whose
source text disappeared. Nothing here is ever called from the Fast Path.
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.models.Collection import Collection
from chromadb.config import Settings as ChromaSettings
from langchain_core.embeddings import Embeddings

from ai_agent.config import AgentSettings

log = logging.getLogger("ai_agent.rag_store")

_HEADING_RE = re.compile(r"^(#{1,3})\s+(.*\S)\s*$")


@dataclass(frozen=True, slots=True)
class Chunk:
    chunk_id: str
    source: str
    heading: str
    text: str
    content_hash: str


@dataclass(frozen=True, slots=True)
class RetrievedChunk:
    chunk_id: str
    source: str
    heading: str
    text: str
    score: float  # cosine similarity, 1.0 = identical


@dataclass(frozen=True, slots=True)
class IngestReport:
    added: int
    updated: int
    unchanged: int
    removed: int

    @property
    def embedded(self) -> int:
        return self.added + self.updated


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "section"


def chunk_markdown(text: str, source: str, max_chars: int = 1200) -> list[Chunk]:
    """Split on ``#``/``##``/``###`` headings, then on paragraphs if a section exceeds ``max_chars``.

    Every chunk is prefixed with ``<document title> > <section heading>`` so it is self-describing
    when retrieved on its own.
    """
    title = source
    sections: list[tuple[str, list[str]]] = []
    current_heading = ""
    current_lines: list[str] = []
    for line in text.splitlines():
        m = _HEADING_RE.match(line)
        if m:
            if m.group(1) == "#" and not sections and not "".join(current_lines).strip():
                title = m.group(2)
                continue
            if "".join(current_lines).strip():
                sections.append((current_heading or title, current_lines))
            current_heading, current_lines = m.group(2), []
        else:
            current_lines.append(line)
    if "".join(current_lines).strip():
        sections.append((current_heading or title, current_lines))

    chunks: list[Chunk] = []
    for heading, lines in sections:
        body = "\n".join(lines).strip()
        parts = _split_paragraphs(body, max_chars)
        for i, part in enumerate(parts):
            label = heading if len(parts) == 1 else f"{heading} (part {i + 1})"
            chunk_text = f"{title} > {label}\n\n{part}"
            digest = hashlib.sha256(chunk_text.encode()).hexdigest()[:16]
            chunk_id = f"{source}::{_slug(heading)}::{i}"
            chunks.append(Chunk(chunk_id, source, label, chunk_text, digest))
    return chunks


def _split_paragraphs(body: str, max_chars: int) -> list[str]:
    if len(body) <= max_chars:
        return [body]
    parts: list[str] = []
    buf = ""
    for para in re.split(r"\n\s*\n", body):
        if buf and len(buf) + len(para) + 2 > max_chars:
            parts.append(buf)
            buf = para
        else:
            buf = f"{buf}\n\n{para}" if buf else para
    if buf:
        parts.append(buf)
    return parts


def default_embeddings(settings: AgentSettings) -> Embeddings:
    from langchain_ollama import OllamaEmbeddings

    return OllamaEmbeddings(model=settings.ollama_embed_model, base_url=settings.ollama_base_url)


class KnowledgeStore:
    """Thin wrapper over a ChromaDB ``PersistentClient`` collection with externally computed embeddings."""

    def __init__(
        self,
        settings: AgentSettings | None = None,
        *,
        embeddings: Embeddings | None = None,
        embed_model_name: str | None = None,
    ) -> None:
        self.settings = settings or AgentSettings()
        self.embeddings = embeddings or default_embeddings(self.settings)
        self.embed_model_name = embed_model_name or self.settings.ollama_embed_model
        self.settings.chroma_persist_dir.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(
            path=str(self.settings.chroma_persist_dir),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        # embedding_function=None: we always pass vectors ourselves (no implicit model downloads).
        self.collection: Collection = self._client.get_or_create_collection(
            name=self.settings.chroma_collection,
            embedding_function=None,
            configuration={"hnsw": {"space": "cosine"}},
        )

    # nomic-embed-text is trained with task prefixes; other models get plain text.
    def _doc_text(self, text: str) -> str:
        return f"search_document: {text}" if "nomic" in self.embed_model_name else text

    def _query_text(self, text: str) -> str:
        return f"search_query: {text}" if "nomic" in self.embed_model_name else text

    def count(self) -> int:
        return self.collection.count()

    def ingest(self, kb_dir: Path | None = None) -> IngestReport:
        kb_dir = kb_dir or self.settings.knowledge_base_dir
        files = sorted(kb_dir.glob("*.md"))
        if not files:
            raise FileNotFoundError(f"No Markdown files in {kb_dir}")
        chunks = [
            c
            for path in files
            for c in chunk_markdown(
                path.read_text(encoding="utf-8"), path.name, self.settings.rag_chunk_chars
            )
        ]
        wanted = {c.chunk_id: c for c in chunks}

        existing = self.collection.get(include=["metadatas"])
        existing_meta: dict[str, Any] = dict(zip(existing["ids"], existing["metadatas"] or [], strict=False))
        to_embed: list[Chunk] = []
        unchanged = updated = 0
        for c in chunks:
            meta = existing_meta.get(c.chunk_id)
            if meta is None:
                to_embed.append(c)
            elif (
                meta.get("content_hash") != c.content_hash or meta.get("embed_model") != self.embed_model_name
            ):
                to_embed.append(c)
                updated += 1
            else:
                unchanged += 1

        stale = [cid for cid in existing_meta if cid not in wanted]
        if stale:
            self.collection.delete(ids=stale)
        if to_embed:
            vectors = self.embeddings.embed_documents([self._doc_text(c.text) for c in to_embed])
            self.collection.upsert(
                ids=[c.chunk_id for c in to_embed],
                documents=[c.text for c in to_embed],
                embeddings=vectors,  # type: ignore[arg-type]
                metadatas=[
                    {
                        "source": c.source,
                        "heading": c.heading,
                        "content_hash": c.content_hash,
                        "embed_model": self.embed_model_name,
                    }
                    for c in to_embed
                ],
            )
        report = IngestReport(
            added=len(to_embed) - updated, updated=updated, unchanged=unchanged, removed=len(stale)
        )
        log.info("knowledge base ingest: %s (total %d chunks)", report, self.count())
        return report

    def query(self, text: str, k: int | None = None) -> list[RetrievedChunk]:
        k = k or self.settings.rag_top_k
        n = min(k, self.count())
        if n == 0:
            return []
        vector = self.embeddings.embed_query(self._query_text(text))
        res = self.collection.query(
            query_embeddings=[vector],  # type: ignore[arg-type]
            n_results=n,
            include=["documents", "metadatas", "distances"],
        )
        ids = res["ids"][0]
        docs = (res["documents"] or [[]])[0]
        metas = (res["metadatas"] or [[]])[0]
        dists = (res["distances"] or [[]])[0]
        return [
            RetrievedChunk(
                chunk_id=cid,
                source=str(meta.get("source", "")),
                heading=str(meta.get("heading", "")),
                text=doc,
                score=round(1.0 - float(dist), 4),
            )
            for cid, doc, meta, dist in zip(ids, docs, metas, dists, strict=False)
        ]


def init_knowledge_base(
    settings: AgentSettings | None = None,
    *,
    embeddings: Embeddings | None = None,
    store: KnowledgeStore | None = None,
) -> tuple[KnowledgeStore, IngestReport]:
    """Create/open the persistent collection and sync it with the knowledge base. Idempotent."""
    store = store or KnowledgeStore(settings, embeddings=embeddings)
    return store, store.ingest()
