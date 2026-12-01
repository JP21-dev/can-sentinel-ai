"""Unit tests for the Slow-Path agent. No Ollama required: embeddings and the chat model are faked;
ChromaDB runs for real in a temporary directory. Real-Ollama tests are marked ``integration``."""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from cantools.database.can import Database
from langchain_core.embeddings import Embeddings
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.runnables import Runnable, RunnableLambda

from ai_agent.config import CHAT_NUM_CTX, CHAT_TEMPERATURE, AgentSettings
from ai_agent.decoder import decode_context
from ai_agent.graph import (
    NODE_DECODE,
    NODE_FORMAT,
    NODE_RAG,
    NODE_TRIAGE,
    DiagnosticAgent,
    default_chat_model,
)
from ai_agent.rag_store import KnowledgeStore, chunk_markdown, init_knowledge_base
from ai_agent.test_run import build_bus_off_alert, build_spoof_alert, check_ollama
from api.schemas import (
    AlertEvent,
    AttackVector,
    Classification,
    Diagnosis,
    DiagnosticReport,
    Severity,
)
from ids_engine.detectors import load_database

REPO_ROOT = Path(__file__).resolve().parents[1]
KB_DIR = REPO_ROOT / "data" / "knowledge_base"


# --------------------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------------------


class HashingEmbeddings(Embeddings):
    """Deterministic bag-of-words embeddings (no network). Counts calls for idempotency checks."""

    def __init__(self, dim: int = 512) -> None:
        self.dim = dim
        self.documents_embedded = 0
        self.queries = 0

    def _embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for tok in re.findall(r"[a-z0-9]+", text.lower()):
            vec[int(hashlib.md5(tok.encode()).hexdigest(), 16) % self.dim] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        self.documents_embedded += len(texts)
        return [self._embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        self.queries += 1
        return self._embed(text)


class FakeChat:
    """Stands in for ChatOllama: records prompts and returns a canned structured-output result."""

    def __init__(self, output: Any = None, *, exc: Exception | None = None, delay: float = 0.0) -> None:
        self.output = output
        self.exc = exc
        self.delay = delay
        self.calls: list[list[BaseMessage]] = []
        self.structured_args: tuple[Any, Any, Any] | None = None

    def with_structured_output(
        self, schema: Any, *, method: Any = None, include_raw: bool = False, **_: Any
    ) -> Runnable[Any, Any]:
        self.structured_args = (schema, method, include_raw)

        async def run(messages: list[BaseMessage]) -> Any:
            self.calls.append(messages)
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.exc:
                raise self.exc
            return self.output

        return RunnableLambda(run)


def raw_result(report: DiagnosticReport | None, error: str | None = None) -> dict[str, Any]:
    return {"raw": AIMessage(content="{}"), "parsed": report, "parsing_error": error}


SPOOF_REPORT = DiagnosticReport(
    classification=Classification.SECURITY_INTRUSION,
    attack_vector=AttackVector.SPOOFING,
    severity=Severity.CRITICAL,
    confidence=0.93,
    root_cause="0x200 WheelSpeeds FL jumps 68.4 -> 180 mph at 2.2x DBC rate; forged frames interleaved.",
    recommended_action="Preserve capture; isolate the injecting node; verify ABS wheel speeds.",
    affected_ecus=["ABS (0x200)"],
)


# --------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------


@pytest.fixture
def settings(tmp_path: Path) -> AgentSettings:
    return AgentSettings(
        chroma_persist_dir=tmp_path / "chroma",
        chroma_collection=f"kb-{uuid.uuid4().hex[:8]}",
        knowledge_base_dir=KB_DIR,
        llm_timeout_s=5.0,
    )


@pytest.fixture
def store(settings: AgentSettings) -> KnowledgeStore:
    s, _ = init_knowledge_base(settings, embeddings=HashingEmbeddings())
    return s


@pytest.fixture(scope="module")
def db() -> Database:
    return load_database(REPO_ROOT / "data" / "sample.dbc")


@pytest.fixture(scope="module")
def spoof_alert() -> AlertEvent:
    return asyncio.run(build_spoof_alert())


@pytest.fixture(scope="module")
def bus_off_alert() -> AlertEvent:
    return asyncio.run(build_bus_off_alert())


# --------------------------------------------------------------------------------------
# Knowledge base + RAG store
# --------------------------------------------------------------------------------------


def test_knowledge_base_files_exist_and_cite_sources() -> None:
    files = {p.name for p in KB_DIR.glob("*.md")}
    assert files == {"can_physical_faults.md", "can_attack_signatures.md", "uds_dtc_reference.md"}
    for p in KB_DIR.glob("*.md"):
        assert "## Sources" in p.read_text()  # CLAUDE.md rule 2: public, cited material only
    text = (KB_DIR / "uds_dtc_reference.md").read_text()
    for needle in ("0x10", "0x22", "0x27", "0x2E", "U0001", "U0100", "U0121"):
        assert needle in text


def test_chunk_markdown_splits_by_heading_and_size() -> None:
    md = "# Title\n\nintro\n\n## Alpha\n\naaa\n\n## Beta\n\n" + "\n\n".join(["b" * 300] * 5)
    chunks = chunk_markdown(md, "doc.md", max_chars=700)
    assert [c.heading for c in chunks][:2] == ["Title", "Alpha"]
    assert all(c.text.startswith("Title > ") for c in chunks)
    beta = [c for c in chunks if c.heading.startswith("Beta")]
    assert len(beta) >= 2 and all(len(c.text) < 800 for c in beta)
    assert chunk_markdown(md, "doc.md", max_chars=700) == chunks  # deterministic IDs + hashes


def test_init_knowledge_base_is_idempotent(settings: AgentSettings) -> None:
    emb = HashingEmbeddings()
    store, first = init_knowledge_base(settings, embeddings=emb)
    assert first.added == store.count() > 10 and first.removed == 0
    embedded = emb.documents_embedded

    _, second = init_knowledge_base(store=store)
    assert second.embedded == 0 and second.unchanged == store.count()
    assert emb.documents_embedded == embedded  # nothing re-embedded

    # Re-opening the persistent store from disk sees the same data.
    reopened, third = init_knowledge_base(settings, embeddings=HashingEmbeddings())
    assert reopened.count() == store.count() and third.embedded == 0


def test_ingest_tracks_changed_and_removed_chunks(settings: AgentSettings, tmp_path: Path) -> None:
    kb = tmp_path / "kb"
    shutil.copytree(KB_DIR, kb)
    settings = settings.model_copy(update={"knowledge_base_dir": kb})
    store, _ = init_knowledge_base(settings, embeddings=HashingEmbeddings())
    total = store.count()

    path = kb / "uds_dtc_reference.md"
    path.write_text(path.read_text().replace("0xF190 VIN", "0xF190 vehicle identification number"))
    report = store.ingest()
    assert report.updated == 1 and report.added == 0 and store.count() == total

    removed_chunks = len(chunk_markdown((kb / "can_attack_signatures.md").read_text(), "x", 1200))
    (kb / "can_attack_signatures.md").unlink()
    report = store.ingest()
    assert report.removed == removed_chunks and store.count() == total - removed_chunks


@pytest.mark.parametrize(
    ("query", "expected_source"),
    [
        ("termination resistance 60 ohm 120 ohm CAN_H CAN_L measurement", "can_physical_faults.md"),
        ("DoS flooding identifier 0x000 arbitration bus load", "can_attack_signatures.md"),
        ("U0121 lost communication ABS DTC", "uds_dtc_reference.md"),
    ],
)
def test_query_returns_relevant_top_chunk(store: KnowledgeStore, query: str, expected_source: str) -> None:
    hits = store.query(query, k=3)
    assert len(hits) == 3
    assert hits[0].source == expected_source
    assert hits[0].score >= hits[1].score >= hits[2].score


# --------------------------------------------------------------------------------------
# Decoder
# --------------------------------------------------------------------------------------


def test_decode_spoof_context(spoof_alert: AlertEvent, db: Database) -> None:
    d = decode_context(spoof_alert, db)
    assert d.total_frames == 101 and d.context_complete
    assert d.trigger_signals["FL"] == 180.0 and d.trigger_previous_signals["FL"] < 80.0
    wheel = next(s for s in d.ids if s.can_id == 0x200)
    assert wheel.name == "WheelSpeeds" and wheel.sender == "ABS"
    assert wheel.rate_ratio is not None and wheel.rate_ratio > 1.5
    assert wheel.signals["FL"].max_step > 100.0
    assert d.unknown_ids == [] and d.error_frames.count == 0
    assert d.affected_ecus == ["ABS (0x200)"]
    text = d.to_prompt_text(spoof_alert)
    assert "TRIGGER decoded: FL=180" in text and "WheelSpeeds [ABS]" in text and "ERROR FRAMES: none" in text


def test_decode_bus_off_context(bus_off_alert: AlertEvent, db: Database) -> None:
    d = decode_context(bus_off_alert, db)
    assert bus_off_alert.trigger_frame is None  # timer-driven alert
    assert d.error_frames.count >= 10
    assert d.error_frames.max_rx_error_counter is not None and d.error_frames.max_rx_error_counter > 127
    assert {"bus_error", "protocol_violation"} <= set(d.error_frames.classes)
    wheel = next(s for s in d.ids if s.can_id == 0x200)
    assert wheel.silent_at_end_ms is not None and wheel.silent_at_end_ms > 200
    text = d.to_prompt_text(bus_off_alert)
    assert (
        "SILENT for the last" in text
        and "ERROR FRAMES: " in text
        and "UNKNOWN IDs (not in DBC): none" in text
    )


# --------------------------------------------------------------------------------------
# Graph
# --------------------------------------------------------------------------------------


def test_graph_has_four_sequential_nodes(store: KnowledgeStore, settings: AgentSettings) -> None:
    agent = DiagnosticAgent(settings, llm=FakeChat(raw_result(SPOOF_REPORT)), store=store)
    g = agent.graph.get_graph()
    assert {NODE_DECODE, NODE_RAG, NODE_TRIAGE, NODE_FORMAT} <= set(g.nodes)
    edges = {(e.source, e.target) for e in g.edges}
    assert edges == {
        ("__start__", NODE_DECODE),
        (NODE_DECODE, NODE_RAG),
        (NODE_RAG, NODE_TRIAGE),
        (NODE_TRIAGE, NODE_FORMAT),
        (NODE_FORMAT, "__end__"),
    }


def test_default_chat_model_uses_locked_settings(settings: AgentSettings) -> None:
    chat = default_chat_model(settings)  # constructing does not contact Ollama
    assert CHAT_TEMPERATURE == 0.0 and CHAT_NUM_CTX == 8192
    assert chat.temperature == 0.0 and chat.num_ctx == 8192  # type: ignore[attr-defined]
    assert chat.model == settings.ollama_chat_model  # type: ignore[attr-defined]


def test_diagnose_spoof_end_to_end_with_fake_llm(
    spoof_alert: AlertEvent, store: KnowledgeStore, settings: AgentSettings
) -> None:
    chat = FakeChat(raw_result(SPOOF_REPORT))
    agent = DiagnosticAgent(settings, llm=chat, store=store)
    diagnosis = asyncio.run(agent.diagnose(spoof_alert))

    assert chat.structured_args == (DiagnosticReport, "json_schema", True)
    assert isinstance(diagnosis, Diagnosis) and not diagnosis.fallback and diagnosis.errors == []
    assert diagnosis.report == SPOOF_REPORT
    assert diagnosis.alert_id == spoof_alert.alert_id and diagnosis.can_id == 0x200
    assert diagnosis.detected_at == spoof_alert.detected_at
    assert diagnosis.trigger_frame == spoof_alert.trigger_frame
    assert diagnosis.diagnosed_at >= diagnosis.alert_created_at and diagnosis.latency_ms >= 0
    assert len(diagnosis.sources) == 3 and diagnosis.model == settings.ollama_chat_model
    Diagnosis.model_validate_json(diagnosis.model_dump_json())

    system, human = chat.calls[0]
    assert "senior automotive cybersecurity" in str(system.content)
    assert "SECURITY_INTRUSION" in str(system.content) and '"root_cause"' in str(system.content)
    assert "TRIGGER decoded: FL=180" in str(human.content)
    retrieved_heading = diagnosis.sources[0].heading
    assert retrieved_heading in str(human.content)  # RAG excerpts reach the prompt


def test_malformed_llm_output_falls_back_to_inconclusive(
    bus_off_alert: AlertEvent, store: KnowledgeStore, settings: AgentSettings
) -> None:
    chat = FakeChat(raw_result(None, "OutputParserException: invalid json"))
    diagnosis = asyncio.run(DiagnosticAgent(settings, llm=chat, store=store).diagnose(bus_off_alert))
    assert diagnosis.fallback
    assert diagnosis.report.classification is Classification.INCONCLUSIVE
    assert diagnosis.report.confidence == 0.0 and diagnosis.report.severity is bus_off_alert.severity
    assert diagnosis.report.affected_ecus == ["ABS (0x200)"]
    assert any("malformed" in e for e in diagnosis.errors)


@pytest.mark.parametrize(
    ("chat", "timeout", "needle"),
    [
        (FakeChat(exc=ConnectionError("connection refused")), 5.0, "ConnectionError"),
        (FakeChat(raw_result(SPOOF_REPORT), delay=1.0), 0.05, "TimeoutError"),
    ],
)
def test_llm_unavailable_or_slow_falls_back(
    spoof_alert: AlertEvent,
    store: KnowledgeStore,
    settings: AgentSettings,
    chat: FakeChat,
    timeout: float,
    needle: str,
) -> None:
    settings = settings.model_copy(update={"llm_timeout_s": timeout})
    diagnosis = asyncio.run(DiagnosticAgent(settings, llm=chat, store=store).diagnose(spoof_alert))
    assert diagnosis.fallback and diagnosis.report.classification is Classification.INCONCLUSIVE
    assert any(needle in e for e in diagnosis.errors)


def test_rag_failure_does_not_break_diagnosis(
    spoof_alert: AlertEvent,
    store: KnowledgeStore,
    settings: AgentSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("embedding server down")

    monkeypatch.setattr(store, "query", boom)
    chat = FakeChat(raw_result(SPOOF_REPORT))
    diagnosis = asyncio.run(DiagnosticAgent(settings, llm=chat, store=store).diagnose(spoof_alert))
    assert not diagnosis.fallback and diagnosis.sources == []
    assert any(e.startswith("rag_node: RuntimeError") for e in diagnosis.errors)
    assert "(no reference excerpts available)" in str(chat.calls[0][1].content)


def test_attack_vector_made_consistent_with_classification(
    bus_off_alert: AlertEvent, store: KnowledgeStore, settings: AgentSettings
) -> None:
    contradictory = SPOOF_REPORT.model_copy(
        update={"classification": Classification.HARDWARE_BUS_FAULT, "affected_ecus": []}
    )
    agent = DiagnosticAgent(settings, llm=FakeChat(raw_result(contradictory)), store=store)
    diagnosis = asyncio.run(agent.diagnose(bus_off_alert))
    assert diagnosis.report.attack_vector is AttackVector.NONE
    assert diagnosis.report.affected_ecus == ["ABS (0x200)"]  # filled from decoded context


def test_diagnostic_report_normalizes_llm_quirks() -> None:
    r = DiagnosticReport.model_validate(
        {
            "classification": " hardware_bus_fault ",
            "attack_vector": "NONE",
            "severity": "HIGH",
            "confidence": 80,
            "root_cause": "x",
            "recommended_action": "y",
            "affected_ecus": "ABS, BCM",
        }
    )
    assert r.classification is Classification.HARDWARE_BUS_FAULT and r.severity is Severity.HIGH
    assert r.confidence == 0.8 and r.affected_ecus == ["ABS", "BCM"]


# --------------------------------------------------------------------------------------
# Integration: real Ollama + ChromaDB (skipped by default)
# --------------------------------------------------------------------------------------


@pytest.mark.integration
def test_real_ollama_end_to_end(tmp_path: Path, spoof_alert: AlertEvent, bus_off_alert: AlertEvent) -> None:
    settings = AgentSettings(chroma_persist_dir=tmp_path / "chroma")
    if problems := check_ollama(settings):
        pytest.skip("; ".join(problems))
    store, _ = init_knowledge_base(settings)
    agent = DiagnosticAgent(settings, store=store)
    spoof = asyncio.run(agent.diagnose(spoof_alert))
    fault = asyncio.run(agent.diagnose(bus_off_alert))
    assert not spoof.fallback and not fault.fallback
    assert spoof.report.classification is Classification.SECURITY_INTRUSION
    assert fault.report.classification is Classification.HARDWARE_BUS_FAULT
