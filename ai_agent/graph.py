"""LangGraph 1.x Slow-Path diagnosis graph: decode -> rag -> triage -> format.

Runs asynchronously on ``AlertEvent``s produced by the Fast Path; it never sees raw frame streams.
Every node is failure-tolerant: if ChromaDB/Ollama are unavailable or the LLM returns malformed JSON,
the graph still produces a ``Diagnosis`` with an ``INCONCLUSIVE`` fallback report.

Usage::

    store, _ = init_knowledge_base()
    agent = DiagnosticAgent(store=store)
    diagnosis = await agent.diagnose(alert)
"""

from __future__ import annotations

import asyncio
import logging
import operator
import time
from datetime import UTC, datetime
from typing import Annotated, Any, Protocol, TypedDict

from cantools.database.can import Database
from langchain_core.language_models import LanguageModelInput
from langchain_core.runnables import Runnable
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from ai_agent.config import CHAT_NUM_CTX, CHAT_TEMPERATURE, AgentSettings
from ai_agent.decoder import DecodedContext, decode_context
from ai_agent.prompts import (
    KNOWLEDGE_CHUNK_TEMPLATE,
    build_rag_query,
    build_triage_messages,
)
from ai_agent.rag_store import KnowledgeStore, RetrievedChunk
from api.schemas import (
    AlertEvent,
    AttackVector,
    Classification,
    Diagnosis,
    DiagnosticReport,
    KnowledgeSource,
)
from ids_engine.detectors import load_database

log = logging.getLogger("ai_agent.graph")

NODE_DECODE = "decode_node"
NODE_RAG = "rag_node"
NODE_TRIAGE = "triage_node"
NODE_FORMAT = "format_node"


class AgentState(TypedDict, total=False):
    alert: AlertEvent
    started_at: float  # time.perf_counter() at graph entry
    decoded: DecodedContext
    evidence: str
    retrieved: list[RetrievedChunk]
    report: DiagnosticReport
    fallback: bool
    errors: Annotated[list[str], operator.add]
    diagnosis: Diagnosis


class StructuredChatModel(Protocol):
    """The subset of ``BaseChatModel`` the agent needs (lets tests inject a fake)."""

    def with_structured_output(
        self, schema: Any, *, method: Any = ..., include_raw: bool = ..., **kwargs: Any
    ) -> Runnable[LanguageModelInput, Any]: ...


def default_chat_model(settings: AgentSettings) -> StructuredChatModel:
    from langchain_ollama import ChatOllama

    return ChatOllama(
        model=settings.ollama_chat_model,
        base_url=settings.ollama_base_url,
        temperature=CHAT_TEMPERATURE,
        num_ctx=CHAT_NUM_CTX,
    )


def _err(node: str, exc: BaseException) -> str:
    return f"{node}: {type(exc).__name__}: {exc}"[:500]


class DiagnosticAgent:
    def __init__(
        self,
        settings: AgentSettings | None = None,
        *,
        llm: StructuredChatModel | None = None,
        store: KnowledgeStore | None = None,
        db: Database | None = None,
        model_name: str | None = None,
    ) -> None:
        self.settings = settings or AgentSettings()
        self.db = db or load_database(self.settings.dbc_path)
        self.store = store
        self.model_name = model_name or self.settings.ollama_chat_model
        chat = llm or default_chat_model(self.settings)
        # json_schema -> Ollama `format=<schema>` (constrained decoding); include_raw lets us detect
        # parse failures instead of raising.
        self._structured: Runnable[LanguageModelInput, Any] = chat.with_structured_output(
            DiagnosticReport, method="json_schema", include_raw=True
        )
        self.graph: CompiledStateGraph[AgentState, Any, AgentState, AgentState] = self._build()

    # -- graph ---------------------------------------------------------------------------

    def _build(self) -> CompiledStateGraph[AgentState, Any, AgentState, AgentState]:
        g: StateGraph[AgentState, Any, AgentState, AgentState] = StateGraph(AgentState)
        g.add_node(NODE_DECODE, self.decode_node)
        g.add_node(NODE_RAG, self.rag_node)
        g.add_node(NODE_TRIAGE, self.triage_node)
        g.add_node(NODE_FORMAT, self.format_node)
        g.add_edge(START, NODE_DECODE)
        g.add_edge(NODE_DECODE, NODE_RAG)
        g.add_edge(NODE_RAG, NODE_TRIAGE)
        g.add_edge(NODE_TRIAGE, NODE_FORMAT)
        g.add_edge(NODE_FORMAT, END)
        return g.compile()

    async def diagnose(self, alert: AlertEvent) -> Diagnosis:
        state: AgentState = {"alert": alert, "started_at": time.perf_counter(), "errors": []}
        result = await self.graph.ainvoke(state)
        return result["diagnosis"]  # type: ignore[no-any-return]

    # -- nodes ---------------------------------------------------------------------------

    async def decode_node(self, state: AgentState) -> AgentState:
        """cantools + sample.dbc: decode the +/- 50 frame window into signals and summary stats."""
        alert = state["alert"]
        decoded = decode_context(alert, self.db)
        return {"decoded": decoded, "evidence": decoded.to_prompt_text(alert)}

    async def rag_node(self, state: AgentState) -> AgentState:
        """Top-k (default 3) knowledge-base chunks from ChromaDB."""
        if self.store is None:
            return {"retrieved": [], "errors": ["rag_node: no knowledge store configured"]}
        alert, decoded = state["alert"], state["decoded"]
        query = build_rag_query(alert.alert_type.value, alert.message, _rag_hints(decoded))
        try:
            # Embedding + vector search are blocking I/O: keep them off the event loop.
            chunks = await asyncio.to_thread(self.store.query, query, self.settings.rag_top_k)
        except Exception as exc:  # noqa: BLE001 - RAG is best-effort
            log.warning("RAG query failed: %s", exc)
            return {"retrieved": [], "errors": [_err(NODE_RAG, exc)]}
        return {"retrieved": chunks}

    async def triage_node(self, state: AgentState) -> AgentState:
        """ChatOllama(temperature=0, num_ctx=8192) with structured output -> DiagnosticReport."""
        knowledge = "\n\n".join(
            KNOWLEDGE_CHUNK_TEMPLATE.format(index=i + 1, source=c.source, heading=c.heading, text=c.text)
            for i, c in enumerate(state.get("retrieved", []))
        )
        messages = build_triage_messages(state["evidence"], knowledge)
        try:
            result = await asyncio.wait_for(
                self._structured.ainvoke(messages), timeout=self.settings.llm_timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - includes TimeoutError and connection errors
            log.warning("LLM triage failed: %s", exc)
            return {
                "report": _fallback_report(state, str(exc)),
                "fallback": True,
                "errors": [_err(NODE_TRIAGE, exc)],
            }

        parsed, parse_error = _unpack_structured(result)
        if parsed is None:
            reason = f"malformed LLM output ({parse_error})"
            return {
                "report": _fallback_report(state, reason),
                "fallback": True,
                "errors": [f"{NODE_TRIAGE}: {reason}"[:500]],
            }
        return {"report": _make_consistent(parsed), "fallback": False}

    async def format_node(self, state: AgentState) -> AgentState:
        """Attach timestamps, trigger metadata and knowledge-base provenance."""
        alert, report = state["alert"], state["report"]
        decoded = state.get("decoded")
        if not report.affected_ecus and decoded is not None and decoded.affected_ecus:
            report = report.model_copy(update={"affected_ecus": decoded.affected_ecus})
        diagnosis = Diagnosis(
            alert_id=alert.alert_id,
            alert_type=alert.alert_type,
            alert_severity=alert.severity,
            alert_message=alert.message,
            can_id=alert.can_id,
            trigger_frame=alert.trigger_frame,
            detected_at=alert.detected_at,
            alert_created_at=alert.created_at,
            diagnosed_at=datetime.now(UTC),
            latency_ms=round((time.perf_counter() - state["started_at"]) * 1000.0, 1),
            report=report,
            evidence_summary=state.get("evidence", ""),
            sources=[
                KnowledgeSource(source=c.source, heading=c.heading, chunk_id=c.chunk_id, score=c.score)
                for c in state.get("retrieved", [])
            ],
            model=self.model_name,
            fallback=state.get("fallback", False),
            errors=state.get("errors", []),
        )
        return {"diagnosis": diagnosis}


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _rag_hints(decoded: DecodedContext) -> str:
    hints: list[str] = []
    if decoded.unknown_ids:
        hints.append(f"{len(decoded.unknown_ids)} unknown arbitration IDs present")
        if 0 in decoded.unknown_ids:
            hints.append("ID 0x000 flooding")
    if decoded.error_frames.count:
        hints.append(
            f"{decoded.error_frames.count} CAN error frames ({', '.join(decoded.error_frames.classes)})"
        )
    for s in decoded.ids:
        if s.rate_ratio and s.rate_ratio > 1.5:
            hints.append(f"{s.name or hex(s.can_id)} rate {s.rate_ratio}x DBC period, inter-arrival jitter")
        for c in s.counters:
            if c.duplicates or c.regressions:
                hints.append(f"{c.signal} duplicated or regressing alive counter")
            elif c.gaps:
                hints.append(f"{c.signal} counter gap after missing frames")
    return "; ".join(hints)


def _unpack_structured(result: Any) -> tuple[DiagnosticReport | None, str | None]:
    """Handle ``include_raw=True`` dicts, bare models and bare dicts."""
    if isinstance(result, DiagnosticReport):
        return result, None
    if isinstance(result, dict) and "parsed" in result:
        parsed, err = result.get("parsed"), result.get("parsing_error")
        if isinstance(parsed, DiagnosticReport):
            return parsed, None
        if isinstance(parsed, dict):
            try:
                return DiagnosticReport.model_validate(parsed), None
            except Exception as exc:  # noqa: BLE001
                return None, str(exc)[:200]
        return None, str(err)[:200] if err else "no parsed output"
    if isinstance(result, dict):
        try:
            return DiagnosticReport.model_validate(result), None
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)[:200]
    return None, f"unexpected output type {type(result).__name__}"


def _make_consistent(report: DiagnosticReport) -> DiagnosticReport:
    """Keep attack_vector coherent with the top-level classification."""
    vector = report.attack_vector
    if report.classification is Classification.HARDWARE_BUS_FAULT:
        vector = AttackVector.NONE
    elif report.classification is Classification.SECURITY_INTRUSION and vector is AttackVector.NONE:
        vector = AttackVector.UNKNOWN
    elif report.classification is Classification.INCONCLUSIVE and vector is AttackVector.NONE:
        vector = AttackVector.UNKNOWN
    return report if vector is report.attack_vector else report.model_copy(update={"attack_vector": vector})


def _fallback_report(state: AgentState, reason: str) -> DiagnosticReport:
    alert = state["alert"]
    decoded = state.get("decoded")
    return DiagnosticReport(
        classification=Classification.INCONCLUSIVE,
        attack_vector=AttackVector.UNKNOWN,
        severity=alert.severity,
        confidence=0.0,
        root_cause=(
            f"Automated triage unavailable: {reason[:200]}. "
            f"Fast-Path evidence: {alert.alert_type.value} - {alert.message}"
        ),
        recommended_action=(
            "Review the decoded context window manually. Verify Ollama is running "
            "(`ollama serve`) and the chat model is pulled, then re-run the diagnosis."
        ),
        affected_ecus=decoded.affected_ecus if decoded is not None else [],
    )
