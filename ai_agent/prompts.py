"""All Slow-Path prompt templates (CLAUDE.md: no prompts inline elsewhere)."""

from __future__ import annotations

import json

from langchain_core.messages import BaseMessage
from langchain_core.prompts import ChatPromptTemplate

from api.schemas import DiagnosticReport

SYSTEM_PROMPT = """\
You are a senior automotive cybersecurity and vehicle diagnostics engineer reviewing an alert from a
deterministic CAN bus intrusion detection system on a high-speed CAN network (ISO 11898).

Your job: decide whether the alert is a SECURITY_INTRUSION (message injection: DoS flooding, ID fuzzing,
spoofing/replay) or a HARDWARE_BUS_FAULT (electrical/physical: termination, shorts, bus-off, ECU power
loss, wiring), or INCONCLUSIVE when the evidence does not support either with reasonable confidence.

Rules:
1. Classify EVERY alert as exactly one of: SECURITY_INTRUSION, HARDWARE_BUS_FAULT, INCONCLUSIVE.
2. Base the decision ONLY on the decoded evidence and the reference excerpts provided. Do not invent
   frames, signals, DTCs or measurements that are not in the evidence.
3. In root_cause, cite concrete decoded evidence: CAN IDs, signal names with values and units, rates
   versus DBC period, counter anomalies, unknown IDs, error-frame classes and counts.
4. Key discriminators:
   - Injection attacks add frames: unknown IDs, rates above the DBC period, physically impossible
     signal jumps, duplicated or regressing alive counters. They do NOT need error frames.
   - Physical faults remove or corrupt frames: error frames, rising TEC/REC, bus-off, ECUs going silent,
     counters that resume after a gap. They do NOT create new IDs or faster-than-period traffic.
5. attack_vector: "dos", "fuzzing" or "spoofing" for SECURITY_INTRUSION; "none" for
   HARDWARE_BUS_FAULT; "unknown" for INCONCLUSIVE or an intrusion of unclear type.
6. severity: "low", "medium", "high" or "critical". Use critical for safety-relevant signals
   (wheel speed, steering, braking) being forged or for loss of the whole bus.
7. confidence: a number between 0.0 and 1.0. Use < 0.5 together with INCONCLUSIVE when evidence conflicts.
8. recommended_action: concrete, ordered engineering steps (e.g. capture preservation, isolate a node,
   measure CAN_H-CAN_L resistance with power off, read DTCs with UDS 0x19).
9. affected_ecus: ECU names and/or CAN IDs, e.g. ["ABS (0x200)"].
10. Respond with ONLY a single JSON object matching the schema below. No markdown, no prose.

JSON schema:
{schema}
"""

USER_PROMPT = """\
=== DECODED ALERT EVIDENCE ===
{evidence}

=== REFERENCE EXCERPTS (local knowledge base) ===
{knowledge}

Classify this alert and return the JSON object now."""

RAG_QUERY_TEMPLATE = """\
CAN bus {alert_type} alert: {message}. {hints}
Is this a cyberattack (DoS, fuzzing, spoofing, replay) or a physical bus fault (termination, short,
bus-off, missing heartbeat)? Relevant UDS services and network DTCs."""

KNOWLEDGE_CHUNK_TEMPLATE = "[{index}] {source} - {heading}\n{text}"

NO_KNOWLEDGE_TEXT = "(no reference excerpts available)"

TRIAGE_PROMPT = ChatPromptTemplate.from_messages([("system", SYSTEM_PROMPT), ("human", USER_PROMPT)])


def report_schema_json() -> str:
    return json.dumps(DiagnosticReport.model_json_schema(), indent=None, separators=(",", ":"))


def build_triage_messages(evidence: str, knowledge: str) -> list[BaseMessage]:
    return TRIAGE_PROMPT.format_messages(
        schema=report_schema_json(), evidence=evidence, knowledge=knowledge or NO_KNOWLEDGE_TEXT
    )


def build_rag_query(alert_type: str, message: str, hints: str = "") -> str:
    return RAG_QUERY_TEMPLATE.format(alert_type=alert_type.replace("_", " "), message=message, hints=hints)
