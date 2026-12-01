# CLAUDE.md — can-sentinel-ai

This file is the source of truth for architecture, tech stack, and rules. Read it before every task.
If a request conflicts with this file, stop and ask before deviating.

## Project Goal

An **offline-first, two-tier CAN bus Intrusion Detection System (IDS) and AI diagnostic agent**.

- **Fast Path (deterministic):** A Python service monitors Linux SocketCAN (`vcan0`) in real time with a
  per-frame processing budget of **< 1 ms**. It flags anomalies using rules and statistics only.
- **Slow Path (asynchronous AI):** A LangGraph agent backed by local Ollama models and a ChromaDB knowledge
  base diagnoses flagged anomalies and classifies them as either a **cyberattack** (DoS, fuzzing, spoofing)
  or a **physical/electrical bus fault**.

Everything runs locally. No cloud LLMs, no external APIs on the critical path (the Discord webhook is an
optional, best-effort notification sink).

## Architecture

```
 vcan0 (SocketCAN)
   │  raw frames
   ▼
┌──────────────────────────── FAST PATH (ids_engine/) ────────────────────────────┐
│ listener.py  → python-can Bus(interface="socketcan") + AsyncBufferedReader       │
│               + Notifier on the asyncio loop                                     │
│ detectors.py → deterministic detectors (rate/DoS, unknown ID, DLC/payload fuzz,  │
│               timing/periodicity spoofing, DBC signal range) + IsolationForest   │
│               scoring on windowed numpy features                                 │
│ buffer.py    → thread/async-safe ring buffer of the last 100 raw frames          │
└──────────────────────────────────────┬───────────────────────────────────────────┘
                                       │ AlertEvent (Pydantic) via asyncio.Queue  
                                       │ (non-blocking put; drop/coalesce if full)
                                       ▼
┌──────────────────────────── SLOW PATH (ai_agent/) ──────────────────────────────┐
│ graph.py     → LangGraph 1.x StateGraph: decode → rag → triage → format          │
│ rag_store.py → ChromaDB PersistentClient + OllamaEmbeddings(nomic-embed-text)    │
│               over data/knowledge_base/*.md                                      │
│ prompts.py   → all prompt templates (no prompts inline elsewhere)                │
│ decoder.py   → cantools decode of the ±50 frame window → evidence text           │
└──────────────────────────────────────┬───────────────────────────────────────────┘
                                       │ Diagnosis (Pydantic: DiagnosticReport + metadata)
                                       ▼
┌──────────────────────────── API (api/) ─────────────────────────────────────────┐
│ main.py    → FastAPI app, REST + native WebSocket stream (/ws/telemetry)         │
│ runtime.py → runs the Fast Path in its own thread + asyncio loop                 │
│ hub.py / incidents.py → WS fan-out (bounded per client) / in-memory incidents    │
│ schemas.py → shared Pydantic v2 models (CanFrame, AlertEvent, Diagnosis,         │
│              BusStats, IncidentRecord, telemetry messages, ...)                  │
│ alerts.py  → async httpx Discord webhook sender (optional, best-effort)          │
└──────────────────────────────────────┬───────────────────────────────────────────┘
                                       ▼
                       web/ — Next.js App Router dashboard
```

### Data flow contract
1. Raw frames are consumed **only** by the Fast Path.
2. The Fast Path emits a compact `AlertEvent` (alert type, severity, CAN ID, details, trigger frame,
   and a bounded +/- 50 frame context window) — never an unbounded frame stream.
3. The Slow Path consumes `AlertEvent`s asynchronously and produces a `Diagnosis`: the LLM's
   `DiagnosticReport` (`classification`: `SECURITY_INTRUSION | HARDWARE_BUS_FAULT | INCONCLUSIVE`,
   `attack_vector`: `dos | fuzzing | spoofing | none | unknown`, `severity`, `confidence`, `root_cause`
   citing decoded evidence, `recommended_action`, `affected_ecus`) plus timestamps, trigger metadata
   and cited knowledge-base sources.
4. The API broadcasts `BusStats` (fps, bus load %, active IDs / active ECUs; every 250 ms), alerts, incident status
   changes and diagnoses to the UI over `WS /ws/telemetry` as JSON messages discriminated by `type`
   (`bus_stats | alert | incident | diagnosis`).
5. Slow Path latency or failure (e.g. Ollama down) must **never** stall or slow the Fast Path.

## Locked Tech Stack (Do NOT substitute)

| Layer | Technology |
|---|---|
| OS / Bus | Linux SocketCAN (`vcan0`), `python-can` **>= 4.6** using `interface="socketcan"` and `can.AsyncBufferedReader` + `can.Notifier` for asyncio; `cantools` for DBC decoding |
| Fast-Path IDS | Python **3.11+**, `asyncio`, `numpy`, `scikit-learn` (`IsolationForest`) |
| Slow-Path AI Agent | `langgraph` (1.x `StateGraph`), `langchain-ollama` (`ChatOllama` with `temperature=0`, `num_ctx=8192`; `OllamaEmbeddings`), `chromadb` (local persistent store) |
| Default models | `qwen2.5:7b` (chat/triage), `nomic-embed-text` (embeddings) — configurable via `.env` |
| Backend API | `FastAPI`, `uvicorn`, `pydantic` v2, `httpx` (Discord webhook alerts), native FastAPI WebSockets |
| Frontend UI | Next.js (App Router, TypeScript), Tailwind CSS, `lucide-react`. **No heavy UI component libraries** (no MUI, Chakra, Ant, Mantine, etc.) |
| Deployment | Docker Compose; `network_mode: host` for the SocketCAN listener and simulator services on Linux |

Do not introduce alternative frameworks (e.g. Flask, Django, LangChain agents/AgentExecutor in place of
LangGraph, OpenAI/Anthropic SDKs, FAISS/Pinecone/Qdrant, Redux, chart megalibraries) without explicit approval.

## Directory Structure

```
can-sentinel-ai/
├── CLAUDE.md
├── README.md
├── LICENSE                 # MIT
├── Dockerfile / .dockerignore   # Python image (backend + simulator); web/Dockerfile for the UI
├── docker-compose.yml
├── .env.example
├── data/
│   ├── sample.dbc          # Synthetic public-style DBC (Engine, Brakes, Steering, WheelSpeed)
│   └── knowledge_base/     # Markdown docs for UDS/DTCs and CAN physical-layer fault trees
├── simulator/
│   ├── setup_vcan.sh       # Load vcan module and bring up vcan0
│   ├── replay.py           # Generate/replay benign synthetic traffic from sample.dbc
│   └── inject_attacks.py   # Inject DoS, fuzzing, spoofing, and simulated bus-fault patterns
├── ids_engine/
│   ├── listener.py
│   ├── detectors.py
│   └── buffer.py
├── ai_agent/
│   ├── graph.py
│   ├── rag_store.py
│   └── prompts.py
├── api/
│   ├── main.py
│   ├── schemas.py
│   ├── alerts.py
│   └── runtime.py / hub.py / incidents.py / config.py
├── pyproject.toml          # single source of Python dependencies + pytest/ruff/mypy config
├── tests/                  # pytest suites (e.g. tests/test_ids_engine.py)
└── web/                    # Next.js App Router frontend
```

New top-level directories require approval. Tests live in `tests/`. Small helper modules inside a
package (e.g. `ids_engine/config.py`, `__init__.py`) are fine.

## Strict Rules

1. **Never put the LLM in the hot path of raw CAN frames.** The LLM only ever sees aggregated
   `AlertEvent`s, asynchronously, off the Fast Path's event loop task. No LLM/embedding/network
   call may be awaited inside the frame-processing loop.
2. **Strictly synthetic or public CAN data.** No proprietary OEM DBCs, logs, or captures. `data/sample.dbc`
   and all knowledge-base content must be authored or derived from public standards/docs (cite sources).
3. **Python quality:** all Python code uses full type hints, Pydantic v2 models (`model_config`,
   `model_validate`, `field_validator` — no v1 APIs), and dependencies are declared in `pyproject.toml`
   (preferred) or a clean, pinned `requirements.txt`.
4. **Every phase must be runnable and testable locally with `pytest` before moving on.** Do not start the
   next phase while tests are failing. Tests must not require a running Ollama or a real `vcan0`
   (use `can.Bus(interface="virtual")` and fakes/mocks); tests that do need them must be marked
   (`@pytest.mark.integration`) and skipped by default.

## Engineering Conventions

### Fast Path
- Per-frame work must be O(1) amortized and allocation-light; target < 1 ms/frame. Include a
  benchmark test that asserts the budget on synthetic frames.
- IsolationForest is trained at startup on the baseline-phase windows; fitting and scoring run in a
  worker thread from the housekeeping tick, never per raw frame. Features are robustly standardized and
  paired with an out-of-envelope guard, because a forest cannot extrapolate along features that were
  constant during baseline (e.g. unknown-ID rate = 0).
- Use bounded structures (`collections.deque(maxlen=...)`, bounded `asyncio.Queue`). Back-pressure from
  the Slow Path results in dropped/coalesced events with a counter, never blocking.
- Detectors are pure, independently testable classes with a common interface.
- Heartbeat timeouts compare against wall-clock time, so they are skipped while received frames are still
  queued (a delayed loop must drain first, or every ID looks "missing"). Heavy imports (scikit-learn)
  happen at startup, never lazily on a worker thread (a first import holds the GIL for ~0.8 s).

### Slow Path
- `ChatOllama(model=..., temperature=0, num_ctx=8192)` — deterministic settings are mandatory.
- Use structured output (`with_structured_output(DiagnosticReport, method="json_schema",
  include_raw=True)`) parsed into Pydantic models; on malformed output, LLM errors or timeouts fall back
  to an `INCONCLUSIVE` report (`fallback=True`) — the graph never raises.
- Graph nodes (in order): `decode_node` (cantools), `rag_node` (top-3 ChromaDB chunks),
  `triage_node` (ChatOllama), `format_node` (timestamps, trigger metadata, sources).
- RAG: ChromaDB `PersistentClient` at `CHROMA_PERSIST_DIR`; ingestion is idempotent
  (`init_knowledge_base()`: deterministic chunk IDs + content hashes; only changed chunks are re-embedded).
  Embeddings are computed explicitly with `OllamaEmbeddings` (no Chroma default embedding function).
- All prompts live in `ai_agent/prompts.py`.

### API / Alerts
- Shared models live in `api/schemas.py`; import them, don't redefine them.
- The Fast Path runs in a dedicated thread with its own event loop (`api/runtime.py`) and hands
  immutable `AlertEvent`/`BusStats` to the API loop via `call_soon_threadsafe`. Nothing on the API loop
  (HTTP, WebSockets, LangGraph) may block or be awaited by the Fast Path.
- Endpoints: `GET /api/health`, `GET /api/stats`, `GET /api/incidents[?limit&include_context]`,
  `GET /api/incidents/{id}`, `POST /api/simulate/{dos|fuzz|spoof|bus_fault}[?duration]`,
  `WS /ws/telemetry`. CORS allows `CORS_ORIGINS` (default `http://localhost:3000`).
- Incidents are in memory (bounded); repeat alerts (same type + CAN ID within
  `INCIDENT_MERGE_WINDOW_S`) merge into one incident so an attack burst costs one LLM run. A full
  diagnosis queue marks incidents `skipped` instead of blocking.
- Discord alerts are optional (no-op when `DISCORD_WEBHOOK_URL` is empty), async, with timeouts, and
  must never raise into the caller. Embed colours: red `SECURITY_INTRUSION`, amber
  `HARDWARE_BUS_FAULT`, grey `INCONCLUSIVE`; only reports >= `ALERT_MIN_SEVERITY` are sent.

### Frontend
- Next.js App Router + TypeScript (strict, `noUncheckedIndexedAccess`), Tailwind v4, `lucide-react` icons
  only. No component/state/chart libraries (sparklines are inline SVG).
- Consume the backend via REST + native WebSocket; API base URL from `NEXT_PUBLIC_API_URL`
  (`NEXT_PUBLIC_WS_URL` optional, derived otherwise). Settings live in `web/.env.local`.
- `web/lib/types.ts` mirrors `api/schemas.py` by hand — update both together.
- `web/lib/useTelemetry.ts` owns the WebSocket (exponential-backoff reconnect, REST catch-up on every
  (re)connect, health polling). Components are presentational.
- `npm run build` = ESLint (`--max-warnings=0`) + `tsc --noEmit` + `next build`; it must stay clean.
  ESLint is pinned to 9.x because `eslint-config-next`'s plugins do not yet declare ESLint 10 support.
- React Compiler lint rules apply: no impure calls (e.g. `Date.now()`) or synchronous setState in render
  or effect bodies.

### Deployment
- One Python image (`Dockerfile`) serves `backend` (`python -m api.main`) and `simulator`
  (`python -m simulator.replay`); both use `network_mode: host` for `vcan0`, run as uid 10001, and share
  the `sim-control` volume (bus_fault suppression file). ChromaDB persists in `chroma-data`, models in
  `ollama-models`. Ollama publishes 11434 on loopback only.
- `web/Dockerfile` builds the Next.js standalone server; `NEXT_PUBLIC_*` are build args (browser-side
  URLs), so changing them requires a rebuild.
- Keep Dockerfiles environment-neutral (no proxy/CA hacks committed). The backend must tolerate Ollama
  or models appearing late (knowledge-base init retries every `KB_RETRY_S`).

### Configuration & Secrets
- All configuration comes from environment variables (see `.env.example`), loaded into a Pydantic
  settings model. Never commit `.env` or secrets.

### Tooling
- Python: `pytest`, `ruff` (lint + format), `mypy` (strict-ish) recommended.
- Commands:
  - `python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"` — set up
  - `pytest` — run unit tests (no hardware / Ollama needed)
  - `pytest -m integration` — run integration tests (needs `vcan0` and/or Ollama)
  - `ruff check . && ruff format --check . && mypy api ids_engine simulator ai_agent` — lint / types
  - `uvicorn api.main:app --host 0.0.0.0 --port 8000` — API (needs `replay.py` running for a baseline)
  - `sudo ./simulator/setup_vcan.sh` — bring up `vcan0`
  - `python -m simulator.replay` — baseline traffic on `vcan0`
  - `python -m simulator.inject_attacks {dos,fuzz,spoof,bus_fault}` — inject an attack/fault
  - `python -m ids_engine.listener` — run the Fast-Path IDS, alerts printed as JSON lines
  - `ollama pull qwen2.5:7b && ollama pull nomic-embed-text` — local models for the Slow Path
  - `python -m ai_agent.test_run [--scenario spoof|bus_off] [--json]` — end-to-end Ollama + ChromaDB check
  - `cd web && npm ci && npm run dev` — dashboard on http://localhost:3000 (`npm run build` to verify)
  - `sudo ./simulator/setup_vcan.sh && docker compose up -d --build` — full stack, then
    `docker compose exec ollama sh -c "ollama pull qwen2.5:7b && ollama pull nomic-embed-text"`

## Phase Plan

1. **Scaffold** — CLAUDE.md, `.gitignore`, `.env.example`, directories. *(done)*
2. **Simulator + data** — `setup_vcan.sh`, synthetic `sample.dbc`, benign replay, attack/fault injection. *(done)*
3. **Fast-Path IDS** — listener, buffer, deterministic detectors, IsolationForest, latency benchmark. *(done)*
4. **Slow-Path agent** — knowledge base, ChromaDB store, LangGraph diagnosis graph. *(done)*
5. **API** — FastAPI REST + WebSocket, Discord alerts, wiring Fast → Slow Path. *(done)*
6. **Web UI** — Next.js dashboard (live stats, anomaly feed, diagnoses). *(done)*
7. **Deployment** — Docker Compose with `network_mode: host` for SocketCAN services. *(done)*

Each phase ends with green `pytest` (and `npm run build`/lint for `web/`).
