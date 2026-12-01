# CAN Sentinel AI

**Offline-first, two-tier intrusion detection for the CAN bus.** A deterministic Python *Fast Path*
inspects every frame on Linux SocketCAN in microseconds. An asynchronous *Slow Path*, a LangGraph agent
running a local LLM (Ollama) with a ChromaDB knowledge base, then explains each anomaly. It decides
whether the anomaly is a **cyberattack** (DoS, fuzzing, spoofing) or a **physical bus fault**
(termination, shorts, bus-off, a dead ECU).

Everything runs locally. No cloud APIs, no proprietary data.

> **All CAN databases, traffic and attacks in this repository are 100% synthetic or derived from public
> standards.** See [Data & safety disclaimer](#data--safety-disclaimer).

---

## Why two tiers: LLMs don't belong in the raw CAN hot path

| | **Fast Path** (`ids_engine/`) | **Slow Path** (`ai_agent/`) |
|---|---|---|
| Job | Flag anomalies on every frame | Explain *why* a flagged anomaly happened |
| Technique | Rules, sliding-window statistics, IsolationForest | LangGraph + `qwen2.5:7b` + RAG over cited references |
| Latency | **6.7 µs mean / 21 µs p99 per frame** (benchmark, budget < 1 ms) | Seconds per incident |
| Determinism | Bit-for-bit reproducible, unit-tested | `temperature=0`, structured output, schema-validated |
| If it fails | — | Fast Path keeps detecting; reports fall back to `INCONCLUSIVE` |

Putting a language model on the raw frame stream would be the wrong tool for the job:

- **Time budget.** A 500 kbit/s classic CAN bus carries up to ~4,000 frames/s, which leaves about
  250 µs per frame. A 7B local model needs seconds per call, so it falls short by four orders of
  magnitude, and batching only adds detection latency.
- **Determinism and auditability.** Detection must give the same answer for the same frames and be
  testable against a budget. Rules can be; sampling-based generation can't be certified, even at
  temperature 0.
- **Availability.** A crashed or out-of-memory model must not blind the IDS. Here the Fast Path runs in
  its own thread and event loop and never awaits the Slow Path (tested).
- **Attack surface.** CAN payloads are attacker-controlled bytes. Streaming them into a prompt invites
  prompt injection and lets an attacker exhaust the model. The agent only sees *already-flagged*,
  bounded (±50 frame), decoded evidence.

Where the LLM *does* earn its place is the analyst's job. It correlates timing, signal and error-frame
evidence with domain knowledge (UDS services, network DTCs, physical-layer fault trees) into a
root cause and concrete next steps. That task is slow and needs judgment, but it isn't time-critical.

## Architecture

```mermaid
flowchart LR
    BUS["vcan0<br/>Linux SocketCAN"]

    subgraph FAST["Fast Path - deterministic, microseconds"]
        L["listener.py<br/>python-can Notifier +<br/>AsyncBufferedReader"]
        D["detectors.py<br/>rules + IsolationForest"]
        RB[("Ring buffer<br/>last 100 frames")]
    end

    Q[["AlertEvent queue<br/>bounded, +/-50 frame context"]]

    subgraph SLOW["Slow Path - asynchronous, seconds"]
        G["LangGraph StateGraph<br/>decode → rag → triage → format"]
        O["Ollama<br/>qwen2.5:7b"]
        C[("ChromaDB<br/>nomic-embed-text")]
    end

    subgraph SERVE["Serving"]
        A["FastAPI<br/>REST + WS /ws/telemetry"]
        W["Next.js dashboard"]
        X["Discord webhook"]
    end

    BUS --> L
    L --> D
    L --> RB
    D -- "anomaly" --> Q
    RB -- "context window" --> Q
    Q --> G
    G <--> O
    G <--> C
    G -- "Diagnosis" --> A
    L -. "BusStats every 250 ms" .-> A
    A --> W
    A -- "intrusion = red, fault = amber" --> X
```

Key mechanisms:

- **Hard isolation.** The Fast Path runs in a dedicated thread with its own asyncio loop
  (`api/runtime.py`). It hands immutable `AlertEvent`/`BusStats` objects to the API loop through
  `call_soon_threadsafe`. Nothing it does waits on HTTP, WebSockets or the LLM.
- **Bounded everything.** Ring buffer, alert queue, diagnosis queue and per-WebSocket-client queues are
  all bounded. Back-pressure drops or merges work and increments a counter; it never blocks.
- **Learn, then detect.** Each run learns a 5 s baseline (periods, DLCs, signal deltas, bus rate),
  checked against `data/sample.dbc`.
- **Detectors.** Six detector classes share one interface: unknown ID, per-ID rate, bus rate,
  DLC/signal/counter plausibility, missing heartbeat and error frames. An IsolationForest over 100 ms
  windows adds a statistical check, with robust scaling and an out-of-envelope guard so it can flag
  features that never varied during baseline.
- **Cost control.** Repeat alerts (same type and CAN ID within 10 s) merge into one incident, so an
  attack burst costs one LLM run, not dozens.
- **Never-raise agent.** Malformed JSON, timeouts or Ollama being down produce a schema-valid
  `INCONCLUSIVE` report with `fallback=true` and the error trail.

## What it detects

Every scenario can be triggered from the dashboard or `python -m simulator.inject_attacks <mode>`:

| Scenario | On the bus | Fast-Path detectors that fire | Expected AI verdict |
|---|---|---|---|
| `dos` | ID `0x000` every 1 ms for 3 s | unknown ID, bus-rate spike, IsolationForest | `SECURITY_INTRUSION` / `dos` |
| `fuzz` | random IDs `0x500–0x7FF`, random DLC/payload | unknown ID, bus-rate spike | `SECURITY_INTRUSION` / `fuzzing` |
| `spoof` | forged `0x200` wheel speeds at 180 mph, 4× the genuine rate | impossible signal delta, per-ID rate spike | `SECURITY_INTRUSION` / `spoofing` |
| `bus_fault` | CAN error-frame bursts + `0x400` BCM heartbeat drops out | error frames, missing periodic message | `HARDWARE_BUS_FAULT` |

The Fast-Path column is asserted by unit tests, including **zero false positives** over 25 s of clean
traffic across three seeds. The AI column depends on the local model. Check it on your machine with
`python -m ai_agent.test_run`, which sends a spoof and a bus-off alert through the real
Ollama + ChromaDB pipeline and prints PASS/CHECK.

## Quick start (Linux)

Requirements: a Linux host with the `vcan` kernel module, Docker with Compose v2.24+, and about 8 GB of
free RAM. The models are about 5 GB on first download.

```bash
sudo ./simulator/setup_vcan.sh                                                       # 1. create vcan0 on the host
docker compose up -d --build                                                          # 2. ollama, backend, simulator, web
docker compose exec ollama sh -c "ollama pull qwen2.5:7b && ollama pull nomic-embed-text"  # 3. local models
```

Open **http://localhost:3000**. Wait about 5 s while the IDS learns the baseline from the simulator's
traffic, then click **DoS Flood**, **ID Fuzzing**, **Speed Spoof** or **Bus-Off Fault**.

Notes:

- The models are pulled *after* `up` because Ollama runs inside the stack. The backend retries its
  knowledge-base setup until the embedding model appears. Incidents raised before the chat model
  finishes downloading get an `INCONCLUSIVE` fallback report.
- `cp .env.example .env` to customise: add a `DISCORD_WEBHOOK_URL`, change models or tune thresholds.
- `backend` and `simulator` use `network_mode: host` to reach `vcan0`, so this stack is Linux-only.
  If you already run Ollama natively on port 11434, stop it or remove the `ollama` service.
- NVIDIA GPU: uncomment the `deploy` block of the `ollama` service in `docker-compose.yml`.

## Local development (without Docker)

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest                                   # 61 tests, ~20 s; no root, vcan0 or Ollama needed

sudo ./simulator/setup_vcan.sh
python -m simulator.replay &             # baseline traffic
uvicorn api.main:app --port 8000 &       # Fast Path + Slow Path + API
cd web && npm ci && npm run dev          # dashboard on :3000

python -m simulator.inject_attacks spoof # or dos | fuzz | bus_fault
python -m ai_agent.test_run              # end-to-end LLM check (needs Ollama + models)
```

## Testing and quality gates

- **61 Python tests** run in about 20 s with no hardware. They use python-can's `virtual` bus, a fake
  LLM and fake embeddings, plus a real ChromaDB in a temp dir. Tests that need real `vcan0` or Ollama
  are marked `integration` and skipped by default (`pytest -m integration`).
- **Latency budget as a test.** Buffering, every detector and alert bookkeeping are timed per frame on
  4,500 frames of mixed baseline and attack traffic. The test asserts mean and p99 below 1 ms; actual
  figures are about 7 µs mean and about 21 µs p99, depending on the machine.
- **End-to-end API tests.** The real Fast Path runs on a virtual bus, attacks are launched via
  `POST /api/simulate/dos`, and incidents and diagnoses are checked over REST and the WebSocket.
- **Static checks:** `ruff`, `mypy --strict`, ESLint with zero warnings, `tsc` in strict mode. The
  frontend's `npm run build` runs all three of its checks.

## API

| Endpoint | Purpose |
|---|---|
| `WS /ws/telemetry` | `bus_stats` every 250 ms, plus `alert`, `incident` (status changes) and `diagnosis` events |
| `GET /api/incidents?limit=&include_context=` | Recent incidents with their AI reports |
| `GET /api/incidents/{id}` | One incident including the ±50-frame window |
| `POST /api/simulate/{dos\|fuzz\|spoof\|bus_fault}?duration=` | Launch a scenario on the configured bus |
| `GET /api/health`, `GET /api/stats` | Fast Path / knowledge-base status, latest bus statistics |

Interactive docs: `http://localhost:8000/docs`.

## Repository layout

```
data/            sample.dbc (synthetic) + knowledge_base/*.md (cited public references)
simulator/       setup_vcan.sh, replay.py (baseline traffic), inject_attacks.py (4 scenarios)
ids_engine/      Fast Path: listener, ring buffer, detectors + IsolationForest, traffic meter
ai_agent/        Slow Path: LangGraph graph, decoder, ChromaDB RAG store, prompts
api/             FastAPI app, Fast-Path runtime thread, WebSocket hub, incidents, Discord alerts
web/             Next.js 16 dashboard (TypeScript, Tailwind, lucide-react)
tests/           pytest suites for every layer
```

## Engineering notes

- **The GIL surfaced in live testing, not in unit tests.** The first live run raised false "missing
  heartbeat" alerts on clean traffic. scikit-learn was being imported lazily on a worker thread at the
  end of the baseline phase, and that import holds the GIL for about 0.8 s, freezing the Fast-Path
  thread. The fix was an eager import, plus deferring heartbeat checks while received frames are still
  queued, so a delayed loop drains before judging silence. Both are now regression-tested.
- **IsolationForest can't extrapolate.** A feature that was constant during training (unknown-ID rate
  = 0) gets no splits, so a 1,000 fps flood scored as normal. Robust standardisation plus an
  out-of-envelope guard fixed it.
- **Physical-fault evidence vs. attack evidence.** A heartbeat counter that *jumps* after a gap means
  frames were lost (fault). Duplicated or interleaved counters mean frames were injected (attack). The
  detectors and the decoded evidence keep the two apart, which is the hardest call for the LLM.

## Limitations

- Classic CAN 2.0 only (no CAN FD, J1939 or ISO-TP reassembly), and a single observed bus.
- The baseline is learned online at startup, so traffic injected during learning becomes "normal". The
  UI disables the scenarios while learning; a production system would load a vetted, persisted baseline.
- The Fast Path shares a Python process (a separate thread) with the API. For hard real-time guarantees,
  run it as its own process.
- The AI verdicts are an analyst aid. They have not been benchmarked on a labelled dataset, and quality
  depends on the local model.
- Incidents are kept in memory (bounded).

## Data & safety disclaimer

- **`data/sample.dbc` was written for this project.** Its ECUs and signals (EngineData, WheelSpeeds,
  SteeringAngle, BCM_Status) are invented and not derived from any OEM database.
- **All bus traffic is synthetic.** `simulator/replay.py` produces it from a deterministic vehicle
  model. Attacks and faults are produced by `simulator/inject_attacks.py`.
- **The knowledge base (`data/knowledge_base/`) is written from public sources**, cited in each file:
  ISO 11898, Bosch CAN 2.0, ISO 14229-1 (UDS), SAE J2012, Linux SocketCAN documentation and
  peer-reviewed CAN-security research.
- **No proprietary OEM DBCs, logs or captures are used or required.**
- This is a research and portfolio project, **not a safety system**, and it has not been validated on
  real vehicles. Injecting frames onto a real vehicle network can be dangerous and may be illegal. Use
  the simulator only on virtual interfaces or isolated test benches you own.

## License

[MIT](LICENSE)
