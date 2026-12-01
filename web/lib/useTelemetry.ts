"use client";

import { useEffect, useReducer } from "react";

import { WS_URL, fetchHealth, fetchIncidents } from "@/lib/api";
import type {
  AlertEvent,
  BusStats,
  Diagnosis,
  HealthResponse,
  IncidentRecord,
  TelemetryMessage,
} from "@/lib/types";

export type ConnectionState = "connecting" | "open" | "closed";

const MAX_INCIDENTS = 200;
const FPS_HISTORY = 80; // 20 s at 250 ms
const HEALTH_POLL_MS = 5000;
const RECONNECT_MIN_MS = 500;
const RECONNECT_MAX_MS = 10_000;

export interface TelemetryState {
  connection: ConnectionState;
  stats: BusStats | null;
  fpsHistory: number[];
  health: HealthResponse | null;
  /** Incident ids, newest first. */
  order: string[];
  incidents: Record<string, IncidentRecord>;
  /** Full alerts (with the +/- 50 frame window) received live over the WebSocket. */
  liveAlerts: Record<string, AlertEvent>;
}

type Action =
  | { type: "connection"; state: ConnectionState }
  | { type: "health"; health: HealthResponse | null }
  | { type: "loaded"; incidents: IncidentRecord[] }
  | { type: "message"; message: TelemetryMessage };

const initialState: TelemetryState = {
  connection: "connecting",
  stats: null,
  fpsHistory: [],
  health: null,
  order: [],
  incidents: {},
  liveAlerts: {},
};

function upsert(state: TelemetryState, incoming: IncidentRecord): TelemetryState {
  const current = state.incidents[incoming.incident_id];
  // Ignore stale updates (REST snapshot racing with WebSocket events).
  if (current && current.updated_at > incoming.updated_at) return state;
  const merged: IncidentRecord =
    current && incoming.alert.context_before.length === 0 && current.alert.context_before.length > 0
      ? { ...incoming, alert: current.alert }
      : incoming;
  const incidents = { ...state.incidents, [incoming.incident_id]: merged };
  let order = state.order;
  if (!current) {
    order = [incoming.incident_id, ...state.order].sort(
      (a, b) => (incidents[b]?.created_at ?? "").localeCompare(incidents[a]?.created_at ?? ""),
    );
    if (order.length > MAX_INCIDENTS) {
      for (const dropped of order.slice(MAX_INCIDENTS)) delete incidents[dropped];
      order = order.slice(0, MAX_INCIDENTS);
    }
  }
  return { ...state, incidents, order };
}

function withDiagnosis(state: TelemetryState, incidentId: string, diagnosis: Diagnosis): TelemetryState {
  const current = state.incidents[incidentId];
  if (!current) return state;
  return {
    ...state,
    incidents: { ...state.incidents, [incidentId]: { ...current, status: "diagnosed", diagnosis } },
  };
}

function reducer(state: TelemetryState, action: Action): TelemetryState {
  switch (action.type) {
    case "connection":
      return { ...state, connection: action.state };
    case "health":
      return { ...state, health: action.health };
    case "loaded":
      return action.incidents.reduce(upsert, state);
    case "message": {
      const msg = action.message;
      switch (msg.type) {
        case "bus_stats":
          return {
            ...state,
            stats: msg.data,
            fpsHistory: [...state.fpsHistory, msg.data.fps].slice(-FPS_HISTORY),
          };
        case "alert": {
          if (msg.merged) return state;
          const liveAlerts = { ...state.liveAlerts, [msg.incident_id]: msg.data };
          const ids = Object.keys(liveAlerts);
          if (ids.length > MAX_INCIDENTS) {
            for (const id of ids.slice(0, ids.length - MAX_INCIDENTS)) delete liveAlerts[id];
          }
          return { ...state, liveAlerts };
        }
        case "incident":
          return upsert(state, msg.data);
        case "diagnosis":
          return withDiagnosis(state, msg.incident_id, msg.data);
      }
    }
  }
}

function parseMessage(raw: unknown): TelemetryMessage | null {
  if (typeof raw !== "string") return null;
  try {
    const msg = JSON.parse(raw) as { type?: unknown };
    return typeof msg.type === "string" ? (msg as TelemetryMessage) : null;
  } catch {
    return null;
  }
}

/** Live telemetry: WebSocket with exponential-backoff reconnect + REST catch-up + health polling. */
export function useTelemetry(): TelemetryState {
  const [state, dispatch] = useReducer(reducer, initialState);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retry = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let disposed = false;

    const catchUp = () => {
      fetchIncidents(MAX_INCIDENTS)
        .then((incidents) => !disposed && dispatch({ type: "loaded", incidents }))
        .catch(() => undefined); // offline: the WebSocket state already tells the user
    };

    const connect = () => {
      ws = new WebSocket(WS_URL);
      ws.onopen = () => {
        retry = 0;
        dispatch({ type: "connection", state: "open" });
        catchUp();
      };
      ws.onmessage = (event: MessageEvent) => {
        const message = parseMessage(event.data);
        if (message) dispatch({ type: "message", message });
      };
      ws.onerror = () => ws?.close();
      ws.onclose = () => {
        if (disposed) return;
        dispatch({ type: "connection", state: "closed" });
        const delay = Math.min(RECONNECT_MAX_MS, RECONNECT_MIN_MS * 2 ** retry);
        retry += 1;
        timer = setTimeout(() => {
          dispatch({ type: "connection", state: "connecting" });
          connect();
        }, delay);
      };
    };

    connect();
    return () => {
      disposed = true;
      clearTimeout(timer);
      if (ws) {
        ws.onclose = null;
        ws.close();
      }
    };
  }, []);

  useEffect(() => {
    let disposed = false;
    const poll = () => {
      fetchHealth()
        .then((health) => !disposed && dispatch({ type: "health", health }))
        .catch(() => !disposed && dispatch({ type: "health", health: null }));
    };
    poll();
    const id = setInterval(poll, HEALTH_POLL_MS);
    return () => {
      disposed = true;
      clearInterval(id);
    };
  }, []);

  return state;
}
