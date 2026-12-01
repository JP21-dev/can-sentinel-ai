import type {
  AttackType,
  HealthResponse,
  IncidentRecord,
  SimulationResponse,
} from "@/lib/types";

export const API_URL = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/+$/, "");

export const WS_URL =
  // `||` (not `??`): Docker build args pass an empty string when unset.
  process.env.NEXT_PUBLIC_WS_URL || `${API_URL.replace(/^http/, "ws")}/ws/telemetry`;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: { Accept: "application/json", ...init?.headers },
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body: unknown = await res.json();
      if (body && typeof body === "object" && "detail" in body) {
        const d = (body as { detail: unknown }).detail;
        detail = typeof d === "string" ? d : JSON.stringify(d);
      }
    } catch {
      // non-JSON error body: keep statusText
    }
    throw new ApiError(res.status, detail || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchIncidents(limit = 100): Promise<IncidentRecord[]> {
  return request<IncidentRecord[]>(`/api/incidents?limit=${limit}`);
}

export function fetchIncident(id: string): Promise<IncidentRecord> {
  return request<IncidentRecord>(`/api/incidents/${encodeURIComponent(id)}`);
}

export function fetchHealth(): Promise<HealthResponse> {
  return request<HealthResponse>("/api/health");
}

export function simulate(attack: AttackType): Promise<SimulationResponse> {
  return request<SimulationResponse>(`/api/simulate/${attack}`, { method: "POST" });
}
