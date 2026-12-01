// TypeScript mirror of the shared Pydantic models in api/schemas.py.
// Keep in sync when the backend schemas change.

export type Severity = "low" | "medium" | "high" | "critical";

export type AlertType =
  | "unknown_id"
  | "rate_spike"
  | "dlc_mismatch"
  | "impossible_signal"
  | "missing_periodic"
  | "error_frame"
  | "ml_window_anomaly";

export type Classification = "SECURITY_INTRUSION" | "HARDWARE_BUS_FAULT" | "INCONCLUSIVE";

export type AttackVector = "dos" | "fuzzing" | "spoofing" | "none" | "unknown";

export type IncidentStatus = "queued" | "diagnosing" | "diagnosed" | "skipped";

export type AttackType = "dos" | "fuzz" | "spoof" | "bus_fault";

export type DetailValue = boolean | number | string | number[] | string[] | null;

export interface CanFrame {
  timestamp: number;
  arbitration_id: number;
  is_extended_id: boolean;
  is_error_frame: boolean;
  is_remote_frame: boolean;
  dlc: number;
  data: string;
  channel: string | null;
}

export interface AlertEvent {
  alert_id: string;
  created_at: string;
  detected_at: number;
  alert_type: AlertType;
  severity: Severity;
  can_id: number | null;
  message: string;
  details: Record<string, DetailValue>;
  trigger_frame: CanFrame | null;
  context_before: CanFrame[];
  context_after: CanFrame[];
  context_complete: boolean;
}

export interface DiagnosticReport {
  classification: Classification;
  attack_vector: AttackVector;
  severity: Severity;
  confidence: number;
  root_cause: string;
  recommended_action: string;
  affected_ecus: string[];
}

export interface KnowledgeSource {
  source: string;
  heading: string;
  chunk_id: string;
  score: number;
}

export interface Diagnosis {
  diagnosis_id: string;
  alert_id: string;
  alert_type: AlertType;
  alert_severity: Severity;
  alert_message: string;
  can_id: number | null;
  trigger_frame: CanFrame | null;
  detected_at: number;
  alert_created_at: string;
  diagnosed_at: string;
  latency_ms: number;
  report: DiagnosticReport;
  evidence_summary: string;
  sources: KnowledgeSource[];
  model: string;
  fallback: boolean;
  errors: string[];
}

export interface IncidentRecord {
  incident_id: string;
  status: IncidentStatus;
  created_at: string;
  updated_at: string;
  alert: AlertEvent;
  occurrences: number;
  last_alert_at: number;
  related_alert_ids: string[];
  diagnosis: Diagnosis | null;
  notified: boolean;
}

export interface BusStats {
  timestamp: number;
  fps: number;
  bus_load_pct: number;
  active_ids: number;
  active_ecus: number;
  known_ecus: number;
  total_frames: number;
  error_frames: number;
  learning: boolean;
  mean_frame_us: number;
  max_frame_us: number;
  alerts_emitted: number;
  alerts_dropped: number;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  fast_path_running: boolean;
  fast_path_error: string | null;
  knowledge_base_ready: boolean;
  knowledge_base_error: string | null;
  incidents: number;
  diagnosis_queue: number;
  websocket_clients: number;
  simulation_running: string | null;
}

export interface SimulationResponse {
  attack_type: AttackType;
  duration_s: number;
  interface: string;
  channel: string;
  started_at: string;
}

export type TelemetryMessage =
  | { type: "bus_stats"; data: BusStats }
  | { type: "alert"; incident_id: string; merged: boolean; data: AlertEvent }
  | { type: "incident"; data: IncidentRecord }
  | { type: "diagnosis"; incident_id: string; data: Diagnosis };
