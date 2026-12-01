import type { AlertType, AttackVector, Classification, Severity } from "@/lib/types";

/** Message names/senders from data/sample.dbc (synthetic). Used only for labelling raw frames. */
export const DBC_MESSAGES: Readonly<Record<number, { name: string; ecu: string }>> = {
  0x100: { name: "EngineData", ecu: "ECM" },
  0x200: { name: "WheelSpeeds", ecu: "ABS" },
  0x300: { name: "SteeringAngle", ecu: "EPS" },
  0x400: { name: "BCM_Status", ecu: "BCM" },
};

export function hexId(id: number | null | undefined, extended = false): string {
  if (id === null || id === undefined) return "bus";
  return `0x${id.toString(16).toUpperCase().padStart(extended ? 8 : 3, "0")}`;
}

export function hexBytes(data: string): string {
  return data.toUpperCase().match(/.{1,2}/g)?.join(" ") ?? "";
}

const timeFmt = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

/** Epoch seconds -> HH:MM:SS.mmm (local time). */
export function fmtEpoch(epochS: number): string {
  const d = new Date(epochS * 1000);
  return `${timeFmt.format(d)}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

export function fmtIso(iso: string): string {
  return fmtEpoch(Date.parse(iso) / 1000);
}

export function fmtNumber(n: number, digits = 0): string {
  return n.toLocaleString(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export const ALERT_TYPE_LABEL: Record<AlertType, string> = {
  unknown_id: "Unknown ID",
  rate_spike: "Rate spike",
  dlc_mismatch: "DLC mismatch",
  impossible_signal: "Impossible signal",
  missing_periodic: "Missing heartbeat",
  error_frame: "Error frames",
  ml_window_anomaly: "ML window anomaly",
};

export const CLASSIFICATION_LABEL: Record<Classification, string> = {
  SECURITY_INTRUSION: "Security intrusion",
  HARDWARE_BUS_FAULT: "Hardware bus fault",
  INCONCLUSIVE: "Inconclusive",
};

export const ATTACK_VECTOR_LABEL: Record<AttackVector, string> = {
  dos: "DoS flooding",
  fuzzing: "ID fuzzing",
  spoofing: "Spoofing",
  none: "Physical fault",
  unknown: "Unknown vector",
};

/** Tailwind classes per classification: [badge, accent rail, text]. */
export const CLASSIFICATION_STYLE: Record<Classification, { badge: string; rail: string; text: string }> = {
  SECURITY_INTRUSION: {
    badge: "bg-red-500/15 text-red-300 ring-red-500/40",
    rail: "bg-red-500",
    text: "text-red-300",
  },
  HARDWARE_BUS_FAULT: {
    badge: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
    rail: "bg-amber-400",
    text: "text-amber-300",
  },
  INCONCLUSIVE: {
    badge: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
    rail: "bg-slate-500",
    text: "text-slate-300",
  },
};

export const SEVERITY_STYLE: Record<Severity, string> = {
  low: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
  medium: "bg-yellow-500/10 text-yellow-300 ring-yellow-500/30",
  high: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
  critical: "bg-red-600/20 text-red-200 ring-red-500/60",
};
