import { LoaderCircle } from "lucide-react";

import { CLASSIFICATION_LABEL, CLASSIFICATION_STYLE, SEVERITY_STYLE } from "@/lib/format";
import type { Classification, IncidentStatus, Severity } from "@/lib/types";

const base = "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset";

export function ClassificationBadge({ value, large = false }: { value: Classification; large?: boolean }) {
  return (
    <span
      className={`${base} ${CLASSIFICATION_STYLE[value].badge} ${large ? "px-2 py-1 text-xs tracking-wide" : ""}`}
    >
      {value}
      <span className="sr-only"> ({CLASSIFICATION_LABEL[value]})</span>
    </span>
  );
}

export function SeverityBadge({ value }: { value: Severity }) {
  return <span className={`${base} uppercase ${SEVERITY_STYLE[value]}`}>{value}</span>;
}

const STATUS_STYLE: Record<IncidentStatus, string> = {
  queued: "bg-sky-500/10 text-sky-300 ring-sky-500/30",
  diagnosing: "bg-violet-500/15 text-violet-300 ring-violet-500/40",
  diagnosed: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30",
  skipped: "bg-slate-500/10 text-slate-400 ring-slate-500/30",
};

const STATUS_LABEL: Record<IncidentStatus, string> = {
  queued: "Queued for AI triage",
  diagnosing: "AI triage running",
  diagnosed: "Diagnosed",
  skipped: "Not triaged",
};

export function StatusBadge({ value }: { value: IncidentStatus }) {
  return (
    <span className={`${base} ${STATUS_STYLE[value]}`}>
      {(value === "diagnosing" || value === "queued") && (
        <LoaderCircle aria-hidden className={`size-3 ${value === "diagnosing" ? "animate-spin" : ""}`} />
      )}
      {STATUS_LABEL[value]}
    </span>
  );
}
