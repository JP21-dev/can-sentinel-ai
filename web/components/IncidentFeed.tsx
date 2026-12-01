import { Bell, Radio } from "lucide-react";
import { memo } from "react";

import { ClassificationBadge, SeverityBadge, StatusBadge } from "@/components/Badges";
import { ALERT_TYPE_LABEL, CLASSIFICATION_STYLE, fmtEpoch, hexId } from "@/lib/format";
import type { IncidentRecord } from "@/lib/types";

const IncidentRow = memo(function IncidentRow({
  incident,
  selected,
  onSelect,
}: {
  incident: IncidentRecord;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  const { alert, diagnosis } = incident;
  const classification = diagnosis?.report.classification;
  const rail = classification ? CLASSIFICATION_STYLE[classification].rail : "bg-slate-700";
  return (
    <li className="animate-enter">
      <button
        type="button"
        onClick={() => onSelect(incident.incident_id)}
        aria-current={selected ? "true" : undefined}
        className={`relative flex w-full gap-3 overflow-hidden rounded-md border py-2.5 pr-3 pl-4 text-left transition focus-visible:ring-2 focus-visible:ring-cyan-500/60 focus-visible:outline-none ${
          selected
            ? "border-cyan-500/50 bg-slate-800/80"
            : "border-slate-800 bg-slate-900/50 hover:border-slate-700 hover:bg-slate-900"
        }`}
      >
        <span aria-hidden className={`absolute inset-y-0 left-0 w-1 ${rail}`} />
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {classification ? (
              <ClassificationBadge value={classification} />
            ) : (
              <StatusBadge value={incident.status} />
            )}
            <SeverityBadge value={diagnosis?.report.severity ?? alert.severity} />
            {incident.occurrences > 1 && (
              <span className="font-mono text-[11px] text-slate-400" title="Repeat alerts merged into this incident">
                ×{incident.occurrences}
              </span>
            )}
            {incident.notified && <Bell aria-label="Discord alert sent" className="size-3 text-slate-500" />}
            <time className="ml-auto font-mono text-[11px] text-slate-500 tabular-nums">
              {fmtEpoch(alert.detected_at)}
            </time>
          </div>
          <div className="flex items-baseline gap-2 text-sm">
            <span className="font-medium text-slate-100">{ALERT_TYPE_LABEL[alert.alert_type]}</span>
            <span className="font-mono text-xs text-cyan-300/90">{hexId(alert.can_id)}</span>
          </div>
          <p className="truncate text-xs text-slate-400" title={alert.message}>
            {alert.message}
          </p>
        </div>
      </button>
    </li>
  );
});

export function IncidentFeed({
  order,
  incidents,
  selectedId,
  onSelect,
}: {
  order: string[];
  incidents: Record<string, IncidentRecord>;
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <section aria-labelledby="feed-title" className="flex min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <h2 id="feed-title" className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
          Incident feed
        </h2>
        <span className="font-mono text-xs text-slate-500">{order.length}</span>
      </div>
      {order.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center text-sm text-slate-500">
          <Radio aria-hidden className="size-6 text-slate-600" />
          <p>No incidents yet.</p>
          <p className="text-xs">Launch a scenario above to generate live anomalies.</p>
        </div>
      ) : (
        <ol className="flex-1 space-y-2 overflow-y-auto p-3" aria-live="polite">
          {order.map((id) => {
            const incident = incidents[id];
            return incident ? (
              <IncidentRow key={id} incident={incident} selected={id === selectedId} onSelect={onSelect} />
            ) : null;
          })}
        </ol>
      )}
    </section>
  );
}
