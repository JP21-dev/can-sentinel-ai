import { BookOpen, Brain, CircuitBoard, Clock, LoaderCircle, ShieldAlert, TriangleAlert, Wrench } from "lucide-react";
import type { ReactNode } from "react";

import { ClassificationBadge, SeverityBadge, StatusBadge } from "@/components/Badges";
import { FrameViewer } from "@/components/FrameViewer";
import {
  ALERT_TYPE_LABEL,
  ATTACK_VECTOR_LABEL,
  CLASSIFICATION_STYLE,
  fmtEpoch,
  fmtIso,
  fmtNumber,
  hexId,
} from "@/lib/format";
import type { AlertEvent, DetailValue, IncidentRecord } from "@/lib/types";

function Section({ title, icon, children }: { title: string; icon: ReactNode; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <h3 className="flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">
        {icon}
        {title}
      </h3>
      {children}
    </section>
  );
}

function ConfidenceMeter({ value, tone }: { value: number; tone: string }) {
  const pct = Math.round(value * 100);
  return (
    <div className="space-y-1">
      <div className="flex items-baseline justify-between text-xs">
        <span className="text-slate-500">Confidence</span>
        <span className="font-mono text-slate-200 tabular-nums">{pct}%</span>
      </div>
      <div
        className="h-1.5 overflow-hidden rounded-full bg-slate-800"
        role="meter"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Classification confidence"
      >
        <div className={`h-full ${tone}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function fmtDetail(value: DetailValue): string {
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "number") return Number.isInteger(value) ? String(value) : fmtNumber(value, 2);
  return String(value);
}

const HIDDEN_DETAILS = new Set(["suppressed_since_last", "data", "last_seen"]);

function AlertFacts({ alert }: { alert: AlertEvent }) {
  const details = Object.entries(alert.details).filter(([k]) => !HIDDEN_DETAILS.has(k));
  return (
    <div className="space-y-2 rounded-md border border-slate-800 bg-slate-900/40 p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium text-slate-100">{ALERT_TYPE_LABEL[alert.alert_type]}</span>
        <span className="font-mono text-xs text-cyan-300">{hexId(alert.can_id)}</span>
        <SeverityBadge value={alert.severity} />
        <span className="ml-auto font-mono text-[11px] text-slate-500">{fmtEpoch(alert.detected_at)}</span>
      </div>
      <p className="text-xs text-slate-400">{alert.message}</p>
      {details.length > 0 && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 font-mono text-[11px] sm:grid-cols-[auto_1fr_auto_1fr]">
          {details.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-slate-500">{k}</dt>
              <dd className="break-all text-slate-300">{fmtDetail(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

export function TriagePanel({
  incident,
  liveAlert,
}: {
  incident: IncidentRecord | undefined;
  liveAlert: AlertEvent | undefined;
}) {
  if (!incident) {
    return (
      <section className="flex h-full flex-col items-center justify-center gap-2 p-8 text-center text-sm text-slate-500">
        <Brain aria-hidden className="size-7 text-slate-600" />
        <p>Select an incident to see the AI diagnostic report.</p>
      </section>
    );
  }

  const diagnosis = incident.diagnosis;
  const report = diagnosis?.report;
  const style = report ? CLASSIFICATION_STYLE[report.classification] : null;

  return (
    <section aria-labelledby="triage-title" className="space-y-5 p-4 lg:p-5">
      <header className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          {report ? <ClassificationBadge value={report.classification} large /> : <StatusBadge value={incident.status} />}
          {report && <SeverityBadge value={report.severity} />}
          {report && <span className={`text-sm ${style?.text}`}>{ATTACK_VECTOR_LABEL[report.attack_vector]}</span>}
          <span className="ml-auto font-mono text-[11px] text-slate-500">#{incident.incident_id.slice(0, 8)}</span>
        </div>
        <h2 id="triage-title" className="text-lg font-semibold text-slate-100">
          AI triage report
        </h2>
      </header>

      {!report && (
        <div className="flex items-center gap-3 rounded-md border border-slate-800 bg-slate-900/40 p-4 text-sm text-slate-400">
          {incident.status === "skipped" ? (
            <>
              <TriangleAlert aria-hidden className="size-4 text-amber-400" />
              AI triage skipped (agent disabled or diagnosis queue full). Fast-Path evidence below.
            </>
          ) : (
            <>
              <LoaderCircle aria-hidden className="size-4 animate-spin text-violet-300" />
              LangGraph agent is decoding the frame window and consulting the knowledge base…
            </>
          )}
        </div>
      )}

      {diagnosis && report && style && (
        <>
          {diagnosis.fallback && (
            <div role="alert" className="flex gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />
              <div>
                <p className="font-medium">Fallback report — the LLM was unavailable or returned invalid output.</p>
                {diagnosis.errors.length > 0 && (
                  <ul className="mt-1 list-disc pl-4 font-mono text-[11px] text-amber-200/80">
                    {diagnosis.errors.map((e) => (
                      <li key={e}>{e}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          <ConfidenceMeter value={report.confidence} tone={style.rail} />

          <Section title="Root cause" icon={<ShieldAlert aria-hidden className="size-3.5" />}>
            <p className="text-sm leading-relaxed whitespace-pre-line text-slate-200">{report.root_cause}</p>
          </Section>

          <Section title="Affected ECUs" icon={<CircuitBoard aria-hidden className="size-3.5" />}>
            {report.affected_ecus.length ? (
              <ul className="flex flex-wrap gap-1.5">
                {report.affected_ecus.map((ecu) => (
                  <li key={ecu} className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-200">
                    {ecu}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">None identified.</p>
            )}
          </Section>

          <Section title="Recommended action" icon={<Wrench aria-hidden className="size-3.5" />}>
            <p className={`rounded-md border-l-2 bg-slate-900/60 p-3 text-sm leading-relaxed whitespace-pre-line text-slate-200 ${
              report.classification === "SECURITY_INTRUSION"
                ? "border-red-500"
                : report.classification === "HARDWARE_BUS_FAULT"
                  ? "border-amber-400"
                  : "border-slate-500"
            }`}>
              {report.recommended_action}
            </p>
          </Section>

          {diagnosis.sources.length > 0 && (
            <Section title="Knowledge base citations" icon={<BookOpen aria-hidden className="size-3.5" />}>
              <ul className="space-y-1 text-xs">
                {diagnosis.sources.map((s) => (
                  <li key={s.chunk_id} className="flex items-baseline gap-2 text-slate-400">
                    <span className="font-mono text-slate-500 tabular-nums">{s.score.toFixed(2)}</span>
                    <span>
                      <span className="text-slate-300">{s.source}</span> › {s.heading}
                    </span>
                  </li>
                ))}
              </ul>
            </Section>
          )}
        </>
      )}

      <Section title="Fast-Path trigger" icon={<Clock aria-hidden className="size-3.5" />}>
        <AlertFacts alert={incident.alert} />
        {incident.occurrences > 1 && (
          <p className="text-xs text-slate-500">
            {incident.occurrences} alerts merged into this incident (last at {fmtEpoch(incident.last_alert_at)}).
          </p>
        )}
      </Section>

      <FrameViewer incidentId={incident.incident_id} liveAlert={liveAlert} evidence={diagnosis?.evidence_summary} />

      {diagnosis && (
        <footer className="flex flex-wrap gap-x-4 gap-y-1 border-t border-slate-800 pt-3 font-mono text-[11px] text-slate-500">
          <span>model {diagnosis.model}</span>
          <span>triage {fmtNumber(diagnosis.latency_ms / 1000, 1)} s</span>
          <span>diagnosed {fmtIso(diagnosis.diagnosed_at)}</span>
          {incident.notified && <span>Discord notified</span>}
        </footer>
      )}
    </section>
  );
}
