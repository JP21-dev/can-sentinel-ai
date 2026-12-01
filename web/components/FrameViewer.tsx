"use client";

import { Binary, ChevronRight, FileText, LoaderCircle } from "lucide-react";
import { useEffect, useState } from "react";

import { fetchIncident } from "@/lib/api";
import { DBC_MESSAGES, hexBytes, hexId } from "@/lib/format";
import type { AlertEvent, CanFrame } from "@/lib/types";

type Tab = "raw" | "decoded";

interface Row {
  frame: CanFrame;
  trigger: boolean;
}

function rowsOf(alert: AlertEvent): Row[] {
  return [
    ...alert.context_before.map((frame) => ({ frame, trigger: false })),
    ...(alert.trigger_frame ? [{ frame: alert.trigger_frame, trigger: true }] : []),
    ...alert.context_after.map((frame) => ({ frame, trigger: false })),
  ];
}

function FrameTable({ alert }: { alert: AlertEvent }) {
  const rows = rowsOf(alert);
  if (rows.length === 0) return <p className="p-3 text-xs text-slate-500">No frames captured for this alert.</p>;
  // Timestamps relative to the trigger (or to detection time for timer-driven alerts).
  const t0 = alert.trigger_frame?.timestamp ?? alert.detected_at;
  return (
    <div className="max-h-80 overflow-auto">
      <table className="w-full border-collapse font-mono text-[11px] tabular-nums">
        <thead className="sticky top-0 bg-slate-900 text-left text-[10px] tracking-wider text-slate-500 uppercase">
          <tr>
            <th className="px-2 py-1.5 font-medium">Δt ms</th>
            <th className="px-2 py-1.5 font-medium">ID</th>
            <th className="px-2 py-1.5 font-medium">Message</th>
            <th className="px-2 py-1.5 font-medium">DLC</th>
            <th className="px-2 py-1.5 font-medium">Data</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ frame, trigger }, i) => {
            const known = DBC_MESSAGES[frame.arbitration_id];
            const cls = trigger
              ? "bg-cyan-500/15 text-cyan-100"
              : frame.is_error_frame
                ? "bg-red-500/10 text-red-300"
                : !known
                  ? "text-amber-300"
                  : "text-slate-300";
            return (
              <tr key={i} className={`border-t border-slate-800/60 ${cls}`}>
                <td className="px-2 py-1 text-right text-slate-500">
                  {((frame.timestamp - t0) * 1000).toFixed(1)}
                </td>
                <td className="px-2 py-1">
                  {frame.is_error_frame ? "ERR" : hexId(frame.arbitration_id, frame.is_extended_id)}
                </td>
                <td className="px-2 py-1 font-sans">
                  {frame.is_error_frame
                    ? `error class ${hexId(frame.arbitration_id)}`
                    : known
                      ? `${known.name} (${known.ecu})`
                      : "not in DBC"}
                  {trigger && <span className="ml-1.5 text-[10px] font-semibold text-cyan-300">◀ trigger</span>}
                </td>
                <td className="px-2 py-1">{frame.dlc}</td>
                <td className="px-2 py-1 whitespace-nowrap">{hexBytes(frame.data) || "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!alert.context_complete && (
        <p className="border-t border-slate-800 px-2 py-1.5 text-[11px] text-slate-500">
          Post-trigger window was cut short (bus went quiet or back-pressure).
        </p>
      )}
    </div>
  );
}

/** Collapsible viewer: raw +/- 50 frame window and the decoded evidence the LLM received. */
export function FrameViewer({
  incidentId,
  liveAlert,
  evidence,
}: {
  incidentId: string;
  liveAlert: AlertEvent | undefined;
  evidence: string | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<Tab>("raw");
  const [fetched, setFetched] = useState<Record<string, AlertEvent>>({});
  const [failed, setFailed] = useState<Record<string, string>>({});

  const hasLiveFrames = liveAlert !== undefined && liveAlert.context_before.length + liveAlert.context_after.length > 0;
  const alert = hasLiveFrames ? liveAlert : fetched[incidentId];
  const needsFetch = open && tab === "raw" && !alert && !failed[incidentId];

  useEffect(() => {
    if (!needsFetch) return;
    let cancelled = false;
    fetchIncident(incidentId)
      .then((inc) => !cancelled && setFetched((prev) => ({ ...prev, [incidentId]: inc.alert })))
      .catch((err: unknown) => {
        if (!cancelled) setFailed((prev) => ({ ...prev, [incidentId]: String(err) }));
      });
    return () => {
      cancelled = true;
    };
  }, [needsFetch, incidentId]);

  return (
    <div className="rounded-md border border-slate-800">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-semibold tracking-wider text-slate-400 uppercase hover:text-slate-200"
      >
        <ChevronRight aria-hidden className={`size-4 transition-transform ${open ? "rotate-90" : ""}`} />
        Frame viewer
        <span className="font-normal tracking-normal text-slate-500 normal-case">±50 frames around the trigger</span>
      </button>
      {open && (
        <div className="border-t border-slate-800">
          <div role="tablist" className="flex gap-1 border-b border-slate-800 px-2 pt-2">
            {(
              [
                ["raw", "Raw frames", Binary],
                ["decoded", "Decoded evidence", FileText],
              ] as const
            ).map(([key, label, Icon]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={`flex items-center gap-1.5 rounded-t px-3 py-1.5 text-xs ${
                  tab === key ? "bg-slate-800 text-slate-100" : "text-slate-500 hover:text-slate-300"
                }`}
              >
                <Icon aria-hidden className="size-3.5" />
                {label}
              </button>
            ))}
          </div>
          {tab === "raw" ? (
            alert ? (
              <FrameTable alert={alert} />
            ) : failed[incidentId] ? (
              <p className="p-3 text-xs text-red-300">Could not load frames: {failed[incidentId]}</p>
            ) : (
              <p className="flex items-center gap-2 p-3 text-xs text-slate-500">
                <LoaderCircle aria-hidden className="size-3.5 animate-spin" /> Loading frames…
              </p>
            )
          ) : evidence ? (
            <pre className="max-h-80 overflow-auto p-3 font-mono text-[11px] leading-relaxed whitespace-pre text-slate-300">
              {evidence}
            </pre>
          ) : (
            <p className="p-3 text-xs text-slate-500">Decoded evidence appears once the AI triage has run.</p>
          )}
        </div>
      )}
    </div>
  );
}
