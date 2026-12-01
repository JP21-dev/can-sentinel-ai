import { Activity, Brain, Cpu, Gauge, ShieldCheck, Timer, Wifi, WifiOff } from "lucide-react";
import { memo, type ReactNode } from "react";

import { fmtNumber } from "@/lib/format";
import type { BusStats, HealthResponse } from "@/lib/types";
import type { ConnectionState } from "@/lib/useTelemetry";

function Sparkline({ values }: { values: number[] }) {
  if (values.length < 2) return <svg aria-hidden className="h-6 w-20" />;
  const max = Math.max(...values, 1);
  const step = 80 / (values.length - 1);
  const points = values.map((v, i) => `${(i * step).toFixed(1)},${(22 - (v / max) * 20).toFixed(1)}`).join(" ");
  return (
    <svg aria-hidden viewBox="0 0 80 24" className="h-6 w-20 overflow-visible">
      <polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

function Metric({
  icon,
  label,
  value,
  unit,
  children,
}: {
  icon: ReactNode;
  label: string;
  value: string;
  unit?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex items-center gap-2.5 rounded-md border border-slate-800 bg-slate-900/60 px-3 py-1.5">
      <span className="text-slate-500">{icon}</span>
      <div className="leading-tight">
        <div className="text-[10px] font-medium tracking-wider text-slate-500 uppercase">{label}</div>
        <div className="font-mono text-sm text-slate-100 tabular-nums">
          {value}
          {unit && <span className="ml-0.5 text-xs text-slate-500">{unit}</span>}
        </div>
      </div>
      {children}
    </div>
  );
}

function loadColor(pct: number): string {
  if (pct >= 70) return "bg-red-500";
  if (pct >= 40) return "bg-amber-400";
  return "bg-emerald-400";
}

function ConnectionBadge({ state }: { state: ConnectionState }) {
  const styles: Record<ConnectionState, { cls: string; label: string; dot: string }> = {
    open: { cls: "text-emerald-300 ring-emerald-500/40 bg-emerald-500/10", label: "Live", dot: "bg-emerald-400" },
    connecting: {
      cls: "text-amber-300 ring-amber-500/40 bg-amber-500/10",
      label: "Connecting",
      dot: "bg-amber-400",
    },
    closed: { cls: "text-red-300 ring-red-500/40 bg-red-500/10", label: "Offline", dot: "bg-red-500" },
  };
  const s = styles[state];
  return (
    <span
      role="status"
      aria-label={`Telemetry WebSocket: ${s.label}`}
      className={`inline-flex items-center gap-2 rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset ${s.cls}`}
    >
      <span className="relative flex size-2">
        {state === "open" && (
          <span className={`absolute inline-flex size-full animate-ping rounded-full opacity-60 ${s.dot}`} />
        )}
        <span className={`relative inline-flex size-2 rounded-full ${s.dot}`} />
      </span>
      {state === "open" ? <Wifi aria-hidden className="size-3.5" /> : <WifiOff aria-hidden className="size-3.5" />}
      {s.label}
    </span>
  );
}

function ServiceChip({ ok, label, title }: { ok: boolean | null; label: string; title: string }) {
  const cls =
    ok === null ? "text-slate-500 ring-slate-700" : ok ? "text-slate-300 ring-slate-700" : "text-amber-300 ring-amber-500/40";
  return (
    <span title={title} className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] ring-1 ring-inset ${cls}`}>
      <span className={`size-1.5 rounded-full ${ok === null ? "bg-slate-600" : ok ? "bg-emerald-400" : "bg-amber-400"}`} />
      {label}
    </span>
  );
}

export const StatusBar = memo(function StatusBar({
  connection,
  stats,
  health,
  fpsHistory,
}: {
  connection: ConnectionState;
  stats: BusStats | null;
  health: HealthResponse | null;
  fpsHistory: number[];
}) {
  const live = connection === "open" && stats !== null;
  const load = stats?.bus_load_pct ?? 0;
  return (
    <header className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-slate-800 bg-slate-950/90 px-4 py-2.5 backdrop-blur">
      <div className="flex items-center gap-2.5">
        <ShieldCheck aria-hidden className="size-6 text-cyan-400" />
        <div className="leading-tight">
          <h1 className="text-sm font-semibold tracking-wide text-slate-100">CAN Sentinel AI</h1>
          <p className="text-[11px] text-slate-500">Two-tier CAN IDS · AI fault triage</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <ConnectionBadge state={connection} />
        <ServiceChip
          ok={health ? health.fast_path_running : null}
          label="Fast Path"
          title={health?.fast_path_error ?? "Deterministic IDS on the CAN bus"}
        />
        <ServiceChip
          ok={health ? health.knowledge_base_ready : null}
          label="AI knowledge base"
          title={health?.knowledge_base_error ?? "Ollama embeddings + ChromaDB"}
        />
        {stats?.learning && (
          <span className="inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] text-sky-300 ring-1 ring-sky-500/40 ring-inset">
            <Brain aria-hidden className="size-3" /> Learning baseline
          </span>
        )}
      </div>

      <div className="ml-auto flex flex-wrap items-center gap-2">
        <Metric icon={<Activity className="size-4" />} label="Bus FPS" value={live ? fmtNumber(stats.fps) : "—"}>
          <span className="text-cyan-400/80">
            <Sparkline values={fpsHistory} />
          </span>
        </Metric>
        <Metric icon={<Gauge className="size-4" />} label="Bus load" value={live ? fmtNumber(load, 1) : "—"} unit="%">
          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-800" aria-hidden>
            <div className={`h-full ${loadColor(load)} transition-[width]`} style={{ width: `${Math.min(load, 100)}%` }} />
          </div>
        </Metric>
        <Metric
          icon={<Cpu className="size-4" />}
          label="Active ECUs"
          value={live ? `${stats.active_ecus}/${stats.known_ecus}` : "—"}
        >
          {live && stats.active_ids > stats.active_ecus && (
            <span className="font-mono text-[11px] text-slate-500" title="Distinct arbitration IDs in the last second">
              {stats.active_ids} IDs
            </span>
          )}
        </Metric>
        <Metric
          icon={<Timer className="size-4" />}
          label="Frame time"
          value={live ? fmtNumber(stats.mean_frame_us, 1) : "—"}
          unit="µs"
        />
      </div>
    </header>
  );
});
