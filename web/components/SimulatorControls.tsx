"use client";

import { Flame, Gauge, Info, LoaderCircle, Shuffle, Unplug, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";

import { ApiError, simulate } from "@/lib/api";
import type { AttackType } from "@/lib/types";

interface Scenario {
  type: AttackType;
  label: string;
  detail: string;
  icon: LucideIcon;
  tone: string;
}

const SCENARIOS: Scenario[] = [
  {
    type: "dos",
    label: "DoS Flood",
    detail: "0x000 every 1 ms",
    icon: Flame,
    tone: "hover:border-red-500/60 hover:bg-red-500/10 focus-visible:ring-red-500/60",
  },
  {
    type: "fuzz",
    label: "ID Fuzzing",
    detail: "random IDs 0x500–0x7FF",
    icon: Shuffle,
    tone: "hover:border-red-500/60 hover:bg-red-500/10 focus-visible:ring-red-500/60",
  },
  {
    type: "spoof",
    label: "Speed Spoof",
    detail: "0x200 wheel speed → 180 mph",
    icon: Gauge,
    tone: "hover:border-red-500/60 hover:bg-red-500/10 focus-visible:ring-red-500/60",
  },
  {
    type: "bus_fault",
    label: "Bus-Off Fault",
    detail: "error frames + 0x400 dropout",
    icon: Unplug,
    tone: "hover:border-amber-400/60 hover:bg-amber-500/10 focus-visible:ring-amber-400/60",
  },
];

/** Wall clock for countdowns; only ever called from effects and event handlers. */
const wallClock = (): number => Date.now();

interface Running {
  type: AttackType;
  endsAt: number;
}

export function SimulatorControls({
  connected,
  learning,
  hasTraffic,
}: {
  connected: boolean;
  learning: boolean;
  hasTraffic: boolean;
}) {
  const [running, setRunning] = useState<Running | null>(null);
  const [pending, setPending] = useState<AttackType | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(0);

  useEffect(() => {
    if (!running) return;
    const tick = setInterval(() => {
      const t = wallClock();
      setNow(t);
      if (t >= running.endsAt) setRunning(null);
    }, 200);
    return () => clearInterval(tick);
  }, [running]);

  const launch = async (type: AttackType) => {
    setPending(type);
    setError(null);
    try {
      const res = await simulate(type);
      const start = wallClock();
      setNow(start);
      setRunning({ type, endsAt: start + res.duration_s * 1000 });
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.status === 409 ? "Busy" : `HTTP ${err.status}`}: ${err.message}`
          : "Backend unreachable",
      );
    } finally {
      setPending(null);
    }
  };

  let hint: string | null = null;
  if (!connected) hint = "Backend offline — start the API (uvicorn api.main:app).";
  else if (!hasTraffic)
    hint = "No bus traffic. Run `python -m simulator.replay` so the IDS can learn a baseline first.";
  else if (learning) hint = "IDS is learning the baseline traffic (≈5 s) — scenarios unlock shortly.";

  const disabled = !connected || !hasTraffic || learning || running !== null || pending !== null;

  return (
    <section aria-labelledby="sim-title" className="border-b border-slate-800 bg-slate-950 px-4 py-3">
      <div className="flex flex-col gap-2 md:flex-row md:items-center md:gap-3">
        <h2 id="sim-title" className="mr-1 text-xs font-semibold tracking-wider text-slate-400 uppercase">
          Attack &amp; fault simulator
        </h2>
        <div className="grid w-full min-w-0 flex-1 grid-cols-2 gap-2 lg:grid-cols-4">
          {SCENARIOS.map((s) => {
            const Icon = s.icon;
            const active = running?.type === s.type;
            const remaining = active ? Math.max(0, Math.ceil((running.endsAt - now) / 1000)) : 0;
            return (
              <button
                key={s.type}
                type="button"
                disabled={disabled}
                onClick={() => void launch(s.type)}
                className={`group flex min-w-0 items-center gap-2.5 rounded-md border px-3 py-2 text-left transition focus-visible:ring-2 focus-visible:outline-none disabled:cursor-not-allowed ${
                  active
                    ? "border-cyan-400/60 bg-cyan-500/10"
                    : `border-slate-800 bg-slate-900/60 disabled:opacity-40 ${s.tone}`
                }`}
              >
                {pending === s.type || active ? (
                  <LoaderCircle aria-hidden className="size-4 shrink-0 animate-spin text-cyan-300" />
                ) : (
                  <Icon aria-hidden className="size-4 shrink-0 text-slate-400 group-hover:text-slate-200" />
                )}
                <span className="min-w-0 leading-tight">
                  <span className="block text-sm font-medium text-slate-100">{s.label}</span>
                  <span className="block truncate text-[11px] text-slate-500">
                    {active ? `injecting… ${remaining}s` : s.detail}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </div>
      {(hint || error) && (
        <p
          role={error ? "alert" : undefined}
          className={`mt-2 flex items-center gap-1.5 text-xs ${error ? "text-red-300" : "text-slate-400"}`}
        >
          <Info aria-hidden className="size-3.5 shrink-0" />
          {error ?? hint}
        </p>
      )}
    </section>
  );
}
