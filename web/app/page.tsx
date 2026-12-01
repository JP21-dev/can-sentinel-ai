"use client";

import { useCallback, useState } from "react";

import { IncidentFeed } from "@/components/IncidentFeed";
import { SimulatorControls } from "@/components/SimulatorControls";
import { StatusBar } from "@/components/StatusBar";
import { TriagePanel } from "@/components/TriagePanel";
import { useTelemetry } from "@/lib/useTelemetry";

export default function Dashboard() {
  const t = useTelemetry();
  const [pickedId, setPickedId] = useState<string | null>(null);
  const onSelect = useCallback((id: string) => setPickedId(id), []);

  // Follow the newest incident until the user picks one (or the picked one is evicted).
  const selectedId = pickedId !== null && t.incidents[pickedId] ? pickedId : (t.order[0] ?? null);
  const selected = selectedId ? t.incidents[selectedId] : undefined;

  return (
    <div className="flex min-h-dvh flex-col lg:h-dvh">
      <StatusBar connection={t.connection} stats={t.stats} health={t.health} fpsHistory={t.fpsHistory} />
      <SimulatorControls
        connected={t.connection === "open"}
        learning={t.stats?.learning ?? true}
        hasTraffic={(t.stats?.fps ?? 0) >= 1}
      />
      <main className="grid flex-1 grid-cols-1 lg:min-h-0 lg:grid-cols-[minmax(320px,2fr)_minmax(0,3fr)]">
        <div className="flex min-h-80 flex-col border-b border-slate-800 lg:min-h-0 lg:border-r lg:border-b-0">
          <IncidentFeed order={t.order} incidents={t.incidents} selectedId={selectedId} onSelect={onSelect} />
        </div>
        <div className="lg:min-h-0 lg:overflow-y-auto">
          <TriagePanel incident={selected} liveAlert={selectedId ? t.liveAlerts[selectedId] : undefined} />
        </div>
      </main>
    </div>
  );
}
