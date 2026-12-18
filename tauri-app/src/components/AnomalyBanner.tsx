import { useState, useEffect } from "react";
import { listen } from "../lib/ipc/event";
import type { ThreatIncident } from "../types";
import RuleBadge from "./RuleBadge";

export default function AnomalyBanner() {
  const [alerts, setAlerts] = useState<ThreatIncident[]>([]);

  useEffect(() => {
    const timers: number[] = [];
    const unsub = listen<ThreatIncident>("anomaly", ev => {
      const inc = ev.payload;
      setAlerts(prev => [inc, ...prev].slice(0, 5));
      const tid = window.setTimeout(() => setAlerts(p => p.filter(a => a.id !== inc.id)), 9000);
      timers.push(tid);
    });
    return () => {
      timers.forEach((t) => clearTimeout(t));
      unsub.then(f => f());
    };
  }, []);

  if (!alerts.length) return null;

  return (
    <div className="banner-stack">
      {alerts.map(inc => {
        const sev = String(inc.severity || "").toLowerCase();
        return (
          <div key={inc.id} className={`alert-banner ${sev === "high" || sev === "critical" ? "ab--high" : "ab--medium"}`}>
            <RuleBadge rule={inc.rule} />
            <span className="ab-msg"><strong>{inc.process}</strong> — {inc.reason.slice(0, 90)}{inc.reason.length > 90 ? "…" : ""}</span>
            <button type="button" className="ab-close" onClick={() => setAlerts(p => p.filter(a => a.id !== inc.id))}>✕</button>
          </div>
        );
      })}
    </div>
  );
}
