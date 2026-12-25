import { useState, useEffect, useRef } from "react";
import { listen } from "../lib/ipc/event";
import { invoke } from "../lib/ipc/core";
import type { SystemSettings, ThreatIncident } from "../types";
import RuleBadge from "./RuleBadge";

const MAX_VISIBLE = 3;
const DEDUP_COOLDOWN_MS = 60 * 1000;
const AUTO_DISMISS_MS = 9000;

export default function AnomalyBanner() {
  const [alerts, setAlerts] = useState<Array<ThreatIncident & { suppressed_count?: number }>>([]);
  const [suppressedCount, setSuppressedCount] = useState(0);
  const [notificationsEnabled, setNotificationsEnabled] = useState(true);
  const enabledRef = useRef(true);
  const lastSeenRef = useRef<Map<string, number>>(new Map());
  const timersRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    invoke<SystemSettings>("get_system_settings")
      .then((s) => {
        const on = s?.desktop_notifications_enabled !== false;
        enabledRef.current = on;
        setNotificationsEnabled(on);
      })
      .catch(() => {});

    const unsubSettings = listen<SystemSettings>("settings-updated", (ev) => {
      const on = ev.payload?.desktop_notifications_enabled !== false;
      enabledRef.current = on;
      setNotificationsEnabled(on);
      if (!on) {
        setAlerts([]);
        setSuppressedCount(0);
      }
    });

    const unsub = listen<ThreatIncident & { suppressed_count?: number }>("anomaly", (ev) => {
      const inc = ev.payload;
      if (!inc || !enabledRef.current) return;

      const now = Date.now();
      const key = `${inc.rule || "INC"}:${inc.process || "unknown"}:${inc.pid ?? 0}`;
      const prev = lastSeenRef.current.get(key);
      if (prev !== undefined && now - prev < DEDUP_COOLDOWN_MS) {
        setSuppressedCount((c) => c + 1);
        return;
      }
      lastSeenRef.current.set(key, now);
      if (lastSeenRef.current.size > 256) {
        for (const [k, ts] of lastSeenRef.current.entries()) {
          if (now - ts >= DEDUP_COOLDOWN_MS) lastSeenRef.current.delete(k);
        }
      }

      if (inc.suppressed_count && inc.suppressed_count > 0) {
        setSuppressedCount((c) => c + inc.suppressed_count!);
      }

      setAlerts((curr) => {
        const next = [inc, ...curr.filter((a) => a.id !== inc.id)];
        if (next.length > MAX_VISIBLE) {
          setSuppressedCount((c) => c + (next.length - MAX_VISIBLE));
          return next.slice(0, MAX_VISIBLE);
        }
        return next;
      });

      const prevTid = timersRef.current.get(inc.id);
      if (prevTid) clearTimeout(prevTid);
      const tid = window.setTimeout(() => {
        setAlerts((p) => p.filter((a) => a.id !== inc.id));
        timersRef.current.delete(inc.id);
      }, AUTO_DISMISS_MS);
      timersRef.current.set(inc.id, tid);
    });

    return () => {
      timersRef.current.forEach((t) => clearTimeout(t));
      timersRef.current.clear();
      unsub.then((f) => f());
      unsubSettings.then((f) => f());
    };
  }, []);

  function dismissAll() {
    timersRef.current.forEach((t) => clearTimeout(t));
    timersRef.current.clear();
    setAlerts([]);
    setSuppressedCount(0);
  }

  if (!notificationsEnabled || (!alerts.length && suppressedCount === 0)) return null;

  return (
    <div className="banner-stack" data-testid="anomaly-banner-stack">
      {alerts.map((inc) => {
        const sev = String(inc.severity || "").toLowerCase();
        return (
          <div
            key={inc.id}
            className={`alert-banner ${sev === "high" || sev === "critical" ? "ab--high" : "ab--medium"}`}
          >
            <RuleBadge rule={inc.rule} />
            <span className="ab-msg">
              <strong>{inc.process}</strong> — {inc.reason.slice(0, 90)}
              {inc.reason.length > 90 ? "…" : ""}
            </span>
            <button
              type="button"
              className="ab-close"
              aria-label="Dismiss alert"
              onClick={() => setAlerts((p) => p.filter((a) => a.id !== inc.id))}
            >
              ✕
            </button>
          </div>
        );
      })}
      {(suppressedCount > 0 || alerts.length > 1) && (
        <div
          className="alert-banner ab--medium"
          style={{ justifyContent: "space-between", fontSize: 11 }}
        >
          <span className="ab-msg">
            {suppressedCount > 0
              ? `+${suppressedCount} repeated alert${suppressedCount === 1 ? "" : "s"} suppressed — review in Threat Journal`
              : `${alerts.length} active alert banners`}
          </span>
          <button
            type="button"
            onClick={dismissAll}
            style={{
              fontSize: 10.5,
              fontFamily: "var(--mono)",
              color: "var(--tx1)",
              padding: "2px 8px",
              border: "1px solid var(--border)",
              borderRadius: 4,
              background: "transparent",
              cursor: "pointer",
            }}
          >
            Dismiss all
          </button>
        </div>
      )}
    </div>
  );
}
