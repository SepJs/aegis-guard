import { useState, useEffect, useCallback, useMemo, useRef, memo } from "react";
import { invoke } from "../lib/ipc/core";
import { useProcessStore } from "../store/processStore";
import type { ThreatIncident, Severity } from "../types";
import ConfidenceBadge from "./ConfidenceBadge";
import RuleBadge from "./RuleBadge";

type Cat = "all" | "PAR" | "PATH" | "ARG" | "ENV" | "BEH" | "AV" | "CANARY" | "C2";
const PAGE = 50;
const CATS: Cat[] = ["all", "PAR", "PATH", "ARG", "ENV", "BEH", "AV", "CANARY", "C2"];

function matchesCategory(inc: ThreatIncident, cat: Cat): boolean {
  const rule = String(inc.rule || "").toUpperCase();
  const kind = String(inc.kind || "").toLowerCase();
  if (cat === "all") return true;
  if (cat === "BEH") return rule.startsWith("BEH-") || kind.includes("behavior") || kind.includes("anomaly");
  if (cat === "AV") return rule.startsWith("AV-") || rule.startsWith("HEUR-") || rule.startsWith("IOC-HASH") || kind === "malware_detection";
  if (cat === "CANARY") return rule.startsWith("CANARY") || kind === "honeytoken_trip";
  if (cat === "C2") return rule.startsWith("NET-") || rule.startsWith("IOC-") || kind.includes("c2");
  if (cat === "PAR") return rule.startsWith("PAR") || rule.startsWith("SRV-");
  return rule.startsWith(cat);
}

function formatSafeTime(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === "") return "—";
  const parsed = typeof ts === "number" ? new Date(ts) : new Date(Number.isFinite(Number(ts)) && Number(ts) > 1_000_000_000 ? Number(ts) : ts);
  if (Number.isNaN(parsed.getTime())) return "—";
  return parsed.toLocaleTimeString("en-GB", { hour12: false });
}

function groupIncidents(list: ThreatIncident[]): ThreatIncident[] {
  const map = new Map<string, ThreatIncident>();
  const order: string[] = [];
  for (const inc of list) {
    if (!inc || typeof inc !== "object") continue;
    const key = `${inc.resolved ? "R" : "O"}:${String(inc.rule || "INC").toUpperCase()}:${String(inc.process || "unknown").toLowerCase()}:${Number(inc.pid) || 0}`;
    const incCount = Math.max(1, Number(inc.occurrence_count) || 1);
    const prev = map.get(key);
    if (prev) {
      map.set(key, {
        ...prev,
        risk_score: Math.max(Number(prev.risk_score) || 0, Number(inc.risk_score) || 0),
        occurrence_count: (Number(prev.occurrence_count) || 1) + incCount,
      });
    } else {
      order.push(key);
      map.set(key, { ...inc, occurrence_count: incCount });
    }
  }
  return order.map((k) => map.get(k)!);
}

export default function ThreatJournal() {
  const { store, dispatch } = useProcessStore();
  const incidents = store.incidents;
  const incidentsRef = useRef<ThreatIncident[]>(incidents);
  incidentsRef.current = incidents;

  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [cat, setCat] = useState<Cat>("all");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [exporting, setExporting] = useState(false);
  const [busyBulk, setBusyBulk] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(PAGE);

  const load = useCallback(
    async (off: number) => {
      setErrorMsg(null);
      try {
        const rows = await invoke<ThreatIncident[]>("list_incidents", { limit: PAGE, offset: off });
        if (Array.isArray(rows)) {
          setHasMore(rows.length >= PAGE);
          if (off === 0) {
            dispatch({ type: "SET_INCIDENTS", payload: rows });
          } else {
            const current = incidentsRef.current;
            const existingIds = new Set(current.map((i) => i.id));
            dispatch({
              type: "SET_INCIDENTS",
              payload: [...current, ...rows.filter((r) => !existingIds.has(r.id))],
            });
          }
          setOffset(off + rows.length);
        }
      } catch (err: any) {
        setErrorMsg(`Failed to load incidents: ${err?.message || String(err)}`);
      }
    },
    [dispatch]
  );

  useEffect(() => {
    load(0);
  }, [load]);

  const resolve = useCallback(async (id: string) => {
    setErrorMsg(null);
    try {
      await invoke("resolve_incident", { id });
      dispatch({ type: "RESOLVE_INCIDENT", payload: id });
    } catch (err: any) {
      setErrorMsg(`Failed to dismiss incident: ${err?.message || String(err)}`);
    }
  }, [dispatch]);

  const handleToggle = useCallback((id: string) => {
    setExpanded((v) => (v === id ? null : id));
  }, []);

  async function resolveAll() {
    setBusyBulk(true);
    setErrorMsg(null);
    try {
      await invoke("resolve_all_incidents");
      dispatch({ type: "RESOLVE_ALL_INCIDENTS" });
      setConfirmClear(false);
    } catch (err: any) {
      setErrorMsg(`Failed to resolve all incidents: ${err?.message || String(err)}`);
    } finally {
      setBusyBulk(false);
    }
  }

  async function clearJournal() {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setBusyBulk(true);
    setErrorMsg(null);
    try {
      await invoke("clear_incidents");
      dispatch({ type: "CLEAR_INCIDENTS" });
      setOffset(0);
      setHasMore(false);
      setExpanded(null);
      setConfirmClear(false);
    } catch (err: any) {
      setErrorMsg(`Failed to clear journal: ${err?.message || String(err)}`);
    } finally {
      setBusyBulk(false);
    }
  }

  async function doExport(fmt: "markdown" | "json") {
    setExporting(true);
    setErrorMsg(null);
    try {
      const data = fmt === "markdown" ? await invoke<string>("export_markdown") : await invoke<string>("export_json");
      const mime = fmt === "markdown" ? "text/markdown" : "application/json";
      const ext = fmt === "markdown" ? "md" : "json";
      const blob = new Blob([data], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = Object.assign(document.createElement("a"), {
        href: url,
        download: `aegis-report-${Date.now()}.${ext}`,
      });
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err: any) {
      setErrorMsg(`Export failed: ${err?.message || String(err)}`);
    } finally {
      setExporting(false);
    }
  }

  const groupedAll = useMemo(() => groupIncidents(incidents), [incidents]);
  const totalOpenRaw = useMemo(() => {
    let n = 0;
    for (let i = 0; i < groupedAll.length; i++) if (!groupedAll[i].resolved) n++;
    return n;
  }, [groupedAll]);

  const counts = useMemo(() => {
    const map: Record<string, number> = { all: groupedAll.length };
    for (let cIdx = 1; cIdx < CATS.length; cIdx++) map[CATS[cIdx]] = 0;
    for (let i = 0; i < groupedAll.length; i++) {
      const inc = groupedAll[i];
      for (let cIdx = 1; cIdx < CATS.length; cIdx++) {
        const c = CATS[cIdx];
        if (matchesCategory(inc, c)) map[c]++;
      }
    }
    return map;
  }, [groupedAll]);

  const { filtered, open, closed } = useMemo(() => {
    const f: ThreatIncident[] = [];
    const o: ThreatIncident[] = [];
    const cl: ThreatIncident[] = [];
    for (let i = 0; i < groupedAll.length; i++) {
      const inc = groupedAll[i];
      if (severityFilter !== "all" && String(inc.severity || "").toLowerCase() !== severityFilter) continue;
      if (!matchesCategory(inc, cat)) continue;
      f.push(inc);
      if (inc.resolved) cl.push(inc);
      else o.push(inc);
    }
    return { filtered: f, open: o, closed: cl };
  }, [groupedAll, cat, severityFilter]);

  const visibleOpen = useMemo(() => open.slice(0, visibleLimit), [open, visibleLimit]);
  const remainingForClosed = Math.max(0, visibleLimit - visibleOpen.length);
  const visibleClosed = useMemo(() => closed.slice(0, remainingForClosed), [closed, remainingForClosed]);
  const hasWindowMore = open.length + closed.length > visibleOpen.length + visibleClosed.length;
  const cats = CATS;

  return (
    <div className="panel" id="threat-journal-panel">
      <div className="panel-header">
        <span className="panel-title">THREAT JOURNAL &amp; INCIDENTS</span>
        {open.length > 0 && <span className="pstat pstat--warn">{open.length} ACTIVE INCIDENTS</span>}
        <span className="pstat">MULTI-TIER EVALUATED</span>
        <div className="toolbar-right" style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          <button
            type="button"
            className="sm-btn"
            onClick={resolveAll}
            disabled={busyBulk || totalOpenRaw === 0}
          >
            RESOLVE ALL
          </button>
          <button
            type="button"
            className={`sm-btn ${confirmClear ? "sm-btn--active" : ""}`}
            style={confirmClear ? { borderColor: "var(--red)", color: "var(--redl)" } : undefined}
            onClick={clearJournal}
            onBlur={() => setConfirmClear(false)}
            disabled={busyBulk || incidents.length === 0}
          >
            {confirmClear ? "CONFIRM CLEAR?" : "CLEAR JOURNAL"}
          </button>
          <button type="button" className="sm-btn" onClick={() => doExport("markdown")} disabled={exporting || !incidents.length}>
            EXPORT .MD
          </button>
          <button type="button" className="sm-btn" onClick={() => doExport("json")} disabled={exporting || !incidents.length}>
            EXPORT .JSON
          </button>
        </div>
      </div>

      {errorMsg && (
        <div style={{ padding: "8px 14px", background: "var(--redd)", borderBottom: "1px solid var(--red)", fontSize: 11, color: "var(--redl)" }}>
          ⚠ {errorMsg}
        </div>
      )}

      {/* Category Tabs and Severity Filters */}
      <div className="cat-tabs" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
          {cats.map((c) => (
            <button key={c} type="button" className={`cat-tab ${cat === c ? "cat-tab--active" : ""}`} onClick={() => setCat(c)}>
              {c.toUpperCase()}
              {counts[c] > 0 && <span className="cat-tab-count">{counts[c]}</span>}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
          <span style={{ fontSize: 10, fontWeight: 600, color: "var(--tx2)", letterSpacing: "0.05em", marginRight: 2 }}>SEVERITY:</span>
          {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
            <button
              key={s}
              type="button"
              className={`sm-btn sm-btn--compact ${severityFilter === s ? "sm-btn--active" : ""}`}
              onClick={() => setSeverityFilter(s)}
            >
              {s.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      <div className="journal-list">
        {filtered.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">◈</span>
            NO INCIDENTS MATCHING FILTER CRITERIA
          </div>
        ) : (
          <>
            {visibleOpen.map((inc) => (
              <IncCard
                key={inc.id}
                inc={inc}
                expanded={expanded === inc.id}
                onToggle={handleToggle}
                onResolve={resolve}
              />
            ))}
            {closed.length > 0 && visibleClosed.length > 0 && (
              <>
                <div className="section-divider">RESOLVED &amp; SUPPRESSED ({closed.length})</div>
                {visibleClosed.map((inc) => (
                  <IncCard
                    key={inc.id}
                    inc={inc}
                    expanded={expanded === inc.id}
                    onToggle={handleToggle}
                    onResolve={resolve}
                  />
                ))}
              </>
            )}
            {(hasWindowMore || hasMore) && (
              <button
                type="button"
                className="load-more"
                onClick={() => {
                  if (hasWindowMore) {
                    setVisibleLimit((v) => v + PAGE);
                  } else {
                    setVisibleLimit((v) => v + PAGE);
                    load(offset);
                  }
                }}
              >
                LOAD MORE
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}

const IncCard = memo(function IncCard({
  inc,
  expanded,
  onToggle,
  onResolve,
}: {
  inc: ThreatIncident;
  expanded: boolean;
  onToggle: (id: string) => void;
  onResolve: (id: string) => void;
}) {
  const severity = String(inc.severity || "low").toLowerCase();
  const riskScore = Math.max(0, Math.min(100, Math.round(Number(inc.risk_score) || 0)));
  const isCritical = severity === "critical";
  const isHigh = severity === "high";
  const isMedium = severity === "medium";

  const cls = `incident-card ${
    isCritical || isHigh
      ? "incident-card--high"
      : isMedium
      ? "incident-card--medium"
      : "incident-card--low"
  }${inc.resolved ? " incident-card--resolved" : ""}`;

  const ts = formatSafeTime(inc.ts);
  const cmdline = Array.isArray(inc.cmdline) ? inc.cmdline : [];
  const ancestors = Array.isArray(inc.ancestors) ? inc.ancestors : [];
  const flags = Array.isArray(inc.flags) ? inc.flags : [];
  const factors = Array.isArray(inc.factors) ? inc.factors : [];
  const movementSteps = Array.isArray(inc.movement_steps) ? inc.movement_steps : [];
  const digest = typeof inc.digest === "string" && inc.digest.length > 0 ? inc.digest : "";
  const occCount = Math.max(1, Number(inc.occurrence_count) || 1);

  return (
    <div className={cls}>
      <div className="card-summary" style={{ padding: "6px 14px", gap: 8 }}>
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => onToggle(inc.id)}
          style={{
            flex: 1,
            minWidth: 0,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            padding: "4px 2px",
            textAlign: "left",
          }}
        >
          <div className="card-left">
            <RuleBadge rule={String(inc.rule || "INC")} />

            <span
              style={{
                fontSize: 10,
                fontWeight: 700,
                padding: "2px 7px",
                borderRadius: 3,
                background:
                  riskScore >= 90
                    ? "rgba(220,38,38,.2)"
                    : riskScore >= 70
                    ? "rgba(234,88,12,.2)"
                    : riskScore >= 45
                    ? "rgba(217,119,6,.2)"
                    : "rgba(13,148,136,.2)",
                color:
                  riskScore >= 90
                    ? "var(--redl)"
                    : riskScore >= 70
                    ? "#fb923c"
                    : riskScore >= 45
                    ? "var(--amberl)"
                    : "var(--teall)",
                border: "1px solid currentColor",
              }}
            >
              {riskScore}/100 {severity.toUpperCase()}
            </span>

            <span className="card-process">{inc.process || "unknown"}</span>

            {occCount > 1 && (
              <span
                title={`Deduplicated ${occCount} repeated occurrences`}
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  fontFamily: "var(--mono)",
                  padding: "1px 6px",
                  borderRadius: 3,
                  background: "rgba(217,119,6,.2)",
                  color: "var(--amberl)",
                  border: "1px solid var(--amberl)",
                }}
              >
                ×{occCount}
              </span>
            )}

            {inc.virus_name && (
              <span
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  padding: "1px 6px",
                  borderRadius: 3,
                  background: "rgba(220,38,38,.25)",
                  color: "var(--redl)",
                  border: "1px solid var(--red)",
                }}
              >
                VIRUS: {inc.virus_family || "MALWARE"}
              </span>
            )}
            <ConfidenceBadge confidence={inc.confidence || "medium"} />
            {flags.length > 0 && (
              <span style={{ fontSize: 10, color: "var(--tx2)", fontFamily: "var(--mono)" }}>
                {flags[0]}
              </span>
            )}
          </div>

          <div className="card-right">
            <span className="card-ts">{ts}</span>
            <span className="card-chevron">{expanded ? "▲" : "▼"}</span>
          </div>
        </button>

        {!inc.resolved && (
          <button type="button" className="resolve-btn" onClick={() => onResolve(inc.id)}>
            DISMISS
          </button>
        )}
      </div>

      {expanded && (
        <div className="card-detail">
          {inc.virus_name && (
            <div
              style={{
                marginBottom: 8,
                padding: "8px 10px",
                background: "rgba(220,38,38,.16)",
                border: "1px solid var(--red)",
                borderRadius: 4,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
              }}
            >
              <span style={{ fontSize: 11, fontWeight: 700, color: "var(--redl)" }}>
                MALWARE SIGNATURE: {inc.virus_name}
              </span>
              <span
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  padding: "1px 6px",
                  borderRadius: 2,
                  background: "rgba(220,38,38,.3)",
                  color: "var(--redl)",
                }}
              >
                FAMILY: {inc.virus_family || "MALWARE"}
              </span>
            </div>
          )}

          {flags.length > 0 && (
            <div style={{ marginBottom: 6, display: "flex", gap: 5, flexWrap: "wrap", alignItems: "center" }}>
              <span style={{ fontSize: 10, color: "var(--tx2)", fontWeight: 700, letterSpacing: "0.06em" }}>
                FLAGS:
              </span>
              {flags.map((fl, fidx) => (
                <span
                  key={fidx}
                  style={{
                    fontSize: 10,
                    fontFamily: "var(--mono)",
                    padding: "1px 5px",
                    borderRadius: 2,
                    background: fl.includes("VIRUS")
                      ? "rgba(220,38,38,.2)"
                      : fl.includes("DEV") || fl.includes("DIAG")
                      ? "rgba(13,148,136,.2)"
                      : "rgba(124,58,237,.15)",
                    color: fl.includes("VIRUS")
                      ? "var(--redl)"
                      : fl.includes("DEV") || fl.includes("DIAG")
                      ? "var(--teall)"
                      : "var(--vl)",
                    border: "1px solid currentColor",
                  }}
                >
                  {fl}
                </span>
              ))}
            </div>
          )}

          <div className="card-reason">{String(inc.reason || "No additional context recorded.")}</div>

          {inc.mitre_technique && (
            <div className="meta-row">
              <span className="meta-label">MITRE ATT&amp;CK</span>
              <span style={{ fontSize: 11, color: "var(--vl)", fontWeight: 600 }}>
                {inc.mitre_tactic ? `${inc.mitre_tactic} ➔ ` : ""}
                {inc.mitre_technique}
              </span>
            </div>
          )}

          {factors.length > 0 && (
            <div style={{ margin: "4px 0" }}>
              <div style={{ fontSize: 10, color: "var(--tx2)", letterSpacing: "0.06em", fontWeight: 700, marginBottom: 4 }}>
                SCORING FACTORS &amp; HEURISTICS:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                {factors.map((f, idx) => (
                  <div
                    key={idx}
                    style={{
                      fontSize: 10.5,
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      color: f.impact > 0 ? "var(--tx0)" : "var(--teall)",
                    }}
                  >
                    <span
                      style={{
                        fontWeight: 700,
                        minWidth: 44,
                        color: f.impact > 0 ? (f.impact >= 35 ? "var(--redl)" : "var(--amberl)") : "var(--teall)",
                      }}
                    >
                      {f.impact > 0 ? `+${f.impact}` : f.impact} pts
                    </span>
                    <strong style={{ minWidth: 150 }}>{f.name}:</strong>
                    <span style={{ color: "var(--tx1)" }}>{f.desc}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {movementSteps.length > 0 && (
            <div style={{ margin: "6px 0" }}>
              <div style={{ fontSize: 10, color: "var(--tx2)", letterSpacing: "0.06em", fontWeight: 700, marginBottom: 4 }}>
                MOVEMENT TIMELINE TRACE:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                {movementSteps.map((st, sidx) => (
                  <div
                    key={sidx}
                    style={{
                      fontSize: 10.5,
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      padding: "3px 6px",
                      background: "rgba(255,255,255,.02)",
                      borderRadius: 2,
                    }}
                  >
                    <span style={{ color: "var(--tx2)", minWidth: 50 }}>
                      {formatSafeTime(st.ts)}
                    </span>
                    <span style={{ color: "var(--vl)", fontWeight: 600, minWidth: 120 }}>{st.event}</span>
                    <span style={{ color: "var(--tx1)", flex: 1 }}>{st.detail}</span>
                    <span style={{ color: "var(--amberl)", fontSize: 10 }}>+{st.delta} risk</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {inc.exe_path && (
            <div className="meta-row">
              <span className="meta-label">EXE</span>
              <code className={`meta-code ${inc.exe_path.endsWith("(deleted)") ? "meta-code--danger" : ""}`}>
                {inc.exe_path}
              </code>
            </div>
          )}
          {cmdline.length > 0 && (
            <div className="meta-row">
              <span className="meta-label">CMDLINE</span>
              <code className="meta-code">{cmdline.join(" ")}</code>
            </div>
          )}
          <div className="meta-row">
            <span className="meta-label">PID / PPID</span>
            <span className="meta-val">
              {inc.pid ?? 0} / {inc.ppid ?? 0}
            </span>
          </div>
          {ancestors.length > 0 && (
            <div className="meta-row">
              <span className="meta-label">ANCESTORS</span>
              <span className="meta-val">{ancestors.join(" → ")}</span>
            </div>
          )}
          <div className="meta-row">
            <span className="meta-label">DIGEST</span>
            <code className="meta-code meta-code--muted">{digest ? `${digest.slice(0, 24)}…` : "—"}</code>
          </div>
        </div>
      )}
    </div>
  );
});

