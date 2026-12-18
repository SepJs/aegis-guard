import { useState, useEffect } from "react";
import { invoke } from "../lib/ipc/core";
import { useProcessStore } from "../store/processStore";
import type { DebugEntry, PruneResult, StorageStats } from "../types";
import RuleBadge from "./RuleBadge";

export default function DebugLogPanel() {
  const { store, dispatch } = useProcessStore();
  const entries = store.debugLogs;
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [isPruning, setIsPruning] = useState(false);
  const [pruneResult, setPruneResult] = useState<PruneResult | null>(null);
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const PAGE = 50;

  async function load(off: number) {
    setErrorMsg(null);
    try {
      const rows = await invoke<DebugEntry[]>("list_debug_log", { limit: PAGE, offset: off });
      if (Array.isArray(rows)) {
        setHasMore(rows.length >= PAGE);
        if (off === 0) {
          dispatch({ type: "SET_DEBUG_LOGS", payload: rows });
        } else {
          const existingIds = new Set(store.debugLogs.map((d) => d.id));
          dispatch({
            type: "SET_DEBUG_LOGS",
            payload: [...store.debugLogs, ...rows.filter((r) => !existingIds.has(r.id))],
          });
        }
        setOffset(off + rows.length);
      }
      const stats = await invoke<StorageStats>("get_storage_stats");
      if (stats) setStorageStats(stats);
    } catch (err: any) {
      setErrorMsg(`Failed to load suppressed logs: ${err?.message || String(err)}`);
    }
  }

  useEffect(() => {
    load(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleQuickPrune() {
    setIsPruning(true);
    setErrorMsg(null);
    try {
      const res = await invoke<PruneResult>("prune_logs", {
        clean_temp_files: true,
        max_debug_entries: 25,
      });
      setPruneResult(res);
      await load(0);
      setTimeout(() => setPruneResult(null), 4500);
    } catch (err: any) {
      setErrorMsg(`Prune failed: ${err?.message || String(err)}`);
    } finally {
      setIsPruning(false);
    }
  }

  const filtered = entries.filter((e) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      e.process.toLowerCase().includes(q) ||
      e.rule.toLowerCase().includes(q) ||
      e.note.toLowerCase().includes(q) ||
      (e.suppression_reason || "").toLowerCase().includes(q) ||
      (e.category || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">SUPPRESSED EVENTS & FALSE-POSITIVE AUDIT</span>
        <span className="pstat">{entries.length} FILTERED FROM ALERTS</span>
        {storageStats && (
          <span className="pstat" style={{ color: "var(--vl)", borderColor: "var(--vd)" }}>
            LOG SIZE: {(storageStats.debug_size_bytes / 1024).toFixed(1)} KB
          </span>
        )}
        <span className="pstat" style={{ color: "var(--teall)", borderColor: "var(--teal)" }}>
          AUTO-TUNED SENSITIVITY
        </span>
        <div className="toolbar-right">
          <button
            id="btn-quick-prune-debug-logs"
            onClick={handleQuickPrune}
            disabled={isPruning}
            style={{
              display: "flex",
              alignItems: "center",
              gap: 5,
              padding: "4px 10px",
              background: "rgba(124,58,237,0.15)",
              border: "1px solid var(--v)",
              borderRadius: "var(--r)",
              color: "var(--vl)",
              fontSize: 10,
              fontWeight: 700,
              letterSpacing: "0.05em",
              cursor: isPruning ? "not-allowed" : "pointer",
              transition: "all 120ms ease",
            }}
            title="Prune outdated debug logs and temporary files"
          >
            <span>{isPruning ? "PRUNING…" : "PRUNE STALE LOGS"}</span>
          </button>
          <input
            className="search-input"
            type="text"
            placeholder="Search suppressed events..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      {errorMsg && (
        <div style={{ padding: "8px 16px", background: "var(--redd)", borderBottom: "1px solid var(--red)", fontSize: 11, color: "var(--redl)" }}>
          ⚠ {errorMsg}
        </div>
      )}

      {pruneResult && (
        <div
          style={{
            background: "rgba(13,148,136,0.14)",
            borderBottom: "1px solid var(--teal)",
            padding: "8px 16px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            fontSize: 11,
            color: "var(--teall)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span>✓</span>
            <span>
              <strong>Storage Maintenance Complete:</strong> Pruned {pruneResult.pruned_debug_entries} debug entries and {pruneResult.pruned_temp_files} temporary files. Reclaimed {(pruneResult.freed_bytes / 1024).toFixed(1)} KB.
            </span>
          </div>
          <span style={{ fontSize: 9.5, color: "var(--tx2)" }}>DIRECTORY CLEAN & OPTIMIZED</span>
        </div>
      )}

      <div className="table-scroll-x">
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "80px 120px 70px 140px 120px 1fr 60px",
            minWidth: 780,
            padding: "5px 14px",
            fontSize: 9,
            color: "var(--tx2)",
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            borderBottom: "1px solid var(--border)",
            background: "var(--bg1)",
            flexShrink: 0,
            gap: 8,
          }}
        >
          <span>RULE</span>
          <span>PROCESS</span>
          <span>PID</span>
          <span>CATEGORY</span>
          <span>SCORE ADJUSTMENT</span>
          <span>BENIGN SUPPRESSION REASON</span>
          <span style={{ textAlign: "right" }}>TIME</span>
        </div>

        <div className="debug-list" style={{ minWidth: 780 }}>
          {filtered.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">⊘</span>
              NO SUPPRESSED ENTRIES MATCHING FILTER
            </div>
          ) : (
            filtered.map((e) => {
              const isExpanded = expandedId === e.id;
              return (
                <div
                  key={e.id}
                  style={{
                    borderBottom: "1px solid rgba(37,37,50,.45)",
                    background: isExpanded ? "var(--bg3)" : "transparent",
                  }}
                >
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      display: "grid",
                      gridTemplateColumns: "80px 120px 70px 140px 120px 1fr 60px",
                      padding: "7px 14px",
                      alignItems: "center",
                      gap: 8,
                    }}
                    onClick={() => setExpandedId(isExpanded ? null : e.id)}
                  >
                  <span>
                    <RuleBadge rule={e.rule} />
                  </span>
                  <span className="debug-process">{e.process}</span>
                  <span className="debug-pid">PID {e.pid}</span>
                  <span
                    style={{
                      fontSize: 10,
                      color: "var(--vl)",
                      padding: "1px 5px",
                      background: "rgba(124,58,237,.08)",
                      borderRadius: 2,
                      width: "fit-content",
                    }}
                  >
                    {e.category || "General Context"}
                  </span>
                  <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <span style={{ fontSize: 10, color: "var(--tx2)", textDecoration: "line-through" }}>
                      {e.original_score ?? 60}
                    </span>
                    <span style={{ fontSize: 10, color: "var(--tx2)" }}>➔</span>
                    <span style={{ fontSize: 10, fontWeight: 700, color: "var(--teall)" }}>
                      {e.adjusted_score ?? 10} pts
                    </span>
                  </div>
                  <span
                    style={{
                      fontSize: 10.5,
                      color: "var(--tx1)",
                      whiteSpace: "nowrap",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                    }}
                  >
                    {e.suppression_reason || e.note}
                  </span>
                  <span className="debug-ts" style={{ textAlign: "right" }}>
                    {new Date(e.ts).toLocaleTimeString("en-GB", { hour12: false })}
                  </span>
                </button>

                {isExpanded && (
                  <div
                    style={{
                      padding: "8px 18px 12px 24px",
                      background: "rgba(7,7,10,.75)",
                      borderTop: "1px solid var(--border)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 6,
                    }}
                  >
                    <div className="meta-row">
                      <span className="meta-label">SUMMARY</span>
                      <span className="meta-val">{e.note}</span>
                    </div>

                    {e.suppression_reason && (
                      <div
                        style={{
                          padding: "6px 10px",
                          background: "rgba(13,148,136,.08)",
                          borderLeft: "2px solid var(--teal)",
                          fontSize: 10,
                          color: "var(--teall)",
                          lineHeight: 1.5,
                        }}
                      >
                        <strong>Auto-Tuning Rationale:</strong> {e.suppression_reason} (Prevents false critical/high alarm)
                      </div>
                    )}

                    <div className="meta-row">
                      <span className="meta-label">TIMESTAMP</span>
                      <span className="meta-val">{new Date(e.ts).toISOString()}</span>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
        {hasMore && (
          <button type="button" className="load-more" onClick={() => load(offset)}>
            LOAD MORE
          </button>
        )}
        </div>
      </div>
    </div>
  );
}
