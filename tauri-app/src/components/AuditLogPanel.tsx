import { useState, useEffect } from "react";
import { invoke } from "../lib/ipc/core";
import { useProcessStore } from "../store/processStore";
import type { AuditEntry } from "../types";

export default function AuditLogPanel() {
  const { store, dispatch } = useProcessStore();
  const entries = store.auditLogs;
  const [chainOk, setChainOk] = useState<boolean | null>(null);
  const [chainErrs, setChainErrs] = useState<string[]>([]);
  const [verifying, setVerifying] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    invoke<AuditEntry[]>("list_audit_log", { limit: 150, offset: 0 })
      .then((rows) => {
        if (Array.isArray(rows)) dispatch({ type: "SET_AUDIT_LOGS", payload: rows });
      })
      .catch((e) => setLoadErr(String(e)));
  }, [dispatch]);

  async function verifyChain() {
    setVerifying(true);
    try {
      const errs = await invoke<string[]>("verify_audit_chain");
      setChainErrs(errs);
      setChainOk(errs.length === 0);
    } catch (e) {
      setChainOk(false);
      setChainErrs([String(e)]);
    } finally {
      setVerifying(false);
    }
  }

  function exportAuditJson() {
    const blob = new Blob([JSON.stringify(entries, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement("a"), {
      href: url,
      download: `aegis-audit-chain-${Date.now()}.json`,
    });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const filtered = entries.filter((e) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      e.action.toLowerCase().includes(q) ||
      e.process.toLowerCase().includes(q) ||
      e.note.toLowerCase().includes(q) ||
      (e.outcome || "").toLowerCase().includes(q) ||
      String(e.pid).includes(q)
    );
  });

  const statusColor = (s: string) =>
    s === "success" ? "var(--teall)" : s === "failed" ? "var(--redl)" : "var(--amberl)";

  const actionColor = (action: string) => {
    const a = action.toUpperCase();
    if (a.includes("KILL") || a.includes("DELETE") || a.includes("BLOCK")) return "var(--redl)";
    if (a.includes("QUARANTINE") || a.includes("FREEZE") || a.includes("REMEDIATE")) return "var(--amberl)";
    return "var(--teall)";
  };

  return (
    <div className="panel" id="audit-log-panel">
      <div className="panel-header">
        <span className="panel-title">AUDIT LOG — CRYPTOGRAPHIC TAMPER-EVIDENT DEFENSE JOURNAL</span>
        <span className="pstat">{entries.length} ENTRIES</span>
        {chainOk === true && (
          <span className="pstat" style={{ borderColor: "var(--teal)", color: "var(--teall)" }}>
            ✓ HASH CHAIN INTACT
          </span>
        )}
        {chainOk === false && <span className="pstat pstat--warn">⚠ CHAIN BROKEN</span>}
        <div className="toolbar-right">
          <input
            className="search-input"
            style={{ width: 185 }}
            placeholder="Filter action, process, note…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <button type="button" className="sm-btn" onClick={exportAuditJson} disabled={entries.length === 0}>
            EXPORT .JSON
          </button>
          <button type="button" className="sm-btn sm-btn--active" onClick={verifyChain} disabled={verifying}>
            {verifying ? "VERIFYING…" : "VERIFY CHAIN INTEGRITY"}
          </button>
        </div>
      </div>

      {loadErr && (
        <div style={{ margin: "8px 14px", padding: "8px 12px", background: "var(--redd)", border: "1px solid var(--red)", borderRadius: 4, fontSize: 11, color: "var(--redl)" }}>
          Failed to load audit log: {loadErr}
        </div>
      )}

      {chainErrs.length > 0 && (
        <div style={{ margin: "8px 14px", padding: "8px 12px", background: "var(--redd)", border: "1px solid var(--red)", borderRadius: 4, fontSize: 11, color: "var(--redl)" }}>
          {chainErrs.map((e, i) => (
            <div key={i}>{e}</div>
          ))}
        </div>
      )}

      <div className="table-scroll-x">
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(150px, 180px) minmax(130px, 165px) 64px 86px 1fr 78px",
            minWidth: 760,
            padding: "6px 14px",
            gap: 10,
            fontSize: 10,
            fontWeight: 600,
            color: "var(--tx2)",
            letterSpacing: ".06em",
            textTransform: "uppercase",
            borderBottom: "1px solid var(--border)",
            background: "var(--bg1)",
            flexShrink: 0,
          }}
        >
          <span>ACTION</span>
          <span>PROCESS</span>
          <span>PID</span>
          <span>STATUS</span>
          <span>OUTCOME</span>
          <span style={{ textAlign: "right" }}>TIME</span>
        </div>

        <div style={{ flex: 1, overflowY: "auto", minWidth: 760 }}>
          {filtered.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">◈</span>
              {entries.length === 0 ? "NO ACTIVE DEFENSE ACTIONS YET" : "NO AUDIT ENTRIES MATCHING FILTER"}
            </div>
          ) : (
            filtered.map((e) => {
              const isSelected = selectedId === e.id;
              return (
                <div key={e.id} style={{ borderBottom: "1px solid rgba(37,37,50,.45)" }}>
                  <button
                    type="button"
                    aria-expanded={isSelected}
                    onClick={() => setSelectedId(isSelected ? null : e.id)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      display: "grid",
                      gridTemplateColumns: "minmax(150px, 180px) minmax(130px, 165px) 64px 86px 1fr 78px",
                      padding: "8px 14px",
                      alignItems: "center",
                      gap: 10,
                      fontSize: 11,
                      background: isSelected ? "var(--bg3)" : "transparent",
                    }}
                  >
                    <span
                      title={e.action.toUpperCase()}
                      style={{
                        fontFamily: "var(--mono)",
                        fontSize: 10,
                        color: actionColor(e.action),
                        fontWeight: 700,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {e.action.toUpperCase()}
                    </span>
                    <span title={e.process} style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {e.process}
                    </span>
                    <span style={{ color: "var(--tx2)", fontFamily: "var(--mono)", fontSize: 10.5 }}>{e.pid}</span>
                    <span style={{ color: statusColor(e.status), fontSize: 10, fontWeight: 700, letterSpacing: ".05em" }}>
                      {e.status.toUpperCase()}
                    </span>
                    <span style={{ color: "var(--tx1)", fontSize: 10.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {e.outcome ?? e.note}
                    </span>
                    <span style={{ color: "var(--tx2)", fontSize: 10, fontFamily: "var(--mono)", whiteSpace: "nowrap", textAlign: "right" }}>
                      {new Date(e.ts_before).toLocaleTimeString("en-GB", { hour12: false })}
                    </span>
                  </button>

                  {isSelected && (
                    <div
                      style={{
                        padding: "10px 16px 12px",
                        background: "rgba(7,7,10,.85)",
                        borderLeft: "2px solid var(--v)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                        fontSize: 10.5,
                      }}
                    >
                      <div className="meta-row">
                        <span className="meta-label">PREV HASH</span>
                        <code className="meta-code">{e.prev_digest}</code>
                      </div>
                      <div className="meta-row">
                        <span className="meta-label">ENTRY HASH</span>
                        <code className="meta-code" style={{ color: "var(--teall)" }}>
                          {e.digest}
                        </code>
                        <button
                          type="button"
                          className="sm-btn sm-btn--compact"
                          style={{ marginLeft: "auto" }}
                          onClick={() => {
                            navigator.clipboard?.writeText(e.digest).catch(() => {});
                            setCopiedId(e.id);
                            setTimeout(() => setCopiedId(null), 2000);
                          }}
                        >
                          {copiedId === e.id ? "✓ Copied" : "Copy Digest"}
                        </button>
                      </div>
                      <div className="meta-row">
                        <span className="meta-label">NOTE</span>
                        <span className="meta-val">{e.note}</span>
                      </div>
                      {e.incident_id && (
                        <div className="meta-row">
                          <span className="meta-label">INCIDENT</span>
                          <code className="meta-code">{e.incident_id}</code>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
