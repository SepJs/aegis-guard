import { useState, useEffect } from "react";
import { invoke } from "../lib/ipc/core";
import type { CanaryToken } from "../types";

export default function CanaryPanel() {
  const [tokens, setTokens] = useState<CanaryToken[]>([]);
  const [filePath, setFilePath] = useState("");
  const [desc, setDesc] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function load() {
    try {
      const list = await invoke<CanaryToken[]>("list_canaries");
      if (Array.isArray(list)) setTokens(list);
    } catch (e: any) {
      setError(`Failed to load canary tripwires: ${e?.message || String(e)}`);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function create() {
    if (!filePath.trim()) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      await invoke("create_canary", { filePath: filePath.trim(), description: desc.trim() });
      setNotice(`Deployed honeytoken tripwire at ${filePath.trim()}`);
      setFilePath("");
      setDesc("");
      await load();
    } catch (e: any) {
      setError(String(e?.message || e));
    } finally {
      setCreating(false);
    }
  }

  async function testTrip(id: string) {
    setError(null);
    setNotice(null);
    try {
      await invoke("trigger_canary_test", { id });
      setNotice("Tripwire touch simulated — CANARY-001 incident recorded.");
      setTimeout(load, 250);
    } catch (e: any) {
      setError(`Trip test failed: ${e?.message || String(e)}`);
    }
  }

  async function rearm(id: string) {
    setError(null);
    setNotice(null);
    try {
      await invoke("rearm_canary", { id });
      setNotice("Canary honeytoken re-armed cleanly.");
      await load();
    } catch (e: any) {
      setError(`Failed to re-arm canary: ${e?.message || String(e)}`);
    }
  }

  async function remove(id: string) {
    setError(null);
    setNotice(null);
    try {
      await invoke("delete_canary", { id });
      setNotice("Canary honeytoken removed.");
      await load();
    } catch (e: any) {
      setError(`Failed to remove canary: ${e?.message || String(e)}`);
    }
  }

  return (
    <div className="panel" id="canary-panel">
      <div className="panel-header">
        <span className="panel-title">CANARY TOKENS</span>
        <span className="pstat">{tokens.length} DEPLOYED</span>
        {tokens.some((t) => t.triggered) && (
          <span className="pstat pstat--warn">⚠ {tokens.filter((t) => t.triggered).length} TRIGGERED</span>
        )}
      </div>

      <div style={{ padding: "14px 16px", borderBottom: "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 8 }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: ".08em", textTransform: "uppercase" }}>
          Embed Canary Token in File
        </div>
        <div style={{ fontSize: 11, color: "var(--tx2)", lineHeight: 1.55 }}>
          A unique honeytoken is written on disk and monitored with kernel filesystem watchers. Any unauthorized read/write fires a critical CANARY-001 alert.
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <input
            className="search-input"
            style={{ flex: 1, minWidth: 220, width: "auto" }}
            placeholder="File path — e.g. /tmp/aegis_guard_data/decoy_aws.env"
            value={filePath}
            onChange={(e) => setFilePath(e.target.value)}
          />
          <input
            className="search-input"
            style={{ flex: 1, minWidth: 200, width: "auto" }}
            placeholder="Description — e.g. AWS credentials decoy"
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
          />
          <button
            type="button"
            className="action-btn"
            onClick={create}
            disabled={creating || !filePath.trim()}
          >
            {creating ? "CREATING…" : "CREATE CANARY TOKEN"}
          </button>
        </div>
        {error && <div style={{ fontSize: 11, color: "var(--redl)" }}>⚠ {error}</div>}
        {notice && <div style={{ fontSize: 11, color: "var(--teall)" }}>✓ {notice}</div>}
      </div>

      <div style={{ flex: 1, overflowY: "auto" }}>
        {tokens.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">⬟</span>
            NO CANARY TOKENS — create one above
          </div>
        ) : (
          tokens.map((t) => (
            <div
              key={t.id}
              style={{
                padding: "11px 16px",
                borderBottom: "1px solid var(--border)",
                borderLeft: `3px solid ${t.triggered ? "var(--red)" : "var(--teal)"}`,
                display: "flex",
                flexDirection: "column",
                gap: 6,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span
                  style={{
                    fontSize: 10,
                    fontWeight: 700,
                    color: t.triggered ? "var(--redl)" : "var(--teall)",
                    padding: "2px 7px",
                    border: `1px solid ${t.triggered ? "rgba(220,38,38,.45)" : "rgba(13,148,136,.45)"}`,
                    borderRadius: 4,
                  }}
                >
                  {t.triggered ? "⚠ TRIGGERED" : "ACTIVE"}
                </span>
                <span style={{ flex: 1, fontSize: 12, color: "var(--tx0)", fontWeight: 600 }}>
                  {t.description || t.file_path}
                </span>
                {t.triggered ? (
                  <button
                    type="button"
                    className="sm-btn sm-btn--compact"
                    style={{ borderColor: "var(--teal)", color: "var(--teall)" }}
                    onClick={() => rearm(t.id)}
                  >
                    ↻ RE-ARM
                  </button>
                ) : (
                  <button
                    type="button"
                    className="sm-btn sm-btn--compact"
                    style={{ borderColor: "var(--amber)", color: "var(--amberl)" }}
                    onClick={() => testTrip(t.id)}
                    title="Simulate unauthorized modification of this honeypot token"
                  >
                    TEST TRIP
                  </button>
                )}
                <button
                  type="button"
                  className="sm-btn sm-btn--compact"
                  onClick={() => {
                    navigator.clipboard?.writeText(t.token).catch(() => {});
                    setCopiedId(t.id);
                    setTimeout(() => setCopiedId(null), 2000);
                  }}
                >
                  {copiedId === t.id ? "✓ Copied" : "Copy Token"}
                </button>
                <button
                  type="button"
                  className="sm-btn sm-btn--compact"
                  style={{ borderColor: "var(--red)", color: "var(--redl)" }}
                  onClick={() => remove(t.id)}
                >
                  REMOVE
                </button>
              </div>

              <div className="meta-row">
                <span className="meta-label">FILE</span>
                <code className="meta-code">{t.file_path}</code>
              </div>
              <div className="meta-row">
                <span className="meta-label">TOKEN</span>
                <code className="meta-code" style={{ color: "var(--tx2)", fontSize: 10.5 }}>
                  {t.token}
                </code>
              </div>
              <div className="meta-row">
                <span className="meta-label">CREATED</span>
                <span className="meta-val">{new Date(t.created_ts).toLocaleString("en-GB")}</span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
