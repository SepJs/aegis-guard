import { useState, useEffect, useCallback } from "react";
import { invoke } from "../lib/ipc/core";
import CustomSelect, { type SelectOption } from "./CustomSelect";
import type { IocStats, IocMatch, ThreatIntelFeedEntry } from "../types";

const IOC_KIND_OPTIONS: SelectOption<string>[] = [
  { value: "ip", label: "IPv4 / IPv6 Address" },
  { value: "cidr", label: "IPv4 CIDR Subnet" },
  { value: "domain", label: "Domain / Hostname" },
  { value: "sha256", label: "SHA-256 Digest" },
  { value: "md5", label: "MD5 Digest" },
];

export default function ThreatIntelPanel() {
  const [stats, setStats] = useState<IocStats | null>(null);
  const [feedEntries, setFeedEntries] = useState<ThreatIntelFeedEntry[]>([]);
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<IocMatch | null | "clean">(null);
  const [loading, setLoading] = useState(false);
  const [lookupErr, setLookupErr] = useState<string | null>(null);

  // Custom IOC Form
  const [customIoc, setCustomIoc] = useState("");
  const [customKind, setCustomKind] = useState("ip");
  const [customThreat, setCustomThreat] = useState("c2_infrastructure");
  const [adding, setAdding] = useState(false);
  const [customNotice, setCustomNotice] = useState<{ text: string; isError?: boolean } | null>(null);

  // Feed Browser Filter
  const [feedFilter, setFeedFilter] = useState("");
  const [reloadingFeed, setReloadingFeed] = useState(false);

  const loadFeed = useCallback(async () => {
    try {
      const [s, entries] = await Promise.all([
        invoke<IocStats>("get_ioc_stats"),
        invoke<ThreatIntelFeedEntry[]>("list_threat_intel"),
      ]);
      if (s) setStats(s);
      if (Array.isArray(entries)) setFeedEntries(entries);
    } catch (e) {
      setLookupErr(String(e));
    }
  }, []);

  useEffect(() => {
    loadFeed();
  }, [loadFeed]);

  async function lookup() {
    if (!query.trim()) return;
    setLoading(true);
    setResult(null);
    setLookupErr(null);
    try {
      const r = await invoke<IocMatch | null>("check_ioc_manual", {
        value: query.trim(),
        context: "manual-lookup",
      });
      setResult(r ?? "clean");
    } catch (e: any) {
      setLookupErr(String(e?.message || e));
    } finally {
      setLoading(false);
    }
  }

  async function handleAddCustomIoc() {
    if (!customIoc.trim()) return;
    setAdding(true);
    setCustomNotice(null);
    try {
      await invoke("add_custom_ioc", {
        ioc: customIoc.trim(),
        kind: customKind,
        threat_type: customThreat.trim() || "custom_ioc",
        confidence: 95,
      });
      setCustomNotice({ text: `Added ${customKind.toUpperCase()} indicator '${customIoc.trim()}' to active engine feed.` });
      setCustomIoc("");
      await loadFeed();
    } catch (e: any) {
      setCustomNotice({ text: String(e?.message || e), isError: true });
    } finally {
      setAdding(false);
    }
  }

  async function handleRemoveCustomIoc(ioc: string) {
    try {
      await invoke("remove_custom_ioc", { ioc });
      setCustomNotice({ text: `Removed custom indicator '${ioc}'.` });
      await loadFeed();
    } catch (e: any) {
      setCustomNotice({ text: String(e?.message || e), isError: true });
    }
  }

  async function handleReloadFeed() {
    setReloadingFeed(true);
    setCustomNotice(null);
    try {
      const res = await invoke<{ message?: string }>("apply_update");
      await loadFeed();
      setCustomNotice({ text: res?.message || "Threat intelligence feeds reloaded." });
    } catch (e: any) {
      setCustomNotice({ text: String(e?.message || e), isError: true });
    } finally {
      setReloadingFeed(false);
    }
  }

  const displayedEntries = feedEntries.filter((e) => {
    if (!feedFilter.trim()) return true;
    const q = feedFilter.toLowerCase();
    return (
      e.ioc.toLowerCase().includes(q) ||
      e.kind.toLowerCase().includes(q) ||
      e.threat_type.toLowerCase().includes(q) ||
      e.feed.toLowerCase().includes(q)
    );
  });

  return (
    <div className="panel" id="threat-intel-panel">
      <div className="panel-header">
        <span className="panel-title">THREAT INTELLIGENCE</span>
        {stats && (
          <>
            <span className="pstat">{stats.ips + stats.cidrs} IPs/CIDRs</span>
            <span className="pstat">{stats.domains} DOMAINS</span>
            <span className="pstat">{stats.hashes} HASHES</span>
          </>
        )}
        <div className="toolbar-right">
          <span style={{ fontSize: 10, color: "var(--tx2)", letterSpacing: ".05em" }}>
            CIDR + DOMAIN + HASH ENGINE
          </span>
          <button type="button" className="sm-btn" onClick={handleReloadFeed} disabled={reloadingFeed}>
            {reloadingFeed ? "SYNCING…" : "↻ RELOAD FEEDS"}
          </button>
        </div>
      </div>

      {/* Manual IOC Lookup (supports exact IP, CIDR range hit, subdomain match, MD5/SHA256) */}
      <div style={{ padding: "14px 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: ".08em", marginBottom: 8, textTransform: "uppercase" }}>
          Manual IOC &amp; CIDR Subnet Lookup
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="search-input"
            style={{ flex: 1, width: "auto" }}
            placeholder="IP address (matched against IPs & CIDR subnets), domain, MD5 or SHA256…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") lookup();
            }}
          />
          <button type="button" className="action-btn" onClick={lookup} disabled={loading || !query.trim()}>
            {loading ? "CHECKING…" : "CHECK"}
          </button>
        </div>

        {lookupErr && (
          <div style={{ marginTop: 8, fontSize: 11, color: "var(--redl)" }}>⚠ {lookupErr}</div>
        )}

        {result && (
          <div
            style={{
              marginTop: 10,
              padding: "10px 12px",
              borderRadius: 4,
              border: `1px solid ${result === "clean" ? "var(--teal)" : "var(--red)"}`,
              background: result === "clean" ? "rgba(13,148,136,.08)" : "rgba(220,38,38,.08)",
            }}
          >
            {result === "clean" ? (
              <div style={{ fontSize: 11.5, color: "var(--teall)" }}>
                ✓ No matches found in bundled or custom threat intelligence feeds — IOC appears clean.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <div style={{ fontSize: 11.5, fontWeight: 700, color: "var(--redl)" }}>
                  ⚠ IOC MATCHED — {result.threat_type.toUpperCase()}
                </div>
                <div className="meta-row">
                  <span className="meta-label">MATCHED RULE</span>
                  <code className="meta-code">{result.ioc}</code>
                </div>
                <div className="meta-row">
                  <span className="meta-label">TYPE</span>
                  <span className="meta-val">{result.kind.toUpperCase()}</span>
                </div>
                <div className="meta-row">
                  <span className="meta-label">THREAT</span>
                  <span className="meta-val" style={{ color: "var(--redl)" }}>
                    {result.threat_type}
                  </span>
                </div>
                <div className="meta-row">
                  <span className="meta-label">FEED</span>
                  <span className="meta-val">{result.feed}</span>
                </div>
                <div className="meta-row">
                  <span className="meta-label">CONFIDENCE</span>
                  <span className="meta-val">{result.confidence}%</span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Add Custom IOC Rule */}
      <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)", background: "var(--bg1)" }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: ".08em", marginBottom: 8, textTransform: "uppercase" }}>
          Add Custom Threat Indicator (Persisted Across Restarts)
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <div style={{ minWidth: 165 }}>
            <CustomSelect
              id="select-ioc-kind"
              ariaLabel="Indicator type"
              value={customKind}
              options={IOC_KIND_OPTIONS}
              onChange={setCustomKind}
            />
          </div>
          <input
            className="search-input"
            style={{ flex: 1, minWidth: 200, width: "auto" }}
            placeholder={
              customKind === "cidr"
                ? "e.g. 198.51.100.0/24"
                : customKind === "domain"
                ? "e.g. c2-beacon.bad"
                : customKind === "sha256"
                ? "64-char SHA-256 digest"
                : customKind === "md5"
                ? "32-char MD5 digest"
                : "e.g. 198.51.100.42"
            }
            value={customIoc}
            onChange={(e) => setCustomIoc(e.target.value)}
          />
          <input
            className="search-input"
            style={{ width: 170 }}
            placeholder="Threat label (e.g. c2_subnet)"
            value={customThreat}
            onChange={(e) => setCustomThreat(e.target.value)}
          />
          <button
            type="button"
            className="action-btn action-btn--primary"
            onClick={handleAddCustomIoc}
            disabled={adding || !customIoc.trim()}
          >
            {adding ? "ADDING…" : "+ ADD IOC"}
          </button>
        </div>

        {customNotice && (
          <div style={{ marginTop: 8, fontSize: 11, color: customNotice.isError ? "var(--redl)" : "var(--teall)" }}>
            {customNotice.isError ? "⚠ " : "✓ "}
            {customNotice.text}
          </div>
        )}
      </div>

      {/* Active Feed Indicator Browser */}
      <div style={{ padding: "10px 16px", borderBottom: "1px solid var(--border)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
        <span style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: ".08em", textTransform: "uppercase" }}>
          Active Indicators ({displayedEntries.length})
        </span>
        <input
          className="search-input"
          style={{ width: 220 }}
          placeholder="Filter active IOCs…"
          value={feedFilter}
          onChange={(e) => setFeedFilter(e.target.value)}
        />
      </div>

      <div style={{ flex: 1, overflowY: "auto", padding: "0 16px 14px" }}>
        {displayedEntries.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">◈</span>
            NO THREAT INDICATORS MATCHING FILTER
          </div>
        ) : (
          displayedEntries.map((entry, idx) => (
            <div
              key={`${entry.kind}-${entry.ioc}-${idx}`}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 10,
                padding: "9px 0",
                borderBottom: "1px solid var(--border-dim)",
              }}
            >
              <span
                style={{
                  fontSize: 10,
                  fontFamily: "var(--mono)",
                  fontWeight: 700,
                  padding: "2px 6px",
                  borderRadius: 4,
                  background: entry.feed === "custom_local" ? "var(--v2)" : "rgba(13,148,136,.15)",
                  color: entry.feed === "custom_local" ? "var(--vl)" : "var(--teall)",
                  border: `1px solid ${entry.feed === "custom_local" ? "var(--vd)" : "var(--teal)"}`,
                  minWidth: 56,
                  textAlign: "center",
                }}
              >
                {entry.kind.toUpperCase()}
              </span>
              <code className="meta-code" style={{ flex: 1, color: "var(--tx0)" }}>
                {entry.ioc}
              </code>
              <span style={{ fontSize: 10.5, color: "var(--redl)", fontWeight: 600, minWidth: 120 }}>
                {entry.threat_type}
              </span>
              <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--tx2)", minWidth: 90 }}>
                {entry.feed} · {entry.confidence}%
              </span>
              {entry.feed === "custom_local" && (
                <button
                  type="button"
                  className="sm-btn sm-btn--compact"
                  style={{ borderColor: "var(--red)", color: "var(--redl)" }}
                  onClick={() => handleRemoveCustomIoc(entry.ioc)}
                >
                  Remove
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
