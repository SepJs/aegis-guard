import { useState, useEffect } from "react";
import { invoke } from "../lib/ipc/core";
import { listen } from "../lib/ipc/event";
import { useProcessStore } from "../store/processStore";
import type {
  NetworkConnection,
  DnsQuery,
  NetworkAttackEvent,
  NetworkDefenseConfig,
  NetworkMetrics,
  PacketInspectionSnapshot,
  PacketInspectorConfig,
  UrlAnalysisResult,
} from "../types";

function fmtNetBytes(b: number): string {
  if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

export default function NetworkObserverPanel() {
  const { store, dispatch } = useProcessStore();
  const [connections, setConnections] = useState<NetworkConnection[]>([]);
  const [dnsQueries, setDnsQueries] = useState<DnsQuery[]>([]);
  const [attacks, setAttacks] = useState<NetworkAttackEvent[]>([]);
  const [netMetrics, setNetMetrics] = useState<NetworkMetrics | null>(store.netMetrics);
  const [config, setConfig] = useState<NetworkDefenseConfig>({
    ids_enabled: true,
    auto_drop_attackers: true,
    sniffing_detection_active: true,
    anti_port_scan_filter: true,
    dns_tunneling_guard: true,
    blocked_ip_list: [],
  });

  const [search, setSearch] = useState("");
  const [threatOnly, setThreatOnly] = useState(false);
  const [subTab, setSubTab] = useState<"connections" | "packet" | "attacks" | "dns" | "config">("connections");
  const [packetSnapshot, setPacketSnapshot] = useState<PacketInspectionSnapshot | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [manualIp, setManualIp] = useState("");
  const [linkQuery, setLinkQuery] = useState("");
  const [linkVerdict, setLinkVerdict] = useState<UrlAnalysisResult | null>(null);
  const [linkChecking, setLinkChecking] = useState(false);

  async function loadData() {
    try {
      const [conns, dns, atks, cfg, metrics, pkt] = await Promise.all([
        invoke<NetworkConnection[]>("list_network_connections"),
        invoke<DnsQuery[]>("list_dns_queries"),
        invoke<NetworkAttackEvent[]>("list_network_attacks"),
        invoke<NetworkDefenseConfig>("get_network_defense_config"),
        invoke<NetworkMetrics>("get_network_metrics"),
        invoke<PacketInspectionSnapshot>("get_packet_inspection"),
      ]);
      if (conns) setConnections(conns);
      if (dns) setDnsQueries(dns);
      if (atks) setAttacks(atks);
      if (cfg) setConfig(cfg);
      if (pkt) setPacketSnapshot(pkt);
      if (metrics) {
        setNetMetrics(metrics);
        dispatch({ type: "SET_NET_METRICS", payload: metrics });
      }
    } catch (err: any) {
      setErrorMsg(`Failed to refresh network telemetry: ${err?.message || String(err)}`);
    }
  }

  useEffect(() => {
    loadData();

    // Listen for live network updates from /proc/net & Go Packet Inspector engine
    const unsubNet = listen<{ connections: NetworkConnection[]; netDev?: NetworkMetrics }>("net-update", (ev) => {
      if (ev.payload?.connections) {
        setConnections([...ev.payload.connections]);
      }
      if (ev.payload?.netDev) {
        setNetMetrics(ev.payload.netDev);
      }
    });

    const unsubPkt = listen<PacketInspectionSnapshot>("packet-inspection", (ev) => {
      if (ev.payload) {
        setPacketSnapshot(ev.payload);
      }
    });

    const lastAtkNotice = new Map<string, number>();
    const unsubAtk = listen<NetworkAttackEvent>("net-attack", (ev) => {
      if (ev.payload) {
        setAttacks((prev) => {
          if (prev.some((p) => p.id === ev.payload.id)) return prev;
          return [ev.payload, ...prev].slice(0, 200);
        });
        const key = `${ev.payload.attack_type}:${ev.payload.source_ip}`;
        const now = Date.now();
        const prevTs = lastAtkNotice.get(key) ?? 0;
        if (now - prevTs >= 15000) {
          lastAtkNotice.set(key, now);
          setStatusMsg(`SOCKET/ARP ANOMALY DETECTED: ${ev.payload.attack_type} (${ev.payload.source_ip})`);
        }
      }
    });

    return () => {
      unsubNet.then((f) => f && f());
      unsubPkt.then((f) => f && f());
      unsubAtk.then((f) => f && f());
    };
  }, []);

  async function handleBlockIp(ip: string): Promise<boolean> {
    const clean = ip.trim();
    if (!clean) return false;
    setErrorMsg(null);
    if (["*", "0.0.0.0", "127.0.0.1", "::", "::1"].includes(clean)) {
      setErrorMsg(`Refusing to block local/loopback address '${clean}'.`);
      return false;
    }
    try {
      await invoke("block_remote_ip", { ip: clean });
      setStatusMsg(`Remote endpoint IP ${clean} added to null-route blocklist.`);
      setTimeout(() => setStatusMsg(null), 4000);
      loadData();
      return true;
    } catch (err: any) {
      setErrorMsg(String(err?.message || err));
      return false;
    }
  }

  async function handleUnblockIp(ip: string) {
    setErrorMsg(null);
    try {
      await invoke("unblock_remote_ip", { ip });
      setStatusMsg(`Firewall restriction lifted: IP ${ip} unblocked.`);
      setTimeout(() => setStatusMsg(null), 4000);
      loadData();
    } catch (err: any) {
      setErrorMsg(String(err?.message || err));
    }
  }

  async function toggleConfigOption(key: keyof NetworkDefenseConfig) {
    if (typeof config[key] !== "boolean") return;
    setErrorMsg(null);
    const newConfig = {
      ...config,
      [key]: !config[key],
    };
    try {
      const updated = await invoke<NetworkDefenseConfig>("update_network_defense_config", { config: newConfig });
      if (updated) setConfig(updated);
      setStatusMsg(`Network defense policy synchronized.`);
      setTimeout(() => setStatusMsg(null), 3000);
    } catch (err: any) {
      setErrorMsg(`Policy update failed: ${err?.message || String(err)}`);
    }
  }

  async function togglePacketInspectorOption(key: keyof PacketInspectorConfig) {
    if (!packetSnapshot || typeof packetSnapshot.config[key] !== "boolean") return;
    setErrorMsg(null);
    const nextCfg: PacketInspectorConfig = {
      ...packetSnapshot.config,
      [key]: !packetSnapshot.config[key],
    };
    try {
      const updated = await invoke<PacketInspectorConfig>("set_packet_inspector_config", { config: nextCfg });
      setPacketSnapshot((prev) => (prev ? { ...prev, config: updated || nextCfg } : prev));
      setStatusMsg(`Packet inspector policy updated (${key}).`);
      setTimeout(() => setStatusMsg(null), 3000);
    } catch (err: any) {
      setErrorMsg(`Packet inspector update failed: ${err?.message || String(err)}`);
    }
  }

  async function handleQuickLinkAnalyze() {
    const raw = linkQuery.trim();
    if (!raw) return;
    setLinkChecking(true);
    setErrorMsg(null);
    try {
      const res = await invoke<UrlAnalysisResult>("analyze_url", { url: raw });
      setLinkVerdict(res);
      await loadData();
    } catch (err: any) {
      setErrorMsg(`URL check failed: ${err?.message || String(err)}`);
    } finally {
      setLinkChecking(false);
    }
  }

  // Filtered connections
  const filteredConns = connections.filter((c) => {
    if (threatOnly && c.threat === "safe") return false;
    if (!search) return true;
    const s = search.toLowerCase();
    return (
      c.process_name.toLowerCase().includes(s) ||
      c.remote_addr.toLowerCase().includes(s) ||
      c.local_addr.toLowerCase().includes(s) ||
      String(c.local_port).includes(s) ||
      String(c.remote_port).includes(s) ||
      String(c.pid).includes(s)
    );
  });

  const suspiciousCount = connections.filter((c) => c.threat !== "safe").length;
  const establishedCount = connections.filter((c) => c.state === "ESTABLISHED").length;
  const totalTx = netMetrics?.total_tx_bytes ?? connections.reduce((acc, c) => acc + c.bytes_tx, 0);
  const totalRx = netMetrics?.total_rx_bytes ?? connections.reduce((acc, c) => acc + c.bytes_rx, 0);

  return (
    <div className="panel" id="network-observer-panel" style={{ display: "flex", flexDirection: "column", height: "100%", overflow: "hidden" }}>
      {/* Panel Top Header */}
      <div className="panel-header">
        <span className="panel-title">NETWORK IDS &amp; PACKET INSPECTOR</span>
        <span
          className="pstat"
          style={{
            background: packetSnapshot?.go_bridge_connected ? "rgba(13,148,136,0.16)" : "var(--v2)",
            color: packetSnapshot?.go_bridge_connected ? "var(--teall)" : "var(--vl)",
            borderColor: packetSnapshot?.go_bridge_connected ? "var(--teal)" : "var(--vd)",
          }}
        >
          {packetSnapshot?.go_bridge_connected
            ? "Go Packet Daemon :50053"
            : "Linux /proc/net/snmp Inspector"}
        </span>
        <span className="panel-meta">
          <strong>{connections.length}</strong> sockets (<strong>{establishedCount}</strong> established)
          {packetSnapshot ? (
            <>
              {" · "}
              <strong>{packetSnapshot.snmp_counters.segments_per_sec}</strong> seg/s
            </>
          ) : null}
        </span>
        {suspiciousCount > 0 && (
          <span className="pstat pstat--warn">{suspiciousCount} THREATS</span>
        )}

        <div className="toolbar-right">
          <input
            type="text"
            className="search-input"
            placeholder="Search IP, Port, Process…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: 195 }}
          />
          <button
            type="button"
            className={`sm-btn ${threatOnly ? "sm-btn--active" : ""}`}
            onClick={() => setThreatOnly(!threatOnly)}
          >
            {threatOnly ? "Threats Only" : "All Sockets"}
          </button>
        </div>
      </div>

      {/* Real-time /proc/net/dev Network Interface Counters Strip */}
      <div className="scan-summary-bar">
        <div className="sum-pill">
          <span className="sum-pill-val" style={{ color: "var(--teall)" }}>
            {fmtNetBytes(totalTx)}
          </span>
          <span className="sum-pill-label">Total TX</span>
        </div>

        <div className="sum-pill">
          <span className="sum-pill-val" style={{ color: "var(--vl)" }}>
            {fmtNetBytes(totalRx)}
          </span>
          <span className="sum-pill-label">Total RX</span>
        </div>

        <div className="sum-pill">
          <span className="sum-pill-val" style={{ color: attacks.length > 0 ? "var(--redl)" : "var(--tx2)" }}>
            {attacks.length}
          </span>
          <span className="sum-pill-label">Network Alerts</span>
        </div>

        {netMetrics?.interfaces && netMetrics.interfaces.length > 0 && (
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            {netMetrics.interfaces.slice(0, 4).map((iface) => (
              <span
                key={iface.iface}
                style={{
                  fontSize: 10,
                  fontFamily: "var(--mono)",
                  padding: "3px 8px",
                  borderRadius: 4,
                  background: "var(--bg0)",
                  border: "1px solid var(--border)",
                  color: "var(--tx1)",
                }}
              >
                {iface.iface}: ↑{fmtNetBytes(iface.tx_bytes)} ↓{fmtNetBytes(iface.rx_bytes)}
              </span>
            ))}
          </div>
        )}

        {/* View switcher */}
        <div className="seg-tabs" role="tablist" aria-label="Network views" style={{ marginLeft: "auto" }}>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "connections"}
            className={`seg-tab ${subTab === "connections" ? "seg-tab--active" : ""}`}
            onClick={() => setSubTab("connections")}
          >
            Sockets ({filteredConns.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "packet"}
            className={`seg-tab ${subTab === "packet" ? "seg-tab--active" : ""}`}
            onClick={() => setSubTab("packet")}
          >
            Packet Inspector ({packetSnapshot?.flow_findings.length ?? 0})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "attacks"}
            className={`seg-tab ${subTab === "attacks" ? "seg-tab--active" : ""}`}
            onClick={() => setSubTab("attacks")}
          >
            Attacks ({attacks.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "dns"}
            className={`seg-tab ${subTab === "dns" ? "seg-tab--active" : ""}`}
            onClick={() => setSubTab("dns")}
          >
            DNS &amp; URLs ({dnsQueries.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "config"}
            className={`seg-tab ${subTab === "config" ? "seg-tab--active" : ""}`}
            onClick={() => setSubTab("config")}
          >
            IDS Policies
          </button>
        </div>
      </div>

      {errorMsg && (
        <div
          style={{
            margin: "8px 16px 0",
            padding: "8px 14px",
            background: "rgba(220,38,38,0.12)",
            border: "1px solid var(--red)",
            borderRadius: 4,
            fontSize: 11,
            color: "var(--redl)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span>⚠ {errorMsg}</span>
          <button type="button" onClick={() => setErrorMsg(null)} style={{ color: "var(--tx2)", fontSize: 12 }}>
            ✕
          </button>
        </div>
      )}

      {statusMsg && (
        <div
          style={{
            margin: "8px 16px",
            padding: "8px 14px",
            background: "rgba(13,148,136,0.12)",
            border: "1px solid var(--teal)",
            borderRadius: 4,
            fontSize: 11,
            color: "var(--teall)",
          }}
        >
          {statusMsg}
        </div>
      )}

      {/* Subtab 1: Connections */}
      {subTab === "connections" && (
        <div className="table-scroll-x">
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "55px 150px 160px 110px 95px 120px 1fr 85px",
              minWidth: 940,
              padding: "7px 16px",
              fontSize: 10,
              color: "var(--tx2)",
              letterSpacing: ".06em",
              textTransform: "uppercase",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg1)",
              flexShrink: 0,
              fontWeight: 600,
            }}
          >
            <span>PROTO</span>
            <span>LOCAL ENDPOINT</span>
            <span>REMOTE ENDPOINT</span>
            <span>PROCESS</span>
            <span>STATE</span>
            <span>TRAFFIC</span>
            <span>VERDICT / THREAT</span>
            <span style={{ textAlign: "right" }}>ACTION</span>
          </div>

          <div style={{ flex: 1, overflowY: "auto", minWidth: 940 }}>
            {filteredConns.length === 0 ? (
              <div className="empty-state">
                <span className="empty-icon">◈</span>
                NO ACTIVE SOCKETS MATCHING CURRENT FILTER
              </div>
            ) : (
              filteredConns.map((c) => {
                const isBad = c.threat !== "safe";
                const isLocalOnly = ["*", "0.0.0.0", "127.0.0.1", "::", "::1"].includes(c.remote_addr);
                return (
                  <div
                    key={c.id}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "55px 150px 160px 110px 95px 120px 1fr 85px",
                      padding: "8px 16px",
                      borderBottom: "1px solid var(--border)",
                      alignItems: "center",
                      fontSize: 11,
                      background: isBad ? "rgba(225,29,72,0.04)" : "transparent",
                      borderLeft: isBad ? "3px solid var(--red)" : "3px solid transparent",
                    }}
                  >
                    <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--tx2)" }}>{c.proto}</span>
                    <span style={{ fontFamily: "var(--mono)", fontSize: 10 }}>{c.local_addr}:{c.local_port}</span>
                    <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: isBad ? "var(--redl)" : "var(--tx)" }}>
                      {c.remote_addr}:{c.remote_port}
                    </span>
                    <span style={{ fontSize: 11 }}>{c.process_name}</span>
                    <span style={{ fontSize: 10, color: c.state === "ESTABLISHED" ? "var(--teall)" : "var(--tx2)" }}>{c.state}</span>
                    <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--tx2)" }}>
                      TX {(c.bytes_tx / 1024).toFixed(1)}k · RX {(c.bytes_rx / 1024).toFixed(1)}k
                    </span>
                    <span>
                      {isBad ? (
                        <span style={{ fontSize: 10, padding: "2px 6px", borderRadius: 3, background: "rgba(225,29,72,0.15)", color: "var(--redl)", fontWeight: 700 }}>
                          {c.threat_reason || "SUSPICIOUS CONNECTION"}
                        </span>
                      ) : (
                        <span style={{ fontSize: 10, padding: "2px 6px", borderRadius: 3, background: "rgba(13,148,136,0.15)", color: "var(--teall)", fontWeight: 600 }}>
                          CLEAN
                        </span>
                      )}
                    </span>
                    <span style={{ textAlign: "right" }}>
                      {c.threat === "c2_blocked" ? (
                        <button
                          type="button"
                          style={{ fontSize: 10, padding: "3px 8px", borderRadius: 3, background: "transparent", border: "1px solid var(--border2)", color: "var(--tx1)", cursor: "pointer" }}
                          onClick={() => handleUnblockIp(c.remote_addr)}
                        >
                          UNBLOCK
                        </button>
                      ) : isLocalOnly ? (
                        <span style={{ fontSize: 10, color: "var(--tx3)" }}>LOCAL</span>
                      ) : (
                        <button
                          type="button"
                          style={{ fontSize: 10, padding: "3px 8px", borderRadius: 3, background: "rgba(225,29,72,0.12)", border: "1px solid var(--red)", color: "var(--redl)", cursor: "pointer" }}
                          onClick={() => handleBlockIp(c.remote_addr)}
                        >
                          BLOCK IP
                        </button>
                      )}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Subtab 1b: Go Packet Inspector & /proc/net/snmp L3/L4 Engine */}
      {subTab === "packet" && (
        <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px", display: "flex", flexDirection: "column", gap: 14 }}>
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              padding: "10px 14px",
              background: "var(--bg1)",
              border: "1px solid var(--border)",
              borderRadius: 6,
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: "var(--tx)" }}>
                HIGH-PERFORMANCE L3/L4 PACKET &amp; FLOW INSPECTION ENGINE
              </span>
              <span style={{ fontSize: 10, color: "var(--tx2)" }}>
                Bridge:{" "}
                <strong style={{ color: packetSnapshot?.go_bridge_connected ? "var(--teall)" : "var(--vl)" }}>
                  {packetSnapshot?.go_bridge_connected
                    ? "Go Daemon Connected (127.0.0.1:50053)"
                    : "Linux /proc/net/snmp Live Inspector (Go TCP Bridge :50053 Ready)"}
                </strong>{" "}
                · Workers: {packetSnapshot?.stats.worker_threads ?? 2}
              </span>
            </div>
            <button className="sm-btn" onClick={loadData} style={{ fontSize: 10, padding: "4px 10px" }}>
              ↻ REFRESH SNAPSHOT
            </button>
          </div>

          {packetSnapshot && (
            <>
              {/* L3/L4 Counters Grid */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: 10 }}>
                {[
                  {
                    label: "SEGMENTS / PACKETS",
                    value: packetSnapshot.stats.packets_inspected.toLocaleString(),
                    sub: `${packetSnapshot.snmp_counters.segments_per_sec} seg/s live rate`,
                    color: "var(--teall)",
                  },
                  {
                    label: "TCP IN / OUT SEGS",
                    value: `${packetSnapshot.snmp_counters.tcp_in_segs.toLocaleString()} / ${packetSnapshot.snmp_counters.tcp_out_segs.toLocaleString()}`,
                    sub: `Retrans: ${packetSnapshot.snmp_counters.tcp_retrans_segs} (${packetSnapshot.snmp_counters.retrans_rate_pct}%)`,
                    color: "var(--tx0)",
                  },
                  {
                    label: "UDP / ICMP DATAGRAMS",
                    value: `${(packetSnapshot.snmp_counters.udp_in_datagrams + packetSnapshot.snmp_counters.udp_out_datagrams).toLocaleString()}`,
                    sub: `ICMP In/Out: ${packetSnapshot.snmp_counters.icmp_in_msgs}/${packetSnapshot.snmp_counters.icmp_out_msgs}`,
                    color: "var(--vl)",
                  },
                  {
                    label: "IP RECEIVES / OUT",
                    value: `${packetSnapshot.snmp_counters.ip_in_receives.toLocaleString()} / ${packetSnapshot.snmp_counters.ip_out_requests.toLocaleString()}`,
                    sub: `Header Errors: ${packetSnapshot.snmp_counters.ip_in_hdr_errors}`,
                    color: "var(--tx0)",
                  },
                  {
                    label: "SYN_RECV BACKLOG",
                    value: String(packetSnapshot.stats.active_syn_recv),
                    sub: `TCP Established: ${packetSnapshot.snmp_counters.tcp_curr_estab}`,
                    color: packetSnapshot.stats.active_syn_recv >= packetSnapshot.config.syn_flood_threshold ? "var(--redl)" : "var(--teall)",
                  },
                  {
                    label: "FLOWS ANALYZED",
                    value: packetSnapshot.stats.flows_analyzed.toLocaleString(),
                    sub: `Findings: ${packetSnapshot.stats.anomalies_found} · Queues: ${fmtNetBytes(packetSnapshot.stats.bytes_inspected)}`,
                    color: "var(--tx0)",
                  },
                ].map((card) => (
                  <div
                    key={card.label}
                    style={{
                      padding: "10px 12px",
                      background: "var(--bg1)",
                      border: "1px solid var(--border)",
                      borderRadius: 6,
                    }}
                  >
                    <div style={{ fontSize: 9, color: "var(--tx2)", letterSpacing: "0.06em", fontWeight: 700 }}>{card.label}</div>
                    <div style={{ fontSize: 15, fontWeight: 700, color: card.color, marginTop: 4, fontFamily: "var(--mono)" }}>{card.value}</div>
                    <div style={{ fontSize: 9, color: "var(--tx2)", marginTop: 2 }}>{card.sub}</div>
                  </div>
                ))}
              </div>

              {/* Guard Controls */}
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", padding: "10px 14px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6 }}>
                <span style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", marginRight: 4 }}>INSPECTOR GUARDS:</span>
                {(
                  [
                    ["deep_inspection", "Deep Inspection"],
                    ["syn_flood_guard", "SYN Flood Guard"],
                    ["port_scan_guard", "Port Sweep Guard"],
                    ["dns_tunnel_guard", "DNS Tunnel Guard"],
                    ["arp_spoof_guard", "ARP Collision Guard"],
                  ] as Array<[keyof PacketInspectorConfig, string]>
                ).map(([key, label]) => {
                  const active = Boolean(packetSnapshot.config[key]);
                  return (
                    <button
                      key={key}
                      onClick={() => togglePacketInspectorOption(key)}
                      className={`sm-btn ${active ? "sm-btn--active" : ""}`}
                      style={{ fontSize: 10, padding: "4px 10px" }}
                    >
                      {active ? "✓" : "○"} {label}
                    </button>
                  );
                })}
              </div>

              {/* Flow Inspection Findings */}
              <div style={{ background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, overflow: "hidden" }}>
                <div style={{ padding: "8px 14px", borderBottom: "1px solid var(--border)", fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: "0.06em" }}>
                  PACKET &amp; FLOW INSPECTION FINDINGS ({packetSnapshot.flow_findings.length})
                </div>
                {packetSnapshot.flow_findings.length === 0 ? (
                  <div style={{ padding: 20, textAlign: "center", fontSize: 11, color: "var(--tx2)" }}>
                    No anomalous L3/L4 flows, half-open SYN floods, C2 sockets, or horizontal port sweeps observed.
                  </div>
                ) : (
                  <div style={{ overflowX: "auto" }}>
                    <div style={{ minWidth: 760 }}>
                      {packetSnapshot.flow_findings.map((f) => (
                        <div
                          key={f.id}
                          style={{
                            display: "grid",
                            gridTemplateColumns: "95px 110px 150px 150px 1fr 110px",
                            padding: "8px 14px",
                            borderBottom: "1px solid var(--border)",
                            fontSize: 10,
                            alignItems: "center",
                            gap: 8,
                          }}
                        >
                          <span style={{ fontWeight: 700, color: f.severity === "critical" ? "var(--redl)" : "var(--amberl)" }}>
                            {f.rule}
                          </span>
                          <span style={{ color: "var(--tx)" }}>{f.process} ({f.pid})</span>
                          <span style={{ fontFamily: "var(--mono)", color: "var(--tx2)" }}>{f.src_endpoint}</span>
                          <span style={{ fontFamily: "var(--mono)", color: "var(--redl)" }}>{f.dst_endpoint}</span>
                          <span style={{ color: "var(--tx1)" }}>{f.summary}</span>
                          <span style={{ textAlign: "right", fontWeight: 700, color: "var(--teall)" }}>{f.action_taken}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Live Kernel ARP Table */}
              <div style={{ background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, overflow: "hidden" }}>
                <div style={{ padding: "8px 14px", borderBottom: "1px solid var(--border)", fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: "0.06em" }}>
                  LIVE /proc/net/arp NEIGHBOR TABLE ({packetSnapshot.arp_table.length})
                </div>
                {packetSnapshot.arp_table.length === 0 ? (
                  <div style={{ padding: 14, fontSize: 10, color: "var(--tx2)" }}>No ARP neighbor entries present on host interface.</div>
                ) : (
                  <div style={{ overflowX: "auto" }}>
                    <div style={{ minWidth: 540 }}>
                      {packetSnapshot.arp_table.map((a, idx) => (
                        <div
                          key={`${a.ip}-${idx}`}
                          style={{
                            display: "grid",
                            gridTemplateColumns: "150px 180px 100px 1fr",
                            padding: "6px 14px",
                            borderBottom: "1px solid var(--border)",
                            fontSize: 10,
                            fontFamily: "var(--mono)",
                          }}
                        >
                          <span>{a.ip}</span>
                          <span style={{ color: "var(--teall)" }}>{a.hw_addr}</span>
                          <span>{a.device}</span>
                          <span style={{ color: "var(--tx2)" }}>flags {a.flags}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {/* Subtab 2: Attack Events & Eavesdropping / Sniffing Alarms */}
      {subTab === "attacks" && (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, overflow: "hidden" }}>
          {/* Active Attack Defense & Simulation Toolbar */}
          <div
            style={{
              padding: "10px 16px",
              background: "var(--bg2)",
              borderBottom: "1px solid var(--border)",
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{ fontSize: 10, fontWeight: 700, color: "var(--teall)" }}>
                LIVE /proc/net &amp; /proc/net/arp MONITORING ACTIVE
              </span>
              <span style={{ fontSize: 10, color: "var(--tx2)" }}>
                Only real socket IOC hits, suspicious ports, or duplicate ARP MAC collisions appear here.
              </span>
            </div>

            {/* Manual IP Null-Route Enforcer */}
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <input
                type="text"
                placeholder="Enter IP (e.g. 185.220.101.5)"
                value={manualIp}
                onChange={(e) => setManualIp(e.target.value)}
                style={{
                  background: "var(--bg3)",
                  border: "1px solid var(--border)",
                  borderRadius: 4,
                  padding: "4px 8px",
                  fontSize: 11,
                  color: "var(--tx)",
                  width: 170,
                  fontFamily: "var(--mono)",
                }}
              />
              <button
                type="button"
                disabled={!manualIp.trim()}
                onClick={async () => {
                  if (manualIp.trim()) {
                    const ok = await handleBlockIp(manualIp.trim());
                    if (ok) setManualIp("");
                  }
                }}
                style={{
                  padding: "4px 10px",
                  fontSize: 10,
                  fontWeight: 700,
                  borderRadius: 4,
                  border: "1px solid var(--red)",
                  background: "var(--red)",
                  color: "#fff",
                  cursor: manualIp.trim() ? "pointer" : "not-allowed",
                  opacity: manualIp.trim() ? 1 : 0.6,
                }}
              >
                DROP IP
              </button>
            </div>
          </div>

          {/* Table Header & Rows */}
          <div className="table-scroll-x">
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "130px 170px 140px 130px 1fr 140px",
                minWidth: 860,
                padding: "7px 16px",
                fontSize: 10,
                color: "var(--tx2)",
                letterSpacing: ".08em",
                textTransform: "uppercase",
                borderBottom: "1px solid var(--border)",
                background: "var(--bg1)",
                flexShrink: 0,
                fontWeight: 600,
              }}
            >
              <span>ATTACK TYPE</span>
              <span>SOURCE &amp; PORT</span>
              <span>TARGET DEST</span>
              <span>SEVERITY / PROTO</span>
              <span>IDS PACKET FORENSICS &amp; SIGNATURE</span>
              <span style={{ textAlign: "right" }}>DEFENSE ACTION</span>
            </div>

            <div style={{ flex: 1, overflowY: "auto", minWidth: 860 }}>
            {attacks.length === 0 ? (
              <div style={{ padding: 32, textAlign: "center", color: "var(--tx2)", fontSize: 12 }}>
                No real network attacks or suspicious socket/ARP anomalies detected on host interfaces.
              </div>
            ) : (
              attacks.map((a) => {
                const isBlocked = config.blocked_ip_list.includes(a.source_ip);
                return (
                  <div
                    key={a.id}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "130px 170px 140px 130px 1fr 140px",
                      padding: "10px 16px",
                      borderBottom: "1px solid var(--border)",
                      alignItems: "center",
                      fontSize: 11,
                      background: a.severity === "critical" ? "rgba(225,29,72,0.06)" : "transparent",
                      borderLeft: a.severity === "critical" ? "3px solid var(--red)" : "3px solid var(--orange)",
                    }}
                  >
                    <div>
                      <div style={{ fontSize: 10, fontWeight: 700, color: a.severity === "critical" ? "var(--redl)" : "var(--orangel)" }}>
                        {a.attack_type === "ARP_POISON_SNIFF"
                          ? "ARP Spoofing / Sniff"
                          : a.attack_type === "SYN_FLOOD_DOS"
                          ? "SYN Flood DoS"
                          : a.attack_type === "PORT_SCAN_RECON"
                          ? "Stealth Port Scan"
                          : a.attack_type === "REVERSE_TCP_C2"
                          ? "Reverse TCP C2"
                          : a.attack_type === "DNS_TUNNEL_EXFIL"
                          ? "DNS Exfiltration"
                          : a.attack_type === "SSRF_METADATA"
                          ? "Cloud Metadata SSRF"
                          : a.attack_type === "LATERAL_MOVEMENT"
                          ? "Lateral Movement"
                          : a.attack_type === "CLEARTEXT_PROTOCOL"
                          ? "Cleartext Protocol"
                          : a.attack_type === "URL_THREAT"
                          ? "Malicious URL / Phish"
                          : a.attack_type === "HIGH_RETRANS_ANOMALY"
                          ? "TCP Retrans Spike"
                          : a.attack_type}
                      </div>
                      <div style={{ fontSize: 10, color: "var(--tx2)", textTransform: "uppercase" }}>{a.attack_type}</div>
                    </div>

                    <div style={{ fontFamily: "var(--mono)", fontSize: 10 }}>
                      <span style={{ color: isBlocked ? "var(--teall)" : "var(--redl)", fontWeight: 600 }}>{a.source_ip}</span>:{a.source_port}
                      {isBlocked && (
                        <div style={{ fontSize: 10, color: "var(--teall)", fontWeight: 700 }}>[NULL-ROUTED]</div>
                      )}
                    </div>

                    <div style={{ fontFamily: "var(--mono)", fontSize: 10 }}>
                      {a.target_ip}:{a.target_port}
                    </div>

                    <div>
                      <span
                        style={{
                          fontSize: 10,
                          padding: "1px 6px",
                          borderRadius: 3,
                          background: a.severity === "critical" ? "rgba(225,29,72,0.18)" : "rgba(245,158,11,0.18)",
                          color: a.severity === "critical" ? "var(--redl)" : "var(--orangel)",
                          fontWeight: 700,
                        }}
                      >
                        {a.severity.toUpperCase()} [{a.protocol}]
                      </span>
                    </div>

                    <div>
                      <div style={{ fontSize: 11, color: "var(--tx)", fontWeight: 500 }}>{a.packet_summary}</div>
                      <div style={{ fontSize: 9, color: "var(--tx2)", fontFamily: "var(--mono)", marginTop: 2 }}>{a.signature_hit}</div>
                    </div>

                    <div style={{ textAlign: "right", display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 4 }}>
                      <span
                        style={{
                          fontSize: 9,
                          padding: "2px 6px",
                          borderRadius: 4,
                          background: "rgba(13,148,136,0.15)",
                          border: "1px solid var(--teal)",
                          color: "var(--teall)",
                          fontWeight: 700,
                        }}
                      >
                        {a.defense_action}
                      </span>
                      {isBlocked ? (
                        <button
                          onClick={() => handleUnblockIp(a.source_ip)}
                          style={{
                            fontSize: 9,
                            padding: "2px 6px",
                            borderRadius: 3,
                            background: "transparent",
                            border: "1px solid var(--border)",
                            color: "var(--tx2)",
                            cursor: "pointer",
                          }}
                        >
                          Lift Block (Allow IP)
                        </button>
                      ) : (
                        <button
                          onClick={() => handleBlockIp(a.source_ip)}
                          style={{
                            fontSize: 9,
                            padding: "2px 6px",
                            borderRadius: 3,
                            background: "rgba(225,29,72,0.2)",
                            border: "1px solid var(--red)",
                            color: "var(--redl)",
                            cursor: "pointer",
                            fontWeight: 600,
                          }}
                        >
                          Block IP (Null-Route)
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
            )}
            </div>
          </div>
        </div>
      )}

      {/* Subtab 3: DNS Queries & Inline URL Inspector */}
      {subTab === "dns" && (
        <div className="table-scroll-x">
          <div style={{ padding: "10px 16px", background: "var(--bg1)", borderBottom: "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 8 }}>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <span style={{ fontSize: 10, fontWeight: 700, color: "var(--tx2)", letterSpacing: ".06em", textTransform: "uppercase" }}>
                Quick URL / DNS Check
              </span>
              <input
                type="text"
                className="search-input"
                style={{ flex: 1, minWidth: 240, width: "auto", fontFamily: "var(--mono)" }}
                placeholder="Analyze URL or domain (e.g. https://apple.com@evil.xyz/login or xn--pypal-4ve.com)…"
                value={linkQuery}
                onChange={(e) => setLinkQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleQuickLinkAnalyze();
                }}
              />
              <button
                type="button"
                className="action-btn action-btn--primary"
                disabled={linkChecking || !linkQuery.trim()}
                onClick={handleQuickLinkAnalyze}
              >
                {linkChecking ? "SCANNING…" : "INSPECT LINK"}
              </button>
            </div>
            {linkVerdict && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                  padding: "7px 10px",
                  borderRadius: 4,
                  fontSize: 11,
                  border: `1px solid ${linkVerdict.risk_score >= 60 ? "var(--red)" : linkVerdict.risk_score >= 30 ? "var(--amber)" : "var(--teal)"}`,
                  background: linkVerdict.risk_score >= 60 ? "rgba(220,38,38,.08)" : linkVerdict.risk_score >= 30 ? "rgba(245,158,11,.08)" : "rgba(13,148,136,.08)",
                }}
              >
                <span>
                  <strong style={{ color: linkVerdict.risk_score >= 60 ? "var(--redl)" : linkVerdict.risk_score >= 30 ? "var(--amberl)" : "var(--teall)" }}>
                    [{linkVerdict.verdict} · {linkVerdict.risk_score}/100]
                  </strong>{" "}
                  {linkVerdict.explanation}
                </span>
                <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--tx2)" }}>
                  {linkVerdict.flags.join(" · ") || "CLEAN"}
                </span>
              </div>
            )}
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "80px minmax(260px, 1.6fr) 60px 140px 120px 120px",
              gap: 10,
              minWidth: 820,
              padding: "7px 16px",
              fontSize: 9,
              color: "var(--tx2)",
              letterSpacing: ".08em",
              textTransform: "uppercase",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg1)",
              flexShrink: 0,
              fontWeight: 600,
            }}
          >
            <span>TIME</span>
            <span>QUERY DOMAIN / URL</span>
            <span>TYPE</span>
            <span>RESOLVED IP</span>
            <span>PROCESS</span>
            <span>VERDICT</span>
          </div>

          <div style={{ flex: 1, overflowY: "auto", minWidth: 820 }}>
            {dnsQueries.length === 0 ? (
              <div className="empty-state">
                <span className="empty-icon">◈</span>
                NO DNS QUERIES OR MANUAL IOC RESOLUTIONS RECORDED YET
              </div>
            ) : (
              dnsQueries.map((q) => {
                const isBad = q.verdict !== "safe";
                return (
                  <div
                    key={q.id}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "80px minmax(260px, 1.6fr) 60px 140px 120px 120px",
                      gap: 10,
                      padding: "8px 16px",
                      borderBottom: "1px solid var(--border)",
                      alignItems: "center",
                      fontSize: 11,
                      borderLeft: isBad ? "3px solid var(--red)" : "3px solid transparent",
                      background: isBad ? "rgba(225,29,72,0.05)" : "transparent",
                    }}
                  >
                    <span style={{ color: "var(--tx2)", fontSize: 10 }}>
                      {new Date(q.ts).toLocaleTimeString("en-GB", { hour12: false })}
                    </span>
                    <span
                      title={q.query}
                      style={{
                        color: isBad ? "var(--redl)" : "var(--tx)",
                        fontWeight: isBad ? 700 : 400,
                        fontFamily: "var(--mono)",
                        fontSize: 11,
                        minWidth: 0,
                        overflowWrap: "anywhere",
                      }}
                    >
                      {q.query}
                    </span>
                    <span style={{ color: "var(--tx2)", fontSize: 10 }}>{q.qtype}</span>
                    <span style={{ color: "var(--tx)", fontFamily: "var(--mono)", fontSize: 11 }}>{q.resolved_ip || "—"}</span>
                    <span style={{ color: "var(--tx2)", fontSize: 11 }}>{q.process_name}</span>
                    <span>
                      {isBad ? (
                        <span style={{ fontSize: 10, padding: "2px 6px", borderRadius: 3, background: "rgba(225,29,72,0.15)", color: "var(--redl)", fontWeight: 700 }}>
                          C2 FLAGGED
                        </span>
                      ) : (
                        <span style={{ fontSize: 10, padding: "2px 6px", borderRadius: 3, background: "rgba(13,148,136,0.15)", color: "var(--teall)", fontWeight: 600 }}>
                          BENIGN
                        </span>
                      )}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Subtab 4: IDS Defense & Anti-Eavesdropping Policies */}
      {subTab === "config" && (
        <div style={{ flex: 1, overflowY: "auto", padding: "20px 24px", display: "flex", flexDirection: "column", gap: 16 }}>
          <h3 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: "var(--tx)" }}>
            AUTOMATED NETWORK DEFENSE & ANTI-SNIFFING HARDENING POLICIES
          </h3>
          <p style={{ margin: 0, fontSize: 12, color: "var(--tx2)" }}>
            Configure active mitigation filters. Any detected eavesdropping (ARP poisoning, stealth port scans, DNS tunnels, volumetric floods) will be null-routed automatically.
          </p>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 14 }}>
            <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)" }}>Intrusion Detection System (IDS)</div>
                <div style={{ fontSize: 10, color: "var(--tx2)", marginTop: 2 }}>Inspects inbound/outbound packets using eBPF filters</div>
              </div>
              <button
                type="button"
                onClick={() => toggleConfigOption("ids_enabled")}
                style={{
                  padding: "5px 12px",
                  fontSize: 11,
                  fontWeight: 600,
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  background: config.ids_enabled ? "var(--teal)" : "var(--bg)",
                  color: config.ids_enabled ? "#fff" : "var(--tx2)",
                }}
              >
                {config.ids_enabled ? "ACTIVE" : "DISABLED"}
              </button>
            </div>

            <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)" }}>Auto-Drop Attacker IPs</div>
                <div style={{ fontSize: 10, color: "var(--tx2)", marginTop: 2 }}>Automatically null-routes source IP on confirmed attacks</div>
              </div>
              <button
                type="button"
                onClick={() => toggleConfigOption("auto_drop_attackers")}
                style={{
                  padding: "5px 12px",
                  fontSize: 11,
                  fontWeight: 600,
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  background: config.auto_drop_attackers ? "var(--teal)" : "var(--bg)",
                  color: config.auto_drop_attackers ? "#fff" : "var(--tx2)",
                }}
              >
                {config.auto_drop_attackers ? "ENABLED" : "DISABLED"}
              </button>
            </div>

            <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)" }}>Anti-Eavesdropping / ARP Sniff Guard</div>
                <div style={{ fontSize: 10, color: "var(--tx2)", marginTop: 2 }}>Detects gratuitous ARP spoofing & MITM packet taps</div>
              </div>
              <button
                type="button"
                onClick={() => toggleConfigOption("sniffing_detection_active")}
                style={{
                  padding: "5px 12px",
                  fontSize: 11,
                  fontWeight: 600,
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  background: config.sniffing_detection_active ? "var(--teal)" : "var(--bg)",
                  color: config.sniffing_detection_active ? "#fff" : "var(--tx2)",
                }}
              >
                {config.sniffing_detection_active ? "ENABLED" : "DISABLED"}
              </button>
            </div>

            <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)" }}>Anti-Port Scan Recon Filter</div>
                <div style={{ fontSize: 10, color: "var(--tx2)", marginTop: 2 }}>Suppresses and resets horizontal Nmap/SYN port sweeps</div>
              </div>
              <button
                type="button"
                onClick={() => toggleConfigOption("anti_port_scan_filter")}
                style={{
                  padding: "5px 12px",
                  fontSize: 11,
                  fontWeight: 600,
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  background: config.anti_port_scan_filter ? "var(--teal)" : "var(--bg)",
                  color: config.anti_port_scan_filter ? "#fff" : "var(--tx2)",
                }}
              >
                {config.anti_port_scan_filter ? "ENABLED" : "DISABLED"}
              </button>
            </div>

            <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)" }}>DNS Tunneling Exfiltration Guard</div>
                <div style={{ fontSize: 10, color: "var(--tx2)", marginTop: 2 }}>Flags base32/hex encrypted payload extraction via UDP/53</div>
              </div>
              <button
                type="button"
                onClick={() => toggleConfigOption("dns_tunneling_guard")}
                style={{
                  padding: "5px 12px",
                  fontSize: 11,
                  fontWeight: 600,
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  background: config.dns_tunneling_guard ? "var(--teal)" : "var(--bg)",
                  color: config.dns_tunneling_guard ? "#fff" : "var(--tx2)",
                }}
              >
                {config.dns_tunneling_guard ? "ENABLED" : "DISABLED"}
              </button>
            </div>
          </div>

          <div style={{ padding: "14px 18px", background: "var(--bg1)", border: "1px solid var(--border)", borderRadius: 6 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: "var(--tx)", marginBottom: 8 }}>
              ACTIVE BLOCKED REMOTE IP LIST ({config.blocked_ip_list.length})
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {config.blocked_ip_list.map((ip, idx) => (
                <div
                  key={`${ip}-${idx}`}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 11,
                    fontFamily: "var(--mono)",
                    padding: "4px 10px",
                    background: "rgba(225,29,72,0.12)",
                    border: "1px solid var(--red)",
                    borderRadius: 4,
                    color: "var(--redl)",
                  }}
                >
                  <span>{ip} [NULL-ROUTED]</span>
                  <button
                    type="button"
                    className="sm-btn sm-btn--compact"
                    style={{ height: 22, padding: "0 7px", fontSize: 10, borderColor: "var(--border2)" }}
                    onClick={() => handleUnblockIp(ip)}
                  >
                    Unblock
                  </button>
                </div>
              ))}
              {config.blocked_ip_list.length === 0 && (
                <span style={{ fontSize: 11, color: "var(--tx2)" }}>No IP addresses currently on blocklist</span>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
