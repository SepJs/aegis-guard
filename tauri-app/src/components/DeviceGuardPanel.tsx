import { useState, useEffect, useCallback, useRef } from "react";
import { invoke } from "../lib/ipc/core";
import { listen } from "../lib/ipc/event";
import type {
  ConnectedDevice,
  UsbPeripheral,
  DeviceScanSummary,
  MalwareScanResult,
} from "../types";

interface ScanProgress {
  device_id: string;
  device_label: string;
  files_scanned: number;
  infected_count: number;
  suspicious_count: number;
  current_file: string;
}

function formatTs(ts?: number | null): string {
  if (!ts) return "Never";
  try {
    return new Date(ts).toLocaleString("en-GB", {
      hour12: false,
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return String(ts);
  }
}

function busColor(bus: ConnectedDevice["bus"]): { bg: string; fg: string; border: string } {
  switch (bus) {
    case "USB":
      return { bg: "rgba(217,119,6,.16)", fg: "var(--amberl)", border: "rgba(217,119,6,.4)" };
    case "SD/MMC":
    case "Thunderbolt":
    case "External":
      return { bg: "rgba(234,88,12,.16)", fg: "var(--orangel)", border: "rgba(234,88,12,.4)" };
    case "Network":
      return { bg: "var(--v2)", fg: "var(--vl)", border: "var(--vd)" };
    default:
      return { bg: "var(--bg2)", fg: "var(--tx1)", border: "var(--border)" };
  }
}

function statusPillStyle(status?: string) {
  if (status === "infected") {
    return { bg: "rgba(220,38,38,.18)", fg: "var(--redl)", border: "rgba(220,38,38,.45)" };
  }
  if (status === "suspicious") {
    return { bg: "rgba(217,119,6,.18)", fg: "var(--amberl)", border: "rgba(217,119,6,.45)" };
  }
  if (status === "clean") {
    return { bg: "rgba(13,148,136,.16)", fg: "var(--teall)", border: "rgba(13,148,136,.4)" };
  }
  return { bg: "var(--bg2)", fg: "var(--tx2)", border: "var(--border)" };
}

export default function DeviceGuardPanel() {
  const [devices, setDevices] = useState<ConnectedDevice[]>([]);
  const [usbPeripherals, setUsbPeripherals] = useState<UsbPeripheral[]>([]);
  const [history, setHistory] = useState<DeviceScanSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"findings" | "history">("findings");
  const [loading, setLoading] = useState(true);
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [notice, setNotice] = useState<{ text: string; tone: "ok" | "warn" | "err" } | null>(null);
  const [customPath, setCustomPath] = useState("");
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);
  const [ejectConfirmId, setEjectConfirmId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadAll = useCallback(async () => {
    try {
      const [devs, usb, hist] = await Promise.all([
        invoke<ConnectedDevice[]>("list_connected_devices").catch(() => []),
        invoke<UsbPeripheral[]>("list_usb_peripherals").catch(() => []),
        invoke<DeviceScanSummary[]>("list_device_scan_history").catch(() => []),
      ]);
      const devList = Array.isArray(devs) ? devs : [];
      setDevices(devList);
      setUsbPeripherals(Array.isArray(usb) ? usb : []);
      setHistory(Array.isArray(hist) ? hist : []);
      setSelectedId((prev) => {
        if (prev && devList.some((d) => d.id === prev)) return prev;
        return devList[0]?.id ?? null;
      });
    } catch (err: any) {
      setNotice({ text: `Failed to enumerate devices: ${err?.message || String(err)}`, tone: "err" });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
    const unlistenFns: Array<() => void> = [];
    let cancelled = false;

    listen<ScanProgress>("device-scan-progress", (ev) => {
      if (!cancelled && ev.payload) {
        setProgress(ev.payload);
      }
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenFns.push(fn);
    });

    listen("devices-updated", () => {
      if (!cancelled) loadAll();
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenFns.push(fn);
    });

    return () => {
      cancelled = true;
      unlistenFns.forEach((fn) => fn());
    };
  }, [loadAll]);

  const selectedDevice = devices.find((d) => d.id === selectedId) ?? devices[0] ?? null;
  const removableCount = devices.filter(
    (d) => d.removable || d.hotplug || d.bus === "USB" || d.bus === "SD/MMC" || d.bus === "Thunderbolt"
  ).length;
  const hidRiskCount = usbPeripherals.filter((u) => u.hid_risk).length;

  const selectedHistory = selectedDevice
    ? history.filter((h) => h.device_id === selectedDevice.id || h.mount_point === selectedDevice.mount_point)
    : [];

  // Findings for selected device (or latest global scan if none matched)
  const displayedFindings: MalwareScanResult[] = (() => {
    const src = selectedHistory.length > 0 ? selectedHistory : history;
    const seen = new Set<string>();
    const out: MalwareScanResult[] = [];
    for (const s of src) {
      for (const f of s.findings || []) {
        const key = f.id || `${f.target_path}:${f.sha256 || ""}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(f);
        }
      }
    }
    return out;
  })();

  const handleScanDevice = async (dev: ConnectedDevice) => {
    if (!dev.mount_point) {
      setNotice({ text: `Device "${dev.label}" is not mounted. Mount it first to inspect files.`, tone: "warn" });
      return;
    }
    setScanningId(dev.id);
    setProgress(null);
    setNotice(null);
    try {
      const res = await invoke<DeviceScanSummary>("scan_connected_device", {
        device_id: dev.id,
        device_label: dev.label,
        mount_point: dev.mount_point,
      });
      if (res) {
        setNotice({
          text:
            res.infected_count > 0
              ? `THREATS DETECTED on ${res.device_label}: ${res.infected_count} infected, ${res.suspicious_count} suspicious out of ${res.files_scanned} files (${res.duration_ms}ms)`
              : res.suspicious_count > 0
              ? `SUSPICIOUS ARTIFACTS on ${res.device_label}: ${res.suspicious_count} flagged out of ${res.files_scanned} files (${res.duration_ms}ms)`
              : `CLEAN: Verified ${res.files_scanned} files on ${res.device_label} (${res.duration_ms}ms)`,
          tone: res.infected_count > 0 ? "err" : res.suspicious_count > 0 ? "warn" : "ok",
        });
        setActiveTab("findings");
        await loadAll();
      }
    } catch (err: any) {
      setNotice({ text: `Device scan failed: ${err?.message || String(err)}`, tone: "err" });
    } finally {
      setScanningId(null);
      setProgress(null);
    }
  };

  const handleScanAllRemovable = async () => {
    setScanningId("__all__");
    setProgress(null);
    setNotice(null);
    try {
      const res = await invoke<{
        devices_scanned: number;
        total_files: number;
        total_infected: number;
        total_suspicious: number;
      }>("scan_all_removable_devices");
      if (res.devices_scanned === 0) {
        setNotice({
          text: "No mounted removable/USB drives detected. Insert a USB drive or enter a custom drive path below.",
          tone: "warn",
        });
      } else {
        setNotice({
          text:
            res.total_infected > 0
              ? `ALERT: Scanned ${res.devices_scanned} removable drive(s) — ${res.total_infected} infected, ${res.total_suspicious} suspicious across ${res.total_files} files`
              : res.total_suspicious > 0
              ? `SUSPICIOUS: Scanned ${res.devices_scanned} removable drive(s) — ${res.total_suspicious} suspicious across ${res.total_files} files`
              : `CLEAN: Scanned ${res.devices_scanned} removable drive(s) — ${res.total_files} files verified clean`,
          tone: res.total_infected > 0 ? "err" : res.total_suspicious > 0 ? "warn" : "ok",
        });
        await loadAll();
      }
    } catch (err: any) {
      setNotice({ text: `Removable sweep failed: ${err?.message || String(err)}`, tone: "err" });
    } finally {
      setScanningId(null);
      setProgress(null);
    }
  };

  const handleScanCustomPath = async () => {
    const clean = customPath.trim();
    if (!clean) return;
    setScanningId("__custom__");
    setProgress(null);
    setNotice(null);
    try {
      const res = await invoke<DeviceScanSummary>("scan_connected_device", {
        device_id: `custom-${clean.replace(/[^a-zA-Z0-9_-]/g, "_")}`,
        device_label: clean.split(/[\\/]/).filter(Boolean).pop() || clean,
        mount_point: clean,
      });
      if (res) {
        setNotice({
          text:
            res.infected_count > 0
              ? `THREATS DETECTED in ${res.mount_point}: ${res.infected_count} infected, ${res.suspicious_count} suspicious (${res.files_scanned} files, ${res.duration_ms}ms)`
              : res.suspicious_count > 0
              ? `SUSPICIOUS in ${res.mount_point}: ${res.suspicious_count} flagged (${res.files_scanned} files, ${res.duration_ms}ms)`
              : `CLEAN: Scanned ${res.files_scanned} files in ${res.mount_point} (${res.duration_ms}ms)`,
          tone: res.infected_count > 0 ? "err" : res.suspicious_count > 0 ? "warn" : "ok",
        });
        setActiveTab("findings");
        await loadAll();
      }
    } catch (err: any) {
      setNotice({ text: `Custom path scan failed: ${err?.message || String(err)}`, tone: "err" });
    } finally {
      setScanningId(null);
      setProgress(null);
    }
  };

  const handleInspectSingleFile = async (file: File) => {
    setScanningId("__file__");
    setNotice(null);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const slice = Array.from(buf.slice(0, Math.min(buf.length, 8 * 1024 * 1024)));
      const res = await invoke<MalwareScanResult>("scan_malware_target", {
        path: file.name,
        content: slice,
      });
      if (res) {
        setNotice({
          text:
            res.status === "infected"
              ? `INFECTED: ${file.name} matched ${res.malware_name || res.rule_matched} (risk ${res.risk_score ?? 95}/100)`
              : res.status === "suspicious"
              ? `SUSPICIOUS: ${file.name} flagged by ${res.rule_matched} (risk ${res.risk_score ?? 60}/100)`
              : `CLEAN: ${file.name} passed 8-layer inspection`,
          tone: res.status === "infected" ? "err" : res.status === "suspicious" ? "warn" : "ok",
        });
      }
    } catch (err: any) {
      setNotice({ text: `File check failed: ${err?.message || String(err)}`, tone: "err" });
    } finally {
      setScanningId(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handleEjectDevice = async (dev: ConnectedDevice) => {
    if (!dev.mount_point) return;
    try {
      const res = await invoke<{ message?: string }>("eject_or_unmount_device", {
        mount_point: dev.mount_point,
      });
      setEjectConfirmId(null);
      setNotice({ text: res?.message || `Safely unmounted ${dev.mount_point}`, tone: "ok" });
      await loadAll();
    } catch (err: any) {
      setEjectConfirmId(null);
      setNotice({ text: `Safe eject failed: ${err?.message || String(err)}`, tone: "err" });
    }
  };

  const handleFindingAction = async (
    finding: MalwareScanResult,
    action: "quarantine" | "delete" | "trust"
  ) => {
    try {
      if (action === "trust") {
        const res = await invoke<{ message?: string }>("trust_user_app", {
          id: finding.id,
          path: finding.target_path,
          name: finding.malware_name,
        });
        setNotice({ text: res?.message || `Whitelisted ${finding.target_path}`, tone: "ok" });
      } else {
        const res = await invoke<{ message?: string }>("quarantine_malware", {
          id: finding.id,
          action,
        });
        setNotice({ text: res?.message || `Action '${action}' completed`, tone: "ok" });
      }
      await loadAll();
    } catch (err: any) {
      setNotice({ text: `Remediation failed: ${err?.message || String(err)}`, tone: "err" });
    }
  };

  return (
    <div className="panel" id="device-guard-panel">
      {/* Header */}
      <div className="panel-header">
        <span className="panel-title">Connected Devices &amp; USB Scanner</span>
        <span className="panel-meta">
          <strong>{devices.length}</strong> volumes · <strong>{removableCount}</strong> removable
          {usbPeripherals.length > 0 && (
            <>
              {" · "}
              <strong>{usbPeripherals.length}</strong> USB devices
            </>
          )}
        </span>
        {hidRiskCount > 0 && (
          <span className="pstat pstat--warn">{hidRiskCount} HID/STORAGE WATCH</span>
        )}
        <div className="toolbar-right">
          <button
            type="button"
            className="btn-primary"
            onClick={handleScanAllRemovable}
            disabled={scanningId !== null}
          >
            {scanningId === "__all__" ? "Scanning Removable…" : "Scan All Removable"}
          </button>
          <button
            type="button"
            className="sm-btn"
            onClick={loadAll}
            disabled={scanningId !== null}
          >
            Refresh Devices
          </button>
        </div>
      </div>

      {/* Live SSE Scan Progress */}
      {progress && (
        <div
          style={{
            padding: "8px 16px",
            background: "var(--v2)",
            borderBottom: "1px solid var(--vd)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            fontSize: 11.5,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
            <span className="spinner" style={{ width: 14, height: 14, borderWidth: 2 }} />
            <span style={{ color: "var(--tx0)", fontWeight: 600 }}>
              Scanning {progress.device_label}
            </span>
            <code className="meta-code" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {progress.current_file}
            </code>
          </div>
          <span className="panel-meta">
            <strong>{progress.files_scanned}</strong> files ·{" "}
            <strong style={{ color: progress.infected_count > 0 ? "var(--redl)" : "var(--teall)" }}>
              {progress.infected_count} infected
            </strong>{" "}
            ·{" "}
            <strong style={{ color: progress.suspicious_count > 0 ? "var(--amberl)" : "var(--tx1)" }}>
              {progress.suspicious_count} suspicious
            </strong>
          </span>
        </div>
      )}

      {/* Status Notice */}
      {notice && (
        <div
          style={{
            padding: "8px 16px",
            background:
              notice.tone === "err"
                ? "rgba(220,38,38,.12)"
                : notice.tone === "warn"
                ? "rgba(217,119,6,.12)"
                : "rgba(13,148,136,.12)",
            borderBottom: "1px solid var(--border)",
            color:
              notice.tone === "err"
                ? "var(--redl)"
                : notice.tone === "warn"
                ? "var(--amberl)"
                : "var(--teall)",
            fontSize: 11.5,
            fontWeight: 600,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <span>{notice.text}</span>
          <button type="button" onClick={() => setNotice(null)} style={{ color: "var(--tx2)", fontSize: 13 }}>
            ✕
          </button>
        </div>
      )}

      {/* Main Split */}
      <div className="devices-split">
        {/* Left Sidebar: Storage Devices & USB Peripherals */}
        <aside className="devices-sidebar" aria-label="Connected storage and USB devices">
          <div className="section-divider">Storage Volumes ({devices.length})</div>
          {loading ? (
            <div className="empty-state" style={{ padding: 24 }}>
              <span className="spinner" />
              <span>Enumerating devices…</span>
            </div>
          ) : devices.length === 0 ? (
            <div className="empty-state" style={{ padding: 24 }}>
              <span>No mounted storage devices found.</span>
            </div>
          ) : (
            devices.map((dev) => {
              const isSelected = selectedDevice?.id === dev.id;
              const bc = busColor(dev.bus);
              const sp = statusPillStyle(dev.last_scan_status);
              return (
                <button
                  key={dev.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(dev.id);
                    setEjectConfirmId(null);
                  }}
                  style={{
                    width: "100%",
                    textAlign: "left",
                    padding: "11px 14px",
                    borderBottom: "1px solid var(--border-dim)",
                    borderLeft: `3px solid ${
                      isSelected
                        ? "var(--v)"
                        : dev.last_scan_status === "infected"
                        ? "var(--red)"
                        : dev.risk_level === "HIGH"
                        ? "var(--amber)"
                        : "transparent"
                    }`,
                    background: isSelected ? "var(--bg2)" : "transparent",
                    display: "flex",
                    flexDirection: "column",
                    gap: 5,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span
                      style={{
                        fontSize: 12.5,
                        fontWeight: 600,
                        color: "var(--tx0)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {dev.label || dev.name}
                    </span>
                    <span
                      style={{
                        fontSize: 9.5,
                        fontFamily: "var(--mono)",
                        fontWeight: 700,
                        padding: "1px 6px",
                        borderRadius: 4,
                        background: bc.bg,
                        color: bc.fg,
                        border: `1px solid ${bc.border}`,
                        flexShrink: 0,
                      }}
                    >
                      {dev.bus}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 10.5, color: "var(--tx2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {dev.mount_point || dev.device_path}
                    {dev.size ? ` · ${dev.size}` : ""}
                    {dev.fstype ? ` · ${dev.fstype}` : ""}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                    <span className={`risk-badge risk-badge--${dev.risk_level.toLowerCase()}`}>
                      {dev.risk_level} RISK
                    </span>
                    {dev.is_system_mount && (
                      <span className="badge badge--low">SYSTEM</span>
                    )}
                    {dev.removable && !dev.is_system_mount && (
                      <span className="badge badge--medium">REMOVABLE</span>
                    )}
                    <span
                      style={{
                        marginLeft: "auto",
                        fontSize: 9.5,
                        fontFamily: "var(--mono)",
                        fontWeight: 700,
                        padding: "1px 6px",
                        borderRadius: 4,
                        background: sp.bg,
                        color: sp.fg,
                        border: `1px solid ${sp.border}`,
                        textTransform: "uppercase",
                      }}
                    >
                      {dev.last_scan_status || "unscanned"}
                    </span>
                  </div>
                </button>
              );
            })
          )}

          {/* USB Peripherals (lsusb) */}
          <div className="section-divider" style={{ marginTop: "auto" }}>
            USB Peripherals ({usbPeripherals.length})
          </div>
          {usbPeripherals.length === 0 ? (
            <div style={{ padding: "12px 14px", fontSize: 11, color: "var(--tx2)" }}>
              No raw USB bus entries reported by host.
            </div>
          ) : (
            usbPeripherals.map((u) => (
              <div
                key={u.id}
                style={{
                  padding: "8px 14px",
                  borderBottom: "1px solid var(--border-dim)",
                  borderLeft: u.hid_risk ? "3px solid var(--amber)" : "3px solid transparent",
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                  <span className="mono" style={{ fontSize: 10, color: "var(--vl)" }}>
                    {u.vendor_product}
                  </span>
                  {u.hid_risk && (
                    <span className="badge badge--medium" style={{ fontSize: 9 }}>
                      BADUSB/STORAGE
                    </span>
                  )}
                </div>
                <span style={{ fontSize: 11, color: "var(--tx1)", lineHeight: 1.35 }}>
                  {u.description}
                </span>
              </div>
            ))
          )}
        </aside>

        {/* Right Detail Workspace */}
        <section style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>
          {/* Selected Device Card */}
          {selectedDevice && (
            <div
              style={{
                padding: "14px 18px",
                background: "var(--bg1)",
                borderBottom: "1px solid var(--border)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <h2 style={{ fontSize: 15, fontWeight: 700, color: "var(--tx0)" }}>
                      {selectedDevice.label || selectedDevice.name}
                    </h2>
                    <span className={`risk-badge risk-badge--${selectedDevice.risk_level.toLowerCase()}`}>
                      {selectedDevice.risk_level} RISK
                    </span>
                    {selectedDevice.readonly && <span className="badge badge--low">READ-ONLY</span>}
                    {selectedDevice.noexec && <span className="badge badge--low">NOEXEC</span>}
                    {selectedDevice.nosuid && <span className="badge badge--low">NOSUID</span>}
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--tx2)", marginTop: 4 }}>
                    {selectedDevice.device_path}
                    {selectedDevice.mount_point ? ` → ${selectedDevice.mount_point}` : " (unmounted)"}
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={!selectedDevice.mount_point || scanningId !== null}
                    onClick={() => handleScanDevice(selectedDevice)}
                  >
                    {scanningId === selectedDevice.id ? "Scanning Device…" : "Scan Device"}
                  </button>
                  {selectedDevice.mount_point &&
                    !selectedDevice.is_system_mount &&
                    (selectedDevice.removable || selectedDevice.bus === "USB" || selectedDevice.bus === "SD/MMC") && (
                      ejectConfirmId === selectedDevice.id ? (
                        <>
                          <button
                            type="button"
                            className="action-btn action-btn--danger"
                            onClick={() => handleEjectDevice(selectedDevice)}
                          >
                            Confirm Eject
                          </button>
                          <button
                            type="button"
                            className="sm-btn"
                            onClick={() => setEjectConfirmId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="sm-btn"
                          onClick={() => setEjectConfirmId(selectedDevice.id)}
                          disabled={scanningId !== null}
                        >
                          Safe Eject
                        </button>
                      )
                    )}
                </div>
              </div>

              <div style={{ display: "flex", gap: 18, flexWrap: "wrap", fontSize: 11.5, color: "var(--tx1)" }}>
                <span><strong style={{ color: "var(--tx2)" }}>Vendor:</strong> {selectedDevice.vendor || "—"}</span>
                <span><strong style={{ color: "var(--tx2)" }}>Model:</strong> {selectedDevice.model || "—"}</span>
                <span><strong style={{ color: "var(--tx2)" }}>Serial:</strong> <code className="mono">{selectedDevice.serial || "—"}</code></span>
                <span><strong style={{ color: "var(--tx2)" }}>FS:</strong> {selectedDevice.fstype || "—"}</span>
                <span><strong style={{ color: "var(--tx2)" }}>Last Scan:</strong> {formatTs(selectedDevice.last_scan_ts)}</span>
              </div>

              {selectedDevice.risk_reasons && selectedDevice.risk_reasons.length > 0 && (
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {selectedDevice.risk_reasons.map((r, i) => (
                    <span
                      key={i}
                      style={{
                        fontSize: 10.5,
                        padding: "2px 8px",
                        borderRadius: 4,
                        background:
                          selectedDevice.risk_level === "HIGH"
                            ? "rgba(220,38,38,.12)"
                            : selectedDevice.risk_level === "MEDIUM"
                            ? "rgba(217,119,6,.12)"
                            : "var(--bg2)",
                        color:
                          selectedDevice.risk_level === "HIGH"
                            ? "var(--redl)"
                            : selectedDevice.risk_level === "MEDIUM"
                            ? "var(--amberl)"
                            : "var(--tx1)",
                        border: "1px solid var(--border)",
                      }}
                    >
                      {r}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Custom Mounted Path & Single-File Scanner Bar */}
          <div
            style={{
              padding: "10px 18px",
              background: "var(--bg0)",
              borderBottom: "1px solid var(--border)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <input
              className="challenge-input"
              style={{ flex: 1, minWidth: 220 }}
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              placeholder="Scan custom mounted USB / external drive path (e.g. /media/usb, /Volumes/Drive, E:\)…"
              onKeyDown={(e) => {
                if (e.key === "Enter" && customPath.trim()) handleScanCustomPath();
              }}
            />
            <button
              type="button"
              className="sm-btn sm-btn--active"
              onClick={handleScanCustomPath}
              disabled={!customPath.trim() || scanningId !== null}
            >
              {scanningId === "__custom__" ? "Scanning…" : "Scan Path"}
            </button>
            <input
              ref={fileInputRef}
              type="file"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleInspectSingleFile(f);
              }}
            />
            <button
              type="button"
              className="sm-btn"
              onClick={() => fileInputRef.current?.click()}
              disabled={scanningId !== null}
            >
              Inspect File…
            </button>
          </div>

          {/* Sub-tabs */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "8px 18px",
              background: "var(--bg1)",
              borderBottom: "1px solid var(--border)",
              gap: 8,
            }}
          >
            <div className="seg-tabs" role="tablist" aria-label="Device scanner views">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "findings"}
                className={`seg-tab ${activeTab === "findings" ? "seg-tab--active" : ""}`}
                onClick={() => setActiveTab("findings")}
              >
                Threat Findings ({displayedFindings.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "history"}
                className={`seg-tab ${activeTab === "history" ? "seg-tab--active" : ""}`}
                onClick={() => setActiveTab("history")}
              >
                Scan History ({history.length})
              </button>
            </div>
            <span className="panel-meta">
              Checks autorun.inf, LNK worms, RTLO spoofing, hidden executables &amp; 8-layer AV signatures
            </span>
          </div>

          {/* Findings List */}
          {activeTab === "findings" ? (
            <div style={{ flex: 1, overflowY: "auto" }}>
              {displayedFindings.length === 0 ? (
                <div className="empty-state">
                  <span className="empty-icon">✓</span>
                  <div style={{ fontWeight: 600, color: "var(--tx1)" }}>No Threats Detected on Attached Devices</div>
                  <span>
                    Select a storage volume on the left and click <strong>Scan Device</strong>, or scan a custom USB path above.
                  </span>
                </div>
              ) : (
                displayedFindings.map((f) => {
                  const isOpen = expandedFindingId === f.id;
                  const sp = statusPillStyle(f.status);
                  return (
                    <div
                      key={f.id}
                      style={{
                        borderBottom: "1px solid var(--border-dim)",
                        borderLeft: `3px solid ${f.status === "infected" ? "var(--red)" : "var(--amber)"}`,
                        background: isOpen ? "var(--bg2)" : "transparent",
                      }}
                    >
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => setExpandedFindingId(isOpen ? null : f.id)}
                        style={{
                          width: "100%",
                          display: "flex",
                          alignItems: "center",
                          gap: 10,
                          padding: "10px 18px",
                          textAlign: "left",
                        }}
                      >
                        <span
                          style={{
                            fontSize: 10,
                            fontFamily: "var(--mono)",
                            fontWeight: 700,
                            padding: "2px 6px",
                            borderRadius: 4,
                            background: sp.bg,
                            color: sp.fg,
                            border: `1px solid ${sp.border}`,
                            textTransform: "uppercase",
                          }}
                        >
                          {f.status}
                        </span>
                        <span
                          style={{
                            fontSize: 12,
                            fontWeight: 600,
                            color: "var(--tx0)",
                            flex: 1,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {f.malware_name || f.threat_name || f.target_path}
                        </span>
                        {f.risk_score != null && (
                          <span className={`risk-badge risk-badge--${f.risk_score >= 80 ? "high" : f.risk_score >= 50 ? "medium" : "low"}`}>
                            {f.risk_score}/100
                          </span>
                        )}
                        <code className="mono" style={{ fontSize: 10.5, color: "var(--tx2)" }}>
                          {f.rule_matched}
                        </code>
                        <span style={{ fontSize: 10, color: "var(--tx2)" }}>{isOpen ? "▲" : "▼"}</span>
                      </button>

                      {isOpen && (
                        <div className="result-detail" style={{ padding: "10px 18px 14px" }}>
                          <div className="meta-row">
                            <span className="meta-label">FILE PATH</span>
                            <code className="meta-code">{f.target_path}</code>
                          </div>
                          <div className="meta-row">
                            <span className="meta-label">FORMAT</span>
                            <span className="meta-val">{f.format || "Unknown"} · Entropy {f.entropy?.toFixed(3) ?? "—"}</span>
                          </div>
                          {f.sha256 && (
                            <div className="meta-row">
                              <span className="meta-label">SHA-256</span>
                              <code className="meta-code meta-code--muted">{f.sha256}</code>
                            </div>
                          )}
                          {f.matched_layers && f.matched_layers.length > 0 && (
                            <div className="meta-row">
                              <span className="meta-label">LAYERS</span>
                              <span className="meta-val">{f.matched_layers.join(" · ")}</span>
                            </div>
                          )}
                          {f.yara_rules && f.yara_rules.length > 0 && (
                            <div className="meta-row">
                              <span className="meta-label">YARA RULES</span>
                              <code className="meta-code">{f.yara_rules.join(", ")}</code>
                            </div>
                          )}
                          {f.deobfuscated_hits && f.deobfuscated_hits.length > 0 && (
                            <div className="meta-row">
                              <span className="meta-label">DEOBFUSCATED</span>
                              <code className="meta-code meta-code--danger">{f.deobfuscated_hits.join(" | ")}</code>
                            </div>
                          )}
                          {f.indicators && f.indicators.length > 0 && (
                            <div className="meta-row">
                              <span className="meta-label">INDICATORS</span>
                              <span className="meta-val">{f.indicators.join(", ")}</span>
                            </div>
                          )}
                          {f.remediation_advice && (
                            <div className="modal-reason" style={{ marginTop: 4 }}>
                              {f.remediation_advice}
                            </div>
                          )}
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 6 }}>
                            {!f.quarantined && (
                              <button
                                type="button"
                                className="sm-btn sm-btn--compact"
                                style={{ borderColor: "var(--amber)", color: "var(--amberl)" }}
                                onClick={() => handleFindingAction(f, "quarantine")}
                              >
                                Quarantine File
                              </button>
                            )}
                            <button
                              type="button"
                              className="sm-btn sm-btn--compact"
                              style={{ borderColor: "var(--teal)", color: "var(--teall)" }}
                              onClick={() => handleFindingAction(f, "trust")}
                            >
                              Trust &amp; Whitelist
                            </button>
                            <button
                              type="button"
                              className="sm-btn sm-btn--compact"
                              style={{ borderColor: "var(--red)", color: "var(--redl)" }}
                              onClick={() => handleFindingAction(f, "delete")}
                            >
                              Delete
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          ) : (
            /* Scan History Tab */
            <div style={{ flex: 1, overflowY: "auto" }}>
              {history.length === 0 ? (
                <div className="empty-state">
                  <span>No device scans recorded yet.</span>
                </div>
              ) : (
                history.map((h) => {
                  const sp = statusPillStyle(h.status);
                  return (
                    <div
                      key={h.id}
                      style={{
                        padding: "11px 18px",
                        borderBottom: "1px solid var(--border-dim)",
                        display: "flex",
                        alignItems: "center",
                        gap: 12,
                        flexWrap: "wrap",
                      }}
                    >
                      <span
                        style={{
                          fontSize: 10,
                          fontFamily: "var(--mono)",
                          fontWeight: 700,
                          padding: "2px 7px",
                          borderRadius: 4,
                          background: sp.bg,
                          color: sp.fg,
                          border: `1px solid ${sp.border}`,
                          textTransform: "uppercase",
                        }}
                      >
                        {h.status}
                      </span>
                      <div style={{ flex: 1, minWidth: 160 }}>
                        <div style={{ fontSize: 12.5, fontWeight: 600, color: "var(--tx0)" }}>{h.device_label}</div>
                        <div className="mono" style={{ fontSize: 10.5, color: "var(--tx2)" }}>{h.mount_point}</div>
                      </div>
                      <span className="panel-meta">
                        <strong>{h.files_scanned}</strong> files ·{" "}
                        <strong style={{ color: h.infected_count > 0 ? "var(--redl)" : "var(--tx1)" }}>
                          {h.infected_count} inf
                        </strong>{" "}
                        ·{" "}
                        <strong style={{ color: h.suspicious_count > 0 ? "var(--amberl)" : "var(--tx1)" }}>
                          {h.suspicious_count} susp
                        </strong>{" "}
                        · {h.duration_ms}ms
                      </span>
                      <span className="card-ts">{formatTs(h.ts)}</span>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
