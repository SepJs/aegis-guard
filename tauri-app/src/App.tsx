import { useState, useReducer, useEffect, Component, type ReactNode } from "react";
import Sidebar, { View } from "./components/Sidebar";
import ProcessList from "./components/ProcessList";
import TelemetryLogPanel from "./components/TelemetryLogPanel";
import ThreatJournal from "./components/ThreatJournal";
import ForensicsPanel from "./components/ForensicsPanel";
import DebugLogPanel from "./components/DebugLogPanel";
import AuditLogPanel from "./components/AuditLogPanel";
import ThreatIntelPanel from "./components/ThreatIntelPanel";
import CanaryPanel from "./components/CanaryPanel";
import NetworkObserverPanel from "./components/NetworkObserverPanel";
import DeviceGuardPanel from "./components/DeviceGuardPanel";
import AnomalyBanner from "./components/AnomalyBanner";
import InstallModal from "./components/InstallModal";
import SettingsPanel from "./components/SettingsPanel";
import { DownloadIcon } from "./components/Icons";
import { ProcessStoreContext, processReducer, initialStore, useProcessStore } from "./store/processStore";
import { useIpc } from "./hooks/useIpc";

function Clock() {
  const [t, setT] = useState(() => new Date());
  useEffect(() => {
    const id = setInterval(() => setT(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return <span className="topbar-clock">{t.toLocaleTimeString("en-GB", { hour12: false })} UTC</span>;
}

const VIEW_TITLES: Record<View, string> = {
  processes: "Live Process Monitor",
  telemetry: "System Telemetry Stream",
  network: "Network IDS & Packet Inspector",
  devices: "Connected Devices & USB Scanner",
  journal: "Threat Incident Journal",
  forensics: "Antivirus & Entropy Forensics",
  debug: "Suppressed Whitelist Events",
  audit: "Cryptographic Audit Chain",
  intel: "Threat Intelligence Feeds",
  canary: "Canary Honeytoken Tripwires",
  settings: "Settings & Storage",
};

class PanelErrorBoundary extends Component<
  { resetKey: string; children: ReactNode },
  { hasError: boolean; message: string }
> {
  state = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || "Unexpected rendering error." };
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.hasError) {
      this.setState({ hasError: false, message: "" });
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="panel" style={{ padding: 24 }}>
          <div className="empty-state" style={{ gap: 10 }}>
            <span className="empty-icon" style={{ color: "var(--redl)" }}>⚠</span>
            <div style={{ fontWeight: 700, color: "var(--redl)" }}>PANEL RENDER ERROR</div>
            <div style={{ fontSize: 12, color: "var(--tx2)", maxWidth: 460, textAlign: "center" }}>
              {this.state.message}
            </div>
            <button
              type="button"
              className="sm-btn"
              onClick={() => this.setState({ hasError: false, message: "" })}
            >
              RESET PANEL
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function AppShell() {
  const [view, setView] = useState<View>("processes");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [showInstallModal, setShowInstallModal] = useState(false);
  const { store } = useProcessStore();
  useIpc();

  return (
    <div className="app-shell">
      <Sidebar active={view} setActive={setView} isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      {sidebarOpen && (
        <button
          type="button"
          className="sidebar-backdrop"
          aria-label="Close navigation menu"
          onClick={() => setSidebarOpen(false)}
        />
      )}
      <div className="app-main">
        <header className="topbar">
          <div className="topbar-id">
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Toggle navigation"
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((v) => !v)}
            >
              ☰
            </button>
            <span>{VIEW_TITLES[view]}</span>
            <span className="topbar-clock-sep" style={{ color: "var(--tx3)" }}>·</span>
            <Clock />
          </div>

          <div className="topbar-metrics">
            <span className="topbar-metric">
              Procs <strong>{store.nodes.size}</strong>
            </span>

            {store.systemMetrics && (
              <>
                <span className="topbar-sep" />
                <span className="topbar-metric">
                  CPU{" "}
                  <strong style={{ color: store.systemMetrics.cpu_pct >= 80 ? "var(--redl)" : "var(--teall)" }}>
                    {store.systemMetrics.cpu_pct.toFixed(1)}%
                  </strong>
                </span>
                <span className="topbar-sep" />
                <span className="topbar-metric">
                  RAM{" "}
                  <strong style={{ color: store.systemMetrics.mem_pct >= 85 ? "var(--amberl)" : "var(--vl)" }}>
                    {store.systemMetrics.mem_used_mb} MB ({store.systemMetrics.mem_pct.toFixed(0)}%)
                  </strong>
                </span>
              </>
            )}

            <span className="topbar-sep" />
            <span className="topbar-metric">
              Threats{" "}
              <strong style={{ color: store.openCount > 0 ? "var(--redl)" : "var(--teall)" }}>
                {store.openCount}
              </strong>
            </span>

            <span className="topbar-sep" />
            <span className="topbar-metric">
              Kernel{" "}
              <strong style={{ color: store.ipcConnected ? "var(--teall)" : "var(--amberl)" }}>
                {store.ipcConnected ? (store.ipcTransport === "tauri" ? "Native IPC" : "Live /proc") : "Connecting"}
              </strong>
            </span>
          </div>

          <button
            id="btn-open-install-modal"
            type="button"
            className="topbar-cta"
            onClick={() => setShowInstallModal(true)}
          >
            <DownloadIcon size={13} />
            <span>Install CLI / Desktop</span>
          </button>
        </header>

        <AnomalyBanner />
        {showInstallModal && <InstallModal onClose={() => setShowInstallModal(false)} />}
        <PanelErrorBoundary resetKey={view}>
          {view === "processes" && <ProcessList />}
          {view === "telemetry" && <TelemetryLogPanel />}
          {view === "network" && <NetworkObserverPanel />}
          {view === "devices" && <DeviceGuardPanel />}
          {view === "journal" && <ThreatJournal />}
          {view === "forensics" && <ForensicsPanel />}
          {view === "debug" && <DebugLogPanel />}
          {view === "audit" && <AuditLogPanel />}
          {view === "intel" && <ThreatIntelPanel />}
          {view === "canary" && <CanaryPanel />}
          {view === "settings" && <SettingsPanel />}
        </PanelErrorBoundary>
      </div>
    </div>
  );
}

export default function App() {
  const [store, dispatch] = useReducer(processReducer, initialStore);
  return (
    <ProcessStoreContext.Provider value={{ store, dispatch }}>
      <AppShell />
    </ProcessStoreContext.Provider>
  );
}
