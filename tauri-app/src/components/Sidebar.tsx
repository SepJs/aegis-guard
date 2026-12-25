import type { Dispatch, SetStateAction } from "react";
import { useProcessStore } from "../store/processStore";
import UpdateBanner from "./UpdateBanner";
import { NavIcon } from "./Icons";

export type View =
  | "processes"
  | "telemetry"
  | "network"
  | "devices"
  | "journal"
  | "forensics"
  | "debug"
  | "audit"
  | "intel"
  | "canary"
  | "settings";

const NAV: { id: View; label: string }[] = [
  { id: "processes", label: "Processes" },
  { id: "telemetry", label: "System Telemetry" },
  { id: "network", label: "Network & IDS" },
  { id: "forensics", label: "Antivirus & Forensics" },
  { id: "devices", label: "Connected Devices" },
  { id: "journal", label: "Threat Journal" },
  { id: "intel", label: "Threat Intel" },
  { id: "canary", label: "Canary Tripwires" },
  { id: "audit", label: "Audit Chain" },
  { id: "debug", label: "Suppressed Events" },
  { id: "settings", label: "Settings" },
];

export default function Sidebar({
  active,
  setActive,
  isOpen = false,
  onClose,
}: {
  active: View;
  setActive: Dispatch<SetStateAction<View>>;
  isOpen?: boolean;
  onClose?: () => void;
}) {
  const { store } = useProcessStore();
  const connected = store.ipcConnected || store.nodes.size > 0;

  return (
    <nav className={`sidebar ${isOpen ? "sidebar--open" : ""}`} aria-label="Primary navigation">
      <div className="sidebar-brand">
        <div className="brand-row">
          <div className="brand-hex" aria-hidden="true">
            <span style={{ color: "#fff", fontSize: 13, fontWeight: 700, fontFamily: "var(--mono)" }}>A</span>
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="brand-name">AEGIS-GUARD</div>
            <div className="brand-sub">v1.3.1 · Endpoint IDS</div>
          </div>
          {onClose && (
            <button
              type="button"
              className="mobile-close-btn"
              aria-label="Close navigation menu"
              onClick={onClose}
            >
              ✕
            </button>
          )}
        </div>
      </div>

      <ul className="sidebar-nav">
        {NAV.map(({ id, label }) => (
          <li key={id}>
            <button
              type="button"
              className={`nav-item ${active === id ? "nav-item--active" : ""}`}
              onClick={() => {
                setActive(id);
                onClose?.();
              }}
              aria-current={active === id ? "page" : undefined}
            >
              <span className="nav-icon" aria-hidden="true">
                <NavIcon view={id} size={15} />
              </span>
              <span className="nav-label">{label}</span>
              {id === "journal" && store.openCount > 0 && (
                <span className="nav-badge">{store.openCount}</span>
              )}
            </button>
          </li>
        ))}
      </ul>

      <div className="sidebar-footer">
        <div className={`engine-status ${connected ? "status--live" : "status--wait"}`}>
          <span className="status-dot" />
          <span className="status-label">
            {connected ? `Engine Live · ${store.nodes.size} procs` : "Connecting engine…"}
          </span>
        </div>
        <UpdateBanner />
      </div>
    </nav>
  );
}
