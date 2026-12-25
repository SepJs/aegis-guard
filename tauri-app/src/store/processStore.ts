import React, { createContext, useContext } from "react";
import type {
  AuditEntry,
  DebugEntry,
  NetworkAttackEvent,
  NetworkMetrics,
  ProcessNode,
  SystemMetrics,
  TelemetryEvent,
  ThreatIncident,
} from "../types";

export interface ProcEventPayload {
  id: string;
  kind: "spawned" | "exited" | "anomaly" | string;
  pid: number;
  ppid: number;
  uid: number;
  gid?: number;
  name: string;
  state?: string;
  state_label?: string;
  cpu_pct?: number;
  mem_rss_kb?: number;
  mem_pct?: number;
  threads?: number;
  fd_count?: number;
  io_read_bytes?: number;
  io_write_bytes?: number;
  cmdline: string[];
  exe?: string | null;
  cwd?: string | null;
  start_time?: number;
  ts: number | string;
  flagged?: boolean;
  children?: ProcessNode[];
  anomaly?: ProcessNode["anomaly"];
}

export interface ProcessStoreState {
  nodes: Map<number, ProcessNode>;
  anomalies: ProcessNode[];
  systemMetrics: SystemMetrics | null;
  netMetrics: NetworkMetrics | null;
  openCount: number;
  telemetry: TelemetryEvent[];
  incidents: ThreatIncident[];
  auditLogs: AuditEntry[];
  netAttacks: NetworkAttackEvent[];
  debugLogs: DebugEntry[];
  ipcConnected: boolean;
  ipcTransport: "tauri" | "sse" | "connecting";
  lastEventTs: number | null;
}

export type ProcessStoreAction =
  | { type: "SET_PROCESSES"; payload: ProcessNode[] }
  | { type: "HANDLE_PROC_SNAPSHOT"; payload: { tree: ProcessNode[]; metrics?: SystemMetrics } }
  | { type: "SET_SYSTEM_METRICS"; payload: SystemMetrics }
  | { type: "SET_NET_METRICS"; payload: NetworkMetrics }
  | { type: "HANDLE_PROC_EVENT"; payload: ProcEventPayload }
  | { type: "UPDATE_PROCESS"; payload: ProcessNode }
  | { type: "REMOVE_PROCESS"; payload: number }
  | { type: "SET_OPEN_COUNT"; payload: number }
  | { type: "SET_TELEMETRY"; payload: TelemetryEvent[] }
  | { type: "PUSH_TELEMETRY"; payload: TelemetryEvent }
  | { type: "SET_INCIDENTS"; payload: ThreatIncident[] }
  | { type: "PUSH_INCIDENT"; payload: ThreatIncident }
  | { type: "RESOLVE_INCIDENT"; payload: string }
  | { type: "RESOLVE_ALL_INCIDENTS" }
  | { type: "CLEAR_INCIDENTS" }
  | { type: "SET_AUDIT_LOGS"; payload: AuditEntry[] }
  | { type: "PUSH_AUDIT_LOG"; payload: AuditEntry }
  | { type: "SET_NET_ATTACKS"; payload: NetworkAttackEvent[] }
  | { type: "PUSH_NET_ATTACK"; payload: NetworkAttackEvent }
  | { type: "SET_DEBUG_LOGS"; payload: DebugEntry[] }
  | { type: "PUSH_DEBUG_LOG"; payload: DebugEntry }
  | {
      type: "SET_IPC_STATUS";
      payload: { connected: boolean; transport?: "tauri" | "sse" | "connecting" };
    };

export const initialStore: ProcessStoreState = {
  nodes: new Map(),
  anomalies: [],
  systemMetrics: null,
  netMetrics: null,
  openCount: 0,
  telemetry: [],
  incidents: [],
  auditLogs: [],
  netAttacks: [],
  debugLogs: [],
  ipcConnected: false,
  ipcTransport: "connecting",
  lastEventTs: null,
};

function flattenNodes(
  roots: ProcessNode[],
  map = new Map<number, ProcessNode>()
): Map<number, ProcessNode> {
  for (const node of roots) {
    map.set(node.pid, node);
    if (node.children && node.children.length > 0) {
      flattenNodes(node.children, map);
    }
  }
  return map;
}

function prependUniqueById<T extends { id: string }>(
  list: T[],
  item: T,
  maxItems = 500
): T[] {
  const filtered = list.filter((existing) => existing.id !== item.id);
  return [item, ...filtered].slice(0, maxItems);
}

const INCIDENT_DEDUP_WINDOW_MS = 10 * 60 * 1000;

function fastIncidentKey(inc: ThreatIncident): string {
  const rule = (inc.rule || "INC").toUpperCase();
  const proc = (inc.process || "unknown").toLowerCase();
  const pid = Number(inc.pid) || 0;
  return `${rule}:${proc}:${pid}`;
}

function fastParseTs(ts: string | number | undefined): number {
  if (typeof ts === "number") return ts;
  if (!ts) return 0;
  const num = Number(ts);
  if (Number.isFinite(num) && num > 1_000_000_000) return num;
  const parsed = Date.parse(String(ts));
  return Number.isNaN(parsed) ? 0 : parsed;
}

export function processReducer(
  state: ProcessStoreState,
  action: ProcessStoreAction
): ProcessStoreState {
  switch (action.type) {
    case "SET_PROCESSES": {
      const flatMap = flattenNodes(action.payload);
      const anomalies = Array.from(flatMap.values()).filter((n) => n.flagged);
      return {
        ...state,
        nodes: flatMap,
        anomalies,
      };
    }

    case "HANDLE_PROC_SNAPSHOT": {
      const flatMap = flattenNodes(action.payload.tree || []);
      const anomalies = Array.from(flatMap.values()).filter((n) => n.flagged);
      return {
        ...state,
        nodes: flatMap,
        anomalies,
        systemMetrics: action.payload.metrics ?? state.systemMetrics,
        lastEventTs: Date.now(),
      };
    }

    case "SET_SYSTEM_METRICS": {
      return {
        ...state,
        systemMetrics: action.payload,
      };
    }

    case "SET_NET_METRICS": {
      return {
        ...state,
        netMetrics: action.payload,
      };
    }

    case "HANDLE_PROC_EVENT": {
      const ev = action.payload;
      const nextMap = new Map(state.nodes);

      if (ev.kind === "exited") {
        const existing = nextMap.get(ev.pid);
        nextMap.delete(ev.pid);
        if (existing && nextMap.has(existing.ppid)) {
          const parent = nextMap.get(existing.ppid)!;
          nextMap.set(existing.ppid, {
            ...parent,
            children: parent.children.filter((c) => c.pid !== ev.pid),
          });
        }
      } else {
        const prevNode = nextMap.get(ev.pid);
        const flagged = Boolean(ev.flagged ?? ev.anomaly);
        const node: ProcessNode = {
          id: ev.id || `proc-${ev.pid}`,
          pid: ev.pid,
          ppid: ev.ppid,
          uid: ev.uid,
          gid: ev.gid,
          name: ev.name,
          state: ev.state ?? prevNode?.state,
          state_label: ev.state_label ?? prevNode?.state_label,
          cpu_pct: ev.cpu_pct ?? prevNode?.cpu_pct,
          mem_rss_kb: ev.mem_rss_kb ?? prevNode?.mem_rss_kb,
          mem_pct: ev.mem_pct ?? prevNode?.mem_pct,
          threads: ev.threads ?? prevNode?.threads,
          fd_count: ev.fd_count ?? prevNode?.fd_count,
          io_read_bytes: ev.io_read_bytes ?? prevNode?.io_read_bytes,
          io_write_bytes: ev.io_write_bytes ?? prevNode?.io_write_bytes,
          cmdline: ev.cmdline || [],
          exe: ev.exe ?? null,
          cwd: ev.cwd ?? null,
          start_time: ev.start_time,
          ts: ev.ts,
          flagged,
          anomaly: ev.anomaly ?? null,
          children: prevNode?.children || ev.children || [],
        };
        nextMap.set(ev.pid, node);

        if (node.ppid !== node.pid && nextMap.has(node.ppid)) {
          const parent = nextMap.get(node.ppid)!;
          const withoutDup = parent.children.filter((c) => c.pid !== node.pid);
          nextMap.set(node.ppid, {
            ...parent,
            children: [...withoutDup, node],
          });
        }
      }

      const anomalies = Array.from(nextMap.values()).filter((n) => n.flagged);
      return {
        ...state,
        nodes: nextMap,
        anomalies,
        lastEventTs: Date.now(),
      };
    }

    case "UPDATE_PROCESS": {
      const nextMap = new Map(state.nodes);
      nextMap.set(action.payload.pid, action.payload);
      const anomalies = Array.from(nextMap.values()).filter((n) => n.flagged);
      return {
        ...state,
        nodes: nextMap,
        anomalies,
        lastEventTs: Date.now(),
      };
    }

    case "REMOVE_PROCESS": {
      const nextMap = new Map(state.nodes);
      nextMap.delete(action.payload);
      const anomalies = Array.from(nextMap.values()).filter((n) => n.flagged);
      return {
        ...state,
        nodes: nextMap,
        anomalies,
        lastEventTs: Date.now(),
      };
    }

    case "SET_OPEN_COUNT": {
      return {
        ...state,
        openCount: action.payload,
      };
    }

    case "SET_TELEMETRY": {
      const seen = new Set<string>();
      const deduped: TelemetryEvent[] = [];
      for (const item of action.payload) {
        if (!item?.id || seen.has(item.id)) continue;
        seen.add(item.id);
        deduped.push(item);
        if (deduped.length >= 500) break;
      }
      return {
        ...state,
        telemetry: deduped,
      };
    }

    case "PUSH_TELEMETRY": {
      return {
        ...state,
        telemetry: prependUniqueById(state.telemetry, action.payload, 500),
        lastEventTs: Date.now(),
      };
    }

    case "SET_INCIDENTS": {
      const capped = action.payload.slice(0, 300);
      const open = capped.filter((i) => !i.resolved).length;
      return {
        ...state,
        incidents: capped,
        openCount: open,
      };
    }

    case "PUSH_INCIDENT": {
      const inc = action.payload;
      const now = Date.now();
      const key = fastIncidentKey(inc);
      const incTs = fastParseTs(inc.ts) || now;

      let matchIdx = -1;
      if (!inc.resolved) {
        const list = state.incidents;
        for (let i = 0; i < list.length; i++) {
          const existing = list[i];
          if (!existing || existing.resolved) continue;
          if (fastIncidentKey(existing) !== key) continue;
          const exTs = fastParseTs(existing.ts);
          if (exTs === 0 || Math.abs(incTs - exTs) < INCIDENT_DEDUP_WINDOW_MS) {
            matchIdx = i;
            break;
          }
        }
      }

      if (matchIdx !== -1) {
        const existing = state.incidents[matchIdx];
        const merged: ThreatIncident = {
          ...existing,
          risk_score: Math.max(Number(existing.risk_score) || 0, Number(inc.risk_score) || 0),
          ts: inc.ts || existing.ts,
          occurrence_count:
            (Number(existing.occurrence_count) || 1) + Math.max(1, Number(inc.occurrence_count) || 1),
        };
        const nextIncidents = state.incidents.slice();
        nextIncidents[matchIdx] = merged;
        if (matchIdx > 0) {
          nextIncidents.splice(matchIdx, 1);
          nextIncidents.unshift(merged);
        }
        return {
          ...state,
          incidents: nextIncidents,
          lastEventTs: now,
        };
      }

      const added: ThreatIncident = {
        ...inc,
        occurrence_count: Math.max(1, Number(inc.occurrence_count) || 1),
      };
      const nextIncidents = prependUniqueById(state.incidents, added, 300);
      let open = 0;
      for (let i = 0; i < nextIncidents.length; i++) {
        if (!nextIncidents[i].resolved) open++;
      }
      return {
        ...state,
        incidents: nextIncidents,
        openCount: open,
        lastEventTs: now,
      };
    }

    case "RESOLVE_INCIDENT": {
      let changed = false;
      let open = 0;
      const nextIncidents = state.incidents.map((inc) => {
        if (inc.id === action.payload) {
          if (!inc.resolved) changed = true;
          return inc.resolved ? inc : { ...inc, resolved: true };
        }
        if (!inc.resolved) open++;
        return inc;
      });
      return {
        ...state,
        incidents: nextIncidents,
        openCount: changed ? open : state.openCount,
        lastEventTs: Date.now(),
      };
    }

    case "RESOLVE_ALL_INCIDENTS": {
      return {
        ...state,
        incidents: state.incidents.map((inc) => ({ ...inc, resolved: true })),
        openCount: 0,
        lastEventTs: Date.now(),
      };
    }

    case "CLEAR_INCIDENTS": {
      return {
        ...state,
        incidents: [],
        openCount: 0,
        lastEventTs: Date.now(),
      };
    }

    case "SET_AUDIT_LOGS": {
      return {
        ...state,
        auditLogs: action.payload.slice(0, 500),
      };
    }

    case "PUSH_AUDIT_LOG": {
      return {
        ...state,
        auditLogs: prependUniqueById(state.auditLogs, action.payload, 500),
        lastEventTs: Date.now(),
      };
    }

    case "SET_NET_ATTACKS": {
      return {
        ...state,
        netAttacks: action.payload.slice(0, 200),
      };
    }

    case "PUSH_NET_ATTACK": {
      return {
        ...state,
        netAttacks: prependUniqueById(state.netAttacks, action.payload, 200),
        lastEventTs: Date.now(),
      };
    }

    case "SET_DEBUG_LOGS": {
      return {
        ...state,
        debugLogs: action.payload.slice(0, 300),
      };
    }

    case "PUSH_DEBUG_LOG": {
      return {
        ...state,
        debugLogs: prependUniqueById(state.debugLogs, action.payload, 300),
        lastEventTs: Date.now(),
      };
    }

    case "SET_IPC_STATUS": {
      return {
        ...state,
        ipcConnected: action.payload.connected,
        ipcTransport: action.payload.transport || state.ipcTransport,
      };
    }

    default:
      return state;
  }
}

export interface ProcessStoreContextValue {
  store: ProcessStoreState;
  dispatch: React.Dispatch<ProcessStoreAction>;
}

export const ProcessStoreContext = createContext<ProcessStoreContextValue>({
  store: initialStore,
  dispatch: () => undefined,
});

export function useProcessStore(): ProcessStoreContextValue {
  return useContext(ProcessStoreContext);
}
