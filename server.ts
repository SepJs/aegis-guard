import express, { Request, Response } from "express";
import { createServer as createViteServer } from "vite";
import http from "http";
import net from "net";
import path from "path";
import fs from "fs";
import os from "os";
import crypto from "crypto";
import { execSync } from "child_process";
import {
  VIRUS_SIGNATURES,
  calculateShannonEntropy,
  toBufferFromArg,
  detectFileFormat,
  scanBytesWithEngine,
  scanProcessForMalware,
  evaluateProcessRules,
  evaluateCommandDryRun,
  shouldPromoteToIncident,
  isAegisSelfProcess,
  isAegisOwnSourceFile,
  isValidIpAddress,
  isValidCidr,
  matchThreatIntel,
  analyzeUrlOrLink,
  computeAuditEntryDigest,
  verifyAuditChainEntries,
  compareSemver,
  isSafeGithubDownloadUrl,
  selectReleaseAssetForPlatform,
  NotificationGate,
  DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS,
  MAX_STORED_INCIDENTS,
  type ConnectedDevice,
  parseLsblkDevices,
  parseProcMounts,
  isProtectedSystemMount,
  isSuspiciousDeviceFilename,
  classifyDeviceRisk,
  IncidentEngine,
  LruScanCache,
  analyzeDnsDomain,
  analyzeBeaconTiming,
  correlateIncidentChain,
  mapRuleToMitreTactic,
  APP_VERSION_BASE,
  ENGINE_VERSION_BASE,
  SIGNATURE_DB_VERSION,
  VERSION_POLICY,
  DEFAULT_AUTO_UPDATE_POLICY,
  parseSha256Sums,
  verifyBufferSha256,
  planPlatformUpdateInstall,
  loadRulePacksFromDir,
  probeBetaKernelSensor,
  type UpdateChannel,
} from "./server-security";

const RULES_DIR = path.join(process.cwd(), "rules");
let activeRulePack = loadRulePacksFromDir(RULES_DIR);
let lastRuleReloadTs = Date.now();

const APP_VERSION = APP_VERSION_BASE;
const ENGINE_VERSION = ENGINE_VERSION_BASE;

const app = express();
const server = http.createServer(app);
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: "25mb" }));

// -------------------------------------------------------------
// Live System Directories & Persistent Storage Paths
// -------------------------------------------------------------
function resolveDataDir(): string {
  const candidates = [
    process.env.AEGIS_DATA_DIR,
    process.platform === "win32"
      ? path.join(process.env.LOCALAPPDATA || os.tmpdir(), "Aegis-Guard", "data")
      : path.join(os.tmpdir(), "aegis_guard_data"),
    path.join(os.homedir(), ".local", "share", "aegis-guard"),
  ].filter(Boolean) as string[];

  for (const candidate of candidates) {
    try {
      if (!fs.existsSync(candidate)) fs.mkdirSync(candidate, { recursive: true });
      fs.accessSync(candidate, fs.constants.W_OK);
      return candidate;
    } catch {}
  }
  return path.join(os.tmpdir(), `aegis_guard_${process.getuid ? process.getuid() : process.pid}`);
}

const DATA_DIR = resolveDataDir();
const QUARANTINE_DIR = path.join(DATA_DIR, "quarantine");
const SANDBOX_DIR = path.join(DATA_DIR, "sandbox");
const LEGACY_SAMPLES_DIR = path.join(DATA_DIR, "samples");
const AUDIT_FILE = path.join(DATA_DIR, "audit_chain.json");
const INCIDENTS_FILE = path.join(DATA_DIR, "incidents.json");
const WHITELIST_FILE = path.join(DATA_DIR, "trusted_apps.json");
const MALWARE_RESULTS_FILE = path.join(DATA_DIR, "malware_results.json");
const AUTO_PRUNE_FILE = path.join(DATA_DIR, "auto_prune_config.json");
const NET_CONFIG_FILE = path.join(DATA_DIR, "net_defense_config.json");
const SYSTEM_SETTINGS_FILE = path.join(DATA_DIR, "system_settings.json");
const CUSTOM_IOCS_FILE = path.join(DATA_DIR, "custom_iocs.json");
const CANARIES_FILE = path.join(DATA_DIR, "canaries.json");
const DEVICE_SCANS_FILE = path.join(DATA_DIR, "device_scans.json");

for (const dir of [DATA_DIR, QUARANTINE_DIR, SANDBOX_DIR]) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}
try {
  if (fs.existsSync(LEGACY_SAMPLES_DIR) && fs.readdirSync(LEGACY_SAMPLES_DIR).length === 0) {
    fs.rmdirSync(LEGACY_SAMPLES_DIR);
  }
} catch {}

// -------------------------------------------------------------
// Real Threat Intel Feed Loader (Bundled + Persisted Custom IOCs)
// -------------------------------------------------------------
interface ThreatIntelEntry {
  id?: string;
  ioc: string;
  kind: string;
  feed: string;
  threat_type: string;
  confidence: number;
  added_ts?: number;
}

let bundledThreatIntelFeed: ThreatIntelEntry[] = [];
let customThreatIntelFeed: ThreatIntelEntry[] = [];
let threatIntelFeed: ThreatIntelEntry[] = [];

function syncCombinedThreatFeed() {
  threatIntelFeed = [...customThreatIntelFeed, ...bundledThreatIntelFeed];
}

function loadThreatIntelFeed() {
  const feedPath = path.resolve(process.cwd(), "crates/threat-intel/src/bundled_feed.json");
  try {
    if (fs.existsSync(feedPath)) {
      bundledThreatIntelFeed = JSON.parse(fs.readFileSync(feedPath, "utf8"));
    }
  } catch (err) {
    console.warn("Could not load bundled_feed.json:", err);
  }
  customThreatIntelFeed = readJson<ThreatIntelEntry[]>(CUSTOM_IOCS_FILE, []);
  syncCombinedThreatFeed();
}
loadThreatIntelFeed();

// -------------------------------------------------------------
// SSE Real-time Event Broadcaster
// -------------------------------------------------------------
const sseClients = new Set<Response>();

function broadcastSse(event: string, payload: any) {
  const data = JSON.stringify({ event, payload });
  for (const client of sseClients) {
    try {
      client.write(`event: ${event}\ndata: ${data}\n\n`);
    } catch {
      sseClients.delete(client);
    }
  }
}

app.get("/api/events", (req: Request, res: Response) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders();
  sseClients.add(res);

  req.on("close", () => {
    sseClients.delete(res);
  });
});

// -------------------------------------------------------------
// Persistent JSON Helpers
// -------------------------------------------------------------
function readJson<T>(filePath: string, fallback: T): T {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
    }
  } catch {}
  return fallback;
}

function writeJson(filePath: string, data: any) {
  const tmpPath = `${filePath}.tmp`;
  try {
    const serialized = JSON.stringify(data);
    fs.writeFileSync(tmpPath, serialized);
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    console.warn(`Failed writing ${filePath}:`, err);
  }
}

const pendingDebouncedWrites = new Map<string, ReturnType<typeof setTimeout>>();
function scheduleWriteJson(filePath: string, getData: () => any, delayMs = 750) {
  if (pendingDebouncedWrites.has(filePath)) return;
  const timer = setTimeout(async () => {
    pendingDebouncedWrites.delete(filePath);
    const tmpPath = `${filePath}.tmp`;
    try {
      const serialized = JSON.stringify(getData());
      await fs.promises.writeFile(tmpPath, serialized);
      await fs.promises.rename(tmpPath, filePath);
    } catch (err) {
      try {
        await fs.promises.unlink(tmpPath);
      } catch {}
      console.warn(`Failed async write ${filePath}:`, err);
    }
  }, delayMs);
  pendingDebouncedWrites.set(filePath, timer);
}

// -------------------------------------------------------------
// Real Cryptographic Tamper-Evident Audit Log (SHA-256)
// -------------------------------------------------------------
interface RealAuditEntry {
  id: string;
  action: string;
  pid: number;
  process: string;
  incident_id: string | null;
  note: string;
  status: string;
  outcome: string | null;
  ts_before: number;
  ts_after: number | null;
  prev_digest: string;
  digest: string;
}

function loadAuditLog(): RealAuditEntry[] {
  const existing = readJson<RealAuditEntry[]>(AUDIT_FILE, []);
  if (existing.length > 0) return existing;

  const ts = Date.now();
  const prev = "0000000000000000000000000000000000000000000000000000000000000000";
  const digest = computeAuditEntryDigest(prev, "KERNEL_ARM", process.pid, "aegis-engine", ts);
  const init: RealAuditEntry[] = [
    {
      id: `audit-${ts}`,
      action: "KERNEL_ARM",
      pid: process.pid,
      process: "aegis-engine",
      incident_id: null,
      note: "Aegis-Guard live Linux /proc & socket inspection engine initialized",
      status: "success",
      outcome: "Real-time kernel /proc watcher, /proc/net socket sniffer, and fs.watch canary monitor armed.",
      ts_before: ts,
      ts_after: Date.now(),
      prev_digest: prev,
      digest,
    },
  ];
  writeJson(AUDIT_FILE, init);
  return init;
}

function recordAuditAction(
  action: string,
  pid: number,
  processName: string,
  note: string,
  incidentId?: string | null,
  status = "success",
  outcome?: string
): RealAuditEntry {
  const log = loadAuditLog();
  const prev = log[log.length - 1];
  const prev_digest = prev ? prev.digest : "0000000000000000000000000000000000000000000000000000000000000000";

  const ts_before = Date.now();
  const chainActive = systemSettings.tamper_proof_audit !== false;
  const digest = chainActive
    ? computeAuditEntryDigest(prev_digest, action, pid, processName, ts_before)
    : `UNSIGNED-${ts_before.toString(16)}`;

  const entry: RealAuditEntry = {
    id: `audit-${ts_before}-${Math.random().toString(36).slice(2, 6)}`,
    action,
    pid,
    process: processName,
    incident_id: incidentId || null,
    note,
    status,
    outcome: outcome || `Defense action ${action} verified & appended to SHA-256 audit chain.`,
    ts_before,
    ts_after: Date.now(),
    prev_digest,
    digest,
  };

  log.push(entry);
  writeJson(AUDIT_FILE, log);
  broadcastSse("audit-entry", entry);
  return entry;
}

// -------------------------------------------------------------
// Live Stores (Backed by Real System Monitoring & Disk Persistence)
// -------------------------------------------------------------
const rawIncidentsOnDisk = readJson<any[]>(INCIDENTS_FILE, []);
const incidentEngine = new IncidentEngine<any>({
  cooldownMs: DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS,
  maxItems: MAX_STORED_INCIDENTS,
  stormMaxPerSec: 250,
  initial: rawIncidentsOnDisk,
});
let incidentsStore: any[] = incidentEngine.getAll();
if (incidentsStore.length !== rawIncidentsOnDisk.length) {
  writeJson(INCIDENTS_FILE, incidentsStore);
}
const fileScanCache = new LruScanCache<any>(2048, 15 * 60 * 1000);
const beaconHistory = new Map<string, number[]>();
const telemetryStore: any[] = [];
const debugLogStore: any[] = [];
const dnsQueriesStore: any[] = [];
const networkAttacksStore: any[] = [];
const malwareResultsStore: any[] = readJson<any[]>(MALWARE_RESULTS_FILE, []);
let deviceScanHistory: any[] = readJson<any[]>(DEVICE_SCANS_FILE, []);
let trustedAppsStore: any[] = readJson<any[]>(WHITELIST_FILE, []);

let netDefenseConfig = readJson<any>(NET_CONFIG_FILE, {
  ids_enabled: true,
  auto_drop_attackers: true,
  auto_block_c2: true,
  sniffing_detection_active: true,
  anti_port_scan_filter: true,
  port_scan_threshold: 20,
  syn_flood_protection: true,
  dns_tunneling_guard: true,
  capture_interface: "eth0 / lo (Linux /proc/net)",
  blocked_ip_list: [] as string[],
});

let autoPruneConfig = readJson<any>(AUTO_PRUNE_FILE, {
  enabled: true,
  retention_days: 14,
  max_debug_entries: 100,
  clean_temp_files: true,
  clean_sandbox_artifacts: true,
  clean_pcap_buffers: true,
  interval_hours: 6,
  last_pruned_ts: null as number | null,
});

let systemSettings = readJson<{
  process_inspection_enabled: boolean;
  active_kill_enabled: boolean;
  net_admin_enabled: boolean;
  tamper_proof_audit: boolean;
  auto_update_enabled: boolean;
  auto_apply_updates?: boolean;
  auto_update_channel?: UpdateChannel;
  auto_update_interval_hours?: number;
  realtime_av_enabled: boolean;
  auto_remediation_enabled?: boolean;
  desktop_notifications_enabled?: boolean;
}>(SYSTEM_SETTINGS_FILE, {
  process_inspection_enabled: true,
  active_kill_enabled: true,
  net_admin_enabled: true,
  tamper_proof_audit: true,
  auto_update_enabled: DEFAULT_AUTO_UPDATE_POLICY.auto_update_enabled,
  auto_apply_updates: DEFAULT_AUTO_UPDATE_POLICY.auto_apply_updates,
  auto_update_channel: DEFAULT_AUTO_UPDATE_POLICY.channel,
  auto_update_interval_hours: DEFAULT_AUTO_UPDATE_POLICY.check_interval_hours,
  realtime_av_enabled: true,
  auto_remediation_enabled: false,
  desktop_notifications_enabled: true,
});
if (systemSettings.desktop_notifications_enabled === undefined) {
  systemSettings.desktop_notifications_enabled = true;
}
if (systemSettings.auto_apply_updates === undefined) {
  systemSettings.auto_apply_updates = DEFAULT_AUTO_UPDATE_POLICY.auto_apply_updates;
}
if (!systemSettings.auto_update_channel) {
  systemSettings.auto_update_channel = DEFAULT_AUTO_UPDATE_POLICY.channel;
}
if (!systemSettings.auto_update_interval_hours || systemSettings.auto_update_interval_hours < 1) {
  systemSettings.auto_update_interval_hours = DEFAULT_AUTO_UPDATE_POLICY.check_interval_hours;
}

let autoUpdateEnabled = systemSettings.auto_update_enabled;
let autoRemediationEnabled = Boolean(systemSettings.auto_remediation_enabled);
let lastPrunedTs: number | null = autoPruneConfig.last_pruned_ts ?? null;
let filesScannedCount = malwareResultsStore.length;
let threatsBlockedCount = incidentsStore.filter((i: any) => !i.resolved).length;

const anomalyNotifier = new NotificationGate({
  cooldownMs: 5 * 60 * 1000,
  minGapMs: 12 * 1000,
  windowMs: 60 * 1000,
  maxPerWindow: 3,
  startupGraceMs: 10 * 1000,
  allowedSeverities: ["high", "critical"],
});

const netAttackNotifier = new NotificationGate({
  cooldownMs: 5 * 60 * 1000,
  minGapMs: 12 * 1000,
  windowMs: 60 * 1000,
  maxPerWindow: 3,
  startupGraceMs: 10 * 1000,
  allowedSeverities: ["high", "critical"],
});

function recomputeThreatsBlocked() {
  threatsBlockedCount = incidentEngine.countOpen();
}

let telemetrySeq = 0;

function pushTelemetry(ev: any) {
  telemetrySeq += 1;
  let id = typeof ev?.id === "string" && ev.id.trim() ? ev.id.trim() : `tel-${Date.now()}-${telemetrySeq}`;
  if (telemetryStore.some((item) => item?.id === id)) {
    id = `${id}-${telemetrySeq}`;
  }
  const normalized = id === ev?.id ? ev : { ...ev, id };
  telemetryStore.unshift(normalized);
  if (telemetryStore.length > 300) telemetryStore.length = 300;
  broadcastSse("telemetry-event", normalized);
}

function pushDebug(entry: any) {
  debugLogStore.unshift(entry);
  if (debugLogStore.length > 300) debugLogStore.length = 300;
  broadcastSse("debug-entry", entry);
}

function scheduleWriteIncidents() {
  scheduleWriteJson(INCIDENTS_FILE, () => incidentEngine.getAll(), 900);
}

function flushIncidentsNow() {
  const pending = pendingDebouncedWrites.get(INCIDENTS_FILE);
  if (pending) {
    clearTimeout(pending);
    pendingDebouncedWrites.delete(INCIDENTS_FILE);
  }
  incidentsStore = incidentEngine.getAll();
  writeJson(INCIDENTS_FILE, incidentsStore);
}

function pushIncident(inc: any) {
  const enriched = inc.mitre_tactic
    ? inc
    : { ...inc, mitre_tactic: mapRuleToMitreTactic(inc.rule, inc.kind) };
  const result = incidentEngine.upsert(enriched);
  incidentsStore = incidentEngine.getAll();
  if (result.stormLimited) return;
  recomputeThreatsBlocked();
  scheduleWriteIncidents();

  // Never spam SSE or notification banners for deduplicated repeats
  if (result.deduplicated) return;

  const notifyEnabled = systemSettings.desktop_notifications_enabled !== false;
  const key = `${result.item?.rule || "INC"}:${result.item?.process || "unknown"}:${result.item?.pid ?? 0}`;
  const decision = anomalyNotifier.evaluate(key, String(result.item?.severity || "medium"), notifyEnabled);
  if (decision.allowed) {
    broadcastSse(
      "anomaly",
      decision.suppressedCount > 0
        ? { ...result.item, suppressed_count: decision.suppressedCount }
        : result.item
    );
  }
}

function pushDnsQuery(q: any) {
  const now = Date.now();
  const domain = String(q.query || q.domain || "").trim();
  // Avoid duplicate spamming within short window
  const recent = dnsQueriesStore[0];
  if (recent && recent.query === domain && recent.process_name === q.process_name && now - Number(recent.ts) < 5000) {
    return;
  }

  let entry = q;
  if (domain) {
    const verdict = analyzeDnsDomain(domain);
    entry = {
      ...q,
      entropy: verdict.entropy,
      is_dga: verdict.is_dga,
      is_tunnel: verdict.is_tunnel,
      risk_score: Math.max(Number(q.risk_score) || 0, verdict.risk_score),
    };
    if (verdict.risk_score >= 70 && netDefenseConfig.dns_tunneling_guard !== false) {
      pushIncident({
        id: `inc-dns-${now}-${Math.random().toString(36).slice(2, 6)}`,
        kind: "network_anomaly",
        severity: verdict.risk_score >= 90 ? "critical" : "high",
        risk_score: verdict.risk_score,
        pid: Number(q.pid) || 0,
        ppid: 1,
        process: String(q.process_name || "dns-resolver"),
        cmdline: [domain],
        exe_path: null,
        rule: "NET-009",
        confidence: verdict.risk_score >= 85 ? "high" : "medium",
        reason: `DNS ${verdict.is_tunnel ? "tunneling" : "DGA"} detected for '${domain}' (${verdict.reasons.join(", ")}).`,
        ancestors: [],
        ts: new Date(now).toISOString(),
        resolved: false,
        digest: crypto.createHash("sha256").update(`NET-009:${domain}`).digest("hex"),
        mitre_tactic: "Command and Control",
        mitre_technique: "T1071.004",
        flags: verdict.reasons,
      });
    }
    // Track periodic DNS callback intervals for C2 beacon detection
    if (q.process_name && domain) {
      const bKey = `${String(q.process_name).toLowerCase()}:${domain.toLowerCase()}`;
      const arr = beaconHistory.get(bKey) || [];
      arr.push(now);
      if (arr.length > 16) arr.shift();
      beaconHistory.set(bKey, arr);
      if (beaconHistory.size > 512) {
        const oldestKey = beaconHistory.keys().next().value;
        if (oldestKey !== undefined) beaconHistory.delete(oldestKey);
      }
      if (arr.length >= 6) {
        const bv = analyzeBeaconTiming(arr);
        if (bv.is_beacon && bv.confidence >= 70) {
          pushIncident({
            id: `inc-bcn-${now}-${Math.random().toString(36).slice(2, 6)}`,
            kind: "c2_beacon",
            severity: "high",
            risk_score: Math.min(95, bv.confidence),
            pid: Number(q.pid) || 0,
            ppid: 1,
            process: String(q.process_name || "unknown"),
            cmdline: [domain],
            exe_path: null,
            rule: "NET-010",
            confidence: "high",
            reason: `Periodic C2 beacon pattern detected to '${domain}' (mean ${Math.round(bv.mean_interval_ms / 1000)}s, jitter CV=${bv.jitter_cv}).`,
            ancestors: [],
            ts: new Date(now).toISOString(),
            resolved: false,
            digest: crypto.createHash("sha256").update(`NET-010:${bKey}`).digest("hex"),
            mitre_tactic: "Command and Control",
            mitre_technique: "T1071",
            flags: ["BEACON_PERIODIC", `JITTER_CV:${bv.jitter_cv}`],
          });
        }
      }
    }
  }

  dnsQueriesStore.unshift(entry);
  if (dnsQueriesStore.length > 200) dnsQueriesStore.length = 200;
}

// -------------------------------------------------------------
// Live Kernel /proc Process Inspector, System Metrics & Socket Mapper
// -------------------------------------------------------------
interface ProcessRaw {
  pid: number;
  ppid: number;
  uid: number;
  gid: number;
  name: string;
  cmdline: string[];
  exe: string | null;
  cwd: string | null;
  start_time: number;
  state: string;
  state_label: string;
  cpu_ticks: number;
  cpu_pct: number;
  mem_rss_kb: number;
  mem_pct: number;
  threads: number;
  fd_count: number;
  io_read_bytes: number;
  io_write_bytes: number;
}

interface SystemMetrics {
  cpu_pct: number;
  mem_total_mb: number;
  mem_used_mb: number;
  mem_available_mb: number;
  mem_pct: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  total_procs: number;
  total_threads: number;
  state_counts: {
    running: number;
    sleeping: number;
    disk_wait: number;
    zombie: number;
    stopped: number;
    idle: number;
  };
  ts: number;
}

const STATE_LABELS: Record<string, string> = {
  R: "Running",
  S: "Sleeping",
  D: "Disk Wait",
  Z: "Zombie",
  T: "Stopped",
  t: "Traced",
  I: "Idle",
};

let prevTotalCpuTicks = 0;
let prevIdleCpuTicks = 0;
let lastCpuSampleMs = 0;
let lastCpuDelta = 0;
let cachedSysCpuPct = 0;
const prevProcCpuTicks = new Map<number, number>();
const cachedProcCpuPct = new Map<number, number>();
let latestSystemMetrics: SystemMetrics = {
  cpu_pct: 0,
  mem_total_mb: 0,
  mem_used_mb: 0,
  mem_available_mb: 0,
  mem_pct: 0,
  load_1m: 0,
  load_5m: 0,
  load_15m: 0,
  total_procs: 0,
  total_threads: 0,
  state_counts: { running: 0, sleeping: 0, disk_wait: 0, zombie: 0, stopped: 0, idle: 0 },
  ts: Date.now(),
};

function readHostCpuMemLoad(): {
  shouldSampleCpu: boolean;
  cpuDelta: number;
  sysCpuPct: number;
  memTotalKb: number;
  memAvailableKb: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
} {
  const nowMs = Date.now();
  const shouldSampleCpu = lastCpuSampleMs === 0 || nowMs - lastCpuSampleMs >= 900;

  if (shouldSampleCpu) {
    let totalTicks = 0;
    let idleTicks = 0;
    try {
      const statLine = fs.readFileSync("/proc/stat", "utf8").split("\n")[0] || "";
      // Linux /proc/stat: user nice system idle iowait irq softirq steal (first 8 columns; guest/guest_nice are subsets)
      const nums = statLine
        .trim()
        .split(/\s+/)
        .slice(1, 9)
        .map((n) => parseInt(n, 10) || 0);
      if (nums.length >= 4) {
        totalTicks = nums.reduce((a, b) => a + b, 0);
        idleTicks = (nums[3] || 0) + (nums[4] || 0);
      }
    } catch {}

    if (prevTotalCpuTicks > 0 && totalTicks > prevTotalCpuTicks) {
      const cpuDelta = Math.max(1, totalTicks - prevTotalCpuTicks);
      const idleDelta = Math.max(0, Math.min(cpuDelta, idleTicks - prevIdleCpuTicks));
      cachedSysCpuPct = parseFloat(
        Math.max(0, Math.min(100, ((cpuDelta - idleDelta) / cpuDelta) * 100)).toFixed(1)
      );
      lastCpuDelta = cpuDelta;
    } else if (lastCpuDelta <= 0) {
      lastCpuDelta = 1;
    }
    prevTotalCpuTicks = totalTicks;
    prevIdleCpuTicks = idleTicks;
    lastCpuSampleMs = nowMs;
  }

  let memTotalKb = Math.round(os.totalmem() / 1024);
  let memAvailableKb = Math.round(os.freemem() / 1024);
  try {
    const meminfo = fs.readFileSync("/proc/meminfo", "utf8");
    for (const line of meminfo.split("\n")) {
      if (line.startsWith("MemTotal:")) memTotalKb = parseInt(line.replace(/\D+/g, ""), 10) || memTotalKb;
      else if (line.startsWith("MemAvailable:")) memAvailableKb = parseInt(line.replace(/\D+/g, ""), 10) || memAvailableKb;
    }
  } catch {}

  let load_1m = 0;
  let load_5m = 0;
  let load_15m = 0;
  try {
    const parts = fs.readFileSync("/proc/loadavg", "utf8").trim().split(/\s+/);
    load_1m = parseFloat(parts[0]) || 0;
    load_5m = parseFloat(parts[1]) || 0;
    load_15m = parseFloat(parts[2]) || 0;
  } catch {}

  return {
    shouldSampleCpu,
    cpuDelta: lastCpuDelta,
    sysCpuPct: cachedSysCpuPct,
    memTotalKb,
    memAvailableKb,
    load_1m,
    load_5m,
    load_15m,
  };
}

function isWhitelistedProcess(p: ProcessRaw): { trusted: boolean; reason?: string } {
  const exeLower = (p.exe || "").toLowerCase();
  const nameLower = p.name.toLowerCase();
  for (const appEntry of trustedAppsStore) {
    const tPath = (appEntry.path || "").toLowerCase();
    const tName = (appEntry.name || "").toLowerCase();
    if ((tPath && exeLower && exeLower === tPath) || (tName && nameLower === tName)) {
      return { trusted: true, reason: `User Safeguard Whitelist: ${appEntry.name || appEntry.path}` };
    }
  }
  return { trusted: false };
}

function parseLinuxProcesses(): { procs: ProcessRaw[]; inodeToProc: Map<string, ProcessRaw>; metrics: SystemMetrics } {
  const procs: ProcessRaw[] = [];
  const inodeToProc = new Map<string, ProcessRaw>();
  const host = readHostCpuMemLoad();

  const stateCounts = { running: 0, sleeping: 0, disk_wait: 0, zombie: 0, stopped: 0, idle: 0 };
  let totalThreads = 0;

  try {
    const entries = fs.readdirSync("/proc");
    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = parseInt(entry, 10);
      try {
        let ppid = 0;
        let uid = 0;
        let gid = 0;
        let name = `proc-${pid}`;
        let state = "S";
        let mem_rss_kb = 0;
        let threads = 1;
        let start_time = Date.now();
        let cpu_ticks = 0;

        const statusPath = `/proc/${pid}/status`;
        if (fs.existsSync(statusPath)) {
          const statusTxt = fs.readFileSync(statusPath, "utf8");
          for (const line of statusTxt.split("\n")) {
            if (line.startsWith("Name:")) name = line.substring(5).trim();
            else if (line.startsWith("PPid:")) ppid = parseInt(line.substring(5).trim(), 10) || 0;
            else if (line.startsWith("Uid:")) uid = parseInt(line.substring(4).trim().split(/\s+/)[0], 10) || 0;
            else if (line.startsWith("Gid:")) gid = parseInt(line.substring(4).trim().split(/\s+/)[0], 10) || 0;
            else if (line.startsWith("State:")) state = line.substring(6).trim().charAt(0) || "S";
            else if (line.startsWith("VmRSS:")) mem_rss_kb = parseInt(line.substring(6).trim().split(/\s+/)[0], 10) || 0;
            else if (line.startsWith("Threads:")) threads = parseInt(line.substring(8).trim(), 10) || 1;
          }
        }

        // Read utime + stime ticks from /proc/[pid]/stat for real CPU%
        try {
          const statRaw = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
          const closeIdx = statRaw.lastIndexOf(")");
          if (closeIdx > 0) {
            const fields = statRaw.slice(closeIdx + 2).trim().split(/\s+/);
            if (!state && fields[0]) state = fields[0].charAt(0);
            const utime = parseInt(fields[11] || "0", 10) || 0;
            const stime = parseInt(fields[12] || "0", 10) || 0;
            cpu_ticks = utime + stime;
          }
        } catch {}

        try {
          const statInfo = fs.statSync(`/proc/${pid}`);
          start_time = statInfo.ctimeMs || statInfo.mtimeMs || Date.now();
        } catch {}

        let io_read_bytes = 0;
        let io_write_bytes = 0;
        try {
          const ioTxt = fs.readFileSync(`/proc/${pid}/io`, "utf8");
          for (const line of ioTxt.split("\n")) {
            if (line.startsWith("read_bytes:")) io_read_bytes = parseInt(line.slice(11).trim(), 10) || 0;
            else if (line.startsWith("write_bytes:")) io_write_bytes = parseInt(line.slice(12).trim(), 10) || 0;
          }
        } catch {}

        let cpu_pct = cachedProcCpuPct.get(pid) ?? 0;
        if (host.shouldSampleCpu) {
          const prevTicks = prevProcCpuTicks.get(pid);
          const procDelta = prevTicks !== undefined ? Math.max(0, cpu_ticks - prevTicks) : 0;
          prevProcCpuTicks.set(pid, cpu_ticks);
          cpu_pct =
            prevTicks !== undefined && host.cpuDelta > 0
              ? parseFloat(Math.min(100, (procDelta / host.cpuDelta) * 100).toFixed(1))
              : 0;
          cachedProcCpuPct.set(pid, cpu_pct);
        } else if (!prevProcCpuTicks.has(pid)) {
          prevProcCpuTicks.set(pid, cpu_ticks);
        }
        const mem_pct = host.memTotalKb > 0 ? parseFloat(((mem_rss_kb / host.memTotalKb) * 100).toFixed(2)) : 0;

        let cmdline: string[] = [];
        const cmdPath = `/proc/${pid}/cmdline`;
        if (fs.existsSync(cmdPath)) {
          cmdline = fs.readFileSync(cmdPath).toString().split("\0").filter(Boolean);
        }
        if (cmdline.length === 0) cmdline = [name];

        let exe: string | null = null;
        try {
          exe = fs.readlinkSync(`/proc/${pid}/exe`);
        } catch {}

        let cwd: string | null = null;
        try {
          cwd = fs.readlinkSync(`/proc/${pid}/cwd`);
        } catch {}

        let fd_count = 0;
        const sockInodes: string[] = [];
        try {
          const fds = fs.readdirSync(`/proc/${pid}/fd`);
          fd_count = fds.length;
          for (const fd of fds) {
            try {
              const link = fs.readlinkSync(`/proc/${pid}/fd/${fd}`);
              if (link.startsWith("socket:[") && link.endsWith("]")) {
                sockInodes.push(link.slice(8, -1));
              }
            } catch {}
          }
        } catch {}

        const state_label = STATE_LABELS[state] || `State(${state})`;
        totalThreads += threads;
        if (state === "R") stateCounts.running++;
        else if (state === "S") stateCounts.sleeping++;
        else if (state === "D") stateCounts.disk_wait++;
        else if (state === "Z") stateCounts.zombie++;
        else if (state === "T" || state === "t") stateCounts.stopped++;
        else stateCounts.idle++;

        const procObj: ProcessRaw = {
          pid,
          ppid,
          uid,
          gid,
          name,
          cmdline,
          exe,
          cwd,
          start_time,
          state,
          state_label,
          cpu_ticks,
          cpu_pct,
          mem_rss_kb,
          mem_pct,
          threads,
          fd_count,
          io_read_bytes,
          io_write_bytes,
        };
        procs.push(procObj);
        for (const inode of sockInodes) {
          inodeToProc.set(inode, procObj);
        }
      } catch {
        // Process exited concurrently
      }
    }
  } catch (err) {
    console.error("Failed to read /proc:", err);
  }

  // Clean up exited PIDs from CPU caches
  const liveSet = new Set(procs.map((p) => p.pid));
  for (const oldPid of prevProcCpuTicks.keys()) {
    if (!liveSet.has(oldPid)) {
      prevProcCpuTicks.delete(oldPid);
      cachedProcCpuPct.delete(oldPid);
    }
  }

  const memTotalMb = Math.round(host.memTotalKb / 1024);
  const memAvailMb = Math.round(host.memAvailableKb / 1024);
  const memUsedMb = Math.max(0, memTotalMb - memAvailMb);
  const memPct = memTotalMb > 0 ? parseFloat(((memUsedMb / memTotalMb) * 100).toFixed(1)) : 0;

  const metrics: SystemMetrics = {
    cpu_pct: host.sysCpuPct,
    mem_total_mb: memTotalMb,
    mem_used_mb: memUsedMb,
    mem_available_mb: memAvailMb,
    mem_pct: memPct,
    load_1m: host.load_1m,
    load_5m: host.load_5m,
    load_15m: host.load_15m,
    total_procs: procs.length,
    total_threads: totalThreads,
    state_counts: stateCounts,
    ts: Date.now(),
  };
  latestSystemMetrics = metrics;

  return { procs, inodeToProc, metrics };
}

function collectSocketInodeMap(): Map<string, { pid: number; name: string }> {
  const inodeMap = new Map<string, { pid: number; name: string }>();
  try {
    for (const entry of fs.readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = parseInt(entry, 10);
      try {
        let name = `proc-${pid}`;
        try {
          name = fs.readFileSync(`/proc/${pid}/comm`, "utf8").trim() || name;
        } catch {}
        const fds = fs.readdirSync(`/proc/${pid}/fd`);
        for (const fd of fds) {
          try {
            const link = fs.readlinkSync(`/proc/${pid}/fd/${fd}`);
            if (link.startsWith("socket:[") && link.endsWith("]")) {
              inodeMap.set(link.slice(8, -1), { pid, name });
            }
          } catch {}
        }
      } catch {}
    }
  } catch {}
  return inodeMap;
}

// Process evaluation rules are provided by ./server-security.ts (anti-false-positive calibrated).

function buildProcessTree(procs: ProcessRaw[]): any[] {
  const procByPid = new Map<number, ProcessRaw>();
  for (const p of procs) procByPid.set(p.pid, p);

  const map = new Map<number, any>();
  for (const p of procs) {
    let anomaly = evaluateProcessRules(p, procByPid);
    if (anomaly) {
      const wl = isWhitelistedProcess(p);
      if (wl.trusted) {
        anomaly = null;
      }
    }

    map.set(p.pid, {
      id: `proc-${p.pid}`,
      pid: p.pid,
      ppid: p.ppid,
      uid: p.uid,
      gid: p.gid,
      name: p.name,
      state: p.state,
      state_label: p.state_label,
      cpu_pct: p.cpu_pct,
      mem_rss_kb: p.mem_rss_kb,
      mem_pct: p.mem_pct,
      threads: p.threads,
      fd_count: p.fd_count,
      io_read_bytes: p.io_read_bytes,
      io_write_bytes: p.io_write_bytes,
      cmdline: p.cmdline,
      exe: p.exe,
      cwd: p.cwd,
      start_time: p.start_time,
      ts: p.start_time,
      flagged: shouldPromoteToIncident(anomaly) || Number(anomaly?.risk_score || 0) >= 60,
      children: [],
      anomaly,
    });
  }

  const roots: any[] = [];
  for (const node of map.values()) {
    if (map.has(node.ppid) && node.ppid !== node.pid) {
      map.get(node.ppid).children.push(node);
    } else {
      roots.push(node);
    }
  }
  return roots.sort((a, b) => a.pid - b.pid);
}

// -------------------------------------------------------------
// Live Network Interfaces (/proc/net/dev), ARP (/proc/net/arp) & Sockets
// -------------------------------------------------------------
function readProcNetDev(): {
  total_tx_bytes: number;
  total_rx_bytes: number;
  interfaces: Array<{ iface: string; rx_bytes: number; rx_packets: number; tx_bytes: number; tx_packets: number }>;
} {
  const interfaces: Array<{ iface: string; rx_bytes: number; rx_packets: number; tx_bytes: number; tx_packets: number }> = [];
  let total_rx_bytes = 0;
  let total_tx_bytes = 0;
  try {
    const raw = fs.readFileSync("/proc/net/dev", "utf8");
    for (const line of raw.split("\n").slice(2)) {
      const colonIdx = line.indexOf(":");
      if (colonIdx < 0) continue;
      const iface = line.slice(0, colonIdx).trim();
      const cols = line.slice(colonIdx + 1).trim().split(/\s+/).map((n) => parseInt(n, 10) || 0);
      if (cols.length >= 10) {
        const rx_bytes = cols[0];
        const rx_packets = cols[1];
        const tx_bytes = cols[8];
        const tx_packets = cols[9];
        total_rx_bytes += rx_bytes;
        total_tx_bytes += tx_bytes;
        interfaces.push({ iface, rx_bytes, rx_packets, tx_bytes, tx_packets });
      }
    }
  } catch {}
  return { total_tx_bytes, total_rx_bytes, interfaces };
}

function readProcNetArp(): Array<{ ip: string; hw_addr: string; device: string; flags: string }> {
  const entries: Array<{ ip: string; hw_addr: string; device: string; flags: string }> = [];
  try {
    if (!fs.existsSync("/proc/net/arp")) return entries;
    const raw = fs.readFileSync("/proc/net/arp", "utf8");
    for (const line of raw.split("\n").slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length >= 6 && /^\d+\./.test(cols[0])) {
        entries.push({ ip: cols[0], flags: cols[2], hw_addr: cols[3], device: cols[5] });
      }
    }
  } catch {}
  return entries;
}

function hexToIpV4(hex: string): string {
  if (hex.length === 8) {
    const b1 = parseInt(hex.substring(6, 8), 16);
    const b2 = parseInt(hex.substring(4, 6), 16);
    const b3 = parseInt(hex.substring(2, 4), 16);
    const b4 = parseInt(hex.substring(0, 2), 16);
    return `${b1}.${b2}.${b3}.${b4}`;
  }
  return hex;
}

function hexToIpV6(hex: string): string {
  if (hex === "00000000000000000000000000000000") return "::";
  if (hex === "00000000000000000000000001000000") return "::1";
  if (hex.startsWith("0000000000000000FFFF0000") || hex.startsWith("0000000000000000ffff0000")) {
    return hexToIpV4(hex.substring(24));
  }
  const parts: string[] = [];
  for (let i = 0; i < 32; i += 8) {
    const word = hex.substring(i, i + 8);
    parts.push(`${word.substring(6, 8)}${word.substring(4, 6)}:${word.substring(2, 4)}${word.substring(0, 2)}`);
  }
  return parts.join(":");
}

const TCP_STATES: Record<string, string> = {
  "01": "ESTABLISHED",
  "02": "SYN_SENT",
  "03": "SYN_RECV",
  "04": "FIN_WAIT1",
  "05": "FIN_WAIT2",
  "06": "TIME_WAIT",
  "07": "CLOSE",
  "08": "CLOSE_WAIT",
  "09": "LAST_ACK",
  "0A": "LISTEN",
  "0B": "CLOSING",
};

function parseNetworkConnections(inodeToProc: Map<string, { pid: number; name: string }>): any[] {
  const conns: any[] = [];
  const blockedSet = new Set<string>(netDefenseConfig.blocked_ip_list || []);
  const files = [
    { path: "/proc/net/tcp", proto: "tcp", v6: false },
    { path: "/proc/net/tcp6", proto: "tcp6", v6: true },
    { path: "/proc/net/udp", proto: "udp", v6: false },
    { path: "/proc/net/udp6", proto: "udp6", v6: true },
  ];

  for (const { path: netPath, proto, v6 } of files) {
    if (!fs.existsSync(netPath)) continue;
    try {
      const content = fs.readFileSync(netPath, "utf8");
      const lines = content.split("\n").slice(1);
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 10) continue;

        const [localHex, localPortHex] = parts[1].split(":");
        const [remHex, remPortHex] = parts[2].split(":");
        const stateCode = parts[3];
        const txRxQueues = (parts[4] || "00000000:00000000").split(":");
        const txQueueBytes = parseInt(txRxQueues[0] || "0", 16) || 0;
        const rxQueueBytes = parseInt(txRxQueues[1] || "0", 16) || 0;
        const inode = parts[9];

        const localIp = v6 ? hexToIpV6(localHex) : hexToIpV4(localHex);
        const localPort = parseInt(localPortHex, 16) || 0;
        const remoteIp = v6 ? hexToIpV6(remHex) : hexToIpV4(remHex);
        const remotePort = parseInt(remPortHex, 16) || 0;
        const stateName = TCP_STATES[stateCode] || (proto.startsWith("udp") ? "OPEN" : "UNKNOWN");

        const owner = inodeToProc.get(inode);
        const pid = owner ? owner.pid : 0;
        const procName = owner ? owner.name : localPort === PORT ? "aegis-server" : "kernel";

        const isBlocked = blockedSet.has(remoteIp);
        const isLocal = !remoteIp || remoteIp === "0.0.0.0" || remoteIp === "127.0.0.1" || remoteIp === "::" || remoteIp === "::1";
        const iocHit = !isLocal ? matchThreatIntel(remoteIp, threatIntelFeed) : null;
        const isSuspiciousPort = [4444, 4445, 6666, 6667, 1337, 31337, 8888, 9001, 5555].includes(remotePort) && !isLocal;
        const isSsrfMetadata = remoteIp === "169.254.169.254";
        const procLower = procName.toLowerCase();
        const isLateralPort =
          [445, 3389, 5985, 5986, 135].includes(remotePort) &&
          !isLocal &&
          stateName !== "LISTEN" &&
          !["kernel", "smbd", "winbindd", "rdesktop", "xfreerdp", "remmina", "svchost.exe"].includes(procLower);
        const isCleartextProto = [21, 23].includes(remotePort) && !isLocal && stateName !== "LISTEN";

        let threat = "safe";
        let threat_flag: string | null = null;
        let threat_reason: string | undefined = undefined;

        if (isBlocked) {
          threat = "c2_blocked";
          threat_flag = "BLOCKED_IP";
          threat_reason = `Blocked remote endpoint (${remoteIp})`;
        } else if (iocHit) {
          threat = "c2_detected";
          threat_flag = `THREAT_INTEL_${iocHit.threat_type.toUpperCase()}`;
          threat_reason = `Threat Intel Match: ${iocHit.threat_type} (${iocHit.confidence}% confidence)`;
        } else if (isSsrfMetadata) {
          threat = "c2_detected";
          threat_flag = "SSRF_METADATA";
          threat_reason = `Process '${procName}' accessed cloud metadata service 169.254.169.254:${remotePort}`;
        } else if (isSuspiciousPort) {
          threat = "c2_detected";
          threat_flag = "C2_NONSTANDARD_PORT";
          threat_reason = `Outbound socket on suspicious C2 port ${remotePort}`;
        } else if (isLateralPort) {
          threat = "suspicious";
          threat_flag = "LATERAL_MOVEMENT";
          threat_reason = `Outbound lateral administration probe from '${procName}' to port ${remotePort}`;
        } else if (isCleartextProto) {
          threat = "suspicious";
          threat_flag = "CLEARTEXT_PROTOCOL";
          threat_reason = `Unencrypted legacy protocol (${remotePort === 23 ? "Telnet" : "FTP"}) connection`;
        }

        conns.push({
          id: `net-${proto}-${inode}-${localPort}-${remotePort}`,
          pid,
          process: procName,
          process_name: procName,
          protocol: proto,
          proto,
          local_ip: localIp,
          local_addr: localIp,
          local_port: localPort,
          remote_ip: remoteIp,
          remote_addr: remoteIp,
          remote_port: remotePort,
          state: stateName,
          direction: stateName === "LISTEN" || localPort === PORT ? "inbound" : "outbound",
          bytes_tx: txQueueBytes,
          bytes_rx: rxQueueBytes,
          is_blocked: isBlocked,
          threat,
          threat_flag,
          threat_reason,
        });
      }
    } catch (err) {
      console.warn(`Could not read ${netPath}:`, err);
    }
  }

  return conns;
}

// -------------------------------------------------------------
// Real Continuous Kernel & Socket Background Monitor (1.5s live)
// -------------------------------------------------------------
let knownPids = new Map<number, ProcessRaw>();
let knownSocketKeys = new Set<string>();
const alertedIncidentsKey = new Set<string>();
let seenDuplicateArpKey = "";
const procExeAvCache = new Map<string, { mtimeMs: number; verdict: ReturnType<typeof scanProcessForMalware> }>();

function safeReadBoundedFile(filePath: string, maxBytes = 16 * 1024 * 1024): Buffer | null {
  let fd: number | null = null;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return null;
    if (st.size === 0) return Buffer.alloc(0);
    const cap = Math.min(st.size, maxBytes);
    fd = fs.openSync(filePath, "r");
    const buf = Buffer.alloc(cap);
    const bytesRead = fs.readSync(fd, buf, 0, cap, 0);
    return bytesRead < cap ? buf.subarray(0, bytesRead) : buf;
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

function readBoundedExeBytes(exePath: string | null): Buffer | null {
  if (!exePath || exePath.endsWith(" (deleted)")) return null;
  const buf = safeReadBoundedFile(exePath, 2 * 1024 * 1024);
  return buf && buf.length > 0 ? buf : null;
}

function inspectProcWithLiveAv(p: ProcessRaw): void {
  if (!systemSettings.realtime_av_enabled) return;
  if (isAegisSelfProcess(p)) return;
  let mtimeMs = 0;
  let exeBuf: Buffer | null = null;
  const cacheKey = p.exe ? `${p.exe}` : "";
  if (cacheKey) {
    try {
      const st = fs.statSync(cacheKey);
      mtimeMs = st.mtimeMs;
      const cached = procExeAvCache.get(cacheKey);
      if (cached && cached.mtimeMs === mtimeMs && !cached.verdict) {
        // Unchanged clean executable already verified; still check cmdline cheaply
        const cmdOnly = scanProcessForMalware(p, null, trustedAppsStore, threatIntelFeed);
        if (!cmdOnly) return;
        promoteProcessAvHit(p, cmdOnly);
        return;
      }
      exeBuf = readBoundedExeBytes(cacheKey);
    } catch {
      exeBuf = null;
    }
  }

  const verdict = scanProcessForMalware(p, exeBuf, trustedAppsStore, threatIntelFeed);
  if (cacheKey && mtimeMs > 0) {
    procExeAvCache.set(cacheKey, { mtimeMs, verdict });
    if (procExeAvCache.size > 400) {
      const firstKey = procExeAvCache.keys().next().value;
      if (firstKey) procExeAvCache.delete(firstKey);
    }
  }
  if (verdict) promoteProcessAvHit(p, verdict);
}

function promoteProcessAvHit(p: ProcessRaw, av: NonNullable<ReturnType<typeof scanProcessForMalware>>) {
  const key = `av:${p.pid}:${av.rule}`;
  if (alertedIncidentsKey.has(key)) return;
  alertedIncidentsKey.add(key);

  pushIncident({
    id: `inc-procav-${p.pid}-${Date.now()}`,
    kind: "malware_detection",
    severity: av.severity,
    risk_score: av.infected ? 96 : 75,
    pid: p.pid,
    ppid: p.ppid,
    process: p.name,
    cmdline: p.cmdline,
    exe_path: p.exe,
    rule: av.rule,
    confidence: "high",
    reason: `Real-time AV detected ${av.threat_name} (${av.family}) in live process '${p.name}' (PID ${p.pid}).`,
    ancestors: [],
    ts: new Date().toISOString(),
    resolved: false,
    digest: av.sha256,
    virus_name: av.threat_name,
    virus_family: av.family,
    mitre_tactic: "Execution",
    mitre_technique: av.mitre_technique,
    flags: av.indicators,
    factors: [{ name: av.method, impact: av.infected ? 95 : 75, desc: av.rule }],
    movement_steps: [{ ts: Date.now(), event: "Live /proc AV Scan", detail: `${av.threat_name} matched ${av.rule}`, delta: 95 }],
  });

  const mrEntry: any = {
    id: `res-proc-${p.pid}-${Date.now()}`,
    target_path: p.exe || p.cmdline.join(" ") || p.name,
    file_path: p.exe || p.name,
    is_infected: av.infected,
    threat_name: av.threat_name,
    malware_name: av.threat_name,
    rule_matched: av.rule,
    detection_method: av.method,
    family: av.family,
    category: av.family,
    confidence: "HIGH",
    sha256: av.sha256,
    indicators: av.indicators,
    is_quarantined: false,
    quarantined: false,
    remediation_status: av.infected ? "UNREMEDIATED" : "REVIEW_REQUIRED",
    scanned_at: Date.now(),
    status: av.infected ? "infected" : "suspicious",
  };

  if (autoRemediationEnabled && av.infected && !isAegisSelfProcess(p)) {
    const exePath = p.exe || "";
    const isProtectedSys = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"].some((pfx) => exePath.startsWith(pfx));
    if (p.pid > 1 && p.pid !== process.pid && systemSettings.active_kill_enabled) {
      try {
        process.kill(p.pid, "SIGSTOP");
        mrEntry.remediation_status = "AUTO_FROZEN";
        recordAuditAction("AUTO_FREEZE", p.pid, p.name, `Auto-remediation froze infected PID ${p.pid} (${av.threat_name})`);
      } catch {}
    }
    if (exePath && !isProtectedSys && !isAegisOwnSourceFile(exePath) && fs.existsSync(exePath)) {
      try {
        const qPath = path.join(QUARANTINE_DIR, `${path.basename(exePath)}.${Date.now()}.quarantined`);
        fs.copyFileSync(exePath, qPath);
        fs.chmodSync(qPath, 0o000);
        fs.unlinkSync(exePath);
        mrEntry.quarantined = true;
        mrEntry.is_quarantined = true;
        mrEntry.quarantine_path = qPath;
        mrEntry.remediation_status = "AUTO_QUARANTINED";
        recordAuditAction("AUTO_QUARANTINE", p.pid, exePath, `Auto-remediation moved ${av.threat_name} to ${qPath}`);
      } catch {}
    }
  }

  malwareResultsStore.unshift(mrEntry);
  if (malwareResultsStore.length > 250) malwareResultsStore.length = 250;
  writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
}

function runKernelPoll(isInitial = false) {
  const { procs, inodeToProc, metrics } = parseLinuxProcesses();
  const procByPid = new Map<number, ProcessRaw>();
  for (const p of procs) procByPid.set(p.pid, p);

  if (isInitial) {
    for (const p of procs) {
      knownPids.set(p.pid, p);
      if (systemSettings.process_inspection_enabled) {
        inspectProcWithLiveAv(p);
      }
      const anomaly = systemSettings.process_inspection_enabled ? evaluateProcessRules(p, procByPid) : null;
      if (anomaly) {
        const wl = isWhitelistedProcess(p);
        if (wl.trusted) {
          pushDebug({
            id: `dbg-init-${p.pid}`,
            process: p.name,
            rule: anomaly.rule,
            note: anomaly.reason,
            suppression_reason: wl.reason,
            category: "WHITELIST_SUPPRESSED",
            ts: Date.now(),
            pid: p.pid,
            ppid: p.ppid,
            cmdline: p.cmdline,
            original_score: anomaly.risk_score,
            adjusted_score: 0,
          });
        } else if (shouldPromoteToIncident(anomaly)) {
          const key = `${p.pid}:${anomaly.rule}`;
          if (!alertedIncidentsKey.has(key)) {
            alertedIncidentsKey.add(key);
            pushIncident({
              id: `inc-${p.pid}-${Date.now()}`,
              kind: "live_kernel_rule",
              severity: anomaly.severity,
              risk_score: anomaly.risk_score,
              pid: p.pid,
              ppid: p.ppid,
              process: p.name,
              cmdline: p.cmdline,
              exe_path: p.exe,
              rule: anomaly.rule,
              confidence: anomaly.confidence,
              reason: anomaly.reason,
              ancestors: anomaly.ancestors,
              ts: new Date().toISOString(),
              resolved: false,
              digest: crypto.createHash("sha256").update(`${p.pid}:${anomaly.rule}`).digest("hex"),
              mitre_tactic: anomaly.mitre_tactic,
              mitre_technique: anomaly.mitre_technique,
              virus_name: anomaly.virus_name,
              virus_family: anomaly.virus_family,
              flags: anomaly.flags,
              factors: anomaly.factors,
              movement_steps: [{ ts: Date.now(), event: "Kernel /proc Probe", detail: anomaly.reason, delta: anomaly.risk_score }],
            });
          }
        }
      }
    }

    pushTelemetry({
      id: `tel-boot-${Date.now()}`,
      ts: Date.now(),
      event_type: "KERNEL_INIT",
      process: "aegis-engine",
      parent: "systemd",
      pid: process.pid,
      ppid: process.ppid,
      uid: process.getuid ? process.getuid() : 0,
      cmdline: process.argv,
      exe_path: process.execPath,
      score: 0,
      verdict: "clean",
      severity: "informational",
      explanation: `Live Linux /proc monitor attached to ${procs.length} processes (${metrics.total_threads} threads). RAM: ${metrics.mem_used_mb}MB / ${metrics.mem_total_mb}MB.`,
      detail: `Active /proc & /proc/net monitor (${os.platform()} ${os.release()})`,
    });

    for (const p of procs.slice(0, 12)) {
      const parent = procByPid.get(p.ppid);
      pushTelemetry({
        id: `tel-proc-${p.pid}`,
        ts: Date.now(),
        event_type: "PROCESS_ACTIVE",
        process: p.name,
        parent: parent ? parent.name : `ppid:${p.ppid}`,
        pid: p.pid,
        ppid: p.ppid,
        uid: p.uid,
        cmdline: p.cmdline,
        exe_path: p.exe,
        score: 0,
        verdict: "clean",
        severity: "informational",
        detail: `[${p.state_label}] ${(p.mem_rss_kb / 1024).toFixed(1)} MB RSS • ${p.threads} thr • ${p.cmdline.join(" ")}`,
        explanation: `Active Linux process PID ${p.pid} in state ${p.state_label} (${p.state})`,
      });
    }

    try {
      if (fs.existsSync("/etc/resolv.conf")) {
        const resolv = fs.readFileSync("/etc/resolv.conf", "utf8");
        for (const line of resolv.split("\n")) {
          const m = line.match(/^nameserver\s+(\S+)/);
          if (m) {
            pushDnsQuery({
              id: `dns-ns-${m[1]}`,
              domain: `resolver:${m[1]}`,
              query: `System DNS Nameserver (${m[1]})`,
              query_type: "NS",
              qtype: "NS",
              client_pid: 1,
              process: "systemd-resolved",
              process_name: "systemd-resolved",
              status: "ACTIVE",
              verdict: "safe",
              resolved_ip: m[1],
              threat_score: 0,
              ts: Date.now(),
            });
          }
        }
      }
    } catch {}
  } else {
    // Diff processes: NEW spawns, STATE CHANGES (Running/Sleeping/Zombie/Stopped), and EXITS
    for (const p of procs) {
      const prev = knownPids.get(p.pid);
      if (!prev) {
        const parent = procByPid.get(p.ppid);
        if (systemSettings.process_inspection_enabled) {
          inspectProcWithLiveAv(p);
        }
        let anomaly = systemSettings.process_inspection_enabled ? evaluateProcessRules(p, procByPid) : null;
        const wl = isWhitelistedProcess(p);

        if (anomaly && wl.trusted) {
          pushDebug({
            id: `dbg-${p.pid}-${Date.now()}`,
            process: p.name,
            rule: anomaly.rule,
            note: anomaly.reason,
            suppression_reason: wl.reason,
            category: "WHITELIST_SUPPRESSED",
            ts: Date.now(),
            pid: p.pid,
            ppid: p.ppid,
            cmdline: p.cmdline,
            original_score: anomaly.risk_score,
            adjusted_score: 0,
          });
          pushTelemetry({
            id: `tel-sup-${p.pid}-${Date.now()}`,
            ts: Date.now(),
            event_type: "EXEC_SPAWN",
            process: p.name,
            parent: parent ? parent.name : `ppid:${p.ppid}`,
            pid: p.pid,
            ppid: p.ppid,
            uid: p.uid,
            cmdline: p.cmdline,
            exe_path: p.exe,
            score: 0,
            verdict: "suppressed",
            severity: "informational",
            suppression_reason: wl.reason,
            detail: `[${p.state_label}] ${p.cmdline.join(" ")}`,
          });
          anomaly = null;
        } else if (anomaly) {
          const isAlertTier = anomaly.risk_score >= 70;
          pushTelemetry({
            id: `tel-anom-${p.pid}-${Date.now()}`,
            ts: Date.now(),
            event_type: "EXEC_ANOMALY",
            process: p.name,
            parent: parent ? parent.name : `ppid:${p.ppid}`,
            pid: p.pid,
            ppid: p.ppid,
            uid: p.uid,
            cmdline: p.cmdline,
            exe_path: p.exe,
            score: anomaly.risk_score,
            verdict: isAlertTier ? "alert" : "monitored",
            severity: anomaly.severity,
            rule: anomaly.rule,
            mitre_tactic: anomaly.mitre_tactic,
            mitre_technique: anomaly.mitre_technique,
            mitre: anomaly.mitre_technique,
            flags: anomaly.flags,
            factors: anomaly.factors,
            explanation: anomaly.reason,
            detail: `[${p.state_label}] ${anomaly.rule}: ${p.cmdline.join(" ")}`,
          });

          if (isAlertTier) {
            broadcastSse("proc-event", {
              id: `proc-${p.pid}`,
              kind: "anomaly",
              pid: p.pid,
              ppid: p.ppid,
              uid: p.uid,
              gid: p.gid,
              name: p.name,
              state: p.state,
              state_label: p.state_label,
              cpu_pct: p.cpu_pct,
              mem_rss_kb: p.mem_rss_kb,
              mem_pct: p.mem_pct,
              threads: p.threads,
              cmdline: p.cmdline,
              exe: p.exe,
              cwd: p.cwd,
              start_time: p.start_time,
              ts: Date.now(),
              flagged: true,
              anomaly,
              children: [],
            });
          }

          const key = `${p.pid}:${anomaly.rule}`;
          if (shouldPromoteToIncident(anomaly) && !alertedIncidentsKey.has(key)) {
            alertedIncidentsKey.add(key);
            pushIncident({
              id: `inc-${p.pid}-${Date.now()}`,
              kind: "live_kernel_rule",
              severity: anomaly.severity,
              risk_score: anomaly.risk_score,
              pid: p.pid,
              ppid: p.ppid,
              process: p.name,
              cmdline: p.cmdline,
              exe_path: p.exe,
              rule: anomaly.rule,
              confidence: anomaly.confidence,
              reason: anomaly.reason,
              ancestors: anomaly.ancestors,
              ts: new Date().toISOString(),
              resolved: false,
              digest: crypto.createHash("sha256").update(`${p.pid}:${anomaly.rule}`).digest("hex"),
              mitre_tactic: anomaly.mitre_tactic,
              mitre_technique: anomaly.mitre_technique,
              virus_name: anomaly.virus_name,
              virus_family: anomaly.virus_family,
              flags: anomaly.flags,
              factors: anomaly.factors,
              movement_steps: [{ ts: Date.now(), event: "Live Process Spawn", detail: anomaly.reason, delta: anomaly.risk_score }],
            });
          }
        } else {
          pushTelemetry({
            id: `tel-spawn-${p.pid}-${Date.now()}`,
            ts: Date.now(),
            event_type: "EXEC_SPAWN",
            process: p.name,
            parent: parent ? parent.name : `ppid:${p.ppid}`,
            pid: p.pid,
            ppid: p.ppid,
            uid: p.uid,
            cmdline: p.cmdline,
            exe_path: p.exe,
            score: 0,
            verdict: "clean",
            severity: "informational",
            detail: `[${p.state_label}] CPU ${p.cpu_pct}% • ${p.cmdline.join(" ")}`,
            explanation: `Spawned: ${p.name} (PID ${p.pid}, state: ${p.state_label})`,
          });

          broadcastSse("proc-event", {
            id: `proc-${p.pid}`,
            kind: "spawned",
            pid: p.pid,
            ppid: p.ppid,
            uid: p.uid,
            gid: p.gid,
            name: p.name,
            state: p.state,
            state_label: p.state_label,
            cpu_pct: p.cpu_pct,
            mem_rss_kb: p.mem_rss_kb,
            mem_pct: p.mem_pct,
            threads: p.threads,
            cmdline: p.cmdline,
            exe: p.exe,
            cwd: p.cwd,
            start_time: p.start_time,
            ts: Date.now(),
            flagged: false,
            anomaly: null,
            children: [],
          });
        }
      } else if (prev.state !== p.state && (p.state === "Z" || p.state === "T" || prev.state === "Z")) {
        // Real kernel state transition into/out of Zombie or Stopped
        const isAlertState = p.state === "Z" || p.state === "T";
        pushTelemetry({
          id: `tel-state-${p.pid}-${Date.now()}`,
          ts: Date.now(),
          event_type: "STATE_CHANGE",
          process: p.name,
          parent: `ppid:${p.ppid}`,
          pid: p.pid,
          ppid: p.ppid,
          uid: p.uid,
          cmdline: p.cmdline,
          score: isAlertState ? 38 : 5,
          verdict: isAlertState ? "monitored" : "clean",
          severity: isAlertState ? "medium" : "informational",
          detail: `State transition ${prev.state_label} (${prev.state}) -> ${p.state_label} (${p.state})`,
          explanation: `Process ${p.name} changed kernel execution state in /proc/${p.pid}/status.`,
        });
      }
    }

    for (const [oldPid, oldProc] of knownPids.entries()) {
      if (!procByPid.has(oldPid)) {
        pushTelemetry({
          id: `tel-exit-${oldPid}-${Date.now()}`,
          ts: Date.now(),
          event_type: "EXEC_EXIT",
          process: oldProc.name,
          parent: `ppid:${oldProc.ppid}`,
          pid: oldPid,
          ppid: oldProc.ppid,
          uid: oldProc.uid,
          cmdline: oldProc.cmdline,
          score: 0,
          verdict: "clean",
          severity: "informational",
          detail: `Exited [${oldProc.state_label}]: ${oldProc.cmdline.join(" ")}`,
        });

        broadcastSse("proc-event", {
          id: `proc-${oldPid}`,
          kind: "exited",
          pid: oldPid,
          ppid: oldProc.ppid,
          uid: oldProc.uid,
          gid: oldProc.gid,
          name: oldProc.name,
          cmdline: oldProc.cmdline,
          exe: oldProc.exe,
          cwd: oldProc.cwd,
          start_time: oldProc.start_time,
          ts: Date.now(),
          flagged: false,
          anomaly: null,
          children: [],
        });
      }
    }
    for (const oldPid of knownPids.keys()) {
      if (!procByPid.has(oldPid)) {
        portSweepTracker.delete(oldPid);
        const prefixStd = `${oldPid}:`;
        const prefixAv = `av:${oldPid}:`;
        for (const k of alertedIncidentsKey) {
          if (k.startsWith(prefixStd) || k.startsWith(prefixAv)) {
            alertedIncidentsKey.delete(k);
          }
        }
      }
    }
    knownPids = procByPid;
  }

  // Diff live network sockets & real ARP table (gated by Network & IDS policy toggle)
  const netIdsActive = systemSettings.net_admin_enabled !== false && netDefenseConfig.ids_enabled !== false;
  const conns = parseNetworkConnections(inodeToProc);
  const netDev = readProcNetDev();
  const arpEntries = readProcNetArp();

  // Real duplicate MAC detection from /proc/net/arp (zero fake data)
  const macToIps = new Map<string, string[]>();
  if (netIdsActive) {
    for (const a of arpEntries) {
      if (a.hw_addr === "00:00:00:00:00:00") continue;
      const list = macToIps.get(a.hw_addr) || [];
      list.push(a.ip);
      macToIps.set(a.hw_addr, list);
    }
  }
  for (const [mac, ips] of macToIps.entries()) {
    if (ips.length > 1) {
      const k = `${mac}:${ips.join(",")}`;
      if (k !== seenDuplicateArpKey) {
        seenDuplicateArpKey = k;
        const atk = {
          id: `atk-arp-${Date.now()}`,
          attack_type: "ARP_DUPLICATE_MAC",
          rule: "NET-ARP-001",
          severity: "high",
          source_ip: ips[0],
          source_port: 0,
          target_ip: ips.join(" / "),
          target_port: 0,
          protocol: "ARP",
          process: "kernel-arp",
          pid: 0,
          blocked: false,
          details: `Duplicate MAC ${mac} mapped to multiple IPs in /proc/net/arp: ${ips.join(", ")}`,
          packet_summary: `/proc/net/arp collision: ${mac}`,
          signature_hit: "REAL_ARP_TABLE_COLLISION",
          defense_action: "MONITORED (P2 HIGH)",
          ts: Date.now(),
        };
        networkAttacksStore.unshift(atk);
        if (networkAttacksStore.length > 200) networkAttacksStore.length = 200;
        const notifyOn = systemSettings.desktop_notifications_enabled !== false;
        const arpDecision = netAttackNotifier.evaluate(`NET-ARP-001:${mac}`, atk.severity, notifyOn);
        if (arpDecision.allowed) {
          broadcastSse("net-attack", atk);
        }
      }
    }
  }

  const nextSocketKeys = new Set<string>();
  for (const c of conns) {
    const key = `${c.protocol}:${c.local_ip}:${c.local_port}->${c.remote_ip}:${c.remote_port}:${c.state}`;
    nextSocketKeys.add(key);

    if (netIdsActive && !isInitial && !knownSocketKeys.has(key)) {
      if (c.remote_port === 53 && c.remote_ip !== "0.0.0.0") {
        pushDnsQuery({
          id: `dns-sock-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          domain: `${c.remote_ip}:53 (UDP DNS Lookup)`,
          query: `UDP:53 -> ${c.remote_ip}`,
          query_type: c.protocol.toUpperCase(),
          qtype: c.protocol.toUpperCase(),
          client_pid: c.pid,
          process: c.process_name,
          process_name: c.process_name,
          status: c.threat === "safe" ? "ALLOWED" : "FLAGGED",
          verdict: c.threat === "safe" ? "safe" : "suspicious",
          resolved_ip: c.remote_ip,
          threat_score: c.threat === "safe" ? 0 : 75,
          ts: Date.now(),
        });
      }

      if (c.threat === "c2_detected") {
        const isIntelMatch = String(c.threat_flag || "").startsWith("THREAT_INTEL");
        const atk = {
          id: `atk-live-${Date.now()}`,
          attack_type: c.threat_flag || "SUSPICIOUS_SOCKET",
          rule: isIntelMatch ? "NET-IOC-001" : "NET-001",
          severity: isIntelMatch ? "critical" : "high",
          source_ip: c.remote_ip,
          source_port: c.remote_port,
          target_ip: c.local_ip,
          target_port: c.local_port,
          protocol: c.protocol.toUpperCase(),
          process: c.process_name,
          pid: c.pid,
          blocked: netDefenseConfig.auto_block_c2,
          details: c.threat_reason || `Suspicious connection detected to ${c.remote_ip}:${c.remote_port}`,
          packet_summary: `${c.process_name} -> ${c.remote_ip}:${c.remote_port}`,
          signature_hit: c.threat_flag || "NET_RULE_HIT",
          defense_action: netDefenseConfig.auto_block_c2 ? "AUTO-BLOCKED" : "FLAGGED",
          ts: Date.now(),
        };
        networkAttacksStore.unshift(atk);
        if (networkAttacksStore.length > 200) networkAttacksStore.length = 200;
        const notifyOn = systemSettings.desktop_notifications_enabled !== false;
        const netDecision = netAttackNotifier.evaluate(
          `${atk.rule}:${atk.source_ip}:${atk.process}`,
          atk.severity,
          notifyOn
        );
        if (netDecision.allowed) {
          broadcastSse("net-attack", atk);
        }
        pushTelemetry({
          id: `tel-c2-${c.pid}-${c.remote_port}-${Date.now()}-${telemetrySeq + 1}`,
          ts: Date.now(),
          event_type: "NET_C2_DETECTED",
          process: c.process_name,
          parent: "kernel-net",
          pid: c.pid,
          score: isIntelMatch ? 94 : 76,
          verdict: "alert",
          severity: isIntelMatch ? "critical" : "high",
          rule: atk.rule,
          mitre: "T1071",
          detail: `${c.process_name} -> ${c.remote_ip}:${c.remote_port} (${c.threat_flag || "C2"})`,
          explanation: c.threat_reason || `Suspicious connection detected to ${c.remote_ip}:${c.remote_port}`,
        });
      }
    }
  }
  knownSocketKeys = nextSocketKeys;

  if (!isInitial && sseClients.size > 0) {
    const tree = buildProcessTree(procs);
    broadcastSse("proc-snapshot", { tree, metrics });
    broadcastSse("net-update", { connections: conns, netDev });
    const pktSnap = buildLocalPacketInspectionSnapshot(conns, arpEntries);
    broadcastSse("packet-inspection", pktSnap);
  } else {
    buildLocalPacketInspectionSnapshot(conns, arpEntries);
  }
}

// -------------------------------------------------------------
// Go High-Performance Packet Inspection Bridge (127.0.0.1:50053)
// + Live Linux /proc/net/snmp L3/L4 Inspection Engine
// -------------------------------------------------------------
const PACKET_INSPECTOR_CONFIG_FILE = path.join(DATA_DIR, "packet_inspector_config.json");
let packetInspectorConfig = readJson<any>(PACKET_INSPECTOR_CONFIG_FILE, {
  deep_inspection: true,
  syn_flood_guard: true,
  port_scan_guard: true,
  dns_tunnel_guard: true,
  arp_spoof_guard: true,
  syn_flood_threshold: 25,
  port_scan_threshold: 60,
});

let lastSnmpSegs = 0;
let lastSnmpTimeMs = 0;
let packetFlowsAnalyzedCount = 0;
let packetBytesInspectedCount = 0;
const packetFindingsStore: any[] = [];
const portSweepTracker = new Map<number, Map<string, number>>();
let latestPacketInspectionSnapshot: any = null;

function readProcNetSnmp(nowMs: number) {
  const snmp: any = {
    ip_in_receives: 0,
    ip_out_requests: 0,
    ip_in_hdr_errors: 0,
    tcp_active_opens: 0,
    tcp_passive_opens: 0,
    tcp_curr_estab: 0,
    tcp_in_segs: 0,
    tcp_out_segs: 0,
    tcp_retrans_segs: 0,
    tcp_attempt_fails: 0,
    udp_in_datagrams: 0,
    udp_out_datagrams: 0,
    udp_in_errors: 0,
    icmp_in_msgs: 0,
    icmp_out_msgs: 0,
    segments_per_sec: 0,
    retrans_rate_pct: 0,
  };
  try {
    const raw = fs.readFileSync("/proc/net/snmp", "utf8");
    let headers: string[] | null = null;
    for (const line of raw.split("\n")) {
      const idx = line.indexOf(":");
      if (idx < 0) continue;
      const proto = line.slice(0, idx).trim();
      const fields = line.slice(idx + 1).trim().split(/\s+/);
      if (!headers) {
        headers = fields;
        continue;
      }
      const kv: Record<string, number> = {};
      for (let i = 0; i < headers.length && i < fields.length; i++) {
        kv[headers[i]] = parseInt(fields[i], 10) || 0;
      }
      if (proto === "Ip") {
        snmp.ip_in_receives = kv["InReceives"] || 0;
        snmp.ip_out_requests = kv["OutRequests"] || 0;
        snmp.ip_in_hdr_errors = kv["InHdrErrors"] || 0;
      } else if (proto === "Tcp") {
        snmp.tcp_active_opens = kv["ActiveOpens"] || 0;
        snmp.tcp_passive_opens = kv["PassiveOpens"] || 0;
        snmp.tcp_curr_estab = kv["CurrEstab"] || 0;
        snmp.tcp_in_segs = kv["InSegs"] || 0;
        snmp.tcp_out_segs = kv["OutSegs"] || 0;
        snmp.tcp_retrans_segs = kv["RetransSegs"] || 0;
        snmp.tcp_attempt_fails = kv["AttemptFails"] || 0;
      } else if (proto === "Udp") {
        snmp.udp_in_datagrams = kv["InDatagrams"] || 0;
        snmp.udp_out_datagrams = kv["OutDatagrams"] || 0;
        snmp.udp_in_errors = kv["InErrors"] || 0;
      } else if (proto === "Icmp") {
        snmp.icmp_in_msgs = kv["InMsgs"] || 0;
        snmp.icmp_out_msgs = kv["OutMsgs"] || 0;
      }
      headers = null;
    }
  } catch {}

  const totalSegs = snmp.tcp_in_segs + snmp.tcp_out_segs;
  if (lastSnmpTimeMs > 0) {
    const dt = (nowMs - lastSnmpTimeMs) / 1000;
    if (dt > 0.05 && totalSegs >= lastSnmpSegs) {
      snmp.segments_per_sec = Math.round(((totalSegs - lastSnmpSegs) / dt) * 10) / 10;
    }
  }
  if (snmp.tcp_out_segs > 0) {
    snmp.retrans_rate_pct = Math.round((snmp.tcp_retrans_segs / snmp.tcp_out_segs) * 10000) / 100;
  }
  lastSnmpSegs = totalSegs;
  lastSnmpTimeMs = nowMs;
  return snmp;
}

function buildLocalPacketInspectionSnapshot(conns: any[], arpEntries: Array<{ ip: string; hw_addr: string; device: string; flags: string }>) {
  const nowMs = Date.now();
  const snmp = readProcNetSnmp(nowMs);
  const synRecv = conns.filter((c) => c.state === "SYN_RECV").length;
  const cfg = packetInspectorConfig;

  if (cfg.deep_inspection) {
    packetFlowsAnalyzedCount += conns.length;
    for (const c of conns) {
      packetBytesInspectedCount += (c.bytes_tx || 0) + (c.bytes_rx || 0);
      const rem = c.remote_ip || "";
      if (!rem || rem === "0.0.0.0" || rem === "127.0.0.1" || rem === "::" || rem === "::1") continue;

      if (c.threat === "c2_detected" || c.threat === "suspicious") {
        const isCriticalC2 = c.threat === "c2_detected";
        const cat = c.threat_flag === "SSRF_METADATA"
          ? "SSRF_METADATA"
          : c.threat_flag === "LATERAL_MOVEMENT"
          ? "LATERAL_MOVEMENT"
          : c.threat_flag === "CLEARTEXT_PROTOCOL"
          ? "CLEARTEXT_PROTOCOL"
          : "C2_CHANNEL_HIT";
        const ruleCode = c.threat_flag === "SSRF_METADATA"
          ? "PKT-SSRF-001"
          : c.threat_flag === "LATERAL_MOVEMENT"
          ? "PKT-LAT-001"
          : c.threat_flag === "CLEARTEXT_PROTOCOL"
          ? "PKT-CLR-001"
          : "PKT-C2-001";
        const dupId = `pkt-${cat}-${c.pid}-${c.remote_ip}-${c.remote_port}`;
        if (!packetFindingsStore.some((f) => f.id.startsWith(dupId) && nowMs - f.ts_ms < 15000)) {
          packetFindingsStore.unshift({
            id: `${dupId}-${nowMs}`,
            category: cat,
            severity: isCriticalC2 ? "high" : "medium",
            rule: ruleCode,
            pid: c.pid,
            process: c.process_name,
            protocol: String(c.protocol || "TCP").toUpperCase(),
            src_endpoint: `${c.local_ip}:${c.local_port}`,
            dst_endpoint: `${c.remote_ip}:${c.remote_port}`,
            state: c.state,
            summary: c.threat_reason || `Suspicious remote flow to ${c.remote_ip}:${c.remote_port}`,
            signature_hit: c.threat_flag || "L4_C2_PORT",
            action_taken: isCriticalC2 ? "ALERTED" : "MONITORED",
            ts_ms: nowMs,
          });
        }
      }

      if (cfg.port_scan_guard && c.pid > 0 && c.remote_port !== 80 && c.remote_port !== 443 && c.remote_port !== 53) {
        let hist = portSweepTracker.get(c.pid);
        if (!hist) {
          hist = new Map<string, number>();
          portSweepTracker.set(c.pid, hist);
        }
        hist.set(`${c.remote_ip}:${c.remote_port}`, nowMs);
        for (const [k, t] of hist.entries()) {
          if (nowMs - t > 15000) hist.delete(k);
        }
        if (hist.size >= (cfg.port_scan_threshold || 60)) {
          const dupScan = `pkt-scan-${c.pid}`;
          if (!packetFindingsStore.some((f) => f.id.startsWith(dupScan) && nowMs - f.ts_ms < 15000)) {
            packetFindingsStore.unshift({
              id: `${dupScan}-${nowMs}`,
              category: "PORT_SWEEP_DETECTED",
              severity: "high",
              rule: "PKT-SCAN-001",
              pid: c.pid,
              process: c.process_name,
              protocol: String(c.protocol || "TCP").toUpperCase(),
              src_endpoint: `${c.local_ip}:${c.local_port}`,
              dst_endpoint: `${c.remote_ip}:${c.remote_port}`,
              state: c.state,
              summary: `Process '${c.process_name}' contacted ${hist.size} non-web endpoints within 15s`,
              signature_hit: "HORIZONTAL_PORT_SWEEP",
              action_taken: "MONITORED",
              ts_ms: nowMs,
            });
          }
        }
      }
    }

    if (cfg.syn_flood_guard && synRecv >= (cfg.syn_flood_threshold || 25)) {
      if (!packetFindingsStore.some((f) => f.rule === "PKT-SYN-001" && nowMs - f.ts_ms < 10000)) {
        packetFindingsStore.unshift({
          id: `pkt-syn-${nowMs}`,
          category: "SYN_FLOOD_WARNING",
          severity: "high",
          rule: "PKT-SYN-001",
          pid: 0,
          process: "kernel-tcp-stack",
          protocol: "TCP",
          src_endpoint: "multiple",
          dst_endpoint: "host:syn-backlog",
          state: "SYN_RECV",
          summary: `${synRecv} half-open SYN_RECV sockets exceed threshold (${cfg.syn_flood_threshold})`,
          signature_hit: "L4_HALF_OPEN_SYN_BACKLOG",
          action_taken: "RATE_MONITORED",
          ts_ms: nowMs,
        });
      }
    }

    if (snmp.tcp_out_segs > 200 && snmp.retrans_rate_pct > 15) {
      if (!packetFindingsStore.some((f) => f.rule === "PKT-RETRANS-001" && nowMs - f.ts_ms < 20000)) {
        packetFindingsStore.unshift({
          id: `pkt-retrans-${nowMs}`,
          category: "HIGH_RETRANS_ANOMALY",
          severity: "medium",
          rule: "PKT-RETRANS-001",
          pid: 0,
          process: "kernel-tcp-stack",
          protocol: "TCP",
          src_endpoint: "host",
          dst_endpoint: "outbound",
          state: "ACTIVE",
          summary: `Elevated TCP retransmission rate (${snmp.retrans_rate_pct}%) may indicate packet loss, ARP MITM, or stealth SYN probe`,
          signature_hit: "TCP_RETRANS_SPIKE",
          action_taken: "MONITORED",
          ts_ms: nowMs,
        });
      }
    }

    if (packetFindingsStore.length > 100) packetFindingsStore.length = 100;
  }

  const packetsInspected = snmp.tcp_in_segs + snmp.tcp_out_segs + snmp.udp_in_datagrams + snmp.udp_out_datagrams;
  latestPacketInspectionSnapshot = {
    engine_source: "LINUX_PROC_NET_SNMP_ENGINE",
    go_bridge_connected: false,
    snmp_counters: snmp,
    stats: {
      engine_source: "LINUX_PROC_NET_SNMP_ENGINE",
      worker_threads: Math.max(2, os.cpus().length),
      packets_inspected: packetsInspected,
      flows_analyzed: packetFlowsAnalyzedCount,
      anomalies_found: packetFindingsStore.length,
      bytes_inspected: packetBytesInspectedCount,
      active_syn_recv: synRecv,
      last_scan_ts_ms: nowMs,
    },
    config: cfg,
    flow_findings: packetFindingsStore.slice(0, 64),
    arp_table: arpEntries,
  };
  return latestPacketInspectionSnapshot;
}

async function queryGoBridge(action: string, extra: Record<string, any> = {}): Promise<any | null> {
  return new Promise((resolve) => {
    const reqId = `rpc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const client = net.createConnection({ host: "127.0.0.1", port: 50053 });
    let settled = false;
    let recvBuf = Buffer.alloc(0);

    const finish = (val: any | null) => {
      if (settled) return;
      settled = true;
      try {
        client.destroy();
      } catch {}
      resolve(val);
    };

    client.setTimeout(350);
    client.on("timeout", () => finish(null));
    client.on("error", () => finish(null));

    client.on("connect", () => {
      const payload = Buffer.from(JSON.stringify({ req_id: reqId, action, ...extra }), "utf8");
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(payload.length, 0);
      client.write(Buffer.concat([hdr, payload]));
    });

    client.on("data", (chunk: Buffer) => {
      recvBuf = Buffer.concat([recvBuf, chunk]);
      while (recvBuf.length >= 4) {
        const frameLen = recvBuf.readUInt32BE(0);
        if (frameLen === 0 || frameLen > 2 * 1024 * 1024) {
          finish(null);
          return;
        }
        if (recvBuf.length < 4 + frameLen) break;
        const body = recvBuf.subarray(4, 4 + frameLen);
        recvBuf = recvBuf.subarray(4 + frameLen);
        try {
          const parsed = JSON.parse(body.toString("utf8"));
          if (parsed?.kind === "rpc_response" && (!parsed.req_id || parsed.req_id === reqId)) {
            finish(parsed);
            return;
          }
        } catch {}
      }
    });
  });
}

function performStoragePrune(opts: {
  older_than_ms?: number;
  clean_temp_files?: boolean;
  clean_sandbox?: boolean;
  clean_pcap?: boolean;
  max_debug_entries?: number;
}) {
  let freed = 0;
  let filesDeleted = 0;
  let sandboxDeleted = 0;
  let pcapDeleted = 0;
  const maxAgeMs = Number(opts.older_than_ms) > 0 ? Number(opts.older_than_ms) : 0;
  const cutoffMs = maxAgeMs > 0 ? Date.now() - maxAgeMs : 0;

  if (opts.clean_temp_files !== false) {
    for (const dir of [QUARANTINE_DIR, LEGACY_SAMPLES_DIR]) {
      try {
        for (const f of fs.readdirSync(dir)) {
          const p = path.join(dir, f);
          const st = fs.statSync(p);
          if (cutoffMs > 0 && st.mtimeMs > cutoffMs) continue;
          freed += st.size;
          fs.unlinkSync(p);
          filesDeleted++;
        }
      } catch {}
    }
  }
  if (opts.clean_sandbox) {
    try {
      for (const d of fs.readdirSync(SANDBOX_DIR)) {
        const dp = path.join(SANDBOX_DIR, d);
        const st = fs.statSync(dp);
        if (cutoffMs > 0 && st.mtimeMs > cutoffMs) continue;
        fs.rmSync(dp, { recursive: true, force: true });
        sandboxDeleted++;
        filesDeleted++;
      }
    } catch {}
  }
  if (opts.clean_pcap) {
    const pcapDir = path.join(DATA_DIR, "pcap");
    if (fs.existsSync(pcapDir)) {
      try {
        for (const f of fs.readdirSync(pcapDir)) {
          const p = path.join(pcapDir, f);
          const st = fs.statSync(p);
          if (cutoffMs > 0 && st.mtimeMs > cutoffMs) continue;
          freed += st.size;
          fs.unlinkSync(p);
          pcapDeleted++;
          filesDeleted++;
        }
      } catch {}
    }
    try {
      for (const f of fs.readdirSync(DATA_DIR)) {
        if (!f.toLowerCase().endsWith(".pcap") && !f.toLowerCase().endsWith(".pcapng")) continue;
        const p = path.join(DATA_DIR, f);
        const st = fs.statSync(p);
        if (cutoffMs > 0 && st.mtimeMs > cutoffMs) continue;
        freed += st.size;
        fs.unlinkSync(p);
        pcapDeleted++;
        filesDeleted++;
      }
    } catch {}
  }

  const maxDbg = Number(opts.max_debug_entries) || autoPruneConfig.max_debug_entries || 50;
  let dbgDeleted = 0;
  if (debugLogStore.length > maxDbg) {
    dbgDeleted = debugLogStore.length - maxDbg;
    debugLogStore.length = maxDbg;
  }
  lastPrunedTs = Date.now();
  autoPruneConfig.last_pruned_ts = lastPrunedTs;
  writeJson(AUTO_PRUNE_FILE, autoPruneConfig);
  recordAuditAction(
    "STORAGE_PRUNE",
    0,
    "storage",
    `Pruned ${filesDeleted} temp/artifact/pcap files (${freed} bytes), ${dbgDeleted} trace entries`
  );

  return {
    success: true,
    freed_bytes: freed,
    debug_entries_deleted: dbgDeleted,
    pruned_debug_entries: dbgDeleted,
    temp_files_deleted: filesDeleted,
    pruned_temp_files: filesDeleted,
    sandbox_artifacts_deleted: sandboxDeleted,
    pcap_buffers_deleted: pcapDeleted,
    timestamp: lastPrunedTs,
  };
}

// -------------------------------------------------------------
// Real Cross-Platform Auto-Update Engine (Cached + SHA-256 Verified)
// -------------------------------------------------------------
const GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/SepJs/aegis-guard/releases/latest";
const GITHUB_RELEASES_PAGE = "https://github.com/SepJs/aegis-guard/releases";
const UPDATES_DIR = path.join(DATA_DIR, "updates");
const UPDATE_CACHE_TTL_MS = 15 * 60 * 1000;

let cachedUpdateResult: { fetchedAt: number; info: any } | null = null;
let lastNotifiedUpdateVersion: string | null = null;
let updateSchedulerTimer: ReturnType<typeof setInterval> | null = null;

const updateState: {
  phase: "idle" | "checking" | "available" | "downloading" | "verifying" | "ready_to_install" | "up_to_date" | "offline" | "error";
  progress_pct: number;
  downloaded_path: string | null;
  verified_sha256: string | null;
  last_checked_ts: number | null;
  last_error: string | null;
  install_plan: ReturnType<typeof planPlatformUpdateInstall> | null;
} = {
  phase: "idle",
  progress_pct: 0,
  downloaded_path: null,
  verified_sha256: null,
  last_checked_ts: null,
  last_error: null,
  install_plan: null,
};

function emitUpdateState() {
  broadcastSse("update-state", {
    ...updateState,
    auto_update_enabled: autoUpdateEnabled,
    auto_apply_updates: Boolean(systemSettings.auto_apply_updates),
    channel: systemSettings.auto_update_channel || "stable",
    check_interval_hours: systemSettings.auto_update_interval_hours || 6,
  });
}

async function checkForAppUpdate(force = false): Promise<any> {
  const now = Date.now();
  if (!force && cachedUpdateResult && now - cachedUpdateResult.fetchedAt < UPDATE_CACHE_TTL_MS) {
    return {
      ...cachedUpdateResult.info,
      source: "cache",
      auto_update_enabled: autoUpdateEnabled,
      auto_apply_updates: Boolean(systemSettings.auto_apply_updates),
      channel: systemSettings.auto_update_channel || "stable",
      check_interval_hours: systemSettings.auto_update_interval_hours || 6,
      phase: updateState.phase,
    };
  }

  updateState.phase = "checking";
  updateState.last_error = null;
  emitUpdateState();

  const baseOffline = (error: string) => {
    updateState.phase = "offline";
    updateState.last_checked_ts = now;
    updateState.last_error = error;
    emitUpdateState();
    return {
      current_version: APP_VERSION,
      engine_version: ENGINE_VERSION,
      signature_db_version: SIGNATURE_DB_VERSION,
      latest_version: APP_VERSION,
      update_available: false,
      release_url: GITHUB_RELEASES_PAGE,
      release_notes: "",
      checked_at: now,
      source: "offline",
      error,
      auto_update_enabled: autoUpdateEnabled,
      auto_apply_updates: Boolean(systemSettings.auto_apply_updates),
      channel: systemSettings.auto_update_channel || "stable",
      check_interval_hours: systemSettings.auto_update_interval_hours || 6,
      phase: "offline",
    };
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(GITHUB_LATEST_RELEASE_URL, {
      headers: {
        "User-Agent": `aegis-guard/${APP_VERSION}`,
        Accept: "application/vnd.github+json",
      },
      signal: controller.signal,
    });

    if (resp.status === 403 || resp.status === 429) {
      return baseOffline("GitHub API rate limit reached. Try again later.");
    }
    if (resp.status === 404) {
      return baseOffline("No published GitHub release found yet.");
    }
    if (!resp.ok) {
      return baseOffline(`GitHub API returned HTTP ${resp.status}.`);
    }

    const release: any = await resp.json();
    const rawTag = String(release?.tag_name || "").trim();
    const latestVersion = rawTag.replace(/^v/i, "") || APP_VERSION;
    const updateAvailable = compareSemver(latestVersion, APP_VERSION) > 0;
    const assets = Array.isArray(release?.assets) ? release.assets : [];
    const selected = selectReleaseAssetForPlatform(assets, os.platform(), os.arch());
    const releaseUrl = isSafeGithubDownloadUrl(release?.html_url)
      ? release.html_url
      : GITHUB_RELEASES_PAGE;
    const releaseNotes = String(release?.body || "").trim().slice(0, 420);
    const installPlan = selected.download_asset_name
      ? planPlatformUpdateInstall(
          os.platform(),
          os.arch(),
          selected.download_asset_name,
          path.join(UPDATES_DIR, selected.download_asset_name)
        )
      : null;

    updateState.phase = updateAvailable ? "available" : "up_to_date";
    updateState.last_checked_ts = Date.now();
    updateState.last_error = null;
    updateState.install_plan = installPlan;
    emitUpdateState();

    const info = {
      current_version: APP_VERSION,
      engine_version: ENGINE_VERSION,
      signature_db_version: SIGNATURE_DB_VERSION,
      latest_version: latestVersion,
      update_available: updateAvailable,
      release_url: releaseUrl,
      release_notes: releaseNotes,
      published_at: release?.published_at || undefined,
      download_url: selected.download_url,
      download_asset_name: selected.download_asset_name,
      checksums_url: selected.checksums_url,
      checked_at: updateState.last_checked_ts,
      source: "github",
      auto_update_enabled: autoUpdateEnabled,
      auto_apply_updates: Boolean(systemSettings.auto_apply_updates),
      channel: systemSettings.auto_update_channel || "stable",
      check_interval_hours: systemSettings.auto_update_interval_hours || 6,
      phase: updateState.phase,
      install_plan: installPlan,
    };

    cachedUpdateResult = { fetchedAt: Date.now(), info };
    return info;
  } catch (err: any) {
    const msg =
      err?.name === "AbortError"
        ? "Update check timed out (8s)."
        : "Network unreachable — unable to reach GitHub Releases.";
    return baseOffline(msg);
  } finally {
    clearTimeout(timer);
  }
}

async function downloadAndVerifyUpdate(): Promise<any> {
  const info = cachedUpdateResult?.info || (await checkForAppUpdate(true));
  if (!info.update_available || info.source === "offline") {
    return {
      ok: false,
      phase: updateState.phase,
      message: info.error || `Already up to date (v${APP_VERSION}).`,
      install_plan: updateState.install_plan,
    };
  }
  if (!info.download_url || !isSafeGithubDownloadUrl(info.download_url)) {
    return {
      ok: false,
      phase: "error",
      message: "No verified HTTPS GitHub asset found for this OS/architecture.",
      install_plan: updateState.install_plan,
    };
  }
  if (!info.checksums_url || !isSafeGithubDownloadUrl(info.checksums_url)) {
    return {
      ok: false,
      phase: "error",
      message: "Refusing auto-download without SHA256SUMS.txt manifest.",
      install_plan: updateState.install_plan,
    };
  }

  try {
    if (!fs.existsSync(UPDATES_DIR)) fs.mkdirSync(UPDATES_DIR, { recursive: true });
    updateState.phase = "downloading";
    updateState.progress_pct = 20;
    updateState.last_error = null;
    emitUpdateState();

    const sumsResp = await fetch(info.checksums_url, {
      headers: { "User-Agent": `aegis-guard/${APP_VERSION}` },
    });
    if (!sumsResp.ok) throw new Error(`Failed fetching SHA256SUMS.txt (HTTP ${sumsResp.status}).`);
    const sumsMap = parseSha256Sums(await sumsResp.text());
    const assetName = path.basename(String(info.download_asset_name || "aegis-update"));
    const expectedHash = sumsMap.get(assetName);
    if (!expectedHash) {
      throw new Error(`Checksum entry missing for ${assetName} in SHA256SUMS.txt.`);
    }

    const binResp = await fetch(info.download_url, {
      headers: { "User-Agent": `aegis-guard/${APP_VERSION}` },
    });
    if (!binResp.ok) throw new Error(`Failed downloading ${assetName} (HTTP ${binResp.status}).`);
    const arrBuf = await binResp.arrayBuffer();
    const buf = Buffer.from(arrBuf);

    updateState.phase = "verifying";
    updateState.progress_pct = 80;
    emitUpdateState();

    const verify = verifyBufferSha256(buf, expectedHash);
    if (!verify.ok) {
      throw new Error(`SHA-256 mismatch! Expected ${verify.expected.slice(0, 12)}..., got ${verify.actual.slice(0, 12)}...`);
    }

    const targetPath = path.join(UPDATES_DIR, assetName);
    const tmpPath = `${targetPath}.part`;
    await fs.promises.writeFile(tmpPath, buf);
    await fs.promises.rename(tmpPath, targetPath);

    const installPlan = planPlatformUpdateInstall(os.platform(), os.arch(), assetName, targetPath);
    updateState.phase = "ready_to_install";
    updateState.progress_pct = 100;
    updateState.downloaded_path = targetPath;
    updateState.verified_sha256 = verify.actual;
    updateState.install_plan = installPlan;
    emitUpdateState();

    recordAuditAction(
      "UPDATE_VERIFIED",
      process.pid,
      assetName,
      `Downloaded and SHA-256 verified v${info.latest_version} (${verify.actual.slice(0, 16)}...)`
    );

    return {
      ok: true,
      phase: "ready_to_install",
      downloaded_path: targetPath,
      sha256: verify.actual,
      latest_version: info.latest_version,
      install_plan: installPlan,
      message: `Verified v${info.latest_version} for ${os.platform()}/${os.arch()} (SHA-256 OK). Ready to install.`,
    };
  } catch (err: any) {
    const msg = err?.message || String(err);
    updateState.phase = "error";
    updateState.last_error = msg;
    emitUpdateState();
    return { ok: false, phase: "error", message: msg };
  }
}

runKernelPoll(true);
setInterval(() => runKernelPoll(false), 1500);
setInterval(() => {
  if (!autoPruneConfig.enabled) return;
  const intervalMs = Math.max(1, Number(autoPruneConfig.interval_hours) || 6) * 3600 * 1000;
  if (!lastPrunedTs || Date.now() - lastPrunedTs >= intervalMs) {
    performStoragePrune({
      older_than_ms: Math.max(1, Number(autoPruneConfig.retention_days) || 14) * 24 * 3600 * 1000,
      clean_temp_files: autoPruneConfig.clean_temp_files,
      clean_sandbox: autoPruneConfig.clean_sandbox_artifacts,
      clean_pcap: autoPruneConfig.clean_pcap_buffers,
      max_debug_entries: autoPruneConfig.max_debug_entries,
    });
  }
}, 60000);

const runBackgroundUpdateCheck = async () => {
  if (!autoUpdateEnabled) return;
  const info = await checkForAppUpdate(false);
  if (
    info.update_available &&
    info.source !== "offline" &&
    info.latest_version !== lastNotifiedUpdateVersion
  ) {
    lastNotifiedUpdateVersion = info.latest_version;
    broadcastSse("update-available", info);
    if (systemSettings.auto_apply_updates) {
      await downloadAndVerifyUpdate();
    }
  }
};

function rescheduleAutoUpdateTimer() {
  if (updateSchedulerTimer) {
    clearInterval(updateSchedulerTimer);
    updateSchedulerTimer = null;
  }
  const hrs = Math.max(1, Math.min(168, Number(systemSettings.auto_update_interval_hours) || 6));
  updateSchedulerTimer = setInterval(runBackgroundUpdateCheck, hrs * 3600 * 1000);
}
setTimeout(runBackgroundUpdateCheck, 12000);
rescheduleAutoUpdateTimer();

// -------------------------------------------------------------
// Real Shannon Entropy & Binary-Safe Antivirus Engine
// -------------------------------------------------------------
function scanFileSystemEntropy(targetPath: string, rawContent?: any): any {
  const start = Date.now();
  const results: any[] = [];

  // 1. If uploaded file bytes were provided from browser
  const uploadedBuf = toBufferFromArg(rawContent);
  if (uploadedBuf && uploadedBuf.length > 0) {
    const ent = calculateShannonEntropy(uploadedBuf);
    const fmt = detectFileFormat(uploadedBuf, targetPath || "uploaded_file.bin");
    let risk = "normal";
    let note = `Standard ${fmt.format} byte distribution.`;
    let is_packed = false;
    let is_encrypted = false;

    if (fmt.isBenignCompressed && ent >= 7.0) {
      risk = "normal";
      note = `Verified ${fmt.format} (entropy ${ent}/8.0 expected for lossless compressed format).`;
    } else if (ent >= 7.6 && fmt.isExecutable) {
      risk = "high";
      note = `High Shannon entropy (${ent}/8.0) in ${fmt.format} indicates packed or encrypted executable payload.`;
      is_packed = true;
      is_encrypted = true;
    } else if (ent >= 7.5) {
      risk = "medium";
      note = `High Shannon entropy (${ent}/8.0) in ${fmt.format}.`;
    } else if (ent >= 6.5) {
      risk = "medium";
      note = `Elevated Shannon entropy (${ent}/8.0) in ${fmt.format}.`;
    } else if (ent < 3.2) {
      risk = "low";
      note = `Low Shannon entropy (${ent}/8.0) with sparse/repetitive data.`;
    }

    results.push({
      path: targetPath || "uploaded_file.bin",
      entropy: ent,
      mime_guess: fmt.format,
      size_bytes: uploadedBuf.length,
      risk,
      note,
      is_packed,
      is_encrypted,
    });
  } else {
    // 2. Scan real file or directory on Linux host
    const p = path.resolve(targetPath || "/app/applet");
    function scanDir(dir: string, depth = 0) {
      if (depth > 2 || results.length >= 60) return;
      try {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const e of entries) {
          if (results.length >= 60) break;
          if (e.name === "node_modules" || e.name === ".git" || e.name === "target" || e.name === ".playwright-cli") continue;
          const full = path.join(dir, e.name);
          if (e.isDirectory()) {
            scanDir(full, depth + 1);
          } else if (e.isFile()) {
            try {
              const stat = fs.statSync(full);
              if (stat.size === 0) {
                results.push({
                  path: full,
                  entropy: 0,
                  mime_guess: "inode/empty",
                  size_bytes: 0,
                  risk: "low",
                  note: "Empty 0-byte file.",
                });
                continue;
              }
              const fd = fs.openSync(full, "r");
              const buf = Buffer.alloc(Math.min(stat.size, 65536));
              fs.readSync(fd, buf, 0, buf.length, 0);
              fs.closeSync(fd);

              const ent = calculateShannonEntropy(buf);
              const fmt = detectFileFormat(buf, full);
              let risk = "normal";
              let note = `${fmt.format} uncompressed distribution.`;
              let is_packed = false;
              let is_encrypted = false;

              if (fmt.isBenignCompressed && ent >= 7.0) {
                risk = "normal";
                note = `Verified ${fmt.format} (${ent}/8.0 expected for compressed media/archive).`;
              } else if (ent >= 7.6 && fmt.isExecutable) {
                risk = "high";
                note = `High Shannon entropy (${ent}/8.0) in ${fmt.format} indicates packed binary.`;
                is_packed = true;
                is_encrypted = true;
              } else if (ent >= 6.5) {
                risk = "medium";
                note = `Elevated entropy (${ent}/8.0) in ${fmt.format}.`;
              } else if (ent < 3.2) {
                risk = "low";
                note = "Low entropy with repetitive byte pattern.";
              }

              results.push({
                path: full,
                entropy: ent,
                mime_guess: fmt.format,
                size_bytes: stat.size,
                risk,
                note,
                is_packed,
                is_encrypted,
              });
            } catch {}
          }
        }
      } catch {}
    }

    if (fs.existsSync(p)) {
      const s = fs.statSync(p);
      if (s.isDirectory()) {
        scanDir(p);
      } else if (s.isFile()) {
        const buf = safeReadBoundedFile(p, 16 * 1024 * 1024);
        if (!buf) {
          throw new Error(`Unable to read regular file at ${p}`);
        }
        const ent = calculateShannonEntropy(buf);
        const fmt = detectFileFormat(buf, p);
        const risk =
          fmt.isBenignCompressed && ent >= 7.0
            ? "normal"
            : ent >= 7.6 && fmt.isExecutable
            ? "high"
            : ent >= 6.5
            ? "medium"
            : ent < 3.2
            ? "low"
            : "normal";
        results.push({
          path: p,
          entropy: ent,
          mime_guess: fmt.format,
          size_bytes: s.size,
          risk,
          note: `Real Shannon entropy of ${path.basename(p)} (${fmt.format}): ${ent}/8.0 bits per byte.`,
        });
      }
    } else {
      throw new Error(`Path not found on filesystem: ${p}`);
    }
  }

  const duration_ms = Math.max(1, Date.now() - start);
  const high_risk = results.filter((r) => r.risk === "high").length;
  const medium_risk = results.filter((r) => r.risk === "medium").length;
  const clean = results.filter((r) => r.risk === "normal" || r.risk === "low").length;
  const total_bytes = results.reduce((a, r) => a + r.size_bytes, 0);

  return {
    scanned_count: results.length,
    scanned_files: results.length,
    high_risk_count: high_risk,
    high_risk,
    medium_risk_count: medium_risk,
    clean_count: clean,
    skipped_count: 0,
    total_bytes,
    duration_ms,
    elapsed_ms: duration_ms,
    results,
  };
}

function scanRealBytesForViruses(targetLabel: string, buf: Buffer, statKey?: string): any {
  filesScannedCount++;
  if (statKey) {
    const cached = fileScanCache.get(statKey);
    if (cached) {
      return { ...cached, file_path: targetLabel, scanned_at: Date.now(), cache_hit: true };
    }
  }
  const result = scanBytesWithEngine(targetLabel, buf, trustedAppsStore, threatIntelFeed);
  // Cache clean verdicts keyed by path:size:mtimeMs to avoid redundant deep scans
  if (statKey && result.status === "clean") {
    fileScanCache.set(statKey, result);
  }
  return result;
}

// -------------------------------------------------------------
// Real Canary Honeytoken Watcher (fs.watch on real disk files)
// -------------------------------------------------------------
interface RealCanary {
  id: string;
  token: string;
  file_path: string;
  description: string;
  created_ts: number;
  triggered: boolean;
  last_event_ts?: number;
  watcher?: fs.FSWatcher;
}

const activeCanaries = new Map<string, RealCanary>();

function persistCanaries() {
  const serializable = Array.from(activeCanaries.values()).map((c) => ({
    id: c.id,
    token: c.token,
    file_path: c.file_path,
    description: c.description,
    created_ts: c.created_ts,
    triggered: c.triggered,
  }));
  writeJson(CANARIES_FILE, serializable);
}

function attachCanaryWatcher(canary: RealCanary) {
  if (canary.watcher) {
    try {
      canary.watcher.close();
    } catch {}
  }
  try {
    const watcher = fs.watch(canary.file_path, (eventType) => {
      const now = Date.now();
      if (canary.triggered || (canary.last_event_ts && now - canary.last_event_ts < 400)) {
        return;
      }
      canary.last_event_ts = now;
      canary.triggered = true;
      persistCanaries();
      const inc = {
        id: `inc-canary-${now}`,
        kind: "honeytoken_trip",
        severity: "critical",
        risk_score: 99,
        pid: 0,
        ppid: 1,
        process: "honeytoken_tripwire",
        cmdline: ["fs.watch", canary.file_path],
        exe_path: canary.file_path,
        rule: "CANARY-001",
        confidence: "high",
        reason: `Honeytoken tripwire fired on live filesystem! File '${canary.file_path}' experienced '${eventType}' event.`,
        ancestors: [1],
        ts: new Date().toISOString(),
        resolved: false,
        digest: crypto.createHash("sha256").update(canary.token).digest("hex"),
        mitre_tactic: "Credential Access",
        mitre_technique: "Unsecured Credentials (T1552)",
        flags: ["REAL_KERNEL_FS_TRIPWIRE", `FS_EVENT_${eventType.toUpperCase()}`],
        factors: [{ name: "Live Filesystem Tripwire", impact: 90, desc: canary.file_path }],
        movement_steps: [{ ts: now, event: "Filesystem Trip", detail: `${eventType} on ${canary.file_path}`, delta: 90 }],
      };
      pushIncident(inc);
      pushTelemetry({
        id: `tel-canary-${now}`,
        ts: now,
        event_type: "CANARY_TRIP",
        process: "fs.watch",
        parent: "kernel-inotify",
        pid: 0,
        score: 99,
        verdict: "alert",
        severity: "critical",
        rule: "CANARY-001",
        mitre_technique: "T1552",
        mitre: "T1552",
        detail: `Canary file touched: ${canary.file_path} (${eventType})`,
        explanation: inc.reason,
      });
    });
    canary.watcher = watcher;
  } catch (err) {
    console.warn("Could not attach fs.watch to canary:", err);
  }
}

function registerCanary(filePath: string, desc: string): any {
  const token = `AEGIS-CANARY-TOKEN-${crypto.randomBytes(4).toString("hex").toUpperCase()}-${Date.now().toString(36).toUpperCase()}`;
  const fullPath = path.resolve(filePath || path.join(DATA_DIR, `canary_${Date.now()}.txt`));

  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(
    fullPath,
    `# AEGIS-GUARD HONEYTOKEN WATCHER\n# DO NOT MODIFY OR EXFILTRATE\nCANARY_TOKEN="${token}"\n# CREATED: ${new Date().toISOString()}\n`
  );

  const id = `canary-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`;
  const canary: RealCanary = {
    id,
    token,
    file_path: fullPath,
    description: desc || "Honeytoken tripwire on live filesystem",
    created_ts: Date.now(),
    triggered: false,
  };

  attachCanaryWatcher(canary);
  activeCanaries.set(id, canary);
  persistCanaries();
  return {
    id: canary.id,
    token: canary.token,
    file_path: canary.file_path,
    description: canary.description,
    created_ts: canary.created_ts,
    triggered: canary.triggered,
  };
}

function loadSavedCanaries() {
  const saved = readJson<Array<Omit<RealCanary, "watcher">>>(CANARIES_FILE, []);
  if (saved.length > 0) {
    for (const item of saved) {
      if (!fs.existsSync(item.file_path)) {
        try {
          fs.mkdirSync(path.dirname(item.file_path), { recursive: true });
          fs.writeFileSync(
            item.file_path,
            `# AEGIS-GUARD HONEYTOKEN WATCHER\n# DO NOT MODIFY OR EXFILTRATE\nCANARY_TOKEN="${item.token}"\n# RESTORED: ${new Date().toISOString()}\n`
          );
        } catch {}
      }
      const canary: RealCanary = { ...item };
      if (fs.existsSync(canary.file_path)) attachCanaryWatcher(canary);
      activeCanaries.set(canary.id, canary);
    }
  } else {
    registerCanary(path.join(DATA_DIR, "decoy_ssh_vault.key"), "System Decoy SSH Honeytoken");
  }
}
loadSavedCanaries();

// -------------------------------------------------------------
// Real Connected Devices & Removable Media Malware Scanner
// -------------------------------------------------------------
function discoverUsbPeripherals(): Array<{
  id: string;
  bus: string;
  device: string;
  vendor_product: string;
  description: string;
  hid_risk: boolean;
}> {
  if (process.platform !== "linux") return [];
  try {
    const out = execSync("lsusb 2>/dev/null", { encoding: "utf8", timeout: 4000 });
    return out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line, idx) => {
        const m = line.match(/^Bus\s+(\d+)\s+Device\s+(\d+):\s+ID\s+([0-9a-fA-F:]+)\s+(.*)$/);
        const desc = m ? m[4].trim() : line;
        const low = desc.toLowerCase();
        const hidRisk =
          low.includes("rubber ducky") ||
          low.includes("teensy") ||
          low.includes("flipper") ||
          low.includes("digispark") ||
          low.includes("malduino") ||
          low.includes("arduino") ||
          low.includes("mass storage") ||
          low.includes("flash");
        return {
          id: m ? `usb-${m[1]}-${m[2]}-${m[3]}` : `usb-${idx}`,
          bus: m ? m[1] : "—",
          device: m ? m[2] : "—",
          vendor_product: m ? m[3] : "—",
          description: desc,
          hid_risk: hidRisk,
        };
      });
  } catch {
    return [];
  }
}

function discoverConnectedDevices(): ConnectedDevice[] {
  let devices: ConnectedDevice[] = [];
  let rawMounts = "";
  try {
    if (fs.existsSync("/proc/mounts")) {
      rawMounts = fs.readFileSync("/proc/mounts", "utf8");
    }
  } catch {}

  if (process.platform === "linux") {
    try {
      const lsblkJson = execSync(
        "lsblk -J -o NAME,PATH,LABEL,MODEL,SERIAL,TRAN,RM,HOTPLUG,RO,SIZE,TYPE,FSTYPE,MOUNTPOINT,VENDOR 2>/dev/null",
        { encoding: "utf8", timeout: 5000 }
      );
      devices = parseLsblkDevices(lsblkJson, rawMounts);
    } catch {}

    // Augment with mounted removable/external/network shares from /proc/mounts missed by lsblk
    const seenMounts = new Set(devices.map((d) => d.mount_point).filter(Boolean));
    const parsedMounts = parseProcMounts(rawMounts);
    for (const m of parsedMounts) {
      if (seenMounts.has(m.mount_point)) continue;
      const mp = m.mount_point;
      const isExternalPath =
        mp.startsWith("/media/") ||
        mp.startsWith("/mnt/") ||
        mp.startsWith("/run/media/") ||
        ["cifs", "smb", "smbfs", "nfs", "nfs4", "sshfs", "fuse.sshfs", "vfat", "exfat", "ntfs", "fuseblk"].includes(m.fstype.toLowerCase());
      const isPrimaryRoot = mp === "/";
      if (!isExternalPath && !isPrimaryRoot) continue;

      const isNet = ["cifs", "smb", "smbfs", "nfs", "nfs4", "sshfs", "fuse.sshfs"].includes(m.fstype.toLowerCase());
      const isRemovable =
        mp.startsWith("/media/") || mp.startsWith("/mnt/") || mp.startsWith("/run/media/") ||
        ["vfat", "exfat"].includes(m.fstype.toLowerCase());
      const bus: ConnectedDevice["bus"] = isNet
        ? "Network"
        : isRemovable
        ? "USB"
        : isPrimaryRoot
        ? "SATA"
        : "External";
      const readonly = m.options.includes("ro");
      const noexec = m.options.includes("noexec");
      const nosuid = m.options.includes("nosuid");
      const risk = classifyDeviceRisk({
        bus,
        removable: isRemovable,
        hotplug: isRemovable,
        mount_point: mp,
        readonly,
        noexec,
        nosuid,
        fstype: m.fstype,
      });
      devices.push({
        id: `mnt-${mp.replace(/[^a-zA-Z0-9_-]/g, "_") || "root"}`,
        name: path.basename(mp) || "root",
        label: isPrimaryRoot ? "System Root Filesystem" : path.basename(mp) || m.device,
        device_path: m.device,
        mount_point: mp,
        bus,
        vendor: isNet ? "Network Share" : isPrimaryRoot ? "Host OS" : "External Media",
        model: m.device,
        serial: "—",
        fstype: m.fstype,
        size: "—",
        removable: isRemovable,
        hotplug: isRemovable,
        readonly,
        noexec,
        nosuid,
        is_system_mount: isProtectedSystemMount(mp),
        risk_level: risk.risk_level,
        risk_reasons: risk.risk_reasons,
        last_scan_ts: null,
        last_scan_status: "unscanned",
        last_infected_count: 0,
        last_suspicious_count: 0,
        last_files_scanned: 0,
      });
      seenMounts.add(mp);
    }
  } else if (process.platform === "darwin") {
    try {
      const volsDir = "/Volumes";
      if (fs.existsSync(volsDir)) {
        for (const name of fs.readdirSync(volsDir)) {
          const mp = path.join(volsDir, name);
          const isRoot = name === "Macintosh HD";
          const bus: ConnectedDevice["bus"] = isRoot ? "NVMe" : "External";
          const risk = classifyDeviceRisk({
            bus,
            removable: !isRoot,
            hotplug: !isRoot,
            mount_point: mp,
            readonly: false,
            noexec: false,
            nosuid: false,
            fstype: isRoot ? "apfs" : "exfat/apfs",
          });
          devices.push({
            id: `vol-${name.replace(/[^a-zA-Z0-9_-]/g, "_")}`,
            name,
            label: name,
            device_path: mp,
            mount_point: mp,
            bus,
            vendor: isRoot ? "Apple Internal" : "External Volume",
            model: name,
            serial: "—",
            fstype: isRoot ? "apfs" : "unknown",
            size: "—",
            removable: !isRoot,
            hotplug: !isRoot,
            readonly: false,
            noexec: false,
            nosuid: false,
            is_system_mount: isRoot,
            risk_level: risk.risk_level,
            risk_reasons: risk.risk_reasons,
            last_scan_ts: null,
            last_scan_status: "unscanned",
          });
        }
      }
    } catch {}
  } else if (process.platform === "win32") {
    try {
      const psOut = execSync(
        'powershell -NoProfile -Command "Get-Volume | Where-Object {$_.DriveLetter} | Select-Object DriveLetter,FileSystemLabel,FileSystem,DriveType,Size | ConvertTo-Json -Compress"',
        { encoding: "utf8", timeout: 6000 }
      );
      const parsed = JSON.parse(psOut);
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      for (const r of rows) {
        if (!r?.DriveLetter) continue;
        const mp = `${r.DriveLetter}:\\`;
        const isRem = String(r.DriveType || "").toLowerCase() === "removable";
        const bus: ConnectedDevice["bus"] = isRem ? "USB" : "SATA";
        const risk = classifyDeviceRisk({
          bus,
          removable: isRem,
          hotplug: isRem,
          mount_point: mp,
          readonly: false,
          noexec: false,
          nosuid: false,
          fstype: String(r.FileSystem || "ntfs"),
        });
        devices.push({
          id: `win-${r.DriveLetter}`,
          name: `${r.DriveLetter}:`,
          label: r.FileSystemLabel || `Local Disk (${r.DriveLetter}:)`,
          device_path: mp,
          mount_point: mp,
          bus,
          vendor: isRem ? "Removable Media" : "Internal Disk",
          model: String(r.DriveType || "Volume"),
          serial: "—",
          fstype: String(r.FileSystem || "unknown"),
          size: r.Size ? `${(Number(r.Size) / 1024 / 1024 / 1024).toFixed(1)} GB` : "—",
          removable: isRem,
          hotplug: isRem,
          readonly: false,
          noexec: false,
          nosuid: false,
          is_system_mount: String(r.DriveLetter).toUpperCase() === "C",
          risk_level: risk.risk_level,
          risk_reasons: risk.risk_reasons,
          last_scan_ts: null,
          last_scan_status: "unscanned",
        });
      }
    } catch {}
  }

  // Fallback safe entry so users always have a real inspectable host volume
  if (devices.length === 0) {
    devices.push({
      id: "host-data-dir",
      name: "data",
      label: "Host Security Data Directory",
      device_path: DATA_DIR,
      mount_point: DATA_DIR,
      bus: "External",
      vendor: "Local Host",
      model: os.hostname(),
      serial: "—",
      fstype: "localfs",
      size: "—",
      removable: false,
      hotplug: false,
      readonly: false,
      noexec: false,
      nosuid: false,
      is_system_mount: false,
      risk_level: "LOW",
      risk_reasons: ["Local filesystem storage"],
      last_scan_ts: null,
      last_scan_status: "unscanned",
    });
  }

  // Attach latest scan verdict per device mount or ID
  for (const dev of devices) {
    const latest = deviceScanHistory.find(
      (h) => h.device_id === dev.id || (dev.mount_point && h.mount_point === dev.mount_point)
    );
    if (latest) {
      dev.last_scan_ts = latest.ts;
      dev.last_scan_status = latest.infected_count > 0 ? "infected" : latest.suspicious_count > 0 ? "suspicious" : "clean";
      dev.last_infected_count = latest.infected_count || 0;
      dev.last_suspicious_count = latest.suspicious_count || 0;
      dev.last_files_scanned = latest.files_scanned || 0;
    }
  }

  // Sort removable / USB / External devices first
  const rank = (d: ConnectedDevice) =>
    d.bus === "USB" ? 0 : d.removable ? 1 : d.bus === "SD/MMC" || d.bus === "Thunderbolt" ? 2 : d.bus === "Network" ? 3 : d.is_system_mount ? 5 : 4;
  return devices.sort((a, b) => rank(a) - rank(b) || a.label.localeCompare(b.label));
}

function deepScanDevicePath(
  deviceId: string,
  deviceLabel: string,
  targetPath: string,
  opts: { maxFiles?: number; maxDepth?: number; maxFileBytes?: number } = {}
) {
  const resolvedRoot = path.resolve(targetPath);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Device path does not exist or is not mounted: ${resolvedRoot}`);
  }
  const stRoot = fs.statSync(resolvedRoot);
  if (!stRoot.isDirectory() && !stRoot.isFile()) {
    throw new Error(`Unsupported target type: ${resolvedRoot}`);
  }

  const maxFiles = Math.min(Math.max(10, Number(opts.maxFiles) || 250), 1000);
  const maxDepth = Math.min(Math.max(1, Number(opts.maxDepth) || 4), 8);
  const maxFileBytes = Math.min(Math.max(64 * 1024, Number(opts.maxFileBytes) || 8 * 1024 * 1024), 16 * 1024 * 1024);

  const startMs = Date.now();
  const findings: any[] = [];
  const suspiciousNames: Array<{ path: string; reasons: string[] }> = [];
  let filesScanned = 0;
  let skipped = 0;
  let lastProgressEmit = 0;

  const SKIP_DIRS = new Set([
    "proc", "sys", "dev", "run", "node_modules", ".git", "target",
    ".playwright-cli", "quarantine_vault", "quarantine", "lost+found",
  ]);

  const inspectOneFile = (full: string) => {
    if (filesScanned >= maxFiles) return;
    if (isAegisOwnSourceFile(full)) {
      skipped++;
      return;
    }
    const rel = path.relative(resolvedRoot, full) || path.basename(full);
    const nameCheck = isSuspiciousDeviceFilename(rel);
    if (nameCheck.suspicious) {
      suspiciousNames.push({ path: full, reasons: nameCheck.reasons });
    }
    try {
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size === 0 || lst.size > maxFileBytes) {
        skipped++;
        return;
      }
      const buf = safeReadBoundedFile(full, maxFileBytes);
      if (!buf) {
        skipped++;
        return;
      }
      const statKey = `${full}:${lst.size}:${Math.floor(lst.mtimeMs)}`;
      const res = scanRealBytesForViruses(full, buf, statKey);
      filesScanned++;

      // Escalate clean files that carry USB-worm autorun/RTLO filename markers
      if (res.status === "clean" && nameCheck.suspicious && nameCheck.reasons.some((r) => r === "AUTORUN_INF_FILE" || r === "UNICODE_RTLO_SPOOF" || r === "HIDDEN_EXECUTABLE" || r === "DOUBLE_EXTENSION_MASQUERADE")) {
        res.status = "suspicious";
        res.rule_matched = "HEUR-USB-NAME";
        res.threat_name = "Heuristic/USB.SuspiciousArtifact";
        res.malware_name = "Heuristic/USB.SuspiciousArtifact";
        res.family = "USBWorm";
        res.risk_score = Math.max(res.risk_score || 0, 62);
        res.indicators = [...(res.indicators || []), ...nameCheck.reasons];
        res.remediation_status = "REVIEW_REQUIRED";
        res.remediation_advice = "Suspicious filename commonly used by USB worms. Inspect or quarantine before opening.";
      }

      if (res.status !== "clean" && res.status !== "user_whitelisted") {
        findings.push(res);
        malwareResultsStore.unshift(res);
        if (res.is_infected) {
          pushIncident({
            id: `inc-dev-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
            kind: "malware_detection",
            severity: "critical",
            risk_score: Math.max(92, Number(res.risk_score) || 95),
            pid: 0,
            ppid: 1,
            process: path.basename(full),
            cmdline: [full],
            exe_path: full,
            rule: res.rule_matched,
            confidence: "high",
            reason: `Connected device scanner (${deviceLabel}) detected ${res.malware_name || res.threat_name} in '${full}'.`,
            ancestors: [],
            ts: new Date().toISOString(),
            resolved: false,
            digest: res.sha256,
            virus_name: res.malware_name,
            virus_family: res.family,
            flags: res.indicators || [],
            factors: [{ name: "Device AV Engine Hit", impact: Number(res.risk_score) || 95, desc: res.rule_matched }],
            movement_steps: [{ ts: Date.now(), event: "Device Scan Hit", detail: `${deviceLabel}: ${res.rule_matched}`, delta: 95 }],
          });
        }
      }

      const now = Date.now();
      if (now - lastProgressEmit >= 250) {
        lastProgressEmit = now;
        broadcastSse("device-scan-progress", {
          device_id: deviceId,
          device_label: deviceLabel,
          files_scanned: filesScanned,
          infected_count: findings.filter((f) => f.is_infected).length,
          suspicious_count: findings.filter((f) => f.status === "suspicious").length,
          current_file: rel,
        });
      }
    } catch {
      skipped++;
    }
  };

  if (stRoot.isFile()) {
    inspectOneFile(resolvedRoot);
  } else {
    const walk = (dir: string, depth: number) => {
      if (depth > maxDepth || filesScanned >= maxFiles) return;
      let entries: fs.Dirent[] = [];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        skipped++;
        return;
      }
      // Prioritize autorun.inf, hidden files, and high-risk extensions first on removable media
      entries.sort((a, b) => {
        const aPrio = a.name.toLowerCase() === "autorun.inf" ? -2 : a.name.startsWith(".") ? -1 : 0;
        const bPrio = b.name.toLowerCase() === "autorun.inf" ? -2 : b.name.startsWith(".") ? -1 : 0;
        return aPrio - bPrio || a.name.localeCompare(b.name);
      });
      for (const entry of entries) {
        if (filesScanned >= maxFiles) break;
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          if (resolvedRoot === "/" && ["proc", "sys", "dev", "run", "usr", "lib", "lib64", "var"].includes(entry.name)) {
            continue;
          }
          walk(path.join(dir, entry.name), depth + 1);
        } else if (entry.isFile()) {
          inspectOneFile(path.join(dir, entry.name));
        }
      }
    };
    walk(resolvedRoot, 0);
  }

  if (malwareResultsStore.length > 300) malwareResultsStore.length = 300;
  writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);

  const duration_ms = Math.max(1, Date.now() - startMs);
  const infected_count = findings.filter((f) => f.is_infected).length;
  const suspicious_count = findings.filter((f) => f.status === "suspicious").length;
  const clean_count = Math.max(0, filesScanned - findings.length);

  const summary = {
    id: `dscan-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    device_id: deviceId,
    device_label: deviceLabel,
    mount_point: resolvedRoot,
    ts: Date.now(),
    duration_ms,
    files_scanned: filesScanned,
    skipped_count: skipped,
    infected_count,
    suspicious_count,
    clean_count,
    suspicious_names_count: suspiciousNames.length,
    status: infected_count > 0 ? "infected" : suspicious_count > 0 ? "suspicious" : "clean",
    findings,
  };

  deviceScanHistory.unshift(summary);
  if (deviceScanHistory.length > 100) deviceScanHistory.length = 100;
  writeJson(DEVICE_SCANS_FILE, deviceScanHistory);

  recordAuditAction(
    "DEVICE_AV_SCAN",
    0,
    resolvedRoot,
    `Scanned device '${deviceLabel}' (${filesScanned} files: ${infected_count} infected, ${suspicious_count} suspicious in ${duration_ms}ms)`
  );
  broadcastSse("devices-updated", { scan_id: summary.id, device_id: deviceId });
  return summary;
}

// -------------------------------------------------------------
// IPC Dispatch Route - Live Linux Kernel & Forensics API
// -------------------------------------------------------------
app.post("/api/ipc", async (req: Request, res: Response) => {
  const { cmd, args = {} } = req.body;

  try {
    switch (cmd) {
      case "list_processes": {
        const { procs } = parseLinuxProcesses();
        const tree = buildProcessTree(procs);
        return res.json(tree);
      }

      case "get_system_metrics": {
        return res.json(latestSystemMetrics);
      }

      case "list_network_connections": {
        const inodeToProc = collectSocketInodeMap();
        const conns = parseNetworkConnections(inodeToProc);
        return res.json(conns);
      }

      case "get_network_metrics": {
        return res.json({
          ...readProcNetDev(),
          arp: readProcNetArp(),
        });
      }

      case "get_packet_inspection": {
        const goResp = await queryGoBridge("get_inspection_snapshot");
        if (goResp?.ok && goResp.snapshot) {
          return res.json({
            ...goResp.snapshot,
            go_bridge_connected: true,
          });
        }
        if (latestPacketInspectionSnapshot) {
          return res.json(latestPacketInspectionSnapshot);
        }
        const inodeToProc = collectSocketInodeMap();
        const conns = parseNetworkConnections(inodeToProc);
        return res.json(buildLocalPacketInspectionSnapshot(conns, readProcNetArp()));
      }

      case "set_packet_inspector_config": {
        const nextCfg = { ...packetInspectorConfig, ...(args.config || args) };
        packetInspectorConfig = nextCfg;
        writeJson(PACKET_INSPECTOR_CONFIG_FILE, packetInspectorConfig);
        await queryGoBridge("set_inspector_config", { config: packetInspectorConfig });
        recordAuditAction("PACKET_INSPECTOR_CONFIG", 0, "packet-inspector", "Updated Go/Linux packet inspection policy");
        const inodeToProc = collectSocketInodeMap();
        const conns = parseNetworkConnections(inodeToProc);
        const snap = buildLocalPacketInspectionSnapshot(conns, readProcNetArp());
        broadcastSse("packet-inspection", snap);
        return res.json(packetInspectorConfig);
      }

      case "list_dns_queries": {
        return res.json(dnsQueriesStore);
      }

      case "list_network_attacks": {
        return res.json(networkAttacksStore);
      }

      case "get_network_defense_config": {
        return res.json(netDefenseConfig);
      }

      case "update_network_defense_config": {
        netDefenseConfig = { ...netDefenseConfig, ...(args.config || {}) };
        writeJson(NET_CONFIG_FILE, netDefenseConfig);
        recordAuditAction("NET_CONFIG_UPDATE", 0, "network-ids", "Updated network IDS defense configuration");
        return res.json(netDefenseConfig);
      }

      case "block_remote_ip":
      case "block_ip_address": {
        const ip = String(args.ip || "").trim();
        if (!isValidIpAddress(ip)) {
          return res.status(400).json({ error: `Invalid IP address format: '${ip}'` });
        }
        if (["0.0.0.0", "127.0.0.1", "::", "::1"].includes(ip)) {
          return res.status(400).json({ error: `Refusing to block local/loopback address '${ip}'.` });
        }
        if (!netDefenseConfig.blocked_ip_list.includes(ip)) {
          netDefenseConfig.blocked_ip_list.push(ip);
          writeJson(NET_CONFIG_FILE, netDefenseConfig);
        }
        recordAuditAction("BLOCK_REMOTE_IP", 0, ip, `Null-routed remote IP ${ip} in active firewall blocklist`);
        pushTelemetry({
          id: `tel-block-${Date.now()}`,
          ts: Date.now(),
          event_type: "NET_BLOCK",
          process: "aegis-firewall",
          parent: "aegis-engine",
          pid: process.pid,
          score: 75,
          verdict: "alert",
          severity: "high",
          rule: "NET-BLOCK-001",
          detail: `Remote IP ${ip} added to active blocklist`,
          explanation: `IP ${ip} blocked via Aegis Network Defense.`,
        });
        return res.json(true);
      }

      case "unblock_remote_ip":
      case "unblock_ip_address": {
        const ip = String(args.ip || "").trim();
        if (ip) {
          netDefenseConfig.blocked_ip_list = netDefenseConfig.blocked_ip_list.filter((x: string) => x !== ip);
          writeJson(NET_CONFIG_FILE, netDefenseConfig);
        }
        recordAuditAction("UNBLOCK_REMOTE_IP", 0, ip, `Removed ${ip} from firewall blocklist`);
        return res.json(true);
      }

      case "scan_entropy": {
        const scanPath = args.path || args.request?.path || "/app/applet";
        const rawContent = args.content ?? args.request?.content;
        const summary = scanFileSystemEntropy(scanPath, rawContent);
        return res.json(summary);
      }

      case "list_virus_signatures": {
        return res.json(VIRUS_SIGNATURES);
      }

      case "list_malware_results": {
        return res.json(malwareResultsStore);
      }

      case "scan_malware_target": {
        const target = args.path || args.target_path || "/tmp/scan_target";
        const contentBuf = toBufferFromArg(args.content);
        let buf: Buffer;
        if (contentBuf && contentBuf.length > 0) {
          buf = contentBuf;
        } else if (fs.existsSync(path.resolve(target))) {
          const resolvedTarget = path.resolve(target);
          const st = fs.statSync(resolvedTarget);
          if (st.isDirectory()) {
            return res.status(400).json({ error: "Target is a directory; use SCAN DIR or specify a file path." });
          }
          const readBuf = safeReadBoundedFile(resolvedTarget, 16 * 1024 * 1024);
          if (!readBuf) {
            return res.status(400).json({ error: `Target is not a readable regular file: ${resolvedTarget}` });
          }
          buf = readBuf;
        } else {
          return res.json({
            id: `res-${Date.now()}`,
            target_path: target,
            file_path: target,
            is_infected: false,
            rule_matched: "FILE_NOT_FOUND",
            detection_method: "Filesystem Lookup",
            confidence: "LOW",
            quarantined: false,
            indicators: [`File does not exist at ${target}`],
            status: "clean",
          });
        }

        const scanned = scanRealBytesForViruses(target, buf);
        malwareResultsStore.unshift(scanned);
        if (malwareResultsStore.length > 250) malwareResultsStore.length = 250;
        writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);

        if (scanned.is_infected) {
          pushIncident({
            id: `inc-av-${Date.now()}`,
            kind: "malware_detection",
            severity: "critical",
            risk_score: 95,
            pid: 0,
            ppid: 1,
            process: path.basename(target),
            cmdline: [target],
            exe_path: target,
            rule: scanned.rule_matched,
            confidence: "high",
            reason: `Antivirus engine detected ${scanned.malware_name} in '${target}'.`,
            ancestors: [],
            ts: new Date().toISOString(),
            resolved: false,
            digest: scanned.sha256,
            virus_name: scanned.malware_name,
            virus_family: scanned.family,
            flags: scanned.indicators,
            factors: [{ name: "Byte Signature Hit", impact: 95, desc: scanned.rule_matched }],
            movement_steps: [{ ts: Date.now(), event: "AV Scan Hit", detail: scanned.rule_matched, delta: 95 }],
          });
        }
        return res.json(scanned);
      }

      case "scan_directory_malware": {
        const dirPath = path.resolve(args.path || DATA_DIR);
        if (!fs.existsSync(dirPath)) {
          return res.status(404).json({ error: `Directory not found: ${dirPath}` });
        }
        const stRoot = fs.statSync(dirPath);
        if (!stRoot.isDirectory()) {
          const singleBuf = safeReadBoundedFile(dirPath, 16 * 1024 * 1024);
          if (!singleBuf) {
            return res.status(400).json({ error: `Target is not a readable file or directory: ${dirPath}` });
          }
          const scanned = scanRealBytesForViruses(dirPath, singleBuf);
          malwareResultsStore.unshift(scanned);
          writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
          return res.json({
            directory: dirPath,
            files_scanned: 1,
            infected_count: scanned.is_infected ? 1 : 0,
            suspicious_count: scanned.status === "suspicious" ? 1 : 0,
            clean_count: scanned.status === "clean" ? 1 : 0,
            skipped_count: 0,
            duration_ms: 1,
            results: [scanned],
          });
        }

        const startMs = Date.now();
        const dirResults: any[] = [];
        let skipped = 0;
        const walk = (d: string, depth = 0) => {
          if (depth > 3 || dirResults.length >= 60) return;
          try {
            for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
              if (dirResults.length >= 60) break;
              if (
                entry.name === "node_modules" ||
                entry.name === ".git" ||
                entry.name === "target" ||
                entry.name === ".playwright-cli" ||
                entry.name === "quarantine_vault"
              ) {
                continue;
              }
              const full = path.join(d, entry.name);
              if (d === DATA_DIR && entry.name.endsWith(".json")) continue;
              if (isAegisOwnSourceFile(full)) continue;
              if (entry.isDirectory()) {
                walk(full, depth + 1);
              } else if (entry.isFile()) {
                try {
                  const st = fs.statSync(full);
                  if (st.size === 0 || st.size > 4 * 1024 * 1024) {
                    skipped++;
                    continue;
                  }
                  const buf = safeReadBoundedFile(full, 4 * 1024 * 1024);
                  if (!buf) {
                    skipped++;
                    continue;
                  }
                  const statKey = `${full}:${st.size}:${Math.floor(st.mtimeMs)}`;
                  const scanned = scanRealBytesForViruses(full, buf, statKey);
                  dirResults.push(scanned);
                  if (scanned.is_infected) {
                    pushIncident({
                      id: `inc-av-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
                      kind: "malware_detection",
                      severity: "critical",
                      risk_score: 95,
                      pid: 0,
                      ppid: 1,
                      process: entry.name,
                      cmdline: [full],
                      exe_path: full,
                      rule: scanned.rule_matched,
                      confidence: "high",
                      reason: `Antivirus directory scan detected ${scanned.malware_name} in '${full}'.`,
                      ancestors: [],
                      ts: new Date().toISOString(),
                      resolved: false,
                      digest: scanned.sha256,
                      virus_name: scanned.malware_name,
                      virus_family: scanned.family,
                      flags: scanned.indicators,
                      factors: [{ name: "Byte Signature Hit", impact: 95, desc: scanned.rule_matched }],
                      movement_steps: [{ ts: Date.now(), event: "Directory AV Scan", detail: scanned.rule_matched, delta: 95 }],
                    });
                  }
                } catch {
                  skipped++;
                }
              }
            }
          } catch {}
        };
        walk(dirPath);

        // Record non-clean hits plus top findings without flooding store
        const hits = dirResults.filter((r) => r.status !== "clean");
        const toStore = hits.length > 0 ? hits : dirResults.slice(0, 5);
        for (const r of toStore.slice().reverse()) {
          malwareResultsStore.unshift(r);
        }
        if (malwareResultsStore.length > 250) malwareResultsStore.length = 250;
        writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
        recordAuditAction("AV_DIR_SCAN", 0, dirPath, `Scanned ${dirResults.length} files (${hits.length} non-clean)`);

        return res.json({
          directory: dirPath,
          files_scanned: dirResults.length,
          infected_count: dirResults.filter((r) => r.is_infected).length,
          suspicious_count: dirResults.filter((r) => r.status === "suspicious").length,
          clean_count: dirResults.filter((r) => r.status === "clean").length,
          skipped_count: skipped,
          duration_ms: Math.max(1, Date.now() - startMs),
          results: dirResults,
        });
      }

      case "quarantine_malware":
      case "confirm_malware_quarantine": {
        const id = args.id;
        const action = args.action || "quarantine";
        const item = malwareResultsStore.find((m) => m.id === id);
        if (!item) return res.status(404).json({ error: "Scan result not found" });

        if (action === "restore") {
          if (item.quarantine_path && fs.existsSync(item.quarantine_path)) {
            try {
              fs.chmodSync(item.quarantine_path, 0o644);
              fs.copyFileSync(item.quarantine_path, item.file_path);
              fs.unlinkSync(item.quarantine_path);
            } catch {}
          }
          item.quarantined = false;
          item.is_quarantined = false;
          item.remediation_status = "RESTORED";
          writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
          recordAuditAction("RESTORE_FILE", 0, item.file_path, `Restored file from quarantine vault`);
          return res.json({ status: "restored", message: `Restored ${item.file_path} from quarantine vault.` });
        }

        if (action === "delete") {
          try {
            if (item.quarantine_path && fs.existsSync(item.quarantine_path)) fs.unlinkSync(item.quarantine_path);
            if (item.file_path && fs.existsSync(item.file_path)) fs.unlinkSync(item.file_path);
          } catch {}
          const idx = malwareResultsStore.indexOf(item);
          if (idx >= 0) malwareResultsStore.splice(idx, 1);
          writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
          recordAuditAction("DELETE_MALWARE", 0, item.file_path, `Permanently shredded infected file`);
          return res.json({ status: "deleted", message: `Permanently deleted ${item.file_path}.` });
        }

        // Quarantine action
        let qPath = "";
        if (item.file_path && fs.existsSync(item.file_path)) {
          qPath = path.join(QUARANTINE_DIR, `${path.basename(item.file_path)}.${Date.now()}.quarantined`);
          fs.copyFileSync(item.file_path, qPath);
          fs.chmodSync(qPath, 0o000);
          try {
            fs.unlinkSync(item.file_path);
          } catch {}
        }
        item.quarantined = true;
        item.is_quarantined = true;
        item.remediation_status = "QUARANTINED_VAULT";
        item.quarantine_path = qPath;
        writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
        recordAuditAction("QUARANTINE_FILE", 0, item.file_path, `Moved infected sample to isolated vault ${qPath}`);
        return res.json({ status: "quarantined", quarantine_path: qPath, message: `Quarantined ${item.file_path} (chmod 000) in ${qPath}` });
      }

      case "quick_system_av_scan": {
        const startMs = Date.now();
        const scanFindings: any[] = [];
        const { procs } = parseLinuxProcesses();
        let procsScanned = 0;
        let filesScanned = 0;

        for (const p of procs) {
          if (isAegisSelfProcess(p)) continue;
          procsScanned++;
          const exeBuf = readBoundedExeBytes(p.exe);
          const av = scanProcessForMalware(p, exeBuf, trustedAppsStore, threatIntelFeed);
          if (av) {
            promoteProcessAvHit(p, av);
            scanFindings.push({
              target_path: p.exe || p.name,
              status: av.infected ? "infected" : "suspicious",
              malware_name: av.threat_name,
              family: av.family,
              rule_matched: av.rule,
              sha256: av.sha256,
              pid: p.pid,
            });
          }
        }

        const hotDirs = ["/dev/shm", "/var/tmp", DATA_DIR];
        for (const hd of hotDirs) {
          if (!fs.existsSync(hd)) continue;
          try {
            for (const entry of fs.readdirSync(hd, { withFileTypes: true })) {
              if (filesScanned >= 120) break;
              if (!entry.isFile()) continue;
              if (entry.name.endsWith(".json")) continue;
              const full = path.join(hd, entry.name);
              try {
                const st = fs.statSync(full);
                if (st.size === 0 || st.size > 4 * 1024 * 1024) continue;
                const buf = safeReadBoundedFile(full, 4 * 1024 * 1024);
                if (!buf) continue;
                const statKey = `${full}:${st.size}:${Math.floor(st.mtimeMs)}`;
                const scanned = scanRealBytesForViruses(full, buf, statKey);
                filesScanned++;
                if (scanned.status !== "clean") {
                  scanFindings.push(scanned);
                  malwareResultsStore.unshift(scanned);
                  if (scanned.is_infected) {
                    promoteProcessAvHit(
                      { pid: 0, ppid: 1, uid: 0, gid: 0, name: entry.name, state: "S", state_label: "File", cpu_pct: 0, cpu_ticks: 0, mem_rss_kb: 0, mem_pct: 0, threads: 1, fd_count: 0, io_read_bytes: 0, io_write_bytes: 0, cmdline: [full], exe: full, cwd: hd, start_time: Date.now() },
                      {
                        infected: true,
                        suspicious: false,
                        rule: scanned.rule_matched,
                        threat_name: scanned.malware_name || "Malware",
                        family: scanned.family || "Malware",
                        severity: "critical",
                        sha256: scanned.sha256,
                        indicators: scanned.indicators || [],
                        method: scanned.detection_method,
                        mitre_technique: "T1204",
                      }
                    );
                  }
                }
              } catch {}
            }
          } catch {}
        }

        if (malwareResultsStore.length > 250) malwareResultsStore.length = 250;
        writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
        const durationMs = Math.max(1, Date.now() - startMs);
        recordAuditAction(
          "QUICK_SYSTEM_AV_SCAN",
          process.pid,
          "av-engine",
          `Inspected ${procsScanned} live processes and ${filesScanned} volatile files (${scanFindings.length} finding(s)) in ${durationMs}ms`
        );

        return res.json({
          procs_scanned: procsScanned,
          files_scanned: filesScanned,
          infected_count: scanFindings.filter((f) => f.status === "infected").length,
          suspicious_count: scanFindings.filter((f) => f.status === "suspicious").length,
          clean_count: Math.max(0, procsScanned + filesScanned - scanFindings.length),
          duration_ms: durationMs,
          results: scanFindings,
        });
      }

      case "set_auto_remediation": {
        autoRemediationEnabled = !!args.enabled;
        systemSettings.auto_remediation_enabled = autoRemediationEnabled;
        writeJson(SYSTEM_SETTINGS_FILE, systemSettings);
        recordAuditAction("AUTO_REMEDIATION", process.pid, "av-engine", `Auto-quarantine ${autoRemediationEnabled ? "ARMED" : "DISARMED"}`);
        return res.json(autoRemediationEnabled);
      }

      case "get_av_stats": {
        const quarantinedCount = malwareResultsStore.filter((m) => m.quarantined).length;
        return res.json({
          engine_status: systemSettings.realtime_av_enabled ? "ARMED · 8-LAYER ENTERPRISE ENGINE" : "ON-DEMAND · 8-LAYER ENGINE (REAL-TIME PAUSED)",
          engine_version: ENGINE_VERSION,
          db_version: SIGNATURE_DB_VERSION,
          signatures_loaded: VIRUS_SIGNATURES.length,
          files_scanned: filesScannedCount,
          threats_blocked: threatsBlockedCount,
          quarantined_count: quarantinedCount,
          quarantined_files: quarantinedCount,
          cache_hits: fileScanCache.hits,
          cache_misses: fileScanCache.misses,
          cache_size: fileScanCache.size(),
          dropped_by_storm: incidentEngine.droppedByStorm,
          last_update: "Live",
          auto_remediation_enabled: autoRemediationEnabled,
        });
      }

      case "get_kill_chain_summary": {
        return res.json({
          chains: correlateIncidentChain(incidentEngine.getAll()),
          cache_hits: fileScanCache.hits,
          cache_misses: fileScanCache.misses,
          cache_size: fileScanCache.size(),
          dropped_by_storm: incidentEngine.droppedByStorm,
          open_incidents: incidentEngine.countOpen(),
          total_incidents: incidentEngine.getAll().length,
        });
      }

      case "clear_malware_results": {
        const removed = malwareResultsStore.length;
        malwareResultsStore.length = 0;
        fileScanCache.clear();
        writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
        recordAuditAction("CLEAR_AV_HISTORY", 0, "av-engine", `Cleared ${removed} AV scan records`);
        return res.json(removed);
      }

      case "list_user_whitelisted_apps": {
        return res.json(trustedAppsStore);
      }

      case "trust_user_app": {
        const entry = {
          id: args.id || `app-${Date.now()}`,
          name: args.name || path.basename(args.path || "trusted-app"),
          path: args.path,
          added_ts: Date.now(),
        };
        trustedAppsStore = trustedAppsStore.filter((a) => a.path !== entry.path);
        trustedAppsStore.push(entry);
        fileScanCache.clear();
        writeJson(WHITELIST_FILE, trustedAppsStore);

        // Also update any matching malware scan result
        const mr = malwareResultsStore.find((m) => m.id === args.id || m.file_path === args.path);
        if (mr) {
          mr.status = "user_whitelisted";
          mr.user_verdict = "trusted_user_app";
          mr.is_infected = false;
          writeJson(MALWARE_RESULTS_FILE, malwareResultsStore);
        }

        recordAuditAction("WHITELIST_APP", 0, entry.path, `Added ${entry.name} to Developer Safeguard whitelist`);
        return res.json({ status: "trusted", ...entry, message: `Protected ${entry.name} under Developer Safeguard.` });
      }

      case "remove_user_whitelisted_app": {
        trustedAppsStore = trustedAppsStore.filter((a) => a.path !== args.path);
        fileScanCache.clear();
        writeJson(WHITELIST_FILE, trustedAppsStore);
        recordAuditAction("REMOVE_WHITELIST", 0, args.path, `Removed ${args.path} from Developer Safeguard whitelist`);
        return res.json(true);
      }

      case "list_canaries": {
        return res.json(
          Array.from(activeCanaries.values()).map((c) => ({
            id: c.id,
            token: c.token,
            file_path: c.file_path,
            description: c.description,
            created_ts: c.created_ts,
            triggered: c.triggered,
          }))
        );
      }

      case "create_canary": {
        const targetFilePath = String(args.filePath || args.file_path || "").trim();
        if (!targetFilePath) {
          return res.status(400).json({ error: "Provide a target file path for the canary honeytoken." });
        }
        const canary = registerCanary(targetFilePath, String(args.description || "").trim());
        recordAuditAction("CREATE_CANARY", 0, canary.file_path, `Deployed canary honeytoken ${canary.token}`);
        return res.json(canary);
      }

      case "delete_canary": {
        const cid = String(args.id || args.token_id || "");
        const c = activeCanaries.get(cid);
        if (c) {
          if (c.watcher) c.watcher.close();
          try {
            if (fs.existsSync(c.file_path)) fs.unlinkSync(c.file_path);
          } catch {}
          activeCanaries.delete(cid);
          persistCanaries();
          recordAuditAction("DELETE_CANARY", 0, c.file_path, `Removed canary honeytoken ${c.id}`);
        }
        return res.json(true);
      }

      case "rearm_canary": {
        const cid = String(args.id || args.token_id || "");
        const c = activeCanaries.get(cid);
        if (!c) return res.status(404).json({ error: "Canary token not found." });
        c.triggered = false;
        c.last_event_ts = Date.now();
        if (!fs.existsSync(c.file_path)) {
          fs.mkdirSync(path.dirname(c.file_path), { recursive: true });
          fs.writeFileSync(
            c.file_path,
            `# AEGIS-GUARD HONEYTOKEN WATCHER\n# DO NOT MODIFY OR EXFILTRATE\nCANARY_TOKEN="${c.token}"\n# REARMED: ${new Date().toISOString()}\n`
          );
        }
        attachCanaryWatcher(c);
        persistCanaries();
        recordAuditAction("REARM_CANARY", 0, c.file_path, `Re-armed canary honeytoken ${c.id}`);
        return res.json({
          id: c.id,
          token: c.token,
          file_path: c.file_path,
          description: c.description,
          created_ts: c.created_ts,
          triggered: c.triggered,
        });
      }

      case "trigger_canary_test": {
        const cid = String(args.id || args.token_id || "");
        const c = activeCanaries.get(cid);
        if (!c) return res.status(404).json({ error: "Canary token not found." });
        if (!fs.existsSync(c.file_path)) {
          fs.mkdirSync(path.dirname(c.file_path), { recursive: true });
          fs.writeFileSync(c.file_path, `CANARY_TOKEN="${c.token}"\n`);
          attachCanaryWatcher(c);
        }
        fs.appendFileSync(c.file_path, `\n# TRIPWIRE TEST READ/WRITE AT ${new Date().toISOString()}\n`);
        return res.json(true);
      }

      case "list_incidents": {
        const limit = Math.min(Math.max(1, Number(args.limit) || 50), 250);
        const offset = Math.max(0, Number(args.offset) || 0);
        return res.json(incidentEngine.getAll().slice(offset, offset + limit));
      }

      case "count_open": {
        return res.json(incidentEngine.countOpen());
      }

      case "resolve_incident": {
        if (incidentEngine.resolve(String(args.id || ""))) {
          incidentsStore = incidentEngine.getAll();
          recomputeThreatsBlocked();
          flushIncidentsNow();
          broadcastSse("incident-resolved", { id: args.id });
        }
        return res.json(true);
      }

      case "resolve_all_incidents": {
        const resolvedCount = incidentEngine.resolveAll();
        incidentsStore = incidentEngine.getAll();
        recomputeThreatsBlocked();
        flushIncidentsNow();
        broadcastSse("incidents-resolved-all", { resolved: resolvedCount });
        return res.json(resolvedCount);
      }

      case "clear_incidents": {
        const removed = incidentEngine.clear();
        incidentsStore = incidentEngine.getAll();
        alertedIncidentsKey.clear();
        beaconHistory.clear();
        recomputeThreatsBlocked();
        flushIncidentsNow();
        broadcastSse("incidents-cleared", { removed });
        return res.json(removed);
      }

      case "export_markdown": {
        const openCount = incidentsStore.filter((i) => !i.resolved).length;
        const md = `# Aegis-Guard Live Security Report\nGenerated: ${new Date().toISOString()}\nOpen Incidents: ${openCount}\nTotal Recorded: ${incidentsStore.length}\n\n${incidentsStore
          .map(
            (i) =>
              `### [${String(i.severity).toUpperCase()}] ${i.process} (PID ${i.pid})\n- **Rule:** ${i.rule}\n- **Command:** \`${(i.cmdline || []).join(" ")}\`\n- **Reason:** ${i.reason}\n- **Status:** ${i.resolved ? "RESOLVED" : "OPEN"}\n`
          )
          .join("\n")}`;
        return res.json(md);
      }

      case "export_json": {
        return res.json(JSON.stringify(incidentsStore, null, 2));
      }

      case "execute_action": {
        const pid = Number(args.pid) || 0;
        const action = (args.action || "kill").toUpperCase();
        const processName = args.processName || `proc-${pid}`;
        let outcome = "";

        if ((action === "KILL" || action === "QUARANTINE") && !systemSettings.active_kill_enabled) {
          return res.status(403).json({
            error: "Active Process Neutralization (CAP_KILL) is disabled in Settings. Enable it before dispatching SIGTERM/SIGSTOP.",
          });
        }

        if (action === "KILL" && pid > 0) {
          if (pid === process.pid || pid === 1) {
            return res.status(400).json({ error: "Refusing to terminate PID 1 or Aegis server itself." });
          }
          try {
            process.kill(pid, "SIGTERM");
            outcome = `SIGTERM dispatched to real Linux PID ${pid}`;
          } catch (e: any) {
            outcome = `SIGKILL/SIGTERM attempt on PID ${pid}: ${e?.message}`;
          }
        } else if (action === "WHITELIST") {
          const entry = {
            id: `app-${Date.now()}`,
            name: processName,
            path: args.exePath || processName,
            added_ts: Date.now(),
          };
          trustedAppsStore.push(entry);
          writeJson(WHITELIST_FILE, trustedAppsStore);
          outcome = `Added ${processName} to Developer Safeguard whitelist.`;
        } else if (action === "QUARANTINE") {
          if (pid > 1 && pid !== process.pid) {
            try {
              process.kill(pid, "SIGSTOP");
              outcome = `SIGSTOP freeze sent to PID ${pid}`;
            } catch (e: any) {
              outcome = `Quarantine freeze attempted on PID ${pid}: ${e?.message}`;
            }
          }
        } else if (action === "LIFT_QUARANTINE") {
          if (pid > 1 && pid !== process.pid) {
            try {
              process.kill(pid, "SIGCONT");
              outcome = `SIGCONT resume sent to PID ${pid}`;
            } catch {}
          }
        }

        const incId = args.incidentId || args.incident_id;
        if (incId) {
          if (incidentEngine.resolve(String(incId))) {
            incidentsStore = incidentEngine.getAll();
            recomputeThreatsBlocked();
            flushIncidentsNow();
            broadcastSse("incident-resolved", { id: incId });
          }
        }

        const audit = recordAuditAction(
          action,
          pid,
          processName,
          args.note || `Action executed via dashboard`,
          incId,
          "success",
          outcome
        );
        return res.json({
          message: `Action ${action} executed for ${processName} (PID ${pid}). Audit SHA-256: ${audit.digest.slice(0, 16)}...`,
        });
      }

      case "list_audit_log": {
        const limit = args.limit || 100;
        const offset = args.offset || 0;
        const log = loadAuditLog().slice().reverse();
        return res.json(log.slice(offset, offset + limit));
      }

      case "verify_audit_chain": {
        const log = loadAuditLog();
        return res.json(verifyAuditChainEntries(log));
      }

      case "list_telemetry": {
        const limit = args.limit || 120;
        return res.json(telemetryStore.slice(0, limit));
      }

      case "record_telemetry_event": {
        pushTelemetry({
          id: `tel-ui-${Date.now()}`,
          ts: Date.now(),
          event_type: args.category || "SYSTEM_EVENT",
          process: "aegis-ui",
          parent: "aegis-engine",
          pid: process.pid,
          score: 0,
          verdict: "clean",
          severity: "low",
          detail: `${args.action || "EVENT"}: ${args.details || ""}`,
          explanation: args.details || "",
        });
        return res.json(true);
      }

      case "list_debug_log": {
        const limit = args.limit || 50;
        const offset = args.offset || 0;
        return res.json(debugLogStore.slice(offset, offset + limit));
      }

      case "evaluate_command": {
        return res.json(evaluateCommandDryRun(args, threatIntelFeed));
      }

      case "list_connected_devices": {
        return res.json(discoverConnectedDevices());
      }

      case "list_usb_peripherals": {
        return res.json(discoverUsbPeripherals());
      }

      case "list_device_scan_history": {
        return res.json(deviceScanHistory);
      }

      case "scan_connected_device": {
        const mountPath = String(args.mount_point || args.path || "").trim();
        if (!mountPath) {
          return res.status(400).json({ error: "No device mount point or directory path provided." });
        }
        const deviceId = String(args.device_id || `custom-${mountPath.replace(/[^a-zA-Z0-9_-]/g, "_")}`);
        const deviceLabel = String(args.device_label || path.basename(mountPath) || mountPath);
        try {
          const summary = deepScanDevicePath(deviceId, deviceLabel, mountPath, {
            maxFiles: args.max_files,
            maxDepth: args.max_depth,
          });
          return res.json(summary);
        } catch (err: any) {
          return res.status(400).json({ error: err?.message || "Device scan failed." });
        }
      }

      case "scan_all_removable_devices": {
        const allDevs = discoverConnectedDevices();
        const targets = allDevs.filter(
          (d) => d.mount_point && (d.removable || d.bus === "USB" || d.bus === "SD/MMC" || d.bus === "Thunderbolt")
        );
        if (targets.length === 0) {
          return res.json({
            devices_scanned: 0,
            total_files: 0,
            total_infected: 0,
            total_suspicious: 0,
            summaries: [],
          });
        }
        const summaries: any[] = [];
        for (const dev of targets) {
          try {
            summaries.push(deepScanDevicePath(dev.id, dev.label, dev.mount_point!));
          } catch {}
        }
        return res.json({
          devices_scanned: summaries.length,
          total_files: summaries.reduce((a, s) => a + (s.files_scanned || 0), 0),
          total_infected: summaries.reduce((a, s) => a + (s.infected_count || 0), 0),
          total_suspicious: summaries.reduce((a, s) => a + (s.suspicious_count || 0), 0),
          summaries,
        });
      }

      case "eject_or_unmount_device": {
        const mp = String(args.mount_point || "").trim();
        if (!mp || isProtectedSystemMount(mp)) {
          return res.status(400).json({ error: "Refusing to unmount a protected system filesystem." });
        }
        const devs = discoverConnectedDevices();
        const targetDev = devs.find((d) => d.mount_point === mp);
        if (!targetDev || (!targetDev.removable && targetDev.bus !== "USB" && targetDev.bus !== "SD/MMC")) {
          return res.status(400).json({ error: "Only removable/USB drives can be safely ejected." });
        }
        if (process.platform === "linux") {
          try {
            execSync(`umount ${JSON.stringify(mp)}`, { stdio: "pipe", timeout: 5000 });
            recordAuditAction("EJECT_DEVICE", 0, mp, `Safely unmounted removable device '${targetDev.label}'`);
            broadcastSse("devices-updated", { ejected: mp });
            return res.json({ success: true, message: `Safely unmounted ${mp}` });
          } catch (err: any) {
            return res.status(500).json({ error: `Unmount failed (requires privileges or device busy): ${err?.message || ""}` });
          }
        }
        return res.status(400).json({ error: `Safe eject via console is only available on Linux hosts.` });
      }

      case "get_ioc_stats": {
        const ips = threatIntelFeed.filter((e) => e.kind === "ip").length;
        const cidrs = threatIntelFeed.filter((e) => e.kind === "cidr").length;
        const domains = threatIntelFeed.filter((e) => e.kind === "domain").length;
        const hashes = threatIntelFeed.filter((e) => e.kind === "md5" || e.kind === "sha1" || e.kind === "sha256").length;
        return res.json({ ips, cidrs, domains, hashes });
      }

      case "list_threat_intel": {
        return res.json(threatIntelFeed);
      }

      case "add_custom_ioc": {
        const rawIoc = String(args.ioc || "").trim().toLowerCase();
        const kind = String(args.kind || "ip").trim().toLowerCase();
        const threatType = String(args.threat_type || "custom_ioc").trim();
        const confidence = Math.min(100, Math.max(10, Number(args.confidence) || 90));

        if (!rawIoc) {
          return res.status(400).json({ error: "Indicator value cannot be empty." });
        }
        if (kind === "ip" && !isValidIpAddress(rawIoc)) {
          return res.status(400).json({ error: `Invalid IP address: '${rawIoc}'` });
        }
        if (kind === "cidr" && !isValidCidr(rawIoc)) {
          return res.status(400).json({ error: `Invalid IPv4 CIDR subnet (expected e.g. 198.51.100.0/24): '${rawIoc}'` });
        }
        if (kind === "domain" && !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(rawIoc)) {
          return res.status(400).json({ error: `Invalid domain indicator: '${rawIoc}'` });
        }
        if (kind === "sha256" && !/^[a-f0-9]{64}$/.test(rawIoc)) {
          return res.status(400).json({ error: "Invalid SHA-256 hex digest (expected 64 hex characters)." });
        }
        if (kind === "md5" && !/^[a-f0-9]{32}$/.test(rawIoc)) {
          return res.status(400).json({ error: "Invalid MD5 hex digest (expected 32 hex characters)." });
        }

        const entry: ThreatIntelEntry = {
          id: `ioc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          ioc: rawIoc,
          kind,
          feed: "custom_local",
          threat_type: threatType || "custom_ioc",
          confidence,
          added_ts: Date.now(),
        };
        customThreatIntelFeed = customThreatIntelFeed.filter((e) => !(e.ioc.toLowerCase() === rawIoc && e.kind === kind));
        customThreatIntelFeed.unshift(entry);
        fileScanCache.clear();
        writeJson(CUSTOM_IOCS_FILE, customThreatIntelFeed);
        syncCombinedThreatFeed();
        recordAuditAction("ADD_CUSTOM_IOC", 0, rawIoc, `Added custom ${kind.toUpperCase()} threat indicator (${threatType})`);
        return res.json(entry);
      }

      case "remove_custom_ioc": {
        const iocVal = String(args.ioc || "").trim().toLowerCase();
        const before = customThreatIntelFeed.length;
        customThreatIntelFeed = customThreatIntelFeed.filter((e) => e.ioc.toLowerCase() !== iocVal);
        if (customThreatIntelFeed.length !== before) {
          fileScanCache.clear();
          writeJson(CUSTOM_IOCS_FILE, customThreatIntelFeed);
          syncCombinedThreatFeed();
          recordAuditAction("REMOVE_CUSTOM_IOC", 0, iocVal, "Removed custom threat indicator");
        }
        return res.json(true);
      }

      case "analyze_url": {
        const rawUrl = String(args.url || args.link || args.value || "").trim();
        if (!rawUrl) {
          return res.status(400).json({ error: "URL or link input is required" });
        }
        const analysis = analyzeUrlOrLink(rawUrl, threatIntelFeed);
        const goUrlCheck = await queryGoBridge("analyze_url", { url: analysis.normalized_url });
        if (goUrlCheck?.ok && goUrlCheck.url_verdict?.flags?.length) {
          for (const flg of goUrlCheck.url_verdict.flags) {
            if (!analysis.flags.includes(flg)) analysis.flags.push(flg);
          }
        }
        if (analysis.is_valid) {
          pushDnsQuery({
            id: `dns-url-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            domain: analysis.host,
            query: analysis.normalized_url,
            query_type: "URL",
            qtype: "URL",
            client_pid: process.pid,
            process: "link-analyzer",
            process_name: "link-analyzer",
            status: analysis.risk_score >= 60 ? "BLOCKED" : analysis.risk_score >= 30 ? "FLAGGED" : "ALLOWED",
            verdict: analysis.risk_score >= 60 ? "malicious_c2" : analysis.risk_score >= 30 ? "suspicious_tunnel" : "safe",
            resolved_ip: isValidIpAddress(analysis.host) ? analysis.host : null,
            threat_score: analysis.risk_score,
            ts: Date.now(),
          });
        }
        if (analysis.risk_score >= 60) {
          const attackEvt = {
            id: `atk-url-${Date.now()}`,
            attack_type: analysis.category.toUpperCase(),
            severity: analysis.severity,
            source_ip: analysis.host,
            remote_ip: analysis.host,
            target_port: analysis.port || (analysis.scheme === "http" ? 80 : 443),
            target_process: "link-analyzer",
            packet_count: 1,
            summary: `${analysis.verdict} (${analysis.risk_score}/100): ${analysis.explanation}`,
            status: "DETECTED",
            action_taken: "ALERTED",
            ts: Date.now(),
            timestamp: Date.now(),
          };
          networkAttacksStore.unshift(attackEvt);
          if (networkAttacksStore.length > 80) networkAttacksStore.length = 80;
          broadcastSse("network-attack", attackEvt);
          pushTelemetry({
            id: `tel-url-${Date.now()}`,
            ts: Date.now(),
            event_type: "URL_THREAT",
            process: "link-analyzer",
            parent: "aegis-engine",
            pid: process.pid,
            score: analysis.risk_score,
            verdict: "alert",
            severity: analysis.severity,
            rule: "NET-URL-001",
            detail: `${analysis.host}: ${analysis.flags.join(", ")}`,
            explanation: analysis.explanation,
          });
        }
        return res.json(analysis);
      }

      case "check_ioc_manual": {
        const q = (args.value || "").trim().toLowerCase();
        const hit = matchThreatIntel(q, threatIntelFeed);
        if (hit) {
          pushDnsQuery({
            id: `dns-ioc-${Date.now()}`,
            domain: q,
            query: q,
            query_type: hit.kind.toUpperCase(),
            qtype: hit.kind.toUpperCase(),
            client_pid: process.pid,
            process: "manual-lookup",
            process_name: "manual-lookup",
            status: "FLAGGED",
            verdict: "malicious_c2",
            resolved_ip: hit.kind === "ip" || hit.kind === "cidr" ? q : null,
            threat_score: hit.confidence,
            ts: Date.now(),
          });
          return res.json({
            ioc: hit.ioc,
            kind: hit.kind,
            threat_type: hit.threat_type,
            feed: hit.feed,
            confidence: hit.confidence,
            context: args.context || "manual-lookup",
          });
        }
        // Heuristic fallback check if user checks a suspicious domain/URL without exact IOC feed hit
        if (q.includes("://") || q.includes(".")) {
          const heuristic = analyzeUrlOrLink(q, threatIntelFeed);
          if (heuristic.is_valid && heuristic.risk_score >= 30) {
            pushDnsQuery({
              id: `dns-heur-${Date.now()}`,
              domain: heuristic.host,
              query: heuristic.normalized_url,
              query_type: "DNS/URL",
              qtype: "DNS/URL",
              client_pid: process.pid,
              process: "manual-lookup",
              process_name: "manual-lookup",
              status: "FLAGGED",
              verdict: heuristic.risk_score >= 60 ? "malicious_c2" : "suspicious_tunnel",
              resolved_ip: isValidIpAddress(heuristic.host) ? heuristic.host : null,
              threat_score: heuristic.risk_score,
              ts: Date.now(),
            });
          }
        }
        return res.json(null);
      }

      case "get_storage_stats": {
        const dirSize = (dir: string) => {
          let total = 0;
          let count = 0;
          try {
            for (const f of fs.readdirSync(dir)) {
              const p = path.join(dir, f);
              const st = fs.statSync(p);
              if (st.isFile()) {
                total += st.size;
                count++;
              } else if (st.isDirectory()) {
                const sub = dirSize(p);
                total += sub.total;
                count += sub.count;
              }
            }
          } catch {}
          return { total, count };
        };

        const qStat = dirSize(QUARANTINE_DIR);
        const sStat = dirSize(SANDBOX_DIR);
        const auditSize = fs.existsSync(AUDIT_FILE) ? fs.statSync(AUDIT_FILE).size : 0;
        const incSize = fs.existsSync(INCIDENTS_FILE) ? fs.statSync(INCIDENTS_FILE).size : 0;
        const dbSize = auditSize + incSize;

        const artifacts: any[] = [];
        try {
          for (const f of fs.readdirSync(QUARANTINE_DIR)) {
            const p = path.join(QUARANTINE_DIR, f);
            const st = fs.statSync(p);
            artifacts.push({
              id: `art-${f}`,
              path: p,
              category: "quarantine_vault",
              size_bytes: st.size,
              created_at: st.ctimeMs,
              created_ts: st.ctimeMs,
              status: "quarantined",
              stale: Date.now() - st.ctimeMs > 60000,
            });
          }
        } catch {}

        const reclaimable = qStat.total + sStat.total;
        return res.json({
          total_storage_bytes: dbSize + reclaimable,
          db_size_bytes: dbSize,
          debug_size_bytes: JSON.stringify(debugLogStore).length,
          temp_files_bytes: qStat.total,
          temp_files_count: qStat.count,
          sandbox_artifacts_bytes: sStat.total,
          pcap_buffer_bytes: 0,
          debug_entries_count: debugLogStore.length,
          incidents_count: incidentsStore.length,
          audit_entries_count: loadAuditLog().length,
          total_reclaimable_bytes: reclaimable,
          temp_artifacts: artifacts,
          last_prune_ts: lastPrunedTs,
          last_pruned_ts: lastPrunedTs,
        });
      }

      case "get_auto_prune_config": {
        return res.json(autoPruneConfig);
      }

      case "update_auto_prune_config": {
        autoPruneConfig = { ...autoPruneConfig, ...args };
        writeJson(AUTO_PRUNE_FILE, autoPruneConfig);
        return res.json(autoPruneConfig);
      }

      case "prune_logs": {
        return res.json(
          performStoragePrune({
            older_than_ms: args.older_than_ms,
            clean_temp_files: args.clean_temp_files,
            clean_sandbox: args.clean_sandbox,
            clean_pcap: args.clean_pcap,
            max_debug_entries: args.max_debug_entries,
          })
        );
      }

      case "get_system_settings": {
        return res.json(systemSettings);
      }

      case "update_system_settings": {
        const channelRaw = String(args.auto_update_channel ?? systemSettings.auto_update_channel ?? "stable").toLowerCase();
        const channel: UpdateChannel =
          channelRaw === "lts" || channelRaw === "canary" ? channelRaw : "stable";
        const intervalHours = Math.max(
          1,
          Math.min(168, Number(args.auto_update_interval_hours ?? systemSettings.auto_update_interval_hours ?? 6) || 6)
        );
        const next = {
          process_inspection_enabled: args.process_inspection_enabled ?? systemSettings.process_inspection_enabled,
          active_kill_enabled: args.active_kill_enabled ?? systemSettings.active_kill_enabled,
          net_admin_enabled: args.net_admin_enabled ?? systemSettings.net_admin_enabled,
          tamper_proof_audit: args.tamper_proof_audit ?? systemSettings.tamper_proof_audit,
          auto_update_enabled: args.auto_update_enabled ?? systemSettings.auto_update_enabled,
          auto_apply_updates: args.auto_apply_updates ?? systemSettings.auto_apply_updates ?? false,
          auto_update_channel: channel,
          auto_update_interval_hours: intervalHours,
          realtime_av_enabled: args.realtime_av_enabled ?? systemSettings.realtime_av_enabled,
          auto_remediation_enabled: args.auto_remediation_enabled ?? systemSettings.auto_remediation_enabled,
          desktop_notifications_enabled:
            args.desktop_notifications_enabled ?? systemSettings.desktop_notifications_enabled ?? true,
        };
        systemSettings = next;
        autoUpdateEnabled = next.auto_update_enabled;
        autoRemediationEnabled = Boolean(next.auto_remediation_enabled);
        netDefenseConfig.ids_enabled = next.net_admin_enabled;
        writeJson(SYSTEM_SETTINGS_FILE, systemSettings);
        writeJson(NET_CONFIG_FILE, netDefenseConfig);
        rescheduleAutoUpdateTimer();
        broadcastSse("settings-updated", systemSettings);
        emitUpdateState();
        recordAuditAction(
          "SETTINGS_UPDATE",
          process.pid,
          "system-settings",
          `Updated policies (inspect:${next.process_inspection_enabled}, kill:${next.active_kill_enabled}, net:${next.net_admin_enabled}, av:${next.realtime_av_enabled}, auditHash:${next.tamper_proof_audit}, autoUpd:${next.auto_update_enabled}/${channel}/${intervalHours}h)`
        );
        return res.json(systemSettings);
      }

      case "get_runtime_info": {
        const goCheck = await queryGoBridge("get_inspection_snapshot");
        return res.json({
          app_version: APP_VERSION,
          engine_version: ENGINE_VERSION,
          signature_db_version: SIGNATURE_DB_VERSION,
          transport: "HTTP + SSE IPC",
          platform: os.platform(),
          arch: os.arch(),
          hostname: os.hostname(),
          data_dir: DATA_DIR,
          quarantine_dir: QUARANTINE_DIR,
          audit_hash_algo: systemSettings.tamper_proof_audit ? "SHA-256" : "DISABLED",
          go_bridge_connected: Boolean(goCheck?.ok),
        });
      }

      case "get_version_policy": {
        return res.json(VERSION_POLICY);
      }

      case "get_beta_sensors_status": {
        return res.json({
          stage: "beta",
          kernel_sensor: probeBetaKernelSensor(path.join(process.cwd(), "ebpf", "aegis_sensor.bpf.o")),
          rule_packs: {
            dir: RULES_DIR,
            files_loaded: activeRulePack.files_loaded,
            total_rules: activeRulePack.rules.length,
            yara_rules: activeRulePack.yara_count,
            sigma_rules: activeRulePack.sigma_count,
            last_reloaded_ts: lastRuleReloadTs,
            rules: activeRulePack.rules.map((r) => ({
              id: r.id,
              name: r.name,
              kind: r.kind,
              severity: r.severity,
              mitre: r.mitre || null,
            })),
          },
        });
      }

      case "reload_rule_packs": {
        activeRulePack = loadRulePacksFromDir(RULES_DIR);
        lastRuleReloadTs = Date.now();
        return res.json({
          ok: true,
          files_loaded: activeRulePack.files_loaded,
          total_rules: activeRulePack.rules.length,
          yara_rules: activeRulePack.yara_count,
          sigma_rules: activeRulePack.sigma_count,
          last_reloaded_ts: lastRuleReloadTs,
        });
      }

      case "get_update_state": {
        return res.json({
          ...updateState,
          current_version: APP_VERSION,
          engine_version: ENGINE_VERSION,
          signature_db_version: SIGNATURE_DB_VERSION,
          auto_update_enabled: autoUpdateEnabled,
          auto_apply_updates: Boolean(systemSettings.auto_apply_updates),
          channel: systemSettings.auto_update_channel || "stable",
          check_interval_hours: systemSettings.auto_update_interval_hours || 6,
        });
      }

      case "check_update": {
        const info = await checkForAppUpdate(Boolean(args.force));
        return res.json(info);
      }

      case "set_auto_update": {
        autoUpdateEnabled = !!args.enabled;
        systemSettings.auto_update_enabled = autoUpdateEnabled;
        writeJson(SYSTEM_SETTINGS_FILE, systemSettings);
        rescheduleAutoUpdateTimer();
        broadcastSse("settings-updated", systemSettings);
        emitUpdateState();
        return res.json(autoUpdateEnabled);
      }

      case "download_and_verify_update": {
        const resDl = await downloadAndVerifyUpdate();
        return res.json(resDl);
      }

      case "apply_update": {
        loadThreatIntelFeed();
        return res.json({
          status: "applied",
          app_version: APP_VERSION,
          engine_version: ENGINE_VERSION,
          signature_db_version: SIGNATURE_DB_VERSION,
          message: "Threat intel feeds and signature database reloaded from disk.",
        });
      }

      default: {
        console.warn(`[Aegis Server] Unhandled IPC command: ${cmd}`);
        return res.json(null);
      }
    }
  } catch (err: any) {
    console.error(`Error handling IPC cmd ${cmd}:`, err);
    return res.status(500).json({ error: err?.message || String(err) });
  }
});

// -------------------------------------------------------------
// Vite Dev Server / Static Hosting
// -------------------------------------------------------------
async function startServer() {
  const isProduction = process.env.NODE_ENV === "production";

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
      root: path.resolve(process.cwd(), "tauri-app"),
    });
    app.use(vite.middlewares);
  } else {
    const tauriDist = path.resolve(process.cwd(), "tauri-app/dist");
    const rootDist = path.resolve(process.cwd(), "dist");
    const distPath = fs.existsSync(path.join(tauriDist, "index.html")) ? tauriDist : rootDist;
    if (!fs.existsSync(path.join(distPath, "index.html"))) {
      console.error(`[Aegis-Guard] Frontend build not found at ${tauriDist} or ${rootDist}. Run 'npm run build' first.`);
    }
    app.use(express.static(distPath));
    app.use((_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`[Aegis-Guard] Live Endpoint Security & IDS Suite active on http://127.0.0.1:${PORT}`);
  });
}

startServer();
