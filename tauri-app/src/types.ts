/** Shared TypeScript types for AegisGuard frontend */

export type MalwareFamily =
  | "Ransomware"
  | "Rootkit"
  | "WebShell"
  | "CoinMiner"
  | "Trojan"
  | "Backdoor"
  | "InfoStealer"
  | "Spyware"
  | string;

export interface SandboxBlueprint {
  dynamic_risk_rating: number;
  threat_level: string;
  threat_summary: string;
  killchain_phase: string;
  evasion_mechanisms: string[];
  unpacking_detected: boolean;
  remediation_command: string;
}

export interface ExtractedIocs {
  ips: string[];
  domains: string[];
  dropped_files: string[];
  mutex_or_pipes: string[];
}

export interface ObservedBehavior {
  timestamp: string;
  category?: string;
  description?: string;
  severity?: "low" | "medium" | "high" | "critical" | string;
  risk: "low" | "medium" | "high" | "critical" | string;
  operation?: string;
  target?: string;
  mitre?: string;
}

export interface SandboxAnalysisReport {
  jail_id: string;
  sample_name: string;
  family: MalwareFamily | string;
  status: "running" | "analyzed" | "terminated" | "failed" | string;
  isolation_type: string;
  network_confinement: string;
  sha?: string;
  sha256: string;
  created_at?: string;
  runtime_ms?: number;
  blueprint: SandboxBlueprint;
  extracted_iocs: ExtractedIocs;
  mitre_techniques_observed: string[];
  observed_behaviors: ObservedBehavior[];
}

export type Confidence =
  | "low"
  | "medium"
  | "high"
  | "critical"
  | "Low"
  | "Medium"
  | "High"
  | "Critical";

export type Severity =
  | "low"
  | "medium"
  | "high"
  | "critical"
  | "informational"
  | "Low"
  | "Medium"
  | "High"
  | "Critical"
  | "Informational";

export interface AnomalyFactor {
  name: string;
  impact: number;
  score?: number;
  desc?: string;
  description?: string;
}

export interface AnomalyDetail {
  rule: string;
  confidence: Confidence;
  reason: string;
  parent_exe?: string | null;
  ancestors: number[];
  risk_score?: number;
  severity?: Severity | string;
  virus_name?: string;
  virus_family?: string;
  flags: string[];
  factors: AnomalyFactor[];
  mitre_tactic?: string;
  mitre_technique?: string;
}

export interface SystemMetrics {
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

export interface ProcessNode {
  id: string;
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
  flagged: boolean;
  is_quarantined?: boolean;
  children: ProcessNode[];
  anomaly?: AnomalyDetail | null;
}

export interface IncidentFactor {
  name: string;
  impact: number;
  description?: string;
  desc?: string;
  score?: number;
}

export interface MovementStep {
  step?: string;
  description?: string;
  ts: string | number;
  time?: string;
  event?: string;
  detail?: string;
  delta?: string | number;
}

export interface ThreatIncident {
  id: string;
  kind: string;
  severity: Severity;
  risk_score: number;
  pid: number;
  ppid: number;
  process: string;
  cmdline: string[];
  exe_path: string | null;
  rule: string;
  confidence: Confidence;
  reason: string;
  ancestors: number[];
  ts: string;
  resolved: boolean;
  digest: string;
  mitre_tactic?: string;
  mitre_technique?: string;
  virus_name?: string;
  virus_family?: string;
  flags?: string[];
  factors?: IncidentFactor[];
  movement_steps?: MovementStep[];
  occurrence_count?: number;
}

export interface DebugEntry {
  id: string;
  process: string;
  rule: string;
  note: string;
  suppression_reason?: string;
  category?: string;
  ts: number | string;
  pid: number;
  ppid: number;
  cmdline: string[];
  raw_anomaly?: string;
  original_score?: number;
  adjusted_score?: number;
}

export interface TempArtifact {
  id: string;
  path: string;
  category: string;
  size_bytes: number;
  created_at: number | string;
  created_ts: number;
  status: string;
  stale: boolean;
}

export interface StorageStats {
  total_storage_bytes: number;
  db_size_bytes: number;
  debug_size_bytes: number;
  temp_files_bytes: number;
  temp_files_count: number;
  sandbox_artifacts_bytes: number;
  pcap_buffer_bytes: number;
  debug_entries_count: number;
  incidents_count: number;
  audit_entries_count: number;
  temp_artifacts: TempArtifact[];
  last_prune_ts?: number | null;
  last_pruned_ts?: number | null;
  total_reclaimable_bytes: number;
}

export interface AutoPruneConfig {
  enabled: boolean;
  retention_days: number;
  max_debug_entries: number;
  clean_temp_files: boolean;
  clean_sandbox_artifacts: boolean;
  clean_pcap_buffers: boolean;
  interval_hours: number;
}

export interface PruneResult {
  success: boolean;
  freed_bytes: number;
  debug_entries_deleted: number;
  pruned_debug_entries: number;
  temp_files_deleted: number;
  pruned_temp_files: number;
  sandbox_artifacts_deleted: number;
  pcap_buffers_deleted: number;
  timestamp: number | string;
}

export interface FileScanResult {
  path: string;
  entropy?: number | null;
  mime_guess: string;
  size_bytes: number;
  risk: "high" | "medium" | "normal" | "low" | "skipped" | string;
  note: string;
  is_packed?: boolean;
  is_encrypted?: boolean;
}

export interface ScanSummary {
  scanned_count: number;
  scanned_files: number;
  high_risk_count: number;
  high_risk: number;
  medium_risk_count: number;
  clean_count: number;
  skipped_count: number;
  total_bytes: number;
  duration_ms: number;
  elapsed_ms: number;
  results: FileScanResult[];
}

export interface VirusSignature {
  id: string;
  name: string;
  family: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  pattern: string;
  cve?: string | null;
  description: string;
  rule_code: string;
  target_platform: string;
  mitre_technique?: string;
}

export interface PeSectionInfo {
  name: string;
  virtual_size: number;
  raw_size: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  rwx: boolean;
  suspicious_packer_name: boolean;
}

export interface ConnectedDevice {
  id: string;
  name: string;
  label: string;
  device_path: string;
  mount_point: string | null;
  bus: "USB" | "Thunderbolt" | "SD/MMC" | "NVMe" | "SATA" | "Network" | "Virtual" | "External" | "Unknown";
  vendor: string;
  model: string;
  serial: string;
  fstype: string;
  size: string;
  removable: boolean;
  hotplug: boolean;
  readonly: boolean;
  noexec: boolean;
  nosuid: boolean;
  is_system_mount: boolean;
  risk_level: "LOW" | "MEDIUM" | "HIGH";
  risk_reasons: string[];
  last_scan_ts?: number | null;
  last_scan_status?: "unscanned" | "clean" | "suspicious" | "infected";
  last_infected_count?: number;
  last_suspicious_count?: number;
  last_files_scanned?: number;
}

export interface UsbPeripheral {
  id: string;
  bus: string;
  device: string;
  vendor_product: string;
  description: string;
  hid_risk: boolean;
}

export interface DeviceScanSummary {
  id: string;
  device_id: string;
  device_label: string;
  mount_point: string;
  ts: number;
  duration_ms: number;
  files_scanned: number;
  skipped_count: number;
  infected_count: number;
  suspicious_count: number;
  clean_count: number;
  suspicious_names_count?: number;
  status: "clean" | "suspicious" | "infected";
  findings: MalwareScanResult[];
}

export interface MalwareScanResult {
  id: string;
  target_path: string;
  file_path: string;
  is_infected: boolean;
  threat_name?: string | null;
  malware_name?: string;
  rule_matched: string;
  detection_method: string;
  user_verdict?: string;
  family?: string;
  category?: string;
  confidence: string;
  entropy?: number;
  file_size?: number;
  is_quarantined?: boolean;
  quarantined: boolean;
  hash_sha256?: string;
  sha256?: string;
  hash_sha1?: string;
  hash_md5?: string;
  format?: string;
  risk_score?: number;
  matched_layers?: string[];
  yara_rules?: string[];
  deobfuscated_hits?: string[];
  pe_sections?: PeSectionInfo[];
  indicators: string[];
  remediation_status?: string;
  remediation_advice?: string;
  quarantine_path?: string;
  scanned_at?: string | number;
  status: string;
}

export interface AvEngineStats {
  engine_status: string;
  engine_version: string;
  db_version: string;
  signatures_loaded: number;
  files_scanned: number;
  threats_blocked: number;
  quarantined_count: number;
  quarantined_files: number;
  last_update: string;
  auto_remediation_enabled: boolean;
}

export interface NetworkConnection {
  id: string;
  pid: number;
  process: string;
  process_name: string;
  protocol: string;
  proto: string;
  local_ip: string;
  local_addr: string;
  local_port: number;
  remote_ip: string;
  remote_addr: string;
  remote_port: number;
  state: string;
  direction: string;
  bytes_tx: number;
  bytes_rx: number;
  is_blocked: boolean;
  threat_flag?: string | null;
  threat: string;
  threat_reason?: string;
}

export interface NetworkDevInterface {
  iface: string;
  rx_bytes: number;
  rx_packets: number;
  tx_bytes: number;
  tx_packets: number;
}

export interface NetworkMetrics {
  total_tx_bytes: number;
  total_rx_bytes: number;
  interfaces: NetworkDevInterface[];
  arp?: Array<{ ip: string; hw_addr: string; device: string; flags: string }>;
}

export interface DnsQuery {
  id: string;
  domain: string;
  query: string;
  query_type: string;
  qtype: string;
  client_pid: number;
  process: string;
  process_name: string;
  status: string;
  verdict: string;
  resolved_ip?: string | null;
  threat_score: number;
  ts: number | string;
}

export interface NetworkAttackEvent {
  id: string;
  attack_type: string;
  rule: string;
  severity: string;
  source_ip: string;
  source_port: number;
  target_ip: string;
  target_port: number;
  protocol: string;
  process: string;
  pid: number;
  blocked: boolean;
  details: string;
  packet_summary: string;
  signature_hit: string;
  defense_action: string;
  ts: number | string;
}

export interface NetworkDefenseConfig {
  ids_enabled: boolean;
  auto_drop_attackers?: boolean;
  auto_block_c2?: boolean;
  sniffing_detection_active?: boolean;
  anti_port_scan_filter?: boolean;
  port_scan_threshold?: number;
  syn_flood_protection?: boolean;
  dns_tunneling_guard: boolean;
  capture_interface?: string;
  blocked_ip_list: string[];
}

export interface TelemetryEvent {
  id: string;
  ts: number | string;
  event_type: string;
  process: string;
  parent: string;
  pid: number;
  ppid?: number;
  uid?: number;
  cmdline?: string[];
  exe_path?: string | null;
  score: number;
  verdict: "alert" | "monitored" | "suppressed" | "clean" | string;
  severity?: Severity;
  rule?: string;
  mitre_tactic?: string;
  mitre_technique?: string;
  mitre?: string;
  flags?: string[];
  factors?: { name: string; impact: number; desc?: string }[];
  explanation?: string;
  risk_score?: number;
  detail: string;
  suppression_reason?: string;
}

export interface PlatformInstallPlan {
  platform: string;
  arch: string;
  package_kind: string;
  requires_elevation: boolean;
  atomic_replace: boolean;
  command: string;
  steps: string[];
}

export interface UpdateInfo {
  current_version: string;
  engine_version: string;
  signature_db_version?: string;
  latest_version: string;
  update_available: boolean;
  release_url?: string;
  release_notes?: string;
  published_at?: string;
  download_url?: string;
  download_asset_name?: string;
  checksums_url?: string;
  checked_at?: number;
  source?: "github" | "cache" | "offline" | string;
  error?: string;
  auto_update_enabled?: boolean;
  auto_apply_updates?: boolean;
  channel?: "stable" | "lts" | "canary" | string;
  check_interval_hours?: number;
  phase?: string;
  install_plan?: PlatformInstallPlan | null;
}

export interface CanaryToken {
  id: string;
  token: string;
  file_path: string;
  description: string;
  created_ts: number;
  triggered: boolean;
}

export interface AuditEntry {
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

export interface IocStats {
  ips: number;
  cidrs: number;
  domains: number;
  hashes: number;
}

export interface IocMatch {
  ioc: string;
  kind: string;
  threat_type: string;
  feed: string;
  confidence: number;
  context: string;
}

export interface ThreatIntelFeedEntry {
  id?: string;
  ioc: string;
  kind: string;
  feed: string;
  threat_type: string;
  confidence: number;
  added_ts?: number;
}

export interface UrlAnalysisFactor {
  name: string;
  impact: number;
  desc: string;
}

export interface UrlAnalysisResult {
  input: string;
  normalized_url: string;
  scheme: string;
  host: string;
  port: number | null;
  path: string;
  tld: string;
  is_valid: boolean;
  risk_score: number;
  verdict: "SAFE" | "LOW_RISK" | "SUSPICIOUS" | "MALICIOUS" | "CRITICAL" | string;
  severity: Severity;
  category: string;
  mitre_technique: string;
  flags: string[];
  factors: UrlAnalysisFactor[];
  threat_intel_match: (ThreatIntelFeedEntry | IocMatch) | null;
  brand_impersonation: string | null;
  punycode_decoded: string | null;
  entropy: number;
  recommendation: string;
  explanation: string;
}

export interface SnmpCounters {
  ip_in_receives: number;
  ip_out_requests: number;
  ip_in_hdr_errors: number;
  tcp_active_opens: number;
  tcp_passive_opens: number;
  tcp_curr_estab: number;
  tcp_in_segs: number;
  tcp_out_segs: number;
  tcp_retrans_segs: number;
  tcp_attempt_fails: number;
  udp_in_datagrams: number;
  udp_out_datagrams: number;
  udp_in_errors: number;
  icmp_in_msgs: number;
  icmp_out_msgs: number;
  segments_per_sec: number;
  retrans_rate_pct: number;
}

export interface PacketFlowFinding {
  id: string;
  category: string;
  severity: string;
  rule: string;
  pid: number;
  process: string;
  protocol: string;
  src_endpoint: string;
  dst_endpoint: string;
  state: string;
  summary: string;
  signature_hit: string;
  action_taken: string;
  ts_ms: number;
}

export interface PacketInspectorStats {
  engine_source: string;
  worker_threads: number;
  packets_inspected: number;
  flows_analyzed: number;
  anomalies_found: number;
  bytes_inspected: number;
  active_syn_recv: number;
  last_scan_ts_ms: number;
}

export interface PacketInspectorConfig {
  deep_inspection: boolean;
  syn_flood_guard: boolean;
  port_scan_guard: boolean;
  dns_tunnel_guard: boolean;
  arp_spoof_guard: boolean;
  syn_flood_threshold: number;
  port_scan_threshold: number;
}

export interface PacketInspectionSnapshot {
  engine_source: string;
  go_bridge_connected: boolean;
  snmp_counters: SnmpCounters;
  stats: PacketInspectorStats;
  config: PacketInspectorConfig;
  flow_findings: PacketFlowFinding[];
  arp_table: Array<{ ip: string; hw_addr: string; device: string; flags: string }>;
}

export interface SystemSettings {
  process_inspection_enabled: boolean;
  active_kill_enabled: boolean;
  net_admin_enabled: boolean;
  tamper_proof_audit: boolean;
  auto_update_enabled: boolean;
  auto_apply_updates?: boolean;
  auto_update_channel?: "stable" | "lts" | "canary";
  auto_update_interval_hours?: number;
  realtime_av_enabled: boolean;
  auto_remediation_enabled?: boolean;
  desktop_notifications_enabled?: boolean;
}

export interface RuntimeInfo {
  app_version: string;
  engine_version: string;
  signature_db_version?: string;
  transport: string;
  platform: string;
  arch: string;
  hostname: string;
  data_dir: string;
  quarantine_dir: string;
  audit_hash_algo: string;
  go_bridge_connected: boolean;
}
