//! Enterprise v6.1.0 security core primitives in pure Rust (single source of truth).
//!
//! Covers:
//! - Deterministic semantic versioning policy (`MAJOR.MINOR.PATCH`)
//! - Lightweight ELF32/ELF64 & Mach-O static binary inspection (RWX / packer / header)
//! - Single-byte XOR obfuscated payload recovery
//! - Bounded TTL LRU scan cache with hit/miss counters
//! - O(1) incident deduplication & storm circuit breaker
//! - MITRE ATT&CK multi-stage kill-chain correlation

use std::collections::{HashMap, HashSet, VecDeque};
use serde::{Deserialize, Serialize};

pub const APP_VERSION_BASE: &str = "1.3.1";
pub const ENGINE_VERSION_BASE: &str = "6.1.0-ENTERPRISE";
pub const SIGNATURE_DB_VERSION: &str = "2026.12.25.1-ENT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VersionBumpKind {
    Major,
    Minor,
    Patch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeCategory {
    ArchitectureBreak,
    IpcProtocolChange,
    ClusterMode,
    NewDetectionLayer,
    NewRuleFamily,
    NewModule,
    AutoUpdateFeature,
    SignatureUpdate,
    FalsePositiveTuning,
    BugFix,
    PerformanceOpt,
}

pub fn classify_change_to_bump(category: ChangeCategory) -> VersionBumpKind {
    match category {
        ChangeCategory::ArchitectureBreak
        | ChangeCategory::IpcProtocolChange
        | ChangeCategory::ClusterMode => VersionBumpKind::Major,
        ChangeCategory::NewDetectionLayer
        | ChangeCategory::NewRuleFamily
        | ChangeCategory::NewModule
        | ChangeCategory::AutoUpdateFeature => VersionBumpKind::Minor,
        ChangeCategory::SignatureUpdate
        | ChangeCategory::FalsePositiveTuning
        | ChangeCategory::BugFix
        | ChangeCategory::PerformanceOpt => VersionBumpKind::Patch,
    }
}

pub fn bump_semver(version: &str, kind: VersionBumpKind) -> String {
    let trimmed = version.trim();
    let clean = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let suffix_idx = clean
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(clean.len());
    let (core, suffix) = clean.split_at(suffix_idx);
    let mut parts = core.split('.');
    let maj = parts.next().and_then(|s| s.parse::<u64>().ok());
    let min = parts.next().and_then(|s| s.parse::<u64>().ok());
    let pat = parts.next().and_then(|s| s.parse::<u64>().ok());
    match (maj, min, pat) {
        (Some(mut x), Some(mut y), Some(mut z)) if parts.next().is_none() => {
            match kind {
                VersionBumpKind::Major => {
                    x += 1;
                    y = 0;
                    z = 0;
                }
                VersionBumpKind::Minor => {
                    y += 1;
                    z = 0;
                }
                VersionBumpKind::Patch => {
                    z += 1;
                }
            }
            format!("{}.{}.{}{}", x, y, z, suffix)
        }
        _ => version.to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfInfo {
    pub is_elf: bool,
    pub elf_class: &'static str,
    pub has_rwx_segment: bool,
    pub has_upx_marker: bool,
    pub program_headers: u16,
    pub section_headers: u16,
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let slice: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(slice) } else { u16::from_be_bytes(slice) })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(slice) } else { u32::from_be_bytes(slice) })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(slice) } else { u64::from_be_bytes(slice) })
}

/// Parses ELF32/ELF64 headers and flags writable+executable PT_LOAD segments (PF_W | PF_X).
pub fn parse_elf_info(buf: &[u8]) -> ElfInfo {
    let empty = ElfInfo {
        is_elf: false,
        elf_class: "NONE",
        has_rwx_segment: false,
        has_upx_marker: false,
        program_headers: 0,
        section_headers: 0,
    };
    if buf.len() < 52 || &buf[0..4] != b"\x7fELF" {
        return empty;
    }
    let class = buf[4];
    let le = buf[5] == 1;
    let is_64 = class == 2;
    let elf_class = if is_64 {
        "ELF64"
    } else if class == 1 {
        "ELF32"
    } else {
        "ELF?"
    };
    let (phoff, phentsize, phnum, shnum) = if is_64 {
        if buf.len() < 64 {
            return empty;
        }
        (
            read_u64(buf, 32, le).unwrap_or(0) as usize,
            read_u16(buf, 54, le).unwrap_or(0) as usize,
            read_u16(buf, 56, le).unwrap_or(0),
            read_u16(buf, 60, le).unwrap_or(0),
        )
    } else {
        (
            read_u32(buf, 28, le).unwrap_or(0) as usize,
            read_u16(buf, 42, le).unwrap_or(0) as usize,
            read_u16(buf, 44, le).unwrap_or(0),
            read_u16(buf, 48, le).unwrap_or(0),
        )
    };

    let mut has_rwx = false;
    let max_ph = (phnum as usize).min(64);
    for i in 0..max_ph {
        let Some(off) = phoff.checked_add(i.saturating_mul(phentsize)) else { break };
        if phentsize < 32 {
            break;
        }
        let Some(p_type) = read_u32(buf, off, le) else { break };
        if p_type != 1 {
            continue; // PT_LOAD only
        }
        let flags_off = if is_64 { off + 4 } else { off + 24 };
        if let Some(flags) = read_u32(buf, flags_off, le) {
            if (flags & 0x7) == 0x7 {
                // PF_R | PF_W | PF_X
                has_rwx = true;
                break;
            }
        }
    }

    let has_upx_marker = buf.windows(4).any(|w| w == b"UPX!");
    ElfInfo {
        is_elf: true,
        elf_class,
        has_rwx_segment: has_rwx,
        has_upx_marker,
        program_headers: phnum,
        section_headers: shnum,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachOInfo {
    pub is_macho: bool,
    pub arch: &'static str,
    pub is_fat: bool,
}

pub fn parse_macho_info(buf: &[u8]) -> MachOInfo {
    if buf.len() < 4 {
        return MachOInfo { is_macho: false, arch: "NONE", is_fat: false };
    }
    let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match magic {
        0xFEED_FACF | 0xCFFA_EDFE => MachOInfo { is_macho: true, arch: "Mach-O 64", is_fat: false },
        0xFEED_FACE | 0xCEFA_EDFE => MachOInfo { is_macho: true, arch: "Mach-O 32", is_fat: false },
        0xCAFE_BABE | 0xBEBA_FECA => MachOInfo { is_macho: true, arch: "Mach-O FAT", is_fat: true },
        _ => MachOInfo { is_macho: false, arch: "NONE", is_fat: false },
    }
}

const XOR_PATTERNS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "powershell",
    "cmd.exe",
    "xmrig",
    "stratum+tcp://",
    "mimikatz",
    "meterpreter",
    "curl http",
    "wget http",
];

/// Attempts single-byte XOR recovery over the leading slice (up to 64 KiB) to expose hidden C2/shell strings.
pub fn detect_single_byte_xor_payload(buf: &[u8]) -> Option<(u8, &'static str)> {
    let sample_len = buf.len().min(65_536);
    if sample_len < 16 {
        return None;
    }
    let sample = &buf[..sample_len];
    for key in 1u8..=255u8 {
        let mut decoded = Vec::with_capacity(sample.len());
        for &b in sample {
            let d = b ^ key;
            decoded.push(if d.is_ascii_uppercase() { d.to_ascii_lowercase() } else { d });
        }
        if let Ok(text) = std::str::from_utf8(&decoded) {
            for &pat in XOR_PATTERNS {
                if text.contains(pat) {
                    return Some((key, pat));
                }
            }
        } else {
            // Byte-slice fallback for mixed binary blobs
            for &pat in XOR_PATTERNS {
                let pb = pat.as_bytes();
                if decoded.windows(pb.len()).any(|w| w == pb) {
                    return Some((key, pat));
                }
            }
        }
    }
    None
}

/// Bounded TTL LRU cache for AV scan results with hit/miss telemetry.
pub struct LruScanCache<V> {
    capacity: usize,
    ttl_ms: i64,
    order: VecDeque<String>,
    entries: HashMap<String, (i64, V)>,
    pub hits: u64,
    pub misses: u64,
}

impl<V: Clone> LruScanCache<V> {
    pub fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms: ttl_ms.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub fn get(&mut self, key: &str, now_ms: i64) -> Option<V> {
        let expired = match self.entries.get(key) {
            Some((ts, _)) => now_ms.saturating_sub(*ts) > self.ttl_ms,
            None => {
                self.misses += 1;
                return None;
            }
        };
        if expired {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
            self.misses += 1;
            return None;
        }
        self.order.retain(|k| k != key);
        self.order.push_back(key.to_string());
        self.hits += 1;
        self.entries.get(key).map(|(_, v)| v.clone())
    }

    pub fn insert(&mut self, key: String, value: V, now_ms: i64) {
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else if self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (now_ms, value));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// O(1) incident deduplicator and per-second storm circuit breaker.
pub struct IncidentStormBreaker {
    cooldown_ms: i64,
    storm_max_per_sec: usize,
    seen: HashMap<String, (i64, u64)>,
    window_sec: i64,
    window_count: usize,
    pub dropped_by_storm: u64,
}

impl IncidentStormBreaker {
    pub fn new(cooldown_ms: i64, storm_max_per_sec: usize) -> Self {
        Self {
            cooldown_ms: cooldown_ms.max(1_000),
            storm_max_per_sec: storm_max_per_sec.max(1),
            seen: HashMap::new(),
            window_sec: 0,
            window_count: 0,
            dropped_by_storm: 0,
        }
    }

    /// Returns `Ok(occurrence_count)` to emit/update, or `Err(())` if suppressed by storm breaker.
    pub fn allow(&mut self, fingerprint: &str, now_ms: i64) -> Result<u64, ()> {
        let sec = now_ms / 1000;
        if sec != self.window_sec {
            self.window_sec = sec;
            self.window_count = 0;
        }
        if let Some((last_ms, count)) = self.seen.get_mut(fingerprint) {
            if now_ms.saturating_sub(*last_ms) <= self.cooldown_ms {
                *last_ms = now_ms;
                *count += 1;
                return Ok(*count);
            }
        }
        if self.window_count >= self.storm_max_per_sec {
            self.dropped_by_storm += 1;
            return Err(());
        }
        if self.seen.len() > 2048 {
            let cutoff = now_ms.saturating_sub(self.cooldown_ms);
            self.seen.retain(|_, (ts, _)| *ts >= cutoff);
        }
        self.window_count += 1;
        self.seen.insert(fingerprint.to_string(), (now_ms, 1));
        Ok(1)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentSummaryRef {
    pub rule: String,
    pub process: String,
    pub pid: u32,
    pub risk_score: u8,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillChainCorrelation {
    pub process: String,
    pub pid: u32,
    pub tactics: Vec<&'static str>,
    pub rules: Vec<String>,
    pub is_multistage: bool,
    pub combined_risk: u8,
}

fn rule_to_tactic(rule: &str) -> &'static str {
    match rule {
        "PAR-001" | "PAR-003" | "SRV-006" => "Initial Access",
        "PAR-010" | "PAR-011" | "PAR-012" => "Execution",
        "SRV-003" | "PAR-013" => "Persistence",
        "PAR-014" | "SRV-001" => "Privilege Escalation",
        "PAR-005" | "PAR-009" => "Defense Evasion",
        "ARG-003" | "SRV-004" | "SRV-005" => "Credential Access",
        "SRV-002" | "PAR-015" => "Impact",
        "NET-001" | "NET-006" | "NET-009" | "NET-010" => "Command & Control",
        "NET-007" => "Lateral Movement",
        _ => "Execution",
    }
}

pub fn correlate_incident_chain(items: &[IncidentSummaryRef]) -> Vec<KillChainCorrelation> {
    let mut grouped: HashMap<(String, u32), (HashSet<&'static str>, Vec<String>, u8)> = HashMap::new();
    for item in items.iter().filter(|i| !i.resolved) {
        let key = (item.process.clone(), item.pid);
        let entry = grouped.entry(key).or_insert_with(|| (HashSet::new(), Vec::new(), 0));
        entry.0.insert(rule_to_tactic(&item.rule));
        if !entry.1.contains(&item.rule) {
            entry.1.push(item.rule.clone());
        }
        entry.2 = entry.2.max(item.risk_score);
    }

    let mut out = Vec::new();
    for ((process, pid), (tactics_set, rules, max_risk)) in grouped {
        if tactics_set.len() < 2 {
            continue;
        }
        let mut tactics: Vec<&'static str> = tactics_set.into_iter().collect();
        tactics.sort_unstable();
        let bonus = ((tactics.len().saturating_sub(1)) as u8).saturating_mul(8);
        out.push(KillChainCorrelation {
            process,
            pid,
            tactics,
            rules,
            is_multistage: true,
            combined_risk: max_risk.saturating_add(bonus).min(100),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioning_policy_bumps_correctly() {
        assert_eq!(classify_change_to_bump(ChangeCategory::ClusterMode), VersionBumpKind::Major);
        assert_eq!(classify_change_to_bump(ChangeCategory::NewDetectionLayer), VersionBumpKind::Minor);
        assert_eq!(classify_change_to_bump(ChangeCategory::FalsePositiveTuning), VersionBumpKind::Patch);
        assert_eq!(bump_semver("v6.1.0-ENTERPRISE", VersionBumpKind::Minor), "6.2.0-ENTERPRISE");
        assert_eq!(bump_semver("1.3.1", VersionBumpKind::Patch), "1.3.2");
        assert_eq!(bump_semver("1.3.1", VersionBumpKind::Major), "2.0.0");
    }

    #[test]
    fn storm_breaker_deduplicates_and_caps() {
        let mut br = IncidentStormBreaker::new(60_000, 2);
        assert_eq!(br.allow("k1", 1000), Ok(1));
        assert_eq!(br.allow("k1", 1500), Ok(2));
        assert_eq!(br.allow("k2", 1600), Ok(1));
        assert_eq!(br.allow("k3", 1700), Err(()));
        assert_eq!(br.dropped_by_storm, 1);
    }

    #[test]
    fn elf_and_xor_helpers_detect_rwx_and_hidden_strings() {
        let mut elf = vec![0u8; 64 + 56];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD with PF_R|PF_W|PF_X (7)
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&7u32.to_le_bytes());
        let info = parse_elf_info(&elf);
        assert!(info.is_elf && info.has_rwx_segment);

        let key = 0x5Au8;
        let payload: Vec<u8> = b"Exec helper /bin/bash payload".iter().map(|b| b ^ key).collect();
        assert_eq!(detect_single_byte_xor_payload(&payload), Some((key, "/bin/bash")));
    }
}
