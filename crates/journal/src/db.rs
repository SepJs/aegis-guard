use std::path::Path;
use anyhow::{Context, Result};
use chrono::{TimeZone, Utc};
use rusqlite::{params, Connection};
use tracing::{debug, info};
use uuid::Uuid;

use crate::digest;
use crate::models::{DebugEntry, Severity, ThreatIncident};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = -16000;
PRAGMA temp_store = MEMORY;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS threat_incidents (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, severity TEXT NOT NULL,
    pid INTEGER NOT NULL, ppid INTEGER NOT NULL, process TEXT NOT NULL,
    cmdline TEXT NOT NULL, exe_path TEXT, rule TEXT NOT NULL,
    confidence TEXT NOT NULL, reason TEXT NOT NULL, ancestors TEXT NOT NULL,
    ts INTEGER NOT NULL, resolved INTEGER NOT NULL DEFAULT 0, digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON threat_incidents(ts DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON threat_incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_resolved ON threat_incidents(resolved, ts DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_dedup ON threat_incidents(rule, process, pid, ts DESC);

CREATE TABLE IF NOT EXISTS debug_log (
    id TEXT PRIMARY KEY, rule TEXT NOT NULL, pid INTEGER NOT NULL,
    process TEXT NOT NULL, ts INTEGER NOT NULL, note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_debug_ts ON debug_log(ts DESC);
";

const MAX_STORED_INCIDENTS: i64 = 500;
const DEFAULT_DEDUP_COOLDOWN_MS: i64 = 10 * 60 * 1000;

pub struct Journal { conn: Connection }

impl Journal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).with_context(|| format!("create journal dir {}", parent.display()))?; }
        let conn = Connection::open(path).with_context(|| format!("open journal db at {}", path.display()))?;
        conn.execute_batch(SCHEMA).context("apply journal schema")?;
        let journal = Self { conn };
        // Clean up any pre-existing flooded rows on startup
        let _ = journal.prune_excess_incidents(MAX_STORED_INCIDENTS);
        info!(path = %path.display(), "journal database opened");
        Ok(journal)
    }

    pub fn insert_incident(&self, mut inc: ThreatIncident) -> Result<ThreatIncident> {
        inc.digest = digest::compute(&inc);
        self.conn.execute(
            "INSERT INTO threat_incidents (id, kind, severity, pid, ppid, process, cmdline, exe_path, rule, confidence, reason, ancestors, ts, resolved, digest) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![inc.id, inc.kind, inc.severity.to_string(), inc.pid, inc.ppid, inc.process, serde_json::to_string(&inc.cmdline)?, inc.exe_path, inc.rule, inc.confidence, inc.reason, serde_json::to_string(&inc.ancestors)?, inc.ts.timestamp_millis(), inc.resolved as i32, inc.digest],
        ).context("insert threat incident")?;
        let _ = self.prune_excess_incidents(MAX_STORED_INCIDENTS);
        debug!(id = %inc.id, rule = %inc.rule, "incident persisted");
        Ok(inc)
    }

    /// Inserts an incident only if no identical `(rule, process, pid)` row exists within `cooldown_ms`.
    /// Returns `Ok(None)` when suppressed as a duplicate so callers skip emitting alerts.
    pub fn insert_incident_if_new(&self, inc: ThreatIncident, cooldown_ms: i64) -> Result<Option<ThreatIncident>> {
        let cutoff_ts = inc.ts.timestamp_millis().saturating_sub(cooldown_ms.max(DEFAULT_DEDUP_COOLDOWN_MS));
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM threat_incidents WHERE rule = ?1 AND process = ?2 AND pid = ?3 AND ts >= ?4",
            params![inc.rule, inc.process, inc.pid, cutoff_ts],
            |row| row.get(0),
        )?;
        if exists > 0 {
            return Ok(None);
        }
        let saved = self.insert_incident(inc)?;
        Ok(Some(saved))
    }

    pub fn prune_excess_incidents(&self, max_rows: i64) -> Result<usize> {
        let total: i64 = self.conn.query_row("SELECT COUNT(*) FROM threat_incidents", [], |row| row.get(0))?;
        if total <= max_rows {
            return Ok(0);
        }
        let deleted = self.conn.execute(
            "DELETE FROM threat_incidents WHERE id NOT IN (SELECT id FROM threat_incidents ORDER BY ts DESC LIMIT ?1)",
            params![max_rows],
        )?;
        if deleted > 0 {
            info!(deleted, max_rows, "pruned excess threat journal incidents");
        }
        Ok(deleted)
    }

    pub fn list_incidents(&self, limit: u32, offset: u32) -> Result<Vec<ThreatIncident>> {
        let safe_limit = limit.min(250);
        let mut stmt = self.conn.prepare("SELECT id, kind, severity, pid, ppid, process, cmdline, exe_path, rule, confidence, reason, ancestors, ts, resolved, digest FROM threat_incidents ORDER BY ts DESC LIMIT ?1 OFFSET ?2")?;
        let rows = stmt.query_map(params![safe_limit, offset], row_to_incident)?;
        let mut incidents = Vec::new();
        let mut mismatches = 0u32;
        for row in rows {
            let inc = row?;
            if digest::verify(&inc).is_err() {
                mismatches += 1;
            }
            incidents.push(inc);
        }
        if mismatches > 0 {
            tracing::warn!(mismatches, "journal digest mismatches detected");
        }
        Ok(incidents)
    }

    pub fn resolve_incident(&self, id: &str) -> Result<()> {
        self.conn.execute("UPDATE threat_incidents SET resolved = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn resolve_all_incidents(&self) -> Result<usize> {
        let updated = self.conn.execute("UPDATE threat_incidents SET resolved = 1 WHERE resolved = 0", [])?;
        Ok(updated)
    }

    pub fn clear_incidents(&self) -> Result<usize> {
        let deleted = self.conn.execute("DELETE FROM threat_incidents", [])?;
        Ok(deleted)
    }

    pub fn count_open(&self) -> Result<u32> {
        let n: u32 = self.conn.query_row("SELECT COUNT(*) FROM threat_incidents WHERE resolved = 0", [], |row| row.get(0))?;
        Ok(n)
    }

    pub fn insert_debug(&self, rule: &str, pid: u32, process: &str, note: &str) -> Result<()> {
        self.conn.execute("INSERT INTO debug_log (id, rule, pid, process, ts, note) VALUES (?1,?2,?3,?4,?5,?6)",
            params![Uuid::new_v4().to_string(), rule, pid, process, Utc::now().timestamp_millis(), note])?;
        Ok(())
    }

    pub fn list_debug(&self, limit: u32, offset: u32) -> Result<Vec<DebugEntry>> {
        let mut stmt = self.conn.prepare("SELECT id, rule, pid, process, ts, note FROM debug_log ORDER BY ts DESC LIMIT ?1 OFFSET ?2")?;
        let rows = stmt.query_map(params![limit, offset], |row| {
            let ts_ms: i64 = row.get(4)?;
            Ok(DebugEntry {
                id: row.get(0)?, rule: row.get(1)?, pid: row.get::<_, u32>(2)?, process: row.get(3)?,
                ts: Utc.timestamp_millis_opt(ts_ms).single().unwrap_or_else(Utc::now), note: row.get(5)?,
                suppression_reason: None, original_score: None, adjusted_score: None, category: None,
            })
        })?;
        rows.map(|r| r.map_err(|e| anyhow::anyhow!(e))).collect()
    }
}

fn default_risk_score_for(severity: &Severity) -> f64 {
    match severity {
        Severity::Critical => 92.0,
        Severity::High => 78.0,
        Severity::Medium => 55.0,
        Severity::Low => 30.0,
        Severity::Informational => 10.0,
    }
}

fn row_to_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThreatIncident> {
    let ts_ms: i64 = row.get(12)?;
    let resolved: i32 = row.get(13)?;
    let cmdline_json: String = row.get(6)?;
    let ancestors_json: String = row.get(11)?;
    let severity_str: String = row.get(2)?;
    let severity = Severity::from_str(&severity_str);
    let risk_score = default_risk_score_for(&severity);
    Ok(ThreatIncident {
        id: row.get(0)?, kind: row.get(1)?, severity,
        risk_score,
        pid: row.get::<_, u32>(3)?, ppid: row.get::<_, u32>(4)?, process: row.get(5)?,
        cmdline: serde_json::from_str(&cmdline_json).unwrap_or_default(), exe_path: row.get(7)?,
        rule: row.get(8)?, confidence: row.get(9)?, reason: row.get(10)?,
        ancestors: serde_json::from_str(&ancestors_json).unwrap_or_default(),
        ts: Utc.timestamp_millis_opt(ts_ms).single().unwrap_or_else(Utc::now), resolved: resolved != 0, digest: row.get(14)?,
    })
}
