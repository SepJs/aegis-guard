use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use anyhow::Result;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::feed;
use crate::ioc::{IocStats, IocStore};
use crate::models::{IocKind, IocMatch, ThreatEntry};

pub struct ThreatMatcher { store: Arc<IocStore> }

impl ThreatMatcher {
    pub fn new() -> Result<Self> {
        let store = Arc::new(IocStore::new());
        feed::load_bundled(&store)?;
        feed::load_custom(&store).ok();
        Ok(Self { store })
    }

    pub fn reload(&self) -> Result<usize> {
        let mut total = feed::load_bundled(&self.store)?;
        total += feed::load_custom(&self.store).unwrap_or(0);
        Ok(total)
    }

    pub fn start_auto_update(&self) {
        let store = self.store.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                info!("refreshing CTI feeds...");
                match feed::fetch_urlhaus(&store).await {
                    Ok(n) => info!("URLhaus refresh: {} IOCs", n),
                    Err(e) => warn!("URLhaus refresh failed: {}", e),
                }
                feed::load_custom(&store).ok();
            }
        });
    }

    pub fn check_ip(&self, ip: &str, context: &str) -> Option<IocMatch> {
        let addr: IpAddr = ip.parse().ok()?;
        let entry = self.store.check_ip(&addr)?;
        Some(IocMatch { ioc: ip.to_string(), kind: IocKind::Ip, threat_type: entry.threat_type, feed: entry.feed, confidence: entry.confidence, context: context.to_string() })
    }

    pub fn check_domain(&self, domain: &str, context: &str) -> Option<IocMatch> {
        let entry = self.store.check_domain(domain)?;
        Some(IocMatch { ioc: domain.to_string(), kind: IocKind::Domain, threat_type: entry.threat_type, feed: entry.feed, confidence: entry.confidence, context: context.to_string() })
    }

    pub fn check_hash(&self, hash: &str, context: &str) -> Option<IocMatch> {
        let entry = self.store.check_hash(hash)?;
        Some(IocMatch { ioc: hash.to_string(), kind: IocKind::Sha256, threat_type: entry.threat_type, feed: entry.feed, confidence: entry.confidence, context: context.to_string() })
    }

    pub fn check_file(&self, path: &str) -> Option<IocMatch> {
        let mut file = std::fs::File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 { break; }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{:02x}", b);
        }
        self.check_hash(&hex, &format!("file:{}", path))
    }

    pub fn list_entries(&self) -> Vec<ThreatEntry> {
        self.store.list_all()
    }

    pub fn add_custom_entry(&self, entry: ThreatEntry) -> Result<ThreatEntry> {
        let mut custom = feed::load_custom_entries().unwrap_or_default();
        let key = entry.ioc.to_lowercase();
        custom.retain(|e| e.ioc.to_lowercase() != key);
        custom.push(entry.clone());
        feed::save_custom_entries(&custom)?;
        self.store.ingest(vec![entry.clone()])?;
        Ok(entry)
    }

    pub fn remove_custom_entry(&self, ioc: &str) -> Result<bool> {
        let key = ioc.trim().to_lowercase();
        let mut custom = feed::load_custom_entries().unwrap_or_default();
        let before = custom.len();
        custom.retain(|e| e.ioc.to_lowercase() != key);
        let removed_disk = custom.len() < before;
        if removed_disk {
            feed::save_custom_entries(&custom)?;
        }
        let removed_mem = self.store.remove_custom(ioc);
        Ok(removed_disk || removed_mem)
    }

    pub fn stats(&self) -> IocStats { self.store.stats() }
}
