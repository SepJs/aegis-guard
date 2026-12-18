use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::RwLock;
use anyhow::Result;
use ipnet::IpNet;
use crate::models::ThreatEntry;

pub struct IocStore {
    ips: RwLock<HashMap<IpAddr, ThreatEntry>>,
    cidrs: RwLock<Vec<(IpNet, ThreatEntry)>>,
    domains: RwLock<HashMap<String, ThreatEntry>>,
    sha256: RwLock<HashMap<String, ThreatEntry>>,
    md5: RwLock<HashMap<String, ThreatEntry>>,
    urls: RwLock<HashSet<String>>,
}

impl IocStore {
    pub fn new() -> Self {
        Self { ips: RwLock::new(HashMap::new()), cidrs: RwLock::new(Vec::new()), domains: RwLock::new(HashMap::new()), sha256: RwLock::new(HashMap::new()), md5: RwLock::new(HashMap::new()), urls: RwLock::new(HashSet::new()) }
    }

    pub fn ingest(&self, entries: Vec<ThreatEntry>) -> Result<usize> {
        let mut count = 0usize;
        for e in entries {
            match e.kind {
                crate::models::IocKind::Ip => {
                    if let Ok(ip) = e.ioc.parse::<IpAddr>() { self.ips.write().unwrap().insert(ip, e); count += 1; }
                    else if let Ok(net) = e.ioc.parse::<IpNet>() {
                        let mut cidrs = self.cidrs.write().unwrap();
                        cidrs.retain(|(existing, _)| *existing != net);
                        cidrs.push((net, e));
                        count += 1;
                    }
                }
                crate::models::IocKind::Cidr => {
                    if let Ok(net) = e.ioc.parse::<IpNet>() {
                        let mut cidrs = self.cidrs.write().unwrap();
                        cidrs.retain(|(existing, _)| *existing != net);
                        cidrs.push((net, e));
                        count += 1;
                    }
                }
                crate::models::IocKind::Domain => { self.domains.write().unwrap().insert(e.ioc.to_lowercase(), e); count += 1; }
                crate::models::IocKind::Sha256 => { self.sha256.write().unwrap().insert(e.ioc.to_lowercase(), e); count += 1; }
                crate::models::IocKind::Md5 => { self.md5.write().unwrap().insert(e.ioc.to_lowercase(), e); count += 1; }
                crate::models::IocKind::Url => { self.urls.write().unwrap().insert(e.ioc.clone()); count += 1; }
                _ => {}
            }
        }
        Ok(count)
    }

    pub fn list_all(&self) -> Vec<ThreatEntry> {
        let mut out = Vec::new();
        out.extend(self.ips.read().unwrap().values().cloned());
        out.extend(self.cidrs.read().unwrap().iter().map(|(_, e)| e.clone()));
        out.extend(self.domains.read().unwrap().values().cloned());
        out.extend(self.sha256.read().unwrap().values().cloned());
        out.extend(self.md5.read().unwrap().values().cloned());
        out.sort_by(|a, b| b.added_ts.cmp(&a.added_ts).then_with(|| a.ioc.cmp(&b.ioc)));
        out
    }

    pub fn remove_custom(&self, ioc: &str) -> bool {
        let target = ioc.trim().to_lowercase();
        let mut removed = false;
        {
            let mut ips = self.ips.write().unwrap();
            let before = ips.len();
            ips.retain(|_, e| !(e.feed == "custom_local" && e.ioc.to_lowercase() == target));
            removed |= ips.len() < before;
        }
        {
            let mut cidrs = self.cidrs.write().unwrap();
            let before = cidrs.len();
            cidrs.retain(|(_, e)| !(e.feed == "custom_local" && e.ioc.to_lowercase() == target));
            removed |= cidrs.len() < before;
        }
        {
            let mut domains = self.domains.write().unwrap();
            let before = domains.len();
            domains.retain(|_, e| !(e.feed == "custom_local" && e.ioc.to_lowercase() == target));
            removed |= domains.len() < before;
        }
        {
            let mut sha256 = self.sha256.write().unwrap();
            let before = sha256.len();
            sha256.retain(|_, e| !(e.feed == "custom_local" && e.ioc.to_lowercase() == target));
            removed |= sha256.len() < before;
        }
        {
            let mut md5 = self.md5.write().unwrap();
            let before = md5.len();
            md5.retain(|_, e| !(e.feed == "custom_local" && e.ioc.to_lowercase() == target));
            removed |= md5.len() < before;
        }
        removed
    }

    pub fn check_ip(&self, ip: &IpAddr) -> Option<ThreatEntry> {
        if let Some(e) = self.ips.read().unwrap().get(ip).cloned() { return Some(e); }
        for (net, entry) in self.cidrs.read().unwrap().iter() { if net.contains(ip) { return Some(entry.clone()); } }
        None
    }

    pub fn check_domain(&self, domain: &str) -> Option<ThreatEntry> {
        let key = domain.to_lowercase();
        if let Some(e) = self.domains.read().unwrap().get(&key).cloned() { return Some(e); }
        let domains = self.domains.read().unwrap();
        for (bad, entry) in domains.iter() { if key.ends_with(&format!(".{}", bad)) { return Some(entry.clone()); } }
        None
    }

    pub fn check_hash(&self, hash: &str) -> Option<ThreatEntry> {
        let h = hash.to_lowercase();
        if let Some(e) = self.sha256.read().unwrap().get(&h).cloned() { return Some(e); }
        self.md5.read().unwrap().get(&h).cloned()
    }

    pub fn stats(&self) -> IocStats {
        IocStats { ips: self.ips.read().unwrap().len(), cidrs: self.cidrs.read().unwrap().len(), domains: self.domains.read().unwrap().len(), hashes: self.sha256.read().unwrap().len() + self.md5.read().unwrap().len() }
    }
}

impl Default for IocStore { fn default() -> Self { Self::new() } }

#[derive(Debug, Clone, serde::Serialize)]
pub struct IocStats { pub ips: usize, pub cidrs: usize, pub domains: usize, pub hashes: usize }
