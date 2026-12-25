//! Beta Dynamic Rule Pack Engine (YARA-lite & Sigma-lite) in pure Rust.
//!
//! Enables hot-reloading threat signatures and server detection rules from
//! `/rules/*.yar` and `/rules/*.sigma.yml` without recompiling or restarting.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulePackKind {
    Yara,
    Sigma,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicRule {
    pub id: String,
    pub name: String,
    pub kind: RulePackKind,
    pub severity: String,
    pub confidence: String,
    pub match_all: bool,
    pub min_hits: usize,
    pub patterns: Vec<String>,
    pub description: String,
    pub mitre: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicRuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub kind: RulePackKind,
    pub severity: String,
    pub confidence: String,
    pub matched_patterns: Vec<String>,
    pub mitre: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RulePackEngine {
    pub rules: Vec<DynamicRule>,
    pub files_loaded: usize,
}

fn strip_quotes(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

pub fn parse_yara_lite(content: &str) -> Vec<DynamicRule> {
    let mut rules = Vec::new();
    let mut in_rule = false;
    let mut section = "";
    let mut name = String::new();
    let mut id = String::new();
    let mut severity = "medium".to_string();
    let mut confidence = "medium".to_string();
    let mut description = String::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut match_all = false;
    let mut min_hits: usize = 1;

    let flush = |rules: &mut Vec<DynamicRule>,
                 name: &mut String,
                 id: &mut String,
                 severity: &mut String,
                 confidence: &mut String,
                 description: &mut String,
                 patterns: &mut Vec<String>,
                 match_all: &mut bool,
                 min_hits: &mut usize| {
        if !name.is_empty() && !patterns.is_empty() {
            rules.push(DynamicRule {
                id: if id.is_empty() { format!("YARA-{}", name) } else { id.clone() },
                name: name.clone(),
                kind: RulePackKind::Yara,
                severity: severity.clone(),
                confidence: confidence.clone(),
                match_all: *match_all,
                min_hits: (*min_hits).max(1),
                patterns: patterns.clone(),
                description: description.clone(),
                mitre: None,
            });
        }
        name.clear();
        id.clear();
        *severity = "medium".to_string();
        *confidence = "medium".to_string();
        description.clear();
        patterns.clear();
        *match_all = false;
        *min_hits = 1;
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("rule ") {
            if in_rule {
                flush(&mut rules, &mut name, &mut id, &mut severity, &mut confidence, &mut description, &mut patterns, &mut match_all, &mut min_hits);
            }
            in_rule = true;
            section = "";
            name = rest.split('{').next().unwrap_or("").trim().to_string();
            continue;
        }
        if !in_rule {
            continue;
        }
        if line == "}" {
            flush(&mut rules, &mut name, &mut id, &mut severity, &mut confidence, &mut description, &mut patterns, &mut match_all, &mut min_hits);
            in_rule = false;
            section = "";
            continue;
        }
        if line == "meta:" { section = "meta"; continue; }
        if line == "strings:" { section = "strings"; continue; }
        if line == "condition:" { section = "condition"; continue; }

        if section == "meta" {
            if let Some((k, v)) = line.split_once('=') {
                let val = strip_quotes(v);
                match k.trim() {
                    "id" => id = val,
                    "severity" => severity = val.to_ascii_lowercase(),
                    "confidence" => confidence = val.to_ascii_lowercase(),
                    "description" => description = val,
                    _ => {}
                }
            }
        } else if section == "strings" {
            if let Some((_, v)) = line.split_once('=') {
                let rhs = v.trim();
                if let Some(start) = rhs.find('"') {
                    if let Some(end_rel) = rhs[start + 1..].find('"') {
                        let pat = rhs[start + 1..start + 1 + end_rel].to_ascii_lowercase();
                        if !pat.is_empty() {
                            patterns.push(pat);
                        }
                    }
                }
            }
        } else if section == "condition" {
            let lower = line.to_ascii_lowercase();
            if lower.contains("all of them") {
                match_all = true;
            } else if let Some(rest) = lower.split(" of them").next() {
                if let Ok(n) = rest.trim().parse::<usize>() {
                    min_hits = n.max(1);
                }
            }
        }
    }

    if in_rule {
        flush(&mut rules, &mut name, &mut id, &mut severity, &mut confidence, &mut description, &mut patterns, &mut match_all, &mut min_hits);
    }
    rules
}

pub fn parse_sigma_lite(content: &str) -> Vec<DynamicRule> {
    let mut rules = Vec::new();
    let mut cur: Option<DynamicRule> = None;
    let mut in_contains = false;

    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- id:") {
            if let Some(r) = cur.take() {
                if !r.patterns.is_empty() {
                    rules.push(r);
                }
            }
            in_contains = false;
            cur = Some(DynamicRule {
                id: strip_quotes(rest),
                name: String::new(),
                kind: RulePackKind::Sigma,
                severity: "medium".to_string(),
                confidence: "high".to_string(),
                match_all: false,
                min_hits: 1,
                patterns: Vec::new(),
                description: String::new(),
                mitre: None,
            });
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        if let Some(v) = trimmed.strip_prefix("title:") {
            r.name = strip_quotes(v);
            r.description = r.name.clone();
            in_contains = false;
        } else if let Some(v) = trimmed.strip_prefix("level:") {
            r.severity = strip_quotes(v).to_ascii_lowercase();
            in_contains = false;
        } else if let Some(v) = trimmed.strip_prefix("mitre:") {
            r.mitre = Some(strip_quotes(v));
            in_contains = false;
        } else if let Some(v) = trimmed.strip_prefix("match:") {
            r.match_all = strip_quotes(v).eq_ignore_ascii_case("all");
            in_contains = false;
        } else if trimmed == "contains:" {
            in_contains = true;
        } else if in_contains {
            if let Some(item) = trimmed.strip_prefix('-') {
                let pat = strip_quotes(item).to_ascii_lowercase();
                if !pat.is_empty() {
                    r.patterns.push(pat);
                }
            } else {
                in_contains = false;
            }
        }
    }
    if let Some(r) = cur.take() {
        if !r.patterns.is_empty() {
            rules.push(r);
        }
    }
    rules
}

impl RulePackEngine {
    pub fn reload_from_dir(dir: &Path) -> Self {
        let mut engine = Self::default();
        let Ok(entries) = fs::read_dir(dir) else { return engine };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let lower = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            if lower.ends_with(".yar") || lower.ends_with(".yara") {
                if let Ok(content) = fs::read_to_string(&path) {
                    engine.rules.extend(parse_yara_lite(&content));
                    engine.files_loaded += 1;
                }
            } else if lower.ends_with(".sigma.yml") || lower.ends_with(".sigma.yaml") {
                if let Ok(content) = fs::read_to_string(&path) {
                    engine.rules.extend(parse_sigma_lite(&content));
                    engine.files_loaded += 1;
                }
            }
        }
        engine
    }

    pub fn evaluate_text(&self, text: &str) -> Vec<DynamicRuleMatch> {
        let lower = text.to_ascii_lowercase();
        let mut hits = Vec::new();
        for rule in &self.rules {
            let matched: Vec<String> = rule
                .patterns
                .iter()
                .filter(|p| lower.contains(p.as_str()))
                .cloned()
                .collect();
            let required = if rule.match_all { rule.patterns.len() } else { rule.min_hits.max(1) };
            if !rule.patterns.is_empty() && matched.len() >= required {
                hits.push(DynamicRuleMatch {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    kind: rule.kind,
                    severity: rule.severity.clone(),
                    confidence: rule.confidence.clone(),
                    matched_patterns: matched,
                    mitre: rule.mitre.clone(),
                });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yara_and_sigma_lite_rules() {
        let yara = r#"
rule Demo {
    meta:
        id = "YARA-T-1"
        severity = "high"
    strings:
        $a = "alpha" nocase
        $b = "beta" nocase
    condition:
        2 of them
}
"#;
        let yr = parse_yara_lite(yara);
        assert_eq!(yr.len(), 1);
        assert_eq!(yr[0].min_hits, 2);

        let eng = RulePackEngine { rules: yr, files_loaded: 1 };
        assert!(eng.evaluate_text("only alpha").is_empty());
        assert_eq!(eng.evaluate_text("ALPHA and beta").len(), 1);

        let sigma = r#"
rules:
  - id: SIGMA-T-1
    title: Test Escape
    level: critical
    mitre: T1611
    match: any
    contains:
      - "nsenter --target 1"
"#;
        let sr = parse_sigma_lite(sigma);
        assert_eq!(sr.len(), 1);
        assert_eq!(sr[0].mitre.as_deref(), Some("T1611"));
    }
}
