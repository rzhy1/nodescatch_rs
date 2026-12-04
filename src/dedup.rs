use crate::converter::{build_proxy_name_lookup, find_dialer_target};
use crate::model::{NodeRecord, RESULT_CONFIG_INVALID, RESULT_TIMEOUT};
use rayon::prelude::*;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

const IGNORED_KEYS: &[&str] = &["name", "ps", "remark", "remarks", "x-import-id", "x-dep-only"];

fn normalize_server(raw: &str) -> String {
    let s = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if let Ok(ip) = s.parse::<IpAddr>() { ip.to_string() }
    else if s.is_ascii() { s.to_ascii_lowercase() }
    else { s.to_string() }
}

fn canonicalize_value(v: &Value, parent_key: Option<&str>) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, val) in map {
                if IGNORED_KEYS.contains(&k.to_ascii_lowercase().as_str()) { continue; }
                sorted.insert(k.clone(), canonicalize_value(val, Some(k.as_str())));
            }
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|x| canonicalize_value(x, parent_key)).collect()),
        Value::String(s) => {
            if matches!(parent_key.map(|k| k.to_ascii_lowercase()).as_deref(), Some("sni" | "servername" | "host")) && s.is_ascii() {
                Value::String(s.to_ascii_lowercase())
            } else { Value::String(s.clone()) }
        }
        other => other.clone(),
    }
}

fn compute_fingerprint(
    idx: usize, nodes: &[NodeRecord],
    g: &HashMap<String, usize>, sc: &HashMap<(String, String), usize>,
    visiting: &mut HashSet<usize>,
) -> String {
    let n = &nodes[idx];
    let mut obj = Map::new();
    for (k, v) in &n.proxy_dict {
        if !IGNORED_KEYS.contains(&k.to_ascii_lowercase().as_str()) && !v.is_null() {
            obj.insert(k.clone(), v.clone());
        }
    }
    let mut proto = n.proto_type.to_ascii_lowercase();
    if proto == "socks" { proto = "socks5".into(); }
    obj.insert("type".into(), Value::String(proto.clone()));
    obj.insert("server".into(), Value::String(normalize_server(&n.server)));
    obj.insert("port".into(), Value::from(n.port));
    if let Some(Value::String(s)) = obj.remove("sni").or_else(|| obj.remove("servername")) {
        if !s.trim().is_empty() { obj.insert("sni".into(), Value::String(normalize_server(&s))); }
    }
    if proto == "ss" {
        if let Some(c) = obj.get("cipher").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
            obj.insert("cipher".into(), Value::String(if c == "chacha20-poly1305" { "chacha20-ietf-poly1305".into() } else { c }));
        }
    }
    if let Some(Value::String(dp)) = obj.get("dialer-proxy").cloned() {
        let dp_trim = dp.trim();
        if !dp_trim.is_empty() {
            if let Some(d_i) = find_dialer_target(n, dp_trim, g, sc) {
                if d_i != idx && visiting.insert(idx) {
                    let dep_fp = compute_fingerprint(d_i, nodes, g, sc, visiting);
                    visiting.remove(&idx);
                    obj.remove("dialer-proxy");
                    obj.insert("x-dialer-fp".into(), Value::String(dep_fp));
                }
            }
        }
    }
    serde_json::to_string(&canonicalize_value(&Value::Object(obj), None)).unwrap_or_default()
}

pub fn deduplicate_nodes(nodes: &mut Vec<NodeRecord>, visible_indices: &[usize]) -> usize {
    if nodes.is_empty() || visible_indices.is_empty() { return 0; }
    let visible_set: HashSet<usize> = visible_indices.iter().copied().collect();
    let (global_map, scoped_map) = build_proxy_name_lookup(nodes);

    let fps: Vec<Option<String>> = (0..nodes.len()).into_par_iter().map(|i| {
        if !visible_set.contains(&i) { return None; }
        let mut visiting = HashSet::new();
        Some(compute_fingerprint(i, nodes, &global_map, &scoped_map, &mut visiting))
    }).collect();

    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut kept = Vec::with_capacity(nodes.len());
    let mut remapped_global: HashMap<String, (String, String)> = HashMap::new();
    let mut remapped_scoped: HashMap<(String, String), (String, String)> = HashMap::new();
    let mut removed = 0usize;

    for (idx, n) in std::mem::take(nodes).into_iter().enumerate() {
        let Some(fp) = &fps[idx] else { kept.push(n); continue; };
        if let Some(&kept_pos) = seen.get(fp) {
            let kept_node = &kept[kept_pos];
            let kept_scope = kept_node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
            let rem_scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
            if !kept_node.name.is_empty() && !n.name.is_empty() {
                if !rem_scope.is_empty() { remapped_scoped.insert((rem_scope, n.name), (kept_node.name.clone(), kept_scope)); }
                else { remapped_global.insert(n.name, (kept_node.name.clone(), kept_scope)); }
            }
            removed += 1;
        } else {
            seen.insert(fp.clone(), kept.len());
            kept.push(n);
        }
    }
    if !remapped_global.is_empty() || !remapped_scoped.is_empty() {
        for n in &mut kept {
            let dp = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if dp.is_empty() { continue; }
            let scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
            let mapped = if !scope.is_empty() { remapped_scoped.get(&(scope.clone(), dp)) } else { remapped_global.get(&dp) };
            if let Some((new_dp, new_scope)) = mapped {
                n.proxy_dict.insert("dialer-proxy".into(), Value::String(new_dp.clone()));
                if new_scope != &scope {
                    if new_scope.is_empty() { n.proxy_dict.shift_remove("x-import-id"); }
                    else { n.proxy_dict.insert("x-import-id".into(), Value::String(new_scope.clone())); }
                }
            }
        }
    }
    *nodes = kept;
    removed
}

pub fn count_dependent_nodes(nodes: &[NodeRecord], removed_indices: &HashSet<usize>) -> usize {
    if removed_indices.is_empty() || nodes.is_empty() { return 0; }
    let (global_map, scoped_map) = build_proxy_name_lookup(nodes);
    let mut kept_global = HashSet::new();
    let mut kept_scoped = HashSet::new();
    for (idx, n) in nodes.iter().enumerate() {
        if removed_indices.contains(&idx) { continue; }
        let sc = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
        for cand in [n.proxy_dict.get("name").and_then(Value::as_str), Some(n.name.as_str())] {
            if let Some(nm) = cand.map(str::trim).filter(|s| !s.is_empty()) {
                kept_global.insert(nm.to_string());
                if !sc.is_empty() { kept_scoped.insert((sc.clone(), nm.to_string())); }
            }
        }
    }
    let mut cnt = 0;
    for (idx, n) in nodes.iter().enumerate() {
        if removed_indices.contains(&idx) { continue; }
        let dp = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
        if dp.is_empty() { continue; }
        let sc = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
        if !sc.is_empty() {
            if !kept_scoped.contains(&(sc.to_string(), dp.to_string()))
                && scoped_map.get(&(sc.to_string(), dp.to_string())).map(|i| removed_indices.contains(i)).unwrap_or(false)
            { cnt += 1; }
        } else if !kept_global.contains(dp)
            && global_map.get(dp).map(|i| removed_indices.contains(i)).unwrap_or(false)
        { cnt += 1; }
    }
    cnt
}

pub fn remove_invalid_nodes(nodes: &mut Vec<NodeRecord>, visible_indices: &[usize]) -> (usize, usize) {
    let visible_set: HashSet<usize> = visible_indices.iter().copied().collect();
    let mut kept = Vec::with_capacity(nodes.len());
    let mut rm_timeout = 0usize;
    let mut rm_config = 0usize;
    for (idx, n) in std::mem::take(nodes).into_iter().enumerate() {
        if !visible_set.contains(&idx) { kept.push(n); continue; }
        if n.delay == Some(RESULT_TIMEOUT) { rm_timeout += 1; continue; }
        if n.delay == Some(RESULT_CONFIG_INVALID) || (n.delay.is_none() && n.speed == Some(RESULT_CONFIG_INVALID as f64)) {
            rm_config += 1; continue;
        }
        kept.push(n);
    }
    *nodes = kept;
    (rm_timeout, rm_config)
}