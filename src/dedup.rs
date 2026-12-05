use crate::converter::{build_proxy_name_lookup, find_dialer_target};
use crate::model::NodeRecord;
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
) -> Option<String> {
    let n = nodes.get(idx)?;
    let mut proto = n.proto_type.trim().to_ascii_lowercase();
    if proto == "socks" { proto = "socks5".into(); }
    let server = normalize_server(&n.server);
    // 缺少协议/服务器/端口属于残缺节点：原版 py 工具会直接保留、不参与去重。
    // 这里保持一致，避免把大量残缺节点归一成同一个指纹而误删。
    if proto.is_empty() || server.is_empty() || n.port == 0 { return None; }

    let mut obj = Map::new();
    for (k, v) in &n.proxy_dict {
        if !IGNORED_KEYS.contains(&k.to_ascii_lowercase().as_str()) && !v.is_null() {
            obj.insert(k.clone(), v.clone());
        }
    }
    obj.insert("type".into(), Value::String(proto.clone()));
    obj.insert("server".into(), Value::String(server));
    obj.insert("port".into(), Value::from(n.port));
    // 统一 SNI / servername：两者同时存在时都要移除，按 py 的规则优先取 sni
    let sni_val = obj.remove("sni");
    let srv_val = obj.remove("servername");
    let merged_sni = [sni_val, srv_val]
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
        .find(|s| !s.is_empty());
    if let Some(s) = merged_sni {
        obj.insert("sni".into(), Value::String(normalize_server(&s)));
    }
    if proto == "ss" {
        if let Some(c) = obj.get("cipher").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
            obj.insert("cipher".into(), Value::String(if c == "chacha20-poly1305" { "chacha20-ietf-poly1305".into() } else { c }));
        }
    }
    if let Some(Value::String(dp)) = obj.get("dialer-proxy").cloned() {
        let dp_trim = dp.trim().to_string();
        if !dp_trim.is_empty() {
            if let Some(d_i) = find_dialer_target(n, &dp_trim, g, sc) {
                if d_i != idx && visiting.insert(idx) {
                    let dep_fp = compute_fingerprint(d_i, nodes, g, sc, visiting);
                    visiting.remove(&idx);
                    if let Some(dep_fp) = dep_fp {
                        obj.remove("dialer-proxy");
                        obj.insert("x-dialer-fp".into(), Value::String(dep_fp));
                    }
                }
            }
        }
    }
    serde_json::to_string(&canonicalize_value(&Value::Object(obj), None)).ok()
}

pub fn deduplicate_nodes(nodes: &mut Vec<NodeRecord>, visible_indices: &[usize]) -> usize {
    if nodes.is_empty() || visible_indices.is_empty() { return 0; }
    let visible_set: HashSet<usize> = visible_indices.iter().copied().collect();
    let (global_map, scoped_map) = build_proxy_name_lookup(nodes);

    let fps: Vec<Option<String>> = (0..nodes.len()).into_par_iter().map(|i| {
        if !visible_set.contains(&i) { return None; }
        let mut visiting = HashSet::new();
        compute_fingerprint(i, nodes, &global_map, &scoped_map, &mut visiting)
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
        // 统一成 (作用域, 名称) -> (新名称, 新作用域)。
        // 跨作用域重映射会连带迁移节点自身的 x-import-id，因此必须级联传播到它的下游，
        // 否则 D -> C -> B 这类三级链在 B 被跨批去重后，C 被迁到 B 的作用域、
        // 而 D 仍按原作用域查找 C，导致断链（BUG-07）。
        let mut remap: HashMap<(String, String), (String, String)> = HashMap::new();
        for (name, (new_name, new_scope)) in remapped_global {
            remap.insert((String::new(), name), (new_name, new_scope));
        }
        for ((scope, name), (new_name, new_scope)) in remapped_scoped {
            remap.insert((scope, name), (new_name, new_scope));
        }
        let mut pending_moves: Vec<((String, String), (String, String))> = Vec::new();
        // 链式深度有限，多轮传播直到不再变化即可收敛；上限用节点数兜底防止异常环。
        for _ in 0..kept.len().max(1) {
            for n in &mut kept {
                let dp = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim().to_string();
                if dp.is_empty() { continue; }
                let scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
                let Some((new_dp, new_scope)) = remap.get(&(scope.clone(), dp.clone())).cloned() else { continue; };
                if new_scope != scope {
                    if new_scope.is_empty() { n.proxy_dict.shift_remove("x-import-id"); }
                    else { n.proxy_dict.insert("x-import-id".into(), Value::String(new_scope.clone())); }
                    let mut names = vec![n.name.trim().to_string()];
                    if let Some(pn) = n.proxy_dict.get("name").and_then(Value::as_str) {
                        let pn = pn.trim().to_string();
                        if !pn.is_empty() && pn != names[0] { names.push(pn); }
                    }
                    for nm in names.into_iter().filter(|s| !s.is_empty()) {
                        pending_moves.push(((scope.clone(), nm.clone()), (nm, new_scope.clone())));
                    }
                }
                if new_dp != dp {
                    n.proxy_dict.insert("dialer-proxy".into(), Value::String(new_dp));
                }
            }
            // 本轮没有任何节点改变作用域，说明级联已经收敛
            if pending_moves.is_empty() { break; }
            for (key, val) in pending_moves.drain(..) {
                remap.insert(key, val);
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
