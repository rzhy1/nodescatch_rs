use crate::model::{NodeRecord, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING};
use crate::parser::{
    base64_encode, base64_encode_urlsafe_nopad, extract_int, extract_mbps,
    parse_port_value_strict, valid_port, wireguard_addresses,
};
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
#[cfg(test)]
use std::sync::Arc;

/// 已是小写时直接借用，避免每个节点都复制一遍类型/网络名。
fn lower_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// WireGuard 预共享密钥：兼容旧会话里写入的 `pre-shared-key` 与标准字段名。
fn wireguard_psk<'a>(p: &'a IndexMap<String, Value>) -> Option<&'a str> {
    p.get("preshared-key")
        .or_else(|| p.get("pre-shared-key"))
        .and_then(Value::as_str)
}

pub const VALID_UTLS_FPS: &[&str] = &[
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized",
];

const TLS_PROXY_TYPES: &[&str] = &["trojan", "hysteria", "hysteria2", "tuic", "anytls", "masque"];

/// 同名多节点视为歧义（值为 None），避免静默选中首个节点导致链式代理解析错误。
pub fn build_proxy_name_lookup(
    nodes: &[NodeRecord],
) -> (HashMap<String, Option<usize>>, HashMap<(String, String), Option<usize>>) {
    fn insert<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Option<usize>>, key: K, idx: usize) {
        match map.get(&key) {
            None => { map.insert(key, Some(idx)); }
            Some(Some(prev)) if *prev != idx => { map.insert(key, None); }
            Some(_) => {}
        }
    }
    let mut global_map: HashMap<String, Option<usize>> = HashMap::new();
    let mut scoped_map: HashMap<(String, String), Option<usize>> = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
        for cand in [n.proxy_dict.get("name").and_then(Value::as_str), Some(n.name.as_str())] {
            if let Some(name) = cand.map(str::trim).filter(|s| !s.is_empty()) {
                insert(&mut global_map, name.to_string(), idx);
                if !scope.is_empty() {
                    insert(&mut scoped_map, (scope.clone(), name.to_string()), idx);
                }
            }
        }
    }
    (global_map, scoped_map)
}

pub fn find_dialer_target(
    node: &NodeRecord,
    dialer: &str,
    global_map: &HashMap<String, Option<usize>>,
    scoped_map: &HashMap<(String, String), Option<usize>>,
) -> Option<usize> {
    let scope = node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
    if !scope.is_empty() {
        scoped_map.get(&(scope.to_string(), dialer.to_string())).copied().flatten()
    } else {
        global_map.get(dialer).copied().flatten()
    }
}

/// 编辑节点/导入出口统一规整字段；必需字段非法返回 Err，可选字段非法直接丢弃。
pub fn coerce_proxy_fields(p: &mut IndexMap<String, Value>) -> Result<(), String> {
    if let Some(v) = p.get("type").cloned() {
        let s = json_scalar_to_string(&v);
        p.insert("type".into(), Value::String(s.trim().to_ascii_lowercase()));
    }
    if let Some(v) = p.get("server").cloned() {
        let s = json_scalar_to_string(&v);
        p.insert("server".into(), Value::String(s.trim().to_string()));
    }
    let t = p.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    let server = p.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if t.is_empty() || server.is_empty() { return Err("缺少协议或服务器".into()); }
    let Some(port) = parse_port_value_strict(p.get("port")) else { return Err("端口非法".into()); };
    p.insert("port".into(), Value::from(port));
    if matches!(t.as_str(), "vmess" | "vless" | "trojan") {
        if let Some(v) = p.get("network").cloned() {
            let net = v.as_str().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
            if net.is_empty() || net == "tcp" { p.shift_remove("network"); }
            else { p.insert("network".into(), Value::String(net)); }
        }
    }
    let parse_int = |v: &Value| -> Option<i64> {
        match v {
            Value::Number(n) => n.as_i64().or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    };
    if let Some(v) = p.get("alterId").cloned() {
        match parse_int(&v) {
            Some(n) => { p.insert("alterId".into(), Value::from(n)); }
            None => { p.shift_remove("alterId"); }
        }
    }
    if let Some(v) = p.get("mtu").cloned() {
        match parse_int(&v) {
            Some(n) if n > 0 => { p.insert("mtu".into(), Value::from(n)); }
            _ => { p.shift_remove("mtu"); }
        }
    }
    if let Some(v) = p.get("alpn").cloned() {
        let items: Option<Vec<String>> = match &v {
            Value::String(s) => Some(s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()),
            Value::Array(a) => Some(a.iter().map(|x| match x {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => String::new(),
            }).filter(|s| !s.is_empty()).collect()),
            _ => None,
        };
        match items {
            Some(list) if !list.is_empty() => {
                p.insert("alpn".into(), Value::Array(list.into_iter().map(Value::String).collect()));
            }
            _ => { p.shift_remove("alpn"); }
        }
    }
    if let Some(v) = p.get("reserved").cloned() {
        let parsed: Option<Vec<i64>> = match &v {
            Value::Array(a) => a.iter().map(parse_int).collect(),
            _ => None,
        };
        match parsed {
            Some(list) if list.len() == 3 && list.iter().all(|x| (0..=255).contains(x)) => {
                p.insert("reserved".into(), Value::Array(list.into_iter().map(Value::from).collect()));
            }
            _ => { p.shift_remove("reserved"); }
        }
    }
    if let Some(v) = p.get("dialer-proxy").cloned() {
        let s = v.as_str().map(str::trim).unwrap_or("").to_string();
        if s.is_empty() { p.shift_remove("dialer-proxy"); }
        else { p.insert("dialer-proxy".into(), Value::String(s)); }
    }
    Ok(())
}

pub fn resolve_chain_for_batch(
    indices: &[usize],
    all_nodes: &[NodeRecord],
) -> (Vec<usize>, Vec<usize>, HashMap<usize, usize>, Vec<(usize, i64, String)>) {
    let has_any = indices.iter().any(|&i| {
        all_nodes.get(i).and_then(|n| n.proxy_dict.get("dialer-proxy"))
            .and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false)
    });
    if !has_any {
        return (indices.to_vec(), vec![], HashMap::new(), vec![]);
    }
    let (global_map, scoped_map) = build_proxy_name_lookup(all_nodes);
    let item_set: HashSet<usize> = indices.iter().copied().collect();
    let mut dep_map = HashMap::new();
    let mut dep_order = Vec::new();
    let mut dep_seen = HashSet::new();
    let mut valid = Vec::new();
    let mut invalid = Vec::new();

    fn trace(
        cur: usize, visiting: &mut HashSet<usize>, all_nodes: &[NodeRecord],
        g: &HashMap<String, Option<usize>>, sc: &HashMap<(String, String), Option<usize>>,
        dep_map: &mut HashMap<usize, usize>, dep_order: &mut Vec<usize>, dep_seen: &mut HashSet<usize>,
    ) -> Result<(), (i64, String)> {
        if visiting.contains(&cur) { return Err((RESULT_CONFIG_INVALID, "dialer-proxy 存在循环依赖".into())); }
        let Some(node) = all_nodes.get(cur) else { return Err((RESULT_DEP_MISSING, "前置代理配置缺失".into())); };
        let dialer = node.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
        if dialer.is_empty() { return Ok(()); }
        let Some(dep_idx) = find_dialer_target(node, dialer, g, sc) else {
            return Err((RESULT_DEP_MISSING, format!("找不到前置代理(dialer-proxy): {dialer}")));
        };
        if dep_idx == cur { return Err((RESULT_CONFIG_INVALID, format!("dialer-proxy 不能指向自身: {dialer}"))); }
        visiting.insert(cur);
        trace(dep_idx, visiting, all_nodes, g, sc, dep_map, dep_order, dep_seen)?;
        visiting.remove(&cur);
        dep_map.insert(cur, dep_idx);
        if dep_seen.insert(dep_idx) { dep_order.push(dep_idx); }
        Ok(())
    }

    for &idx in indices {
        let mut visiting = HashSet::new();
        match trace(idx, &mut visiting, all_nodes, &global_map, &scoped_map, &mut dep_map, &mut dep_order, &mut dep_seen) {
            Ok(()) => valid.push(idx),
            Err((c, m)) => invalid.push((idx, c, m)),
        }
    }
    let dep_indices = dep_order.into_iter().filter(|d| !item_set.contains(d)).collect();
    (valid, dep_indices, dep_map, invalid)
}

fn json_scalar_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn value_to_csv(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

fn join_dns(v: &Value) -> String {
    match v.as_array() {
        Some(arr) => arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
        None => v.as_str().unwrap_or("").to_string(),
    }
}

/// 将 MASQUE 的 ALPN 字段归一为非空字符串数组，缺省回退为 `["h3"]`。
fn alpn_or_h3(v: Option<&Value>) -> Vec<Value> {
    let items: Vec<Value> = match v {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| json_scalar_to_string(x).trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .map(Value::String)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .map(Value::String)
            .collect(),
        _ => Vec::new(),
    };
    if items.is_empty() { vec![Value::String("h3".into())] } else { items }
}

/// 把含 Xray `extra` 的 xhttp-opts 规整为 Mihomo v1.19.22+ 兼容格式。
fn is_zero_xhttp_value(v: &Value) -> bool {
    match v {
        Value::Bool(_) | Value::Array(_) => true,
        Value::Number(n) => n.as_f64().map(|f| f == 0.0).unwrap_or(false),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() { return true; }
            if let Some((a, b)) = t.split_once('-') {
                let z = |x: &str| x.trim().parse::<f64>().map(|f| f == 0.0).unwrap_or(false);
                return z(a) && z(b);
            }
            t.parse::<f64>().map(|f| f == 0.0).unwrap_or(false)
        }
        _ => false,
    }
}

pub(crate) fn mihomo_xhttp_opts(xh: &Value) -> Value {
    let Some(src) = xh.as_object() else { return xh.clone() };
    let mut out = Map::new();
    for (k, v) in src {
        if k != "extra" {
            if matches!(k.as_str(), "x-padding-bytes" | "sc-max-each-post-bytes" | "sc-min-posts-interval-ms")
                && is_zero_xhttp_value(v)
            {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
    }
    if let Some(extra) = src.get("extra").and_then(Value::as_object) {
        // 记录被字符串化的 Xray extra 字段原始类型，供重新导出分享链接时还原
        let mut original_types = out.get("x-extra-types").and_then(Value::as_object).cloned().unwrap_or_default();
        for key in XHTTP_TYPED_FIELDS {
            if let Some(v) = extra.get(*key) {
                if !v.is_null() && !v.is_string() {
                    original_types.insert((*key).into(), Value::String(json_value_type_name(v).into()));
                }
            }
        }
        if !original_types.is_empty() {
            out.insert("x-extra-types".into(), Value::Object(original_types));
        }
        if !out.contains_key("headers") {
            if let Some(h) = extra.get("headers").and_then(Value::as_object) {
                if !h.is_empty() { out.insert("headers".into(), Value::Object(h.clone())); }
            }
        }
        if !out.contains_key("no-grpc-header") {
            if let Some(v) = extra.get("noGRPCHeader") {
                out.insert("no-grpc-header".into(), Value::Bool(v.as_bool().unwrap_or(false)));
            }
        }
        for (xk, mk) in [
            ("xPaddingBytes", "x-padding-bytes"),
            ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
            ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
        ] {
            if !out.contains_key(mk) {
                if let Some(v) = extra.get(xk).filter(|v| !v.is_null()) {
                    if v.is_boolean() || v.is_array() {
                        continue;
                    }
                    if let Some(obj) = v.as_object() {
                        // Xray 范围对象 {"from":100,"to":1000} -> Mihomo 区间字符串 "100-1000"
                        let lo = obj.get("from").filter(|x| !x.is_null() && !x.is_boolean()).map(json_scalar_to_string);
                        let hi = obj.get("to").filter(|x| !x.is_null() && !x.is_boolean()).map(json_scalar_to_string);
                        if let (Some(lo), Some(hi)) = (lo, hi) {
                            let lo = lo.trim().to_string();
                            let hi = hi.trim().to_string();
                            let both_zero = matches!(lo.as_str(), "" | "0" | "0.0") && matches!(hi.as_str(), "" | "0" | "0.0");
                            if !both_zero {
                                out.insert(mk.into(), Value::String(format!("{lo}-{hi}")));
                            }
                        }
                        continue;
                    }
                    let s = json_scalar_to_string(v);
                    // Xray extra 中 0（含 "0-0"）表示默认/未设置；Mihomo 要求大于 0
                    if !is_zero_xhttp_value(v) && !s.trim().is_empty() {
                        out.insert(mk.into(), Value::String(s));
                    }
                }
            }
        }
        if !out.contains_key("reuse-settings") {
            if let Some(xmux) = extra.get("xmux").and_then(Value::as_object) {
                let mut reuse = Map::new();
                for (xk, mk) in [
                    ("maxConcurrency", "max-concurrency"),
                    ("maxConnections", "max-connections"),
                    ("cMaxReuseTimes", "c-max-reuse-times"),
                    ("hMaxRequestTimes", "h-max-request-times"),
                    ("hMaxReusableSecs", "h-max-reusable-secs"),
                    ("hKeepAlivePeriod", "h-keep-alive-period"),
                ] {
                    if let Some(v) = xmux.get(xk).filter(|v| !v.is_null()) {
                        reuse.insert(mk.into(), v.clone());
                    }
                }
                if !reuse.is_empty() { out.insert("reuse-settings".into(), Value::Object(reuse)); }
            }
        }
    }
    Value::Object(out)
}

/// 把证书 SHA-256 指纹规整为 Mihomo 可接受的 64 位十六进制；非法返回空串。
fn normalize_cert_sha256(value: &str) -> String {
    let raw: String = value.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        raw.to_ascii_uppercase()
    } else {
        String::new()
    }
}

/// Naive 的 QUIC 模式：Mihomo 配置用 protocol，分享链接解析用 quic 布尔。
fn naive_is_quic(p: &IndexMap<String, Value>) -> bool {
    match p.get("protocol").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        Some(proto) => proto == "quic",
        None => p.get("quic").and_then(Value::as_bool).unwrap_or(false),
    }
}

fn naive_ech_enabled(v: Option<&Value>) -> bool {
    let Some(Value::Object(o)) = v else { return false };
    match o.get("enable") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

/// 把 Mihomo 的 "K: V\r\n" extra-headers 字符串或对象统一成映射（供 sing-box 使用）。
fn naive_headers_to_map(v: &Value) -> Option<Map<String, Value>> {
    match v {
        Value::Object(o) => {
            let mut m = Map::new();
            for (k, val) in o {
                let key = k.trim();
                if key.is_empty() || matches!(val, Value::Null) { continue; }
                m.insert(key.to_string(), Value::String(json_scalar_to_string(val).trim().to_string()));
            }
            Some(m)
        }
        Value::String(s) => {
            let mut m = Map::new();
            for line in s.split(['\r', '\n']) {
                let Some((k, val)) = line.split_once(':') else { continue };
                let k = k.trim();
                if k.is_empty() { continue; }
                m.insert(k.to_string(), Value::String(val.trim().to_string()));
            }
            Some(m)
        }
        _ => None,
    }
}

/// 按 Mihomo v1.19.36+ 的 Naive outbound 字段规范做规整与校验。
/// Mihomo 的 Naive 由 Chromium 网络栈实现，没有 tls/skip-cert-verify/alpn 等通用 TLS 字段，
/// 传输模式用 protocol(https/http/quic)，extra-headers 必须是 "K: V\r\n" 字符串。
fn normalize_mihomo_naive(clean: &mut IndexMap<String, Value>) -> Result<(), String> {
    let server = clean.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if server.is_empty() { return Err("Naive 缺少服务器地址(server)".into()); }
    clean.insert("server".into(), Value::String(server));

    let port = match clean.get("port") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    let Some(port) = port else { return Err("Naive 端口缺失或非法(port)".into()) };
    if !(1..=65535).contains(&port) { return Err(format!("Naive 端口超出范围({port})")); }
    clean.insert("port".into(), Value::from(port));

    let protocol = match clean.get("protocol").and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
    {
        Some(p) => p,
        None => if clean.get("quic").map(|v| is_truthy(Some(v))).unwrap_or(false) { "quic".into() } else { "https".into() },
    };
    if !matches!(protocol.as_str(), "https" | "http" | "quic") {
        return Err(format!("Naive protocol 非法({protocol})，仅支持 https/http/quic"));
    }
    clean.insert("protocol".into(), Value::String(protocol.clone()));
    clean.shift_remove("quic");

    let sni = clean.get("sni").or_else(|| clean.get("servername"))
        .and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
    if sni.is_empty() { clean.shift_remove("sni"); } else { clean.insert("sni".into(), Value::String(sni)); }
    clean.shift_remove("servername");

    let user = clean.get("username").map(json_scalar_to_string).unwrap_or_default();
    let pass = clean.get("password").map(json_scalar_to_string).unwrap_or_default();
    if user.is_empty() { clean.shift_remove("username"); } else { clean.insert("username".into(), Value::String(user.clone())); }
    if pass.is_empty() { clean.shift_remove("password"); } else { clean.insert("password".into(), Value::String(pass.clone())); }
    if user.is_empty() != pass.is_empty() {
        return Err("Naive 认证信息不完整(username/password 需同时提供)".into());
    }

    match clean.get("extra-headers").cloned() {
        Some(Value::Object(o)) => {
            // 跳过空键、Null 值与含 CR/LF/冒号的项，避免破坏 header 行格式
            let joined = o.iter().filter(|(k, v)| {
                let key = k.trim();
                !key.is_empty()
                    && !key.contains(':')
                    && !key.contains(['\r', '\n'])
                    && !matches!(v, Value::Null)
                    && !json_scalar_to_string(v).contains(['\r', '\n'])
            })
                .map(|(k, v)| format!("{}: {}", k.trim(), json_scalar_to_string(v).trim()))
                .collect::<Vec<_>>().join("\r\n");
            if joined.is_empty() { clean.shift_remove("extra-headers"); }
            else { clean.insert("extra-headers".into(), Value::String(joined)); }
        }
        Some(Value::String(s)) if !s.trim().is_empty() => {
            clean.insert("extra-headers".into(), Value::String(s.trim().to_string()));
        }
        Some(Value::String(_)) | Some(Value::Null) | None => { clean.shift_remove("extra-headers"); }
        Some(_) => return Err("Naive extra-headers 仅支持字符串或键值映射".into()),
    }

    const MAX_NAIVE_INT: i64 = i32::MAX as i64;
    for key in ["insecure-concurrency", "idle-timeout", "tunnel-timeout"] {
        let Some(v) = clean.get(key).cloned() else { continue };
        let Some(n) = parse_i64_loose(Some(&v)) else { return Err(format!("Naive {key} 必须为整数")) };
        if !(0..=MAX_NAIVE_INT).contains(&n) {
            return Err(format!("Naive {key} 必须在 0 至 {MAX_NAIVE_INT} 之间"));
        }
        clean.insert(key.into(), Value::from(n));
    }
    // udp-over-tcp 兼容 bool 与 sing-box 风格 {enabled, version}，统一还原为 Mihomo 的 bool + 版本号
    let mut uot_on = false;
    match clean.get("udp-over-tcp").cloned() {
        Some(Value::Object(o)) => {
            uot_on = o.get("enabled").map(|v| is_truthy(Some(v))).unwrap_or(false);
            if let Some(ver) = o.get("version").and_then(|v| parse_i64_loose(Some(v))) {
                if !clean.contains_key("udp-over-tcp-version") {
                    clean.insert("udp-over-tcp-version".into(), Value::from(ver));
                }
            }
            if uot_on { clean.insert("udp-over-tcp".into(), Value::Bool(true)); }
            else { clean.shift_remove("udp-over-tcp"); }
        }
        Some(Value::Bool(b)) => { uot_on = b; }
        Some(Value::String(s)) => {
            uot_on = matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            if uot_on { clean.insert("udp-over-tcp".into(), Value::Bool(true)); }
            else { clean.shift_remove("udp-over-tcp"); }
        }
        Some(Value::Number(n)) => {
            uot_on = n.as_i64().unwrap_or(0) != 0;
            if uot_on { clean.insert("udp-over-tcp".into(), Value::Bool(true)); }
            else { clean.shift_remove("udp-over-tcp"); }
        }
        Some(Value::Array(_)) => { clean.shift_remove("udp-over-tcp"); }
        Some(Value::Null) | None => {}
    }
    if let Some(v) = clean.get("udp-over-tcp-version").cloned() {
        let Some(n) = parse_i64_loose(Some(&v)) else { return Err("Naive udp-over-tcp-version 必须为整数".into()) };
        if !matches!(n, 0 | 1 | 2) { return Err("Naive udp-over-tcp-version 仅支持 0/1/2".into()); }
        clean.insert("udp-over-tcp-version".into(), Value::from(n));
    }

    if let Some(v) = clean.get("ech-opts") {
        match v {
            Value::Object(_) | Value::Null => {}
            Value::String(s) if s.trim().is_empty() => {}
            _ => return Err("Naive ech-opts 必须为键值映射".into()),
        }
    }
    if protocol == "http" && naive_ech_enabled(clean.get("ech-opts")) {
        return Err("Naive HTTP 模式不支持 ECH".into());
    }

    if uot_on {
        clean.insert("udp".into(), Value::Bool(true));
    } else {
        clean.shift_remove("udp");
    }
    for key in [
        "tls", "skip-cert-verify", "fingerprint", "client-fingerprint", "alpn",
        "quic-congestion-control", "network", "ws-opts", "grpc-opts", "reality-opts",
        "http-opts", "xhttp-opts", "h2-opts", "mkcp-opts", "kcp-opts",
        "httpupgrade-opts", "splithttp-opts", "flow", "packet-encoding",
    ] {
        clean.shift_remove(key);
    }
    Ok(())
}

pub fn sanitize_mihomo_proxy(p: &IndexMap<String, Value>, name: &str, skip_verify: bool) -> IndexMap<String, Value> {
    let mut clean = IndexMap::new();
    clean.insert("name".into(), Value::String(name.to_string()));
    let pinned = p.get("x-pcs").or_else(|| p.get("fingerprint")).and_then(Value::as_str).map(str::to_string);
    for (k, v) in p {
        if k != "name" && !k.starts_with("x-") { clean.insert(k.clone(), v.clone()); }
    }
    let mut t = clean.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if t == "socks" { t = "socks5".into(); }
    if t == "https" {
        t = "http".into();
        clean.insert("tls".into(), Value::Bool(true));
    }
    clean.insert("type".into(), Value::String(t.clone()));
    // Mihomo Naive 字段规范与通用 TLS 协议不同，先规整再走后续 TLS 逻辑；
    // 失败时保持原样，导出路径会再次校验并给出分类提示。
    if t == "naive" {
        let _ = normalize_mihomo_naive(&mut clean);
    }
    let is_tls = TLS_PROXY_TYPES.contains(&t.as_str())
        || clean.get("tls").and_then(Value::as_bool).unwrap_or(false)
        || clean.contains_key("reality-opts");
    // x-pcs 是内部统一保存的证书 SHA-256 固定值；Mihomo 原生字段为 fingerprint。
    if !clean.get("fingerprint").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
        let cert_fp = pinned.as_deref().map(normalize_cert_sha256).unwrap_or_default();
        if !cert_fp.is_empty() && is_tls {
            clean.insert("fingerprint".into(), Value::String(cert_fp));
        }
    }
    // 工具栏“跳过证书验证”是全局开关：开启时强制覆盖旧值，且仅写入 TLS 相关协议
    if skip_verify && is_tls {
        clean.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    let fp_ok = clean.get("client-fingerprint").and_then(Value::as_str)
        .map(|s| VALID_UTLS_FPS.contains(&s.trim().to_ascii_lowercase().as_str())).unwrap_or(false);
    if !fp_ok { clean.shift_remove("client-fingerprint"); }
    if t == "hysteria2" {
        let obfs_val = clean.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if obfs_val == "none" {
            clean.shift_remove("obfs");
            clean.shift_remove("obfs-password");
        }
    }
    // Mieru 的 port 与 port-range 互斥；内部用 x-port-range 保存完整范围
    if t == "mieru" {
        let port_range = p.get("x-port-range").or_else(|| p.get("port-range"))
            .and_then(Value::as_str).map(str::to_string);
        if let Some(pr) = port_range.filter(|s| !s.trim().is_empty()) {
            clean.shift_remove("port");
            clean.insert("port-range".into(), Value::String(pr));
        }
    }
    // SS 的 obfs 系列插件：SIP002 写法还原为 Mihomo 的 obfs + mode/host
    if t == "ss" {
        let pname = clean.get("plugin").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if matches!(pname.as_str(), "obfs" | "obfs-local" | "simple-obfs") {
            clean.insert("plugin".into(), Value::String("obfs".into()));
            if let Some(opts) = clean.get("plugin-opts").and_then(Value::as_object).cloned() {
                let mut o = Map::new();
                if let Some(v) = opts.get("obfs").or_else(|| opts.get("mode")) { o.insert("mode".into(), v.clone()); }
                if let Some(v) = opts.get("obfs-host").or_else(|| opts.get("host")) { o.insert("host".into(), v.clone()); }
                clean.insert("plugin-opts".into(), Value::Object(o));
            }
        }
    }
    let net = clean.get("network").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    match net.as_str() {
        "kcp" => {
            clean.insert("network".into(), Value::String("mkcp".into()));
            if !clean.contains_key("mkcp-opts") {
                if let Some(v) = clean.shift_remove("kcp-opts") {
                    clean.insert("mkcp-opts".into(), v);
                }
            }
        }
        "httpupgrade" => {
            let hu = clean.shift_remove("httpupgrade-opts").unwrap_or_else(|| json!({}));
            let mut ws = Map::new();
            let path = hu.get("path").and_then(Value::as_str).map(str::trim)
                .filter(|s| !s.is_empty()).unwrap_or("/");
            ws.insert("path".into(), Value::String(path.to_string()));
            ws.insert("v2ray-http-upgrade".into(), Value::Bool(true));
            if let Some(host) = hu.get("host").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let mut headers = Map::new();
                headers.insert("Host".into(), Value::String(host.to_string()));
                ws.insert("headers".into(), Value::Object(headers));
            }
            clean.insert("network".into(), Value::String("ws".into()));
            clean.insert("ws-opts".into(), Value::Object(ws));
        }
        "xhttp" => {
            if let Some(opts) = clean.get("xhttp-opts").cloned() {
                let mut mo = mihomo_xhttp_opts(&opts);
                // x-extra-types 仅用于内部还原分享链接类型，导出 Mihomo 配置前必须剥离
                if let Value::Object(m) = &mut mo {
                    m.remove("x-extra-types");
                }
                clean.insert("xhttp-opts".into(), mo);
            }
        }
        _ => {}
    }
    // alpn 统一为数组，避免导出 Clash YAML 时 Mihomo 拒收逗号分隔字符串
    if let Some(v) = clean.get("alpn").cloned() {
        let items: Vec<Value> = match v {
            Value::String(s) => s.split(',').map(str::trim).filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string())).collect(),
            Value::Array(a) => a.into_iter().filter_map(|x| match x {
                Value::String(s) => {
                    let t = s.trim();
                    if t.is_empty() { None } else { Some(Value::String(t.to_string())) }
                }
                _ => None,
            }).collect(),
            _ => Vec::new(),
        };
        if items.is_empty() { clean.shift_remove("alpn"); }
        else { clean.insert("alpn".into(), Value::Array(items)); }
    }
    // WireGuard 需要远端 DNS 解析参数，否则 Mihomo 无法建连
    if t == "wireguard" {
        if clean.get("pre-shared-key").is_some() {
            if !clean.get("preshared-key").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
                if let Some(v) = clean.get("pre-shared-key").cloned() {
                    clean.insert("preshared-key".into(), v);
                }
            }
            clean.shift_remove("pre-shared-key");
        }
        if !clean.contains_key("remote-dns-resolve") {
            clean.insert("remote-dns-resolve".into(), Value::Bool(true));
        }
        let dns_empty = match clean.get("dns") {
            None | Some(Value::Null) => true,
            Some(Value::Array(a)) => a.is_empty(),
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };
        if dns_empty {
            let non_empty = |k: &str| match clean.get(k) {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(Value::Null) | None => false,
                Some(_) => true,
            };
            let (has_v4, has_v6) = (non_empty("ip"), non_empty("ipv6"));
            let dns = if has_v6 && !has_v4 {
                json!(["2606:4700:4700::1111", "2001:4860:4860::8888"])
            } else if has_v4 && has_v6 {
                json!(["1.1.1.1", "2606:4700:4700::1111"])
            } else {
                json!(["1.1.1.1", "8.8.8.8"])
            };
            clean.insert("dns".into(), dns);
        }
    }
    clean
}

/// YAML 双引号字符串：避免 "123"、"on"、"yes" 这类名称被当成数字/布尔。
fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                out.push_str(&format!("\\x{:02X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// YAML flow mapping 使用的 JSON 文本：额外转义 C1/DEL 与 U+2028/U+2029。
fn yaml_flow_json(v: &Value) -> String {
    let text = serde_json::to_string(v).unwrap_or_else(|_| "{}".into());
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{7f}'..='\u{9f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

fn yaml_scalar(v: &Value) -> String {
    match v {
        Value::String(s) => yaml_quote(s),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "null".to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn yaml_emit_value(prefix: &str, v: &Value, child_indent: usize, out: &mut String) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(prefix);
            out.push('\n');
            yaml_emit_block(v, child_indent, out);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str(prefix);
            out.push('\n');
            yaml_emit_block(v, child_indent, out);
        }
        _ => {
            out.push_str(prefix);
            out.push(' ');
            out.push_str(&yaml_scalar(v));
            out.push('\n');
        }
    }
}

fn yaml_emit_block(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                yaml_emit_value(&format!("{pad}{k}:"), val, indent + 2, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::Object(m) if !m.is_empty() => {
                        let mut first = true;
                        for (k, val) in m {
                            let prefix = if first {
                                format!("{pad}- {k}:")
                            } else {
                                format!("{pad}  {k}:")
                            };
                            yaml_emit_value(&prefix, val, indent + 4, out);
                            first = false;
                        }
                    }
                    _ => out.push_str(&format!("{pad}- {}\n", yaml_scalar(item))),
                }
            }
        }
        _ => {}
    }
}

const XHTTP_TYPED_FIELDS: &[&str] = &["xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs"];
const XHTTP_EXTRA_TYPE_METADATA_KEY: &str = "__nodesCatch2_extra_types__";

fn json_value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "bool",
        Value::Number(n) => if n.is_i64() || n.is_u64() { "int" } else { "float" },
        _ => "str",
    }
}

fn encode_meta_value(value: &Value) -> String {
    match serde_json::to_string(value) {
        Ok(s) if !s.is_empty() => base64_encode_urlsafe_nopad(&s),
        _ => String::new(),
    }
}

fn encode_xhttp_yaml_metadata(xh: &Value) -> String {
    let Some(src) = xh.as_object() else { return String::new(); };
    let extra = src.get("extra").and_then(Value::as_object);
    let mut preserved = Map::new();
    if let Some(extra) = extra {
        for (k, v) in extra {
            if !matches!(
                k.as_str(),
                "headers" | "noGRPCHeader" | "xPaddingBytes" | "scMaxEachPostBytes" | "scMinPostsIntervalMs" | "xmux"
            ) {
                preserved.insert(k.clone(), v.clone());
            }
        }
        if let Some(xmux) = extra.get("xmux").and_then(Value::as_object) {
            let mut unknown = Map::new();
            for (k, v) in xmux {
                if !matches!(
                    k.as_str(),
                    "maxConcurrency" | "maxConnections" | "cMaxReuseTimes" | "hMaxRequestTimes" | "hMaxReusableSecs" | "hKeepAlivePeriod"
                ) {
                    unknown.insert(k.clone(), v.clone());
                }
            }
            if !unknown.is_empty() { preserved.insert("xmux".into(), Value::Object(unknown)); }
        }
    }
    let mut original_types = src.get("x-extra-types").and_then(Value::as_object).cloned().unwrap_or_default();
    if let Some(extra) = extra {
        for key in XHTTP_TYPED_FIELDS {
            if let Some(v) = extra.get(*key) {
                if !v.is_null() && !v.is_string() {
                    original_types.insert((*key).into(), Value::String(json_value_type_name(v).into()));
                }
            }
        }
    }
    if !original_types.is_empty() {
        let mut filtered = Map::new();
        for key in XHTTP_TYPED_FIELDS {
            if let Some(v) = original_types.get(*key) {
                if let Some(ts) = v.as_str() {
                    if matches!(ts, "int" | "float" | "bool" | "str") {
                        filtered.insert((*key).into(), v.clone());
                    }
                }
            }
        }
        if !filtered.is_empty() {
            preserved.insert(XHTTP_EXTRA_TYPE_METADATA_KEY.into(), Value::Object(filtered));
        }
    }
    if preserved.is_empty() { String::new() } else { encode_meta_value(&Value::Object(preserved)) }
}

fn encode_custom_yaml_metadata(p: &IndexMap<String, Value>) -> String {
    let mut preserved = Map::new();
    for (k, v) in p {
        if k.starts_with("x-") && k != "x-import-id" {
            preserved.insert(k.clone(), v.clone());
        }
    }
    let net = p.get("network").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if net == "xhttp" {
        if let Some(xh) = p.get("xhttp-opts") {
            if xh.is_object() { preserved.insert("__xhttp_opts__".into(), xh.clone()); }
        }
    }
    if preserved.is_empty() { String::new() } else { encode_meta_value(&Value::Object(preserved)) }
}

fn encode_wireguard_yaml_metadata(p: &IndexMap<String, Value>) -> String {
    let t = p.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if t != "wireguard" { return String::new(); }
    let addresses = wireguard_addresses(p);
    if addresses.is_empty() { return String::new(); }
    encode_meta_value(&Value::Array(addresses.into_iter().map(Value::String).collect()))
}

pub fn export_clash_yaml_text(
    target_indices: &[usize],
    all_nodes: &[NodeRecord],
) -> (String, usize, Vec<(String, String)>) {
    let (valid_indices, dep_indices, dep_map, chain_invalid) = resolve_chain_for_batch(target_indices, all_nodes);
    let mut skipped: Vec<(String, String)> = chain_invalid.into_iter()
        .map(|(i, _, tip)| (all_nodes.get(i).map(|n| n.name.clone()).unwrap_or_default(), tip)).collect();
    let valid_set: HashSet<usize> = valid_indices.iter().copied().collect();
    let export_indices: Vec<usize> = valid_indices.into_iter().chain(dep_indices).collect();

    let mut used_names: HashSet<String> = [
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL",
        "🚀 节点选择", "♻️ 自动选择", "🔮 负载均衡", "🔯 故障转移", "🐟 漏网之鱼",
        "REJECT-TINYGIF",
    ].into_iter().map(String::from).collect();
    let reserved_lower: HashSet<String> = used_names.iter().map(|n| n.to_lowercase()).collect();
    const SUPPORTED_TYPES: &[&str] = &[
        "ss", "ssr", "vmess", "vless", "trojan", "socks5", "http", "snell",
        "wireguard", "hysteria", "hysteria2", "tuic", "ssh", "mieru", "anytls",
        "masque", "openvpn", "naive",
    ];
    const SUPPORTED_NETS: &[&str] = &[
        "", "tcp", "raw", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "kcp", "mkcp",
    ];
    let mut name_by_idx = HashMap::new();
    let mut next_suffix: HashMap<String, usize> = HashMap::new();
    let mut ordered = Vec::new();
    for idx in export_indices {
        let Some(node) = all_nodes.get(idx) else { continue };
        let net = node.proxy_dict.get("network").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if net == "xdrive" {
            if valid_set.contains(&idx) {
                skipped.push((node.name.clone(), "Mihomo 不支持 XDRIVE 传输，请改用分享链接导出".into()));
            }
            continue;
        }
        let raw_type = node.proxy_dict.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        let norm_type = if raw_type == "socks" { "socks5" } else if raw_type == "https" { "http" } else { raw_type.as_str() };
        let invalid_reason = if !SUPPORTED_TYPES.contains(&norm_type) {
            Some(format!("不支持的 Mihomo 协议类型: {}", if raw_type.is_empty() { "未指定".into() } else { raw_type.clone() }))
        } else if matches!(norm_type, "vmess" | "vless" | "trojan") && !SUPPORTED_NETS.contains(&net.as_str()) {
            Some(format!("Mihomo 不支持传输协议: {net}"))
        } else if matches!(norm_type, "vless" | "trojan") && matches!(net.as_str(), "kcp" | "mkcp") {
            Some(format!("Mihomo 仅 VMess 支持 mKCP，{norm_type} 不支持"))
        } else if norm_type == "naive" {
            let mut probe = (*node.proxy_dict).clone();
            probe.insert("type".into(), Value::String("naive".into()));
            normalize_mihomo_naive(&mut probe).err()
        } else {
            None
        };
        if let Some(reason) = invalid_reason {
            if valid_set.contains(&idx) { skipped.push((node.name.clone(), reason)); }
            continue;
        }
        let base = if node.name.trim().is_empty() { format!("{}:{}", node.server, node.port) } else { node.name.trim().to_string() };
        let mut name = base.clone();
        if used_names.contains(&name) || reserved_lower.contains(&name.to_lowercase()) {
            // 记录每个 base 已尝试到的后缀序号，避免大量重名时都从 _2 重新试探
            let mut k = *next_suffix.get(&base).unwrap_or(&2);
            loop {
                let cand = format!("{base}_{k}");
                k += 1;
                if !used_names.contains(&cand) && !reserved_lower.contains(&cand.to_lowercase()) {
                    name = cand;
                    break;
                }
            }
            next_suffix.insert(base.clone(), k);
        }
        used_names.insert(name.clone());
        name_by_idx.insert(idx, name.clone());
        ordered.push((idx, node, name));
    }
    // 级联清理因前置被跳过而不可达的多跳节点，防止导出半截链
    let mut changed = true;
    while changed {
        changed = false;
        let mut keep = Vec::with_capacity(ordered.len());
        for (idx, node, name) in ordered {
            if let Some(&dep_idx) = dep_map.get(&idx) {
                if !name_by_idx.contains_key(&dep_idx) {
                    name_by_idx.remove(&idx);
                    if valid_set.contains(&idx) {
                        skipped.push((name.clone(), "前置代理被跳过，无法建立链式代理".into()));
                    }
                    changed = true;
                    continue;
                }
            }
            keep.push((idx, node, name));
        }
        ordered = keep;
    }

    let mut lines = vec![
        "port: 7890".to_string(),
        "socks-port: 7891".to_string(),
        "allow-lan: false".to_string(),
        "mode: Rule".to_string(),
        "log-level: info".to_string(),
        "external-controller: 127.0.0.1:9090".to_string(),
        "proxies:".to_string(),
    ];
    let mut proxy_names = Vec::new();
    for (idx, node, name) in ordered {
        let mut proxy = sanitize_mihomo_proxy(&node.proxy_dict, &name, false);
        if let Some(&dep_idx) = dep_map.get(&idx) {
            let Some(dep_name) = name_by_idx.get(&dep_idx) else { continue };
            proxy.insert("dialer-proxy".into(), Value::String(dep_name.clone()));
        }
        let val = Value::Object(proxy.into_iter().collect());
        let mut meta_parts: Vec<String> = Vec::new();
        let xhttp_meta = encode_xhttp_yaml_metadata(node.proxy_dict.get("xhttp-opts").unwrap_or(&Value::Null));
        if !xhttp_meta.is_empty() { meta_parts.push(format!("nodesCatch2-xhttp-extra-v1:{xhttp_meta}")); }
        let wg_meta = encode_wireguard_yaml_metadata(&node.proxy_dict);
        if !wg_meta.is_empty() { meta_parts.push(format!("nodesCatch2-wireguard-address-v1:{wg_meta}")); }
        let custom_meta = if valid_set.contains(&idx) {
            encode_custom_yaml_metadata(&node.proxy_dict)
        } else {
            let mut meta_src = (*node.proxy_dict).clone();
            meta_src.insert("x-dep-only".into(), Value::Bool(true));
            encode_custom_yaml_metadata(&meta_src)
        };
        if !custom_meta.is_empty() { meta_parts.push(format!("nodesCatch2-custom-fields-v1:{custom_meta}")); }
        let line = format!("  - {}", yaml_flow_json(&val));
        if meta_parts.is_empty() {
            lines.push(line);
        } else {
            lines.push(format!("{line}  # {}", meta_parts.join(" ")));
        }
        if valid_set.contains(&idx) { proxy_names.push(name); }
    }

    let mut select_proxies: Vec<String> = ["♻️ 自动选择", "🔮 负载均衡", "🔯 故障转移", "DIRECT"]
        .into_iter().map(String::from).collect();
    select_proxies.extend(proxy_names.iter().cloned());

    let groups_val = json!({
        "proxy-groups": [
            {"name": "🚀 节点选择", "type": "select", "proxies": select_proxies},
            {"name": "♻️ 自动选择", "type": "url-test", "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50, "proxies": proxy_names},
            {"name": "🔮 负载均衡", "type": "load-balance", "strategy": "consistent-hashing", "url": "http://www.gstatic.com/generate_204", "interval": 180, "proxies": proxy_names},
            {"name": "🔯 故障转移", "type": "fallback", "url": "http://www.gstatic.com/generate_204", "interval": 180, "proxies": proxy_names},
            {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["🚀 节点选择", "♻️ 自动选择", "🔮 负载均衡", "🔯 故障转移", "DIRECT"]}
        ]
    });
    let mut groups_yaml = String::new();
    yaml_emit_block(&groups_val, 0, &mut groups_yaml);
    lines.push(groups_yaml.trim_end().to_string());
    lines.push(format!("rules:\n  - {}", yaml_quote("MATCH,🐟 漏网之鱼")));
    let cnt = proxy_names.len();
    (lines.join("\n") + "\n", cnt, skipped)
}

fn pct_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20")
}

fn format_hp(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') { format!("[{server}]:{port}") } else { format!("{server}:{port}") }
}

fn opt_str<'a>(p: &'a IndexMap<String, Value>, key: &str) -> Option<&'a str> {
    p.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn auth_prefix(p: &IndexMap<String, Value>) -> String {
    let u = opt_str(p, "username").unwrap_or("");
    let pw = opt_str(p, "password").unwrap_or("");
    if !u.is_empty() || !pw.is_empty() {
        if !pw.is_empty() { format!("{}:{}@", pct_encode(u), pct_encode(pw)) } else { format!("{}@", pct_encode(u)) }
    } else {
        String::new()
    }
}

fn alpn_join(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Array(arr)) => {
            let s = arr.iter().filter_map(Value::as_str).map(str::trim)
                .filter(|x| !x.is_empty()).collect::<Vec<_>>().join(",");
            if s.is_empty() { None } else { Some(s) }
        }
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

/// 从传输层 opts 提取 (path, host)，兼容 Mihomo 的 ws/grpc/xhttp/httpupgrade/h2 写法
fn transport_link_parts(p: &IndexMap<String, Value>) -> (Option<String>, Option<String>) {
    let net = p.get("network").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    let opts_key = match net.as_str() {
        "ws" => "ws-opts",
        "grpc" => "grpc-opts",
        "xhttp" => "xhttp-opts",
        "httpupgrade" => "httpupgrade-opts",
        "h2" | "http" => if p.get("h2-opts").is_some() { "h2-opts" } else { "http-opts" },
        _ => return (None, None),
    };
    let Some(o) = p.get(opts_key).and_then(Value::as_object) else { return (None, None) };
    let path = if net == "grpc" {
        o.get("grpc-service-name").and_then(Value::as_str)
    } else {
        match o.get("path") {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Array(a)) => a.iter().find_map(Value::as_str),
            _ => None,
        }
    }.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    let mut host = o.get("host").and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if host.is_none() {
        if let Some(hs) = o.get("headers").and_then(Value::as_object) {
            for k in ["Host", "host"] {
                let h = match hs.get(k) {
                    Some(Value::String(s)) => Some(s.as_str()),
                    Some(Value::Array(a)) => a.iter().find_map(Value::as_str),
                    _ => None,
                };
                if let Some(h) = h.map(str::trim).filter(|s| !s.is_empty()) {
                    host = Some(h.to_string());
                    break;
                }
            }
        }
    }
    if host.is_none() {
        if let Some(h) = o.get("host").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str) {
            let h = h.trim();
            if !h.is_empty() { host = Some(h.to_string()); }
        }
    }
    (path, host)
}

fn link_network_name(p: &IndexMap<String, Value>) -> String {
    let net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
    if net == "ws" {
        let upgrade = p.get("ws-opts").and_then(Value::as_object)
            .and_then(|w| w.get("v2ray-http-upgrade"))
            .and_then(Value::as_bool).unwrap_or(false);
        if upgrade { return "httpupgrade".into(); }
    }
    if net == "mkcp" { "kcp".into() } else { net }
}

fn ws_early_data(p: &IndexMap<String, Value>) -> (Option<String>, Option<String>) {
    let Some(o) = p.get("ws-opts").and_then(Value::as_object) else { return (None, None) };
    let ed = o.get("max-early-data").and_then(|v| {
        v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(str::to_string))
    }).filter(|s| !s.is_empty());
    let eh = o.get("early-data-header-name").and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    (ed, eh)
}

/// 统一把查询串中的 '+' 改写为 '%20'，保护 Base64/密钥中的 '+' 不被导入端误还原为空格。
fn finish_query(mut ser: url::form_urlencoded::Serializer<String>) -> String {
    ser.finish().replace('+', "%20")
}

fn append_reality_opts(
    ser: &mut url::form_urlencoded::Serializer<'_, String>,
    p: &IndexMap<String, Value>,
    set_security: bool,
) {
    if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
        if set_security { ser.append_pair("security", "reality"); }
        if let Some(pbk) = r.get("public-key").and_then(Value::as_str) { ser.append_pair("pbk", pbk); }
        if let Some(sid) = r.get("short-id").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("sid", sid); }
        if let Some(spx) = opt_str(p, "x-spx") { ser.append_pair("spx", spx); }
    }
}

/// 共享的 VLESS/Trojan 传输层查询参数编码逻辑。
fn append_stream_query(
    ser: &mut url::form_urlencoded::Serializer<'_, String>,
    p: &IndexMap<String, Value>,
    raw_net: &str,
    link_net: &str,
    emit_type: bool,
) {
    match raw_net {
        "http" => {
            if emit_type { ser.append_pair("type", "tcp"); }
            ser.append_pair("headerType", "http");
            if let Some(ho) = p.get("http-opts").and_then(Value::as_object) {
                let path_val = ho.get("path").map(value_to_csv).unwrap_or_default();
                if !path_val.is_empty() && path_val != "/" { ser.append_pair("path", &path_val); }
                let hosts = ho.get("headers").and_then(Value::as_object)
                    .and_then(|h| h.get("Host")).map(value_to_csv).unwrap_or_default();
                if !hosts.is_empty() { ser.append_pair("host", &hosts); }
            }
        }
        "xhttp" => {
            if emit_type { ser.append_pair("type", "xhttp"); }
            let (path, host) = transport_link_parts(p);
            if let Some(path) = path { ser.append_pair("path", &path); }
            if let Some(host) = host { ser.append_pair("host", &host); }
            if let Some(xh) = p.get("xhttp-opts") {
                if let Some(mode) = xh.get("mode").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    ser.append_pair("mode", mode);
                }
                if let Some(extra) = xray_xhttp_extra(xh) { ser.append_pair("extra", &extra.to_string()); }
            }
        }
        "kcp" | "mkcp" => {
            if emit_type { ser.append_pair("type", "kcp"); }
            if let Some(mk) = p.get("mkcp-opts").or_else(|| p.get("kcp-opts")).and_then(Value::as_object) {
                if let Some(ht) = mk.get("header-type").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    ser.append_pair("headerType", ht);
                }
                if let Some(seed) = mk.get("seed").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    ser.append_pair("seed", seed);
                }
            }
        }
        "grpc" => {
            if emit_type { ser.append_pair("type", "grpc"); }
            let (path, host) = transport_link_parts(p);
            if let Some(path) = path { ser.append_pair("serviceName", &path); }
            if let Some(host) = host { ser.append_pair("host", &host); }
        }
        _ => {
            if emit_type && link_net != "tcp" && link_net != "raw" {
                ser.append_pair("type", link_net);
            }
            let (path, host) = transport_link_parts(p);
            if let Some(path) = path { ser.append_pair("path", &path); }
            if let Some(host) = host { ser.append_pair("host", &host); }
            let (ed, eh) = ws_early_data(p);
            if let Some(ed) = ed { ser.append_pair("ed", &ed); }
            if let Some(eh) = eh { ser.append_pair("eh", &eh); }
        }
    }
}

/// 从 Mihomo xhttp-opts 反推 Xray extra（合并 extra 与 kebab-case 字段并还原类型）。
fn xray_xhttp_extra(xh: &Value) -> Option<Value> {
    let src = xh.as_object()?;
    let mut extra: Map<String, Value> = src.get("extra").and_then(Value::as_object).cloned().unwrap_or_default();
    if let Some(h) = src.get("headers").and_then(Value::as_object) {
        if !h.is_empty() { extra.entry("headers".to_string()).or_insert_with(|| Value::Object(h.clone())); }
    }
    if let Some(v) = src.get("no-grpc-header") {
        extra.entry("noGRPCHeader".to_string()).or_insert_with(|| Value::Bool(v.as_bool().unwrap_or(false)));
    }
    if let Some(v) = src.get("x-padding-bytes").filter(|v| !v.is_null()) {
        extra.entry("xPaddingBytes".to_string()).or_insert_with(|| Value::String(json_scalar_to_string(v)));
    }
    if let Some(v) = src.get("sc-max-each-post-bytes").filter(|v| !v.is_null()) {
        extra.entry("scMaxEachPostBytes".to_string()).or_insert_with(|| v.clone());
    }
    if let Some(v) = src.get("sc-min-posts-interval-ms").filter(|v| !v.is_null()) {
        extra.entry("scMinPostsIntervalMs".to_string()).or_insert_with(|| v.clone());
    }
    if let Some(reuse) = src.get("reuse-settings").and_then(Value::as_object) {
        if !reuse.is_empty() {
            let mut xmux: Map<String, Value> = extra.get("xmux").and_then(Value::as_object).cloned().unwrap_or_default();
            for (mk, xk) in [
                ("max-concurrency", "maxConcurrency"),
                ("max-connections", "maxConnections"),
                ("c-max-reuse-times", "cMaxReuseTimes"),
                ("h-max-request-times", "hMaxRequestTimes"),
                ("h-max-reusable-secs", "hMaxReusableSecs"),
                ("h-keep-alive-period", "hKeepAlivePeriod"),
            ] {
                if let Some(v) = reuse.get(mk).filter(|v| !v.is_null()) {
                    xmux.entry(xk.to_string()).or_insert_with(|| v.clone());
                }
            }
            if !xmux.is_empty() { extra.insert("xmux".into(), Value::Object(xmux)); }
        }
    }
    if let Some(types) = src.get("x-extra-types").and_then(Value::as_object) {
        for (key, tn) in types {
            let Some(tn) = tn.as_str() else { continue; };
            let Some(cur) = extra.get(key).cloned() else { continue; };
            let converted = match tn {
                "int" => match &cur {
                    Value::String(s) => s.trim().parse::<i64>().ok().map(Value::from),
                    Value::Number(n) => n.as_i64().map(Value::from),
                    Value::Bool(b) => Some(Value::from(if *b { 1 } else { 0 })),
                    _ => None,
                },
                "float" => match &cur {
                    Value::String(s) => s.trim().parse::<f64>().ok().and_then(serde_json::Number::from_f64).map(Value::Number),
                    Value::Number(n) => n.as_f64().and_then(serde_json::Number::from_f64).map(Value::Number),
                    _ => None,
                },
                "bool" => match &cur {
                    Value::Bool(_) => Some(cur.clone()),
                    other => Some(Value::Bool(matches!(
                        json_scalar_to_string(other).trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    ))),
                },
                "str" => Some(Value::String(json_scalar_to_string(&cur))),
                _ => None,
            };
            if let Some(v) = converted { extra.insert(key.clone(), v); }
        }
    }
    if extra.is_empty() { None } else { Some(Value::Object(extra)) }
}

pub fn mihomo_proxy_to_share_link(p: &IndexMap<String, Value>, name: &str) -> Option<String> {
    let t = p.get("type").and_then(Value::as_str)?.to_ascii_lowercase();
    let server = p.get("server").and_then(Value::as_str)?.trim();
    let port = extract_int(p.get("port"), 0);
    if server.is_empty() || !valid_port(port) { return None; }
    if p.get("dialer-proxy").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) { return None; }
    let port_u = port as u16;
    let remarks = if !name.is_empty() { name.to_string() } else { format!("{server}:{port}") };
    let rem_enc = pct_encode(&remarks);
    let hp = format_hp(server, port_u);

    match t.as_str() {
        "vmess" => {
            let raw_net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
            let mut net = link_network_name(p);
            let (mut path, mut host) = transport_link_parts(p);
            let mut vm_type = "none".to_string();
            match raw_net.as_str() {
                "http" => {
                    net = "tcp".into();
                    vm_type = "http".into();
                    if let Some(ho) = p.get("http-opts").and_then(Value::as_object) {
                        path = match ho.get("path") {
                            Some(v @ (Value::String(_) | Value::Array(_))) => Some(value_to_csv(v)),
                            _ => path,
                        };
                        host = ho.get("headers").and_then(Value::as_object)
                            .and_then(|h| h.get("Host")).map(value_to_csv)
                            .filter(|s| !s.is_empty()).or(host);
                    }
                }
                "kcp" | "mkcp" => {
                    net = "kcp".into();
                    if let Some(mk) = p.get("mkcp-opts").or_else(|| p.get("kcp-opts")).and_then(Value::as_object) {
                        vm_type = mk.get("header-type").and_then(Value::as_str).unwrap_or("none").to_string();
                        path = mk.get("seed").and_then(Value::as_str).map(str::to_string).or(path);
                    }
                }
                "h2" => {
                    if let Some(h2) = p.get("h2-opts").and_then(Value::as_object) {
                        path = h2.get("path").and_then(Value::as_str).map(str::to_string).or(path);
                        host = h2.get("host").map(value_to_csv).filter(|s| !s.is_empty()).or(host);
                    }
                }
                _ => {}
            }
            let tls_on = p.get("tls").and_then(Value::as_bool).unwrap_or(false);
            let mut sni_val = opt_str(p, "servername").or_else(|| opt_str(p, "sni")).unwrap_or("").to_string();
            if sni_val.is_empty() && tls_on {
                if let Some(h) = host.as_deref().filter(|h| !h.is_empty()) { sni_val = h.to_string(); }
            }
            let mut cfg = json!({
                "v": "2", "ps": remarks, "add": server, "port": port_u,
                "id": p.get("uuid").and_then(Value::as_str).unwrap_or(""),
                "aid": extract_int(p.get("alterId"), 0),
                "scy": p.get("cipher").and_then(Value::as_str).unwrap_or("auto"),
                "net": net,
                "type": vm_type,
                "tls": if tls_on { "tls" } else { "" },
                "sni": sni_val,
                "alpn": alpn_join(p.get("alpn")).unwrap_or_default(),
                "fp": opt_str(p, "client-fingerprint").unwrap_or(""),
                "path": path.unwrap_or_default(),
                "host": host.unwrap_or_default(),
            });
            let (ed, eh) = ws_early_data(p);
            if let Some(o) = cfg.as_object_mut() {
                if raw_net == "xhttp" {
                    if let Some(xh) = p.get("xhttp-opts") {
                        if let Some(mode) = xh.get("mode").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            o.insert("mode".into(), Value::String(mode.to_string()));
                        }
                        if let Some(extra) = xray_xhttp_extra(xh) { o.insert("extra".into(), extra); }
                    }
                }
                if let Some(v) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                    o.insert("insecure".into(), Value::String(if v { "1" } else { "0" }.into()));
                }
                if let Some(v) = opt_str(p, "x-pcs") { o.insert("pcs".into(), Value::String(v.to_string())); }
                if let Some(v) = opt_str(p, "x-vcn") { o.insert("vcn".into(), Value::String(v.to_string())); }
                if let Some(ed) = ed { o.insert("ed".into(), Value::String(ed)); }
                if let Some(eh) = eh { o.insert("eh".into(), Value::String(eh)); }
            }
            Some(format!("vmess://{}", base64_encode(&cfg.to_string())))
        }
        "vless" => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            let raw_net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
            let link_net = link_network_name(p);
            ser.append_pair("type", if raw_net == "http" { "tcp" } else { &link_net });
            let is_reality = p.get("reality-opts").and_then(Value::as_object).is_some();
            let is_tls = p.get("tls").and_then(Value::as_bool).unwrap_or(false) || is_reality;
            ser.append_pair("security", if is_reality { "reality" } else if is_tls { "tls" } else { "none" });
            if let Some(flow) = opt_str(p, "flow") {
                if link_net != "xdrive" { ser.append_pair("flow", flow); }
            }
            if let Some(v) = p.get("udp").and_then(Value::as_bool) {
                ser.append_pair("udp", if v { "true" } else { "false" });
            }
            if let Some(pe) = opt_str(p, "packet-encoding") { ser.append_pair("packetEncoding", pe); }
            if let Some(sni) = opt_str(p, "servername").or_else(|| opt_str(p, "sni")) { ser.append_pair("sni", sni); }
            if let Some(fp) = opt_str(p, "client-fingerprint") { ser.append_pair("fp", fp); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            if let Some(enc) = opt_str(p, "encryption").filter(|s| !s.eq_ignore_ascii_case("none")) {
                ser.append_pair("encryption", enc);
            }
            if let Some(v) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                ser.append_pair("allowInsecure", if v { "1" } else { "0" });
            }
            if is_tls {
                if let Some(v) = opt_str(p, "x-pcs") { ser.append_pair("pcs", v); }
                if let Some(v) = opt_str(p, "x-vcn") { ser.append_pair("vcn", v); }
            }
            append_reality_opts(&mut ser, p, false);
            append_stream_query(&mut ser, p, &raw_net, &link_net, false);
            if link_net == "xdrive" {
                if let Some(xd) = p.get("xdrive-opts").filter(|v| v.is_object()) {
                    ser.append_pair("xdrive", &xd.to_string());
                }
                if let Some(sa) = opt_str(p, "stream_address") { ser.append_pair("stream_address", sa); }
                if let Some(sp) = p.get("stream_port").and_then(|v| v.as_i64()).filter(|&n| n > 0) {
                    ser.append_pair("stream_port", &sp.to_string());
                }
            }
            let uuid = p.get("uuid").and_then(Value::as_str).unwrap_or("");
            Some(format!("vless://{uuid}@{hp}?{}#{rem_enc}", finish_query(ser)))
        }
        "trojan" => {
            let raw_net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
            let net = link_network_name(p);
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(v) = p.get("udp").and_then(Value::as_bool) {
                ser.append_pair("udp", if v { "true" } else { "false" });
            }
            if let Some(sni) = opt_str(p, "sni").or_else(|| opt_str(p, "servername")) { ser.append_pair("sni", sni); }
            if let Some(v) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                ser.append_pair("allowInsecure", if v { "1" } else { "0" });
            }
            if let Some(fp) = opt_str(p, "client-fingerprint") { ser.append_pair("fp", fp); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            if let Some(v) = opt_str(p, "x-pcs") { ser.append_pair("pcs", v); }
            if let Some(v) = opt_str(p, "x-vcn") { ser.append_pair("vcn", v); }
            append_reality_opts(&mut ser, p, true);
            append_stream_query(&mut ser, p, &raw_net, &net, true);
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("trojan://{pw}@{hp}#{rem_enc}") } else { format!("trojan://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "http" | "https" => {
            let scheme = if t == "https" || p.get("tls").and_then(Value::as_bool).unwrap_or(false) { "https" } else { "http" };
            let auth = auth_prefix(p);
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = opt_str(p, "sni") { ser.append_pair("sni", sni); }
            if let Some(v) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                ser.append_pair("skip-cert-verify", if v { "1" } else { "0" });
            }
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("{scheme}://{auth}{hp}#{rem_enc}") } else { format!("{scheme}://{auth}{hp}?{q}#{rem_enc}") })
        }
        "socks5" | "socks" => {
            let auth = auth_prefix(p);
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(v) = p.get("udp").and_then(Value::as_bool) {
                ser.append_pair("udp", if v { "true" } else { "false" });
            }
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("socks5://{auth}{hp}#{rem_enc}") } else { format!("socks5://{auth}{hp}?{q}#{rem_enc}") })
        }
        "ss" => {
            let cred = format!("{}:{}", p.get("cipher").and_then(Value::as_str).unwrap_or(""), p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut query = String::new();
            if let Some(plugin) = opt_str(p, "plugin") {
                let is_obfs = matches!(plugin.to_ascii_lowercase().as_str(), "obfs" | "obfs-local" | "simple-obfs");
                let mut plg = if is_obfs { "obfs-local".to_string() } else { plugin.to_string() };
                if let Some(opts) = p.get("plugin-opts").and_then(Value::as_object) {
                    for (k, v) in opts {
                        let key = if is_obfs {
                            match k.as_str() { "mode" => "obfs", "host" => "obfs-host", other => other }
                        } else {
                            k.as_str()
                        };
                        match v {
                            Value::Bool(true) => { plg.push(';'); plg.push_str(key); }
                            Value::String(s) if !s.is_empty() => { plg.push(';'); plg.push_str(key); plg.push('='); plg.push_str(s); }
                            Value::Number(n) => { plg.push(';'); plg.push_str(key); plg.push('='); plg.push_str(&n.to_string()); }
                            _ => {}
                        }
                    }
                }
                query = format!("/?plugin={}", pct_encode(&plg));
            }
            Some(format!("ss://{}@{hp}{query}#{rem_enc}", base64_encode_urlsafe_nopad(&cred)))
        }
        "ssr" => {
            let pwd_b64 = base64_encode_urlsafe_nopad(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let ssr_main = format!(
                "{}:{}:{}:{}:{}:{}",
                server, port_u,
                p.get("protocol").and_then(Value::as_str).unwrap_or("origin"),
                p.get("cipher").and_then(Value::as_str).unwrap_or(""),
                p.get("obfs").and_then(Value::as_str).unwrap_or("plain"),
                pwd_b64,
            );
            let mut q_parts = Vec::new();
            if let Some(op) = p.get("obfs-param").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                q_parts.push(format!("obfsparam={}", base64_encode_urlsafe_nopad(op)));
            }
            if let Some(pp) = p.get("protocol-param").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                q_parts.push(format!("protoparam={}", base64_encode_urlsafe_nopad(pp)));
            }
            q_parts.push(format!("remarks={}", base64_encode_urlsafe_nopad(&remarks)));
            Some(format!("ssr://{}", base64_encode_urlsafe_nopad(&format!("{ssr_main}/?{}", q_parts.join("&")))))
        }
        "tuic" => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("congestion_control", p.get("congestion-controller").and_then(Value::as_str).unwrap_or("bbr"));
            ser.append_pair("udp_relay_mode", p.get("udp-relay-mode").and_then(Value::as_str).unwrap_or("native"));
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                ser.append_pair("allow_insecure", if ins { "1" } else { "0" });
            }
            if p.get("disable-sni").and_then(Value::as_bool).unwrap_or(false) { ser.append_pair("disable_sni", "1"); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            let auth = if let Some(uuid) = p.get("uuid").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                format!("{uuid}:{}", pct_encode(p.get("password").and_then(Value::as_str).unwrap_or("")))
            } else {
                p.get("token").and_then(Value::as_str).unwrap_or("").to_string()
            };
            Some(format!("tuic://{auth}@{hp}?{}#{rem_enc}", finish_query(ser)))
        }
        "hysteria2" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            if let Some(obfs) = p.get("obfs").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("obfs", obfs); }
            if let Some(opw) = p.get("obfs-password").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("obfs-password", opw); }
            if let Some(mport) = p.get("ports").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("mport", mport); }
            let pinned = p.get("x-pcs").or_else(|| p.get("fingerprint")).and_then(Value::as_str);
            if let Some(pin) = pinned { ser.append_pair("pinSHA256", pin); }
            if let Some(up) = p.get("up") { ser.append_pair("upmbps", &extract_mbps(Some(up), 0).to_string()); }
            if let Some(down) = p.get("down") { ser.append_pair("downmbps", &extract_mbps(Some(down), 0).to_string()); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("hy2://{pw}@{hp}#{rem_enc}") } else { format!("hy2://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "hysteria" => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("protocol", p.get("protocol").and_then(Value::as_str).unwrap_or("udp"));
            ser.append_pair("auth", p.get("auth-str").and_then(Value::as_str).unwrap_or(""));
            ser.append_pair("upmbps", &extract_mbps(p.get("up"), 50).to_string());
            ser.append_pair("downmbps", &extract_mbps(p.get("down"), 50).to_string());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("peer", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            if let Some(mport) = p.get("ports").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("mport", mport); }
            if let Some(obfs) = p.get("obfs").and_then(Value::as_str)
                .map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                ser.append_pair("obfs", "xplus");
                ser.append_pair("obfsparam", obfs);
            }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            Some(format!("hysteria://{hp}?{}#{rem_enc}", finish_query(ser)))
        }
        "naive" => {
            let protocol = match p.get("protocol").and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
            {
                Some(proto) => proto,
                None => if naive_is_quic(p) { "quic".into() } else { "https".into() },
            };
            // 标准 Naive 分享链接只有 naive+https / naive+quic；HTTP、非法协议与 ECH
            // 无法完整表达，不能伪装成 https 导出，否则会改变节点传输协议。
            if !matches!(protocol.as_str(), "https" | "quic") || naive_ech_enabled(p.get("ech-opts")) {
                return None;
            }
            let scheme = if protocol == "quic" { "naive+quic" } else { "naive+https" };
            let u = p.get("username").map(json_scalar_to_string).unwrap_or_default();
            let pw = p.get("password").map(json_scalar_to_string).unwrap_or_default();
            let auth = if !pw.is_empty() {
                format!("{}:{}@", pct_encode(&u), pct_encode(&pw))
            } else if !u.is_empty() {
                format!("{}@", pct_encode(&u))
            } else {
                String::new()
            };
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str)
                .map(str::trim).filter(|s| !s.is_empty())
            {
                ser.append_pair("sni", sni);
            }
            for key in [
                "insecure-concurrency", "extra-headers", "udp-over-tcp", "udp-over-tcp-version",
                "idle-timeout", "tunnel-timeout", "ca",
            ] {
                if key == "extra-headers" {
                    // 键值映射需拼成 "K: V\r\n" 字符串，不能直接塞 JSON
                    if let Some(m) = p.get(key).and_then(naive_headers_to_map) {
                        let joined = m.iter()
                            .map(|(k, v)| format!("{}: {}", k, json_scalar_to_string(v)))
                            .collect::<Vec<_>>().join("\r\n");
                        if !joined.is_empty() { ser.append_pair(key, &joined); }
                    }
                    continue;
                }
                match p.get(key) {
                    Some(Value::Bool(true)) => { ser.append_pair(key, "1"); }
                    Some(Value::Null) | Some(Value::Bool(false)) | None => {}
                    Some(Value::String(s)) if s.is_empty() => {}
                    Some(v) => { ser.append_pair(key, &json_scalar_to_string(v)); }
                }
            }
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("{scheme}://{auth}{hp}#{rem_enc}") } else { format!("{scheme}://{auth}{hp}?{q}#{rem_enc}") })
        }
        "anytls" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            if let Some(fp) = p.get("client-fingerprint").and_then(Value::as_str) { ser.append_pair("fp", fp); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            let q = finish_query(ser);
            Some(if q.is_empty() { format!("anytls://{pw}@{hp}#{rem_enc}") } else { format!("anytls://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "mieru" => {
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if u.is_empty() || pw.is_empty() { return None; }
            let host = if server.contains(':') && !server.starts_with('[') { format!("[{server}]") } else { server.to_string() };
            let bindings: Vec<Value> = p.get("x-port-bindings").and_then(Value::as_array).cloned().unwrap_or_else(|| {
                let proto = p.get("transport").and_then(Value::as_str).unwrap_or("TCP").to_ascii_uppercase();
                if let Some(pr) = p.get("x-port-range").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    vec![json!({"protocol": proto, "portRange": pr})]
                } else {
                    vec![json!({"protocol": proto, "port": port_u})]
                }
            });
            if bindings.is_empty() { return None; }
            let mut params = vec![("profile".to_string(), "default".to_string())];
            for binding in &bindings {
                let Some(obj) = binding.as_object() else { return None; };
                let proto = obj.get("protocol").and_then(Value::as_str).unwrap_or("TCP").to_ascii_uppercase();
                if !matches!(proto.as_str(), "TCP" | "UDP") { return None; }
                if let Some(bp) = obj.get("port").and_then(|v| v.as_i64()) {
                    if !valid_port(bp) { return None; }
                    params.push(("port".to_string(), bp.to_string()));
                } else if let Some(br) = obj.get("portRange").and_then(Value::as_str) {
                    params.push(("port".to_string(), br.to_string()));
                } else {
                    return None;
                }
                params.push(("protocol".to_string(), proto));
            }
            for key in ["multiplexing", "handshake-mode"] {
                if let Some(v) = p.get(key).and_then(Value::as_str) { params.push((key.to_string(), v.to_ascii_lowercase())); }
            }
            if let Some(tp) = p.get("traffic-pattern").and_then(Value::as_str) { params.push(("traffic-pattern".to_string(), tp.to_string())); }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()).filter(|&m| m > 0) {
                params.push(("mtu".to_string(), mtu.to_string()));
            }
            let query: String = params.iter().map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v))).collect::<Vec<_>>().join("&");
            Some(format!("mierus://{}:{}@{host}?{query}#{rem_enc}", pct_encode(u), pct_encode(pw)))
        }
        "masque" => {
            let priv_k = p.get("private-key").and_then(Value::as_str)?;
            let pub_k = p.get("public-key").and_then(Value::as_str)?;
            if priv_k.is_empty() || pub_k.is_empty() { return None; }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("publicKey", pub_k);
            ser.append_pair("privateKey", priv_k);
            ser.append_pair("ip", p.get("ip").and_then(Value::as_str).unwrap_or("172.16.0.2"));
            ser.append_pair("udp", if p.get("udp").and_then(Value::as_bool).unwrap_or(true) { "1" } else { "0" });
            if let Some(ip6) = opt_str(p, "ipv6") { ser.append_pair("ipv6", ip6); }
            if let Some(sni) = opt_str(p, "sni") { ser.append_pair("sni", sni); }
            if let Some(v) = p.get("skip-cert-verify").and_then(Value::as_bool) {
                ser.append_pair("insecure", if v { "1" } else { "0" });
            }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            if let Some(v) = opt_str(p, "x-pcs") { ser.append_pair("pcs", v); }
            if let Some(v) = opt_str(p, "x-vcn") { ser.append_pair("vcn", v); }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()) { ser.append_pair("mtu", &mtu.to_string()); }
            if let Some(dns) = p.get("dns") {
                let dns_str = join_dns(dns);
                if !dns_str.is_empty() { ser.append_pair("dns", &dns_str); }
            }
            Some(format!("masque://{hp}?{}#{rem_enc}", finish_query(ser)))
        }
        "wireguard" => {
            let priv_k = p.get("private-key").and_then(Value::as_str)?;
            let pub_k = p.get("public-key").and_then(Value::as_str)?;
            let addrs = wireguard_addresses(p);
            if addrs.is_empty() { return None; }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("publickey", pub_k);
            ser.append_pair("address", &addrs.join(","));
            ser.append_pair("udp", if p.get("udp").and_then(Value::as_bool).unwrap_or(true) { "true" } else { "false" });
            if let Some(psk) = wireguard_psk(p).filter(|s| !s.is_empty()) { ser.append_pair("presharedkey", psk); }
            if let Some(res) = p.get("reserved").and_then(Value::as_array) {
                let parts: Vec<String> = res.iter().filter_map(|x| match x {
                    Value::Number(n) => Some(n.to_string()),
                    Value::String(s) => Some(s.trim().to_string()),
                    _ => None,
                }).filter(|s| !s.is_empty()).collect();
                if !parts.is_empty() { ser.append_pair("reserved", &parts.join(",")); }
            }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()) { ser.append_pair("mtu", &mtu.to_string()); }
            if let Some(dns) = p.get("dns") {
                let dns_str = join_dns(dns);
                if !dns_str.is_empty() { ser.append_pair("dns", &dns_str); }
            }
            Some(format!("wireguard://{}@{hp}/?{}#{rem_enc}", pct_encode(priv_k), finish_query(ser)))
        }
        _ => None,
    }
}

pub fn get_node_share_link(n: &NodeRecord) -> String {
    if n.proxy_dict.get("dialer-proxy").and_then(Value::as_str)
        .map(|s| !s.trim().is_empty()).unwrap_or(false)
    {
        return String::new();
    }
    if !n.raw_link.is_empty() { return n.raw_link.clone(); }
    mihomo_proxy_to_share_link(&n.proxy_dict, &n.name).unwrap_or_default()
}

pub fn explain_share_link_skip(n: &NodeRecord) -> String {
    if let Some(dp) = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        return format!("链式代理节点(dialer-proxy: {dp})没有标准单节点分享链接格式，请改用 Clash YAML 导出");
    }
    "该节点不支持生成分享链接".into()
}

/// 把 Clash/SIP002 的 Shadowsocks 插件转换为 sing-box 的 (plugin, plugin_opts)。
fn ss_plugin_for_singbox(plugin: &str, opts: Option<&Map<String, Value>>) -> Option<(String, String)> {
    let pname = plugin.trim().to_ascii_lowercase();
    let empty = Map::new();
    let opts = opts.unwrap_or(&empty);
    let mut parts: Vec<String> = Vec::new();
    if matches!(pname.as_str(), "obfs" | "obfs-local" | "simple-obfs") {
        if opts.contains_key("obfs") || opts.contains_key("obfs-host") {
            for (k, v) in opts {
                match v {
                    Value::Bool(true) => parts.push(k.trim().to_string()),
                    Value::String(s) if !s.is_empty() => parts.push(format!("{}={s}", k.trim())),
                    Value::Number(n) => parts.push(format!("{}={n}", k.trim())),
                    _ => {}
                }
            }
        } else {
            if let Some(mode) = opts.get("mode").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                parts.push(format!("obfs={mode}"));
            }
            if let Some(host) = opts.get("host").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                parts.push(format!("obfs-host={host}"));
            }
        }
        Some(("obfs-local".into(), parts.join(";")))
    } else if pname == "v2ray-plugin" {
        for (k, v) in opts {
            let key = k.trim();
            if key.eq_ignore_ascii_case("skip-cert-verify") { continue; }
            match v {
                Value::Bool(true) => {
                    parts.push(if key.eq_ignore_ascii_case("mux") { "mux=4".into() } else { key.to_string() });
                }
                Value::Bool(false) | Value::Null => {}
                Value::String(s) if !s.is_empty() => parts.push(format!("{key}={s}")),
                Value::Number(n) => parts.push(format!("{key}={n}")),
                _ => {}
            }
        }
        Some(("v2ray-plugin".into(), parts.join(";")))
    } else {
        None
    }
}

fn is_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn parse_i64_loose(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        _ => None,
    }
}

fn to_singbox_server_ports(raw: &Value) -> Vec<String> {
    let text = json_scalar_to_string(raw);
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        if let Some((a, b)) = part.split_once('-').or_else(|| part.split_once(':')) {
            let (a, b) = (a.trim(), b.trim());
            if !a.is_empty() && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
            {
                out.push(format!("{a}:{b}"));
            }
        } else if part.bytes().all(|c| c.is_ascii_digit()) {
            out.push(format!("{part}:{part}"));
        }
    }
    out
}

pub fn proxy_dict_to_singbox_outbound(p: &IndexMap<String, Value>, tag: &str, default_insecure: bool) -> Option<Value> {
    proxy_dict_to_singbox_outbound_caps(p, tag, default_insecure, true, true, false)
}

/// 按 sing-box 版本能力生成出站：modern=1.11+，ver_112=1.12+，masque=1.15+。
pub fn proxy_dict_to_singbox_outbound_caps(
    p: &IndexMap<String, Value>,
    tag: &str,
    default_insecure: bool,
    modern: bool,
    ver_112: bool,
    masque: bool,
) -> Option<Value> {
    let t = lower_cow(p.get("type")?.as_str()?);
    let server = p.get("server")?.as_str()?;
    let port = extract_int(p.get("port"), 0);
    if !valid_port(port) || t == "masque" { return None; }

    let mut ob = Map::new();
    ob.insert("tag".into(), Value::String(tag.into()));
    ob.insert("server".into(), Value::String(server.to_string()));
    ob.insert("server_port".into(), Value::from(port));

    let build_tls = || {
        let mut tls = Map::new();
        tls.insert("enabled".into(), Value::Bool(true));
        tls.insert("server_name".into(), Value::String(p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(server).into()));
        tls.insert("insecure".into(), Value::Bool(p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) || default_insecure));
        if p.get("disable-sni").and_then(Value::as_bool).unwrap_or(false) {
            tls.insert("disable_sni".into(), Value::Bool(true));
        }
        if let Some(alpn) = p.get("alpn") {
            let mut arr: Vec<Value> = match alpn {
                Value::Array(a) => a.clone(),
                Value::String(s) if !s.trim().is_empty() => vec![Value::String(s.clone())],
                _ => Vec::new(),
            };
            let net_l = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
            let ws_upgrade = p.get("ws-opts").and_then(Value::as_object)
                .and_then(|o| o.get("v2ray-http-upgrade")).and_then(Value::as_bool).unwrap_or(false);
            if matches!(net_l.as_str(), "ws" | "httpupgrade") || ws_upgrade {
                arr.retain(|a| !json_scalar_to_string(a).trim().eq_ignore_ascii_case("h2"));
                if arr.is_empty() { arr.push(Value::String("http/1.1".into())); }
            }
            if !arr.is_empty() { tls.insert("alpn".into(), Value::Array(arr)); }
        }
        let fp = lower_cow(p.get("client-fingerprint").and_then(Value::as_str).unwrap_or("").trim());
        if p.get("reality-opts").is_some() {
            let fingerprint = if VALID_UTLS_FPS.contains(&fp.as_ref()) { fp.as_ref() } else { "chrome" };
            tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fingerprint}));
            if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
                tls.insert("reality".into(), json!({
                    "enabled": true,
                    "public_key": r.get("public-key").and_then(Value::as_str).unwrap_or(""),
                    "short_id": r.get("short-id").and_then(Value::as_str).unwrap_or(""),
                }));
            }
        } else if VALID_UTLS_FPS.contains(&fp.as_ref()) {
            tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp.as_ref()}));
        }
        if masque {
            let cert_fp = p.get("x-pcs").and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(normalize_cert_sha256)
                .unwrap_or_default();
            if !cert_fp.is_empty() {
                tls.insert("certificate_sha256".into(), json!([cert_fp.to_ascii_lowercase()]));
            }
        }
        Value::Object(tls)
    };

    let net0 = lower_cow(p.get("network").and_then(Value::as_str).unwrap_or("").trim());
    if !net0.is_empty() && !matches!(net0.as_ref(), "tcp" | "raw" | "ws" | "grpc" | "h2" | "httpupgrade" | "quic") {
        return None;
    }

    let build_transport = || -> Option<Value> {
        let net = if net0.is_empty() { "tcp" } else { net0.as_ref() };
        match net {
            "ws" => {
                let ws = p.get("ws-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                if ws.get("v2ray-http-upgrade").and_then(Value::as_bool).unwrap_or(false) {
                    let mut tr = Map::new();
                    tr.insert("type".into(), Value::String("httpupgrade".into()));
                    tr.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(host) = ws.get("headers").and_then(Value::as_object).and_then(|h| h.get("Host")).and_then(Value::as_str) {
                        tr.insert("host".into(), Value::String(host.into()));
                    }
                    Some(Value::Object(tr))
                } else {
                    let mut tr = Map::new();
                    tr.insert("type".into(), Value::String("ws".into()));
                    tr.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        tr.insert("headers".into(), Value::Object(headers.clone()));
                    }
                    let early_data = extract_int(ws.get("max-early-data"), 0);
                    if early_data > 0 {
                        tr.insert("max_early_data".into(), Value::from(early_data));
                        if let Some(h) = ws.get("early-data-header-name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            tr.insert("early_data_header_name".into(), Value::String(h.into()));
                        }
                    }
                    Some(Value::Object(tr))
                }
            }
            "grpc" => {
                let grpc = p.get("grpc-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                Some(json!({"type": "grpc", "service_name": grpc.get("grpc-service-name").and_then(Value::as_str).unwrap_or("")}))
            }
            "h2" => {
                let opts = p.get("h2-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                let mut tr = Map::new();
                tr.insert("type".into(), Value::String("http".into()));
                tr.insert("path".into(), Value::String(opts.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = opts.get("host") { tr.insert("host".into(), host.clone()); }
                Some(Value::Object(tr))
            }
            "httpupgrade" => {
                let hu = p.get("httpupgrade-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                let mut tr = Map::new();
                tr.insert("type".into(), Value::String("httpupgrade".into()));
                tr.insert("path".into(), Value::String(hu.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = hu.get("host").and_then(Value::as_str) { tr.insert("host".into(), Value::String(host.into())); }
                Some(Value::Object(tr))
            }
            "quic" => Some(json!({"type": "quic"})),
            _ => None,
        }
    };

    match t.as_ref() {
        "vmess" => {
            ob.insert("type".into(), Value::String("vmess".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            ob.insert("security".into(), json!(p.get("cipher").and_then(Value::as_str).unwrap_or("auto")));
            ob.insert("alter_id".into(), Value::from(extract_int(p.get("alterId"), 0)));
            if let Some(pe) = p.get("packet-encoding").filter(|v| is_truthy(Some(v))) {
                ob.insert("packet_encoding".into(), Value::String(json_scalar_to_string(pe)));
            }
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        "vless" => {
            ob.insert("type".into(), Value::String("vless".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            if let Some(f) = p.get("flow").filter(|v| is_truthy(Some(v))) { ob.insert("flow".into(), f.clone()); }
            if let Some(pe) = p.get("packet-encoding").filter(|v| is_truthy(Some(v))) {
                ob.insert("packet_encoding".into(), Value::String(json_scalar_to_string(pe)));
            }
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) || p.get("reality-opts").is_some() {
                ob.insert("tls".into(), build_tls());
            }
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        "trojan" => {
            ob.insert("type".into(), Value::String("trojan".into()));
            ob.insert("password".into(), p.get("password")?.clone());
            ob.insert("tls".into(), build_tls());
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        "ss" => {
            ob.insert("type".into(), Value::String("shadowsocks".into()));
            ob.insert("method".into(), p.get("cipher")?.clone());
            ob.insert("password".into(), p.get("password")?.clone());
            if let Some(plugin) = p.get("plugin").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let (name, opts_str) = ss_plugin_for_singbox(plugin, p.get("plugin-opts").and_then(Value::as_object))?;
                ob.insert("plugin".into(), Value::String(name));
                if !opts_str.is_empty() { ob.insert("plugin_opts".into(), Value::String(opts_str)); }
            }
        }
        "hysteria2" => {
            ob.insert("type".into(), Value::String("hysteria2".into()));
            ob.insert("password".into(), p.get("password")?.clone());
            if modern && is_truthy(p.get("ports")) {
                let sp = to_singbox_server_ports(p.get("ports").unwrap());
                if !sp.is_empty() {
                    ob.remove("server_port");
                    ob.insert("server_ports".into(), json!(sp));
                }
            }
            if modern && is_truthy(p.get("hop-interval")) {
                let hv = json_scalar_to_string(p.get("hop-interval").unwrap()).trim().to_string();
                if !hv.is_empty() {
                    let val = if hv.bytes().all(|c| c.is_ascii_digit()) { format!("{hv}s") } else { hv };
                    ob.insert("hop_interval".into(), Value::String(val));
                }
            }
            if is_truthy(p.get("up")) {
                let up_val = extract_mbps(p.get("up"), 0);
                if up_val > 0 { ob.insert("up_mbps".into(), Value::from(up_val)); }
            }
            if is_truthy(p.get("down")) {
                let dn_val = extract_mbps(p.get("down"), 0);
                if dn_val > 0 { ob.insert("down_mbps".into(), Value::from(dn_val)); }
            }
            ob.insert("tls".into(), build_tls());
            let obfs = p.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
            if !obfs.is_empty() && obfs != "none" {
                let obfs_pwd = p.get("obfs-password").and_then(Value::as_str).unwrap_or("");
                if obfs_pwd.is_empty() || !matches!(obfs.as_str(), "salamander" | "gecko") {
                    return None;
                }
                ob.insert("obfs".into(), json!({"type": obfs, "password": obfs_pwd}));
            }
        }
        "hysteria" => {
            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("udp").trim().to_ascii_lowercase();
            if !proto.is_empty() && proto != "udp" { return None; }
            ob.insert("type".into(), Value::String("hysteria".into()));
            let auth = p.get("auth-str").filter(|v| is_truthy(Some(v)))
                .or_else(|| p.get("auth_str").filter(|v| is_truthy(Some(v))))
                .map(json_scalar_to_string).unwrap_or_default();
            ob.insert("auth_str".into(), Value::String(auth));
            ob.insert("up_mbps".into(), Value::from(extract_mbps(p.get("up"), 50)));
            ob.insert("down_mbps".into(), Value::from(extract_mbps(p.get("down"), 50)));
            if ver_112 && is_truthy(p.get("ports")) {
                let sp = to_singbox_server_ports(p.get("ports").unwrap());
                if !sp.is_empty() {
                    ob.remove("server_port");
                    ob.insert("server_ports".into(), json!(sp));
                }
            }
            if ver_112 && is_truthy(p.get("hop-interval")) {
                let hv = json_scalar_to_string(p.get("hop-interval").unwrap()).trim().to_string();
                if !hv.is_empty() {
                    let val = if hv.bytes().all(|c| c.is_ascii_digit()) { format!("{hv}s") } else { hv };
                    ob.insert("hop_interval".into(), Value::String(val));
                }
            }
            if let Some(obfs) = p.get("obfs").filter(|v| is_truthy(Some(v))) { ob.insert("obfs".into(), obfs.clone()); }
            ob.insert("tls".into(), build_tls());
        }
        "tuic" => {
            let uuid = p.get("uuid").and_then(Value::as_str).unwrap_or("");
            if uuid.is_empty() { return None; }
            ob.insert("type".into(), Value::String("tuic".into()));
            ob.insert("uuid".into(), Value::String(uuid.into()));
            ob.insert("password".into(), json!(p.get("password").and_then(Value::as_str).unwrap_or("")));
            let cc = p.get("congestion-controller").and_then(Value::as_str).unwrap_or("bbr")
                .trim().to_ascii_lowercase().replace('-', "_");
            if matches!(cc.as_str(), "cubic" | "new_reno" | "bbr") {
                ob.insert("congestion_control".into(), Value::String(cc));
            }
            ob.insert("udp_relay_mode".into(), Value::String(p.get("udp-relay-mode").and_then(Value::as_str).unwrap_or("native").to_string()));
            if is_truthy(p.get("reduce-rtt")) { ob.insert("zero_rtt_handshake".into(), Value::Bool(true)); }
            ob.insert("tls".into(), build_tls());
        }
        "anytls" => {
            ob.insert("type".into(), Value::String("anytls".into()));
            ob.insert("password".into(), p.get("password")?.clone());
            if is_truthy(p.get("idle-session-check-interval")) {
                ob.insert("idle_session_check_interval".into(), Value::String(json_scalar_to_string(p.get("idle-session-check-interval").unwrap())));
            }
            if is_truthy(p.get("idle-session-timeout")) {
                ob.insert("idle_session_timeout".into(), Value::String(json_scalar_to_string(p.get("idle-session-timeout").unwrap())));
            }
            if let Some(m) = p.get("min-idle-session").filter(|v| !v.is_null()) {
                if let Some(n) = parse_i64_loose(Some(m)) { ob.insert("min_idle_session".into(), Value::from(n)); }
            }
            ob.insert("tls".into(), build_tls());
        }
        "snell" => {
            let psk = p.get("psk").and_then(Value::as_str).unwrap_or("").trim();
            if psk.is_empty() { return None; }
            let mut ver = match p.get("version").filter(|v| is_truthy(Some(v))) {
                Some(v) => parse_i64_loose(Some(v))?,
                None => 4,
            };
            if ver == 5 { ver = 4; }
            if ver != 4 && ver != 6 { return None; }
            ob.insert("type".into(), Value::String("snell".into()));
            ob.insert("version".into(), Value::from(ver));
            ob.insert("psk".into(), Value::String(psk.into()));
            if is_truthy(p.get("userkey")) {
                ob.insert("userkey".into(), Value::String(json_scalar_to_string(p.get("userkey").unwrap())));
            }
            if let Some(reuse) = p.get("reuse") { ob.insert("reuse".into(), Value::Bool(is_truthy(Some(reuse)))); }
            if let Some(net_s) = p.get("network").and_then(Value::as_str) {
                let net_s = net_s.trim().to_ascii_lowercase();
                if net_s == "tcp" || net_s == "udp" { ob.insert("network".into(), Value::String(net_s)); }
            }
            if ver == 4 {
                if let Some(oo) = p.get("obfs-opts").and_then(Value::as_object) {
                    let omode = oo.get("mode").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                    if omode == "tls" { return None; }
                    if omode == "none" || omode == "http" { ob.insert("obfs_mode".into(), Value::String(omode)); }
                    if is_truthy(oo.get("host")) { ob.insert("obfs_host".into(), Value::String(json_scalar_to_string(oo.get("host").unwrap()))); }
                } else if is_truthy(p.get("obfs-mode")) {
                    ob.insert("obfs_mode".into(), Value::String(json_scalar_to_string(p.get("obfs-mode").unwrap())));
                    if is_truthy(p.get("obfs-host")) {
                        ob.insert("obfs_host".into(), Value::String(json_scalar_to_string(p.get("obfs-host").unwrap())));
                    }
                }
            } else if let Some(mode) = p.get("mode").and_then(Value::as_str) {
                if matches!(mode, "default" | "unshaped" | "unsafe-raw") {
                    ob.insert("mode".into(), Value::String(mode.into()));
                }
            }
        }
        "naive" => {
            // sing-box 的 naive 只有 TLS/QUIC 模式，无法表达 Mihomo 的明文 HTTP 模式
            if p.get("protocol").and_then(Value::as_str)
                .map(|s| s.trim().eq_ignore_ascii_case("http")).unwrap_or(false)
            {
                return None;
            }
            ob.insert("type".into(), Value::String("naive".into()));
            if is_truthy(p.get("username")) { ob.insert("username".into(), Value::String(json_scalar_to_string(p.get("username").unwrap()))); }
            if is_truthy(p.get("password")) { ob.insert("password".into(), Value::String(json_scalar_to_string(p.get("password").unwrap()))); }
            if naive_is_quic(p) { ob.insert("quic".into(), Value::Bool(true)); }
            if let Some(qcc) = p.get("quic-congestion-control").filter(|v| is_truthy(Some(v)))
                .or_else(|| p.get("quic_congestion_control").filter(|v| is_truthy(Some(v))))
            {
                ob.insert("quic_congestion_control".into(), Value::String(json_scalar_to_string(qcc)));
            }
            if is_truthy(p.get("insecure-concurrency")) {
                if let Some(n) = parse_i64_loose(p.get("insecure-concurrency")) {
                    ob.insert("insecure_concurrency".into(), Value::from(n));
                }
            }
            // Mihomo 导出的 extra-headers 是 "K: V\r\n" 字符串，sing-box 需要映射
            if let Some(eh) = p.get("extra-headers").and_then(naive_headers_to_map) {
                if !eh.is_empty() { ob.insert("extra_headers".into(), Value::Object(eh)); }
            }
            if let Some(uot) = p.get("udp-over-tcp") { ob.insert("udp_over_tcp".into(), uot.clone()); }
            ob.insert("tls".into(), json!({
                "enabled": true,
                "server_name": p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(server),
            }));
        }
        "socks5" | "socks" | "socks4" | "socks4a" => {
            ob.insert("type".into(), Value::String("socks".into()));
            let ver = if t == "socks4a" { "4a".to_string() }
                else if t == "socks4" { "4".to_string() }
                else { p.get("version").filter(|v| is_truthy(Some(v))).map(json_scalar_to_string).unwrap_or_else(|| "5".into()) };
            ob.insert("version".into(), Value::String(ver));
            if is_truthy(p.get("username")) { ob.insert("username".into(), p.get("username").unwrap().clone()); }
            if is_truthy(p.get("password")) { ob.insert("password".into(), p.get("password").unwrap().clone()); }
        }
        "http" | "https" => {
            ob.insert("type".into(), Value::String("http".into()));
            if t == "https" || p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
            if is_truthy(p.get("username")) { ob.insert("username".into(), p.get("username").unwrap().clone()); }
            if is_truthy(p.get("password")) { ob.insert("password".into(), p.get("password").unwrap().clone()); }
        }
        "wireguard" => {
            let raw_addrs = wireguard_addresses(p);
            if raw_addrs.is_empty() { return None; }
            let priv_k = p.get("private-key").and_then(Value::as_str).unwrap_or("");
            let pub_k = p.get("public-key").and_then(Value::as_str).unwrap_or("");
            if priv_k.is_empty() || pub_k.is_empty() { return None; }
            let addresses: Vec<Value> = raw_addrs.iter().map(|a| Value::String(ensure_cidr(a))).collect();
            ob.insert("type".into(), Value::String("wireguard".into()));
            ob.insert("local_address".into(), Value::Array(addresses));
            ob.insert("private_key".into(), Value::String(priv_k.into()));
            ob.insert("peer_public_key".into(), Value::String(pub_k.into()));
            if let Some(psk) = wireguard_psk(p).filter(|s| !s.is_empty()) {
                ob.insert("pre_shared_key".into(), Value::String(psk.into()));
            }
            if let Some(res) = p.get("reserved").and_then(Value::as_array) {
                ob.insert("reserved".into(), Value::Array(res.clone()));
            }
            if let Some(mtu) = parse_i64_loose(p.get("mtu")) {
                ob.insert("mtu".into(), Value::from(mtu));
            }
        }
        _ => return None,
    }
    Some(Value::Object(ob))
}

pub fn proxy_dict_to_xray_outbound(p: &IndexMap<String, Value>, tag: &str, default_insecure: bool) -> Option<Value> {
    proxy_dict_to_xray_outbound_caps(p, tag, default_insecure, true, true)
}

fn xray_apply_tls_common(
    tls_set: &mut Map<String, Value>,
    p: &IndexMap<String, Value>,
    default_insecure: bool,
    allow_insecure_field: bool,
    pinned_fallback: Option<&str>,
) {
    if allow_insecure_field
        && (default_insecure || p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false))
    {
        tls_set.insert("allowInsecure".into(), Value::Bool(true));
    }
    if let Some(alpn) = p.get("alpn").filter(|v| is_truthy(Some(v))) {
        let arr = match alpn {
            Value::Array(a) => a.clone(),
            other => vec![Value::String(json_scalar_to_string(other))],
        };
        if !arr.is_empty() { tls_set.insert("alpn".into(), Value::Array(arr)); }
    }
    if let Some(pcs) = p.get("x-pcs").and_then(Value::as_str).filter(|s| !s.is_empty())
        .or(pinned_fallback.filter(|s| !s.is_empty()))
    {
        tls_set.insert("pinnedPeerCertSha256".into(), Value::String(pcs.into()));
    }
    if let Some(vcn) = p.get("x-vcn").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        tls_set.insert("verifyPeerCertByName".into(), Value::String(vcn.into()));
    }
}

/// 按 Xray 内核能力生成出站：旧内核可能不支持 allowInsecure 字段或 mkcp-legacy finalmask。
pub fn proxy_dict_to_xray_outbound_caps(
    p: &IndexMap<String, Value>,
    tag: &str,
    default_insecure: bool,
    allow_insecure_field: bool,
    mkcp_legacy: bool,
) -> Option<Value> {
    let t = lower_cow(p.get("type")?.as_str()?);
    let server = p.get("server")?.as_str()?;
    let port = extract_int(p.get("port"), 0);
    if !valid_port(port) { return None; }
    let mut stream = Map::new();
    let net = lower_cow(p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim());
    let net_norm = if net == "h2" {
        "http"
    } else if net == "mkcp" || net == "kcp" {
        "kcp"
    } else if net == "http" {
        "tcp"
    } else {
        net.as_ref()
    };
    stream.insert("network".into(), Value::String(net_norm.to_string()));
    let fp = lower_cow(p.get("client-fingerprint").and_then(Value::as_str).unwrap_or("").trim());
    let fp_valid = if VALID_UTLS_FPS.contains(&fp.as_ref()) { fp.as_ref() } else { "chrome" };

    if p.get("tls").and_then(Value::as_bool).unwrap_or(false)
        || p.get("reality-opts").is_some()
        || matches!(t.as_ref(), "trojan" | "https")
    {
        if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
            stream.insert("security".into(), Value::String("reality".into()));
            stream.insert("realitySettings".into(), json!({
                "serverName": p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(server),
                "fingerprint": fp_valid,
                "publicKey": r.get("public-key").and_then(Value::as_str).unwrap_or(""),
                "shortId": r.get("short-id").and_then(Value::as_str).unwrap_or(""),
                "spiderX": p.get("x-spx").and_then(Value::as_str).unwrap_or(""),
            }));
        } else {
            let mut tls_set = Map::new();
            tls_set.insert("serverName".into(), Value::String(p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(server).into()));
            xray_apply_tls_common(&mut tls_set, p, default_insecure, allow_insecure_field, None);
            if VALID_UTLS_FPS.contains(&fp.as_ref()) {
                tls_set.insert("fingerprint".into(), Value::String(fp.as_ref().to_string()));
            }
            stream.insert("security".into(), Value::String("tls".into()));
            stream.insert("tlsSettings".into(), Value::Object(tls_set));
        }
    }

    match net.as_ref() {
        "ws" => {
            if let Some(ws) = p.get("ws-opts").and_then(Value::as_object) {
                if ws.get("v2ray-http-upgrade").and_then(Value::as_bool).unwrap_or(false) {
                    let mut hu_set = Map::new();
                    hu_set.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(host) = ws.get("headers").and_then(Value::as_object).and_then(|h| h.get("Host")).and_then(Value::as_str) {
                        hu_set.insert("host".into(), Value::String(host.into()));
                    }
                    stream.insert("network".into(), Value::String("httpupgrade".into()));
                    stream.insert("httpupgradeSettings".into(), Value::Object(hu_set));
                } else {
                    let mut ws_set = Map::new();
                    ws_set.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        ws_set.insert("headers".into(), Value::Object(headers.clone()));
                    }
                    if let Some(ed_int) = parse_i64_loose(ws.get("max-early-data")) {
                        ws_set.insert("maxEarlyData".into(), Value::from(ed_int));
                    }
                    if let Some(hdr_name) = ws.get("early-data-header-name").and_then(Value::as_str) {
                        ws_set.insert("earlyDataHeaderName".into(), Value::String(hdr_name.into()));
                    }
                    stream.insert("wsSettings".into(), Value::Object(ws_set));
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = p.get("grpc-opts").and_then(Value::as_object) {
                stream.insert("grpcSettings".into(), json!({
                    "serviceName": grpc.get("grpc-service-name").and_then(Value::as_str).unwrap_or(""),
                }));
            }
        }
        "h2" => {
            if let Some(h2) = p.get("h2-opts").and_then(Value::as_object) {
                let mut h2_set = Map::new();
                h2_set.insert("path".into(), Value::String(h2.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = h2.get("host") { h2_set.insert("host".into(), host.clone()); }
                stream.insert("httpSettings".into(), Value::Object(h2_set));
            }
        }
        "http" => {
            let ho = p.get("http-opts").and_then(Value::as_object);
            let mut request = Map::new();
            let paths: Vec<Value> = ho.and_then(|o| o.get("path"))
                .map(|v| match v {
                    Value::String(s) => vec![Value::String(s.clone())],
                    Value::Array(a) => a.iter().filter(|x| x.is_string()).cloned().collect(),
                    _ => Vec::new(),
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec![Value::String("/".into())]);
            request.insert("path".into(), Value::Array(paths));
            if let Some(hosts) = ho.and_then(|o| o.get("headers")).and_then(Value::as_object).and_then(|h| h.get("Host")) {
                let list: Vec<Value> = match hosts {
                    Value::String(s) => vec![Value::String(s.clone())],
                    Value::Array(a) => a.iter().filter(|x| x.is_string()).cloned().collect(),
                    _ => Vec::new(),
                };
                if !list.is_empty() { request.insert("headers".into(), json!({"Host": list})); }
            }
            stream.insert("tcpSettings".into(), json!({"header": {"type": "http", "request": request}}));
        }
        "kcp" | "mkcp" => {
            let mo = p.get("mkcp-opts").or_else(|| p.get("kcp-opts")).and_then(Value::as_object);
            let mut kcp_set = Map::new();
            kcp_set.insert("mtu".into(), Value::from(p.get("mtu").and_then(Value::as_i64).unwrap_or(1350)));
            kcp_set.insert("tti".into(), Value::from(50));
            kcp_set.insert("uplinkCapacity".into(), Value::from(12));
            kcp_set.insert("downlinkCapacity".into(), Value::from(100));
            let ht = mo.and_then(|o| o.get("header-type")).and_then(Value::as_str)
                .map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
            let seed = mo.and_then(|o| o.get("seed")).and_then(Value::as_str)
                .map(str::trim).filter(|s| !s.is_empty());
            if mkcp_legacy {
                kcp_set.insert("cwndMultiplier".into(), Value::from(1));
                kcp_set.insert("maxSendingWindow".into(), Value::from(2097152));
                stream.insert("kcpSettings".into(), Value::Object(kcp_set));
                let mut masks: Vec<Value> = Vec::new();
                if let Some(seed) = seed { masks.push(json!({"type": "mkcp-legacy", "settings": {"value": seed}})); }
                if let Some(ht) = ht {
                    let hdr = if ht.eq_ignore_ascii_case("wechat-video") { "wechat" } else { ht };
                    masks.push(json!({"type": "mkcp-legacy", "settings": {"header": hdr}}));
                }
                if masks.is_empty() { masks.push(json!({"type": "mkcp-legacy", "settings": {}})); }
                stream.insert("finalmask".into(), json!({"udp": masks}));
            } else {
                if let Some(ht) = ht { kcp_set.insert("header".into(), json!({"type": ht})); }
                if let Some(seed) = seed { kcp_set.insert("seed".into(), Value::String(seed.into())); }
                stream.insert("kcpSettings".into(), Value::Object(kcp_set));
            }
        }
        "httpupgrade" => {
            if let Some(hu) = p.get("httpupgrade-opts").and_then(Value::as_object) {
                let mut hu_set = Map::new();
                hu_set.insert("path".into(), Value::String(hu.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = hu.get("host").and_then(Value::as_str) { hu_set.insert("host".into(), Value::String(host.into())); }
                stream.insert("httpupgradeSettings".into(), Value::Object(hu_set));
            }
        }
        "xhttp" => {
            if let Some(xh) = p.get("xhttp-opts").and_then(Value::as_object) {
                let mut xh_set = Map::new();
                xh_set.insert("path".into(), Value::String(xh.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = xh.get("host").and_then(Value::as_str) { xh_set.insert("host".into(), Value::String(host.into())); }
                if let Some(mode) = xh.get("mode").and_then(Value::as_str) { xh_set.insert("mode".into(), Value::String(mode.into())); }
                if let Some(extra) = xray_xhttp_extra(&Value::Object(xh.clone())) {
                    xh_set.insert("extra".into(), extra);
                }
                stream.insert("xhttpSettings".into(), Value::Object(xh_set));
            }
        }
        "xdrive" => {
            let xd = p.get("xdrive-opts").and_then(Value::as_object).filter(|m| !m.is_empty())?;
            stream.insert("xdriveSettings".into(), Value::Object(xd.clone()));
            if let Some(sa) = opt_str(p, "stream_address") {
                stream.insert("address".into(), Value::String(sa.to_string()));
            }
            if let Some(sp) = p.get("stream_port").and_then(|v| v.as_i64()).filter(|&n| valid_port(n)) {
                stream.insert("port".into(), Value::from(sp));
            }
        }
        _ => {}
    }

    match t.as_ref() {
        "vless" => {
            let enc = p.get("encryption").and_then(Value::as_str).unwrap_or("none").trim();
            if net == "xdrive" && (enc.is_empty() || enc.eq_ignore_ascii_case("none")) { return None; }
            let mut user = Map::new();
            user.insert("id".into(), Value::String(p.get("uuid").and_then(Value::as_str).unwrap_or("").into()));
            user.insert("encryption".into(), Value::String(enc.to_string()));
            if let Some(flow) = opt_str(p, "flow") {
                if net != "xdrive" { user.insert("flow".into(), Value::String(flow.to_string())); }
            }
            let mut ob = Map::new();
            ob.insert("tag".into(), Value::String(tag.into()));
            ob.insert("protocol".into(), Value::String("vless".into()));
            ob.insert("settings".into(), json!({"vnext": [{"address": server, "port": port, "users": [user]}]}));
            ob.insert("streamSettings".into(), Value::Object(stream));
            if net == "xdrive" {
                let concurrency = p.get("x-mux-concurrency").and_then(|v| v.as_i64()).unwrap_or(8).max(1);
                ob.insert("mux".into(), json!({"enabled": true, "concurrency": concurrency}));
            }
            Some(Value::Object(ob))
        }
        "vmess" => Some(json!({
            "tag": tag, "protocol": "vmess",
            "settings": {"vnext": [{"address": server, "port": port, "users": [{"id": p.get("uuid").and_then(Value::as_str).unwrap_or(""), "alterId": extract_int(p.get("alterId"), 0), "security": p.get("cipher").and_then(Value::as_str).unwrap_or("auto")}]}]},
            "streamSettings": stream,
        })),
        "trojan" => Some(json!({
            "tag": tag, "protocol": "trojan",
            "settings": {"servers": [{"address": server, "port": port, "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]},
            "streamSettings": stream,
        })),
        "ss" if !p.get("plugin").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) => Some(json!({
            "tag": tag, "protocol": "shadowsocks",
            "settings": {"servers": [{"address": server, "port": port, "method": p.get("cipher").and_then(Value::as_str).unwrap_or(""), "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]},
        })),
        "hysteria2" => {
            let obfs = p.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
            let obfs = if obfs == "none" { String::new() } else { obfs };
            let obfs_pwd = p.get("obfs-password").and_then(Value::as_str).unwrap_or("");
            if !obfs.is_empty() && obfs != "salamander" { return None; }
            if obfs == "salamander" && obfs_pwd.is_empty() { return None; }
            let password = p.get("password").and_then(Value::as_str).unwrap_or("");
            if password.is_empty() { return None; }
            let sni = p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str).unwrap_or(server);
            let mut tls_set = Map::new();
            tls_set.insert("serverName".into(), Value::String(sni.into()));
            xray_apply_tls_common(&mut tls_set, p, default_insecure, allow_insecure_field, p.get("fingerprint").and_then(Value::as_str));
            tls_set.entry("alpn".to_string()).or_insert_with(|| json!(["h3"]));
            let mut stream_cfg = json!({
                "network": "hysteria",
                "hysteriaSettings": {"version": 2, "auth": password},
                "security": "tls",
                "tlsSettings": tls_set,
            });
            if obfs == "salamander" && !obfs_pwd.is_empty() {
                stream_cfg["finalmask"] = json!({
                    "udp": [{"type": "salamander", "settings": {"password": obfs_pwd}}],
                    "quicParams": {"congestion": "bbr"},
                });
            }
            Some(json!({"tag": tag, "protocol": "hysteria", "settings": {"version": 2, "address": server, "port": port}, "streamSettings": stream_cfg}))
        }
        "http" | "https" => {
            let mut srv = Map::new();
            srv.insert("address".into(), Value::String(server.to_string()));
            srv.insert("port".into(), Value::from(port));
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if !u.is_empty() || !pw.is_empty() { srv.insert("users".into(), json!([{"user": u, "pass": pw}])); }
            let mut ob = json!({"tag": tag, "protocol": "http", "settings": {"servers": [srv]}});
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) || t == "https" {
                ob["streamSettings"] = Value::Object(stream);
            }
            Some(ob)
        }
        "wireguard" => {
            let addresses = wireguard_addresses(p);
            let private_key = p.get("private-key").and_then(Value::as_str).unwrap_or("");
            let public_key = p.get("public-key").and_then(Value::as_str).unwrap_or("");
            if private_key.is_empty() || public_key.is_empty() || addresses.is_empty() { return None; }
            let mut peer = Map::new();
            peer.insert("publicKey".into(), Value::String(public_key.into()));
            peer.insert("endpoint".into(), Value::String(format_hp(server, port as u16)));
            peer.insert("allowedIPs".into(), json!(["0.0.0.0/0", "::/0"]));
            if let Some(psk) = wireguard_psk(p).filter(|s| !s.trim().is_empty()) {
                peer.insert("preSharedKey".into(), Value::String(psk.into()));
            }
            let addr_list: Vec<Value> = addresses.iter().map(|a| Value::String(a.split('/').next().unwrap_or(a).to_string())).collect();
            let mut settings = Map::new();
            settings.insert("secretKey".into(), Value::String(private_key.into()));
            settings.insert("address".into(), Value::Array(addr_list));
            settings.insert("peers".into(), Value::Array(vec![Value::Object(peer)]));
            if let Some(res) = p.get("reserved").filter(|v| is_truthy(Some(v))) { settings.insert("reserved".into(), res.clone()); }
            if let Some(m) = p.get("mtu").filter(|v| is_truthy(Some(v))) {
                if let Some(n) = parse_i64_loose(Some(m)) { settings.insert("mtu".into(), Value::from(n)); }
            }
            Some(json!({"tag": tag, "protocol": "wireguard", "settings": settings}))
        }
        "masque" => {
            let mut ms = Map::new();
            ms.insert("address".into(), Value::String(server.into()));
            ms.insert("port".into(), Value::from(port));
            let mut dns_list: Vec<Value> = Vec::new();
            if let Some(raw_dns) = p.get("dns").filter(|v| is_truthy(Some(v))) {
                let items: Vec<Value> = match raw_dns {
                    Value::Array(a) => a.clone(),
                    other => vec![other.clone()],
                };
                for item in items {
                    let s = json_scalar_to_string(&item);
                    if let Ok(ip) = s.trim().parse::<IpAddr>() { dns_list.push(Value::String(ip.to_string())); }
                }
            }
            if dns_list.is_empty() {
                dns_list = vec![Value::String("1.1.1.1".into()), Value::String("2606:4700:4700::1111".into())];
            }
            ms.insert("remoteDNS".into(), Value::Array(dns_list));
            let mut tls_set = Map::new();
            tls_set.insert("serverName".into(), Value::String(
                p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str)
                    .unwrap_or("consumer-masque.cloudflareclient.com").into(),
            ));
            tls_set.insert("alpn".into(), Value::Array(alpn_or_h3(p.get("alpn"))));
            if allow_insecure_field && (default_insecure || p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false)) {
                tls_set.insert("allowInsecure".into(), Value::Bool(true));
            }
            if let Some(pcs) = p.get("x-pcs").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                tls_set.insert("pinnedPeerCertSha256".into(), Value::String(pcs.into()));
            }
            if let Some(vcn) = p.get("x-vcn").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                tls_set.insert("verifyPeerCertByName".into(), Value::String(vcn.into()));
            }
            let mut transport_ms = Map::new();
            let priv_k = p.get("private-key").and_then(Value::as_str).unwrap_or("");
            let pub_k = p.get("public-key").and_then(Value::as_str).unwrap_or("");
            if !priv_k.is_empty() && !pub_k.is_empty() {
                let mut addrs: Vec<Value> = Vec::new();
                if let Some(ip) = opt_str(p, "ip") { addrs.push(Value::String(ensure_cidr(ip))); }
                if let Some(ip6) = opt_str(p, "ipv6") { addrs.push(Value::String(ensure_cidr(ip6))); }
                if addrs.is_empty() { addrs.push(Value::String("172.16.0.2/32".into())); }
                transport_ms.insert("warp".into(), json!({"privateKey": priv_k, "publicKey": pub_k, "address": addrs}));
            } else {
                if let Some(u) = p.get("username").filter(|v| is_truthy(Some(v))) {
                    transport_ms.insert("user".into(), Value::String(json_scalar_to_string(u)));
                }
                if let Some(pw) = p.get("password").filter(|v| is_truthy(Some(v))) {
                    transport_ms.insert("pass".into(), Value::String(json_scalar_to_string(pw)));
                }
            }
            Some(json!({
                "tag": tag, "protocol": "masque", "settings": ms,
                "streamSettings": {
                    "network": "masque", "security": "tls",
                    "tlsSettings": tls_set, "masqueSettings": transport_ms,
                },
            }))
        }
        "socks5" | "socks" => {
            let mut srv = Map::new();
            srv.insert("address".into(), Value::String(server.to_string()));
            srv.insert("port".into(), Value::from(port));
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if !u.is_empty() || !pw.is_empty() { srv.insert("users".into(), json!([{"user": u, "pass": pw}])); }
            Some(json!({"tag": tag, "protocol": "socks", "settings": {"servers": [srv]}}))
        }
        _ => None,
    }
}

/// 确保 IP 地址带有 CIDR 前缀；IPv4 补 `/32`、IPv6 补 `/128`。
fn ensure_cidr(addr: &str) -> String {
    let s = addr.trim();
    if s.contains('/') { return s.to_string(); }
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("{s}/32"),
        Ok(IpAddr::V6(_)) => format!("{s}/128"),
        Err(_) => s.to_string(),
    }
}

/// 生成 sing-box 1.11+ WireGuard endpoint 或 1.15+ MASQUE-client endpoint 配置。
pub fn proxy_dict_to_singbox_endpoint(p: &IndexMap<String, Value>, tag: &str, default_insecure: bool) -> Option<Value> {
    let t = p.get("type")?.as_str()?.to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.trim().to_string();
    let port = extract_int(p.get("port"), 0);
    if server.is_empty() || !valid_port(port) { return None; }

    match t.as_str() {
        "wireguard" => {
            let priv_key = p.get("private-key").and_then(Value::as_str)?;
            let pub_key = p.get("public-key").and_then(Value::as_str)?;
            let raw_addrs = wireguard_addresses(p);
            if raw_addrs.is_empty() { return None; }
            let addresses: Vec<Value> = raw_addrs.iter().map(|a| Value::String(ensure_cidr(a))).collect();
            let mut peer = Map::new();
            peer.insert("address".into(), Value::String(server));
            peer.insert("port".into(), Value::from(port));
            peer.insert("public_key".into(), Value::String(pub_key.into()));
            peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
            if let Some(psk) = wireguard_psk(p).filter(|s| !s.trim().is_empty()) {
                peer.insert("pre_shared_key".into(), Value::String(psk.into()));
            }
            if let Some(res) = p.get("reserved").and_then(Value::as_array) {
                peer.insert("reserved".into(), Value::Array(res.clone()));
            }
            let mut ep = Map::new();
            ep.insert("type".into(), Value::String("wireguard".into()));
            ep.insert("tag".into(), Value::String(tag.into()));
            ep.insert("address".into(), Value::Array(addresses));
            ep.insert("private_key".into(), Value::String(priv_key.into()));
            ep.insert("peers".into(), json!([peer]));
            if let Some(m) = parse_i64_loose(p.get("mtu")) { ep.insert("mtu".into(), Value::from(m)); }
            Some(Value::Object(ep))
        }
        "masque" => {
            let sni = p.get("sni").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                .or_else(|| p.get("servername").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("zt-masque.cloudflareclient.com");
            let alpn = alpn_or_h3(p.get("alpn"));
            let has_h3 = alpn.iter().any(|v| {
                v.as_str().map(|s| s.eq_ignore_ascii_case("h3")).unwrap_or(false)
            });
            let version = if has_h3 { 3i64 } else { 2i64 };
            let mut tls = Map::new();
            tls.insert("enabled".into(), Value::Bool(true));
            tls.insert("server_name".into(), Value::String(sni.into()));
            tls.insert("alpn".into(), Value::Array(alpn));
            if default_insecure || p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) {
                tls.insert("insecure".into(), Value::Bool(true));
            }
            let cert_fp = p.get("x-pcs").and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| p.get("fingerprint").and_then(Value::as_str))
                .map(normalize_cert_sha256)
                .unwrap_or_default();
            if !cert_fp.is_empty() {
                tls.insert("certificate_sha256".into(), json!([cert_fp.to_ascii_lowercase()]));
            }
            let mtu = parse_i64_loose(p.get("mtu")).filter(|m| *m > 0).unwrap_or(1280);
            let mut ep = Map::new();
            ep.insert("type".into(), Value::String("masque-client".into()));
            ep.insert("tag".into(), Value::String(tag.into()));
            ep.insert("server".into(), Value::String(server));
            ep.insert("server_port".into(), Value::from(port));
            ep.insert("version".into(), Value::from(version));
            ep.insert("mtu".into(), Value::from(mtu));
            ep.insert("tls".into(), Value::Object(tls));
            if let Some(u) = p.get("username").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ep.insert("username".into(), Value::String(u.into()));
            }
            if let Some(pw) = p.get("password").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ep.insert("password".into(), Value::String(pw.into()));
            }
            Some(Value::Object(ep))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;
    use serde_json::json;

    fn base(t: &str) -> IndexMap<String, Value> {
        let mut p = IndexMap::new();
        p.insert("type".into(), Value::String(t.into()));
        p.insert("server".into(), Value::String("1.2.3.4".into()));
        p.insert("port".into(), Value::from(443));
        p
    }

    #[test]
    fn mihomo_naive_normalizes_and_drops_tls_fields() {
        let mut p = base("naive");
        p.insert("username".into(), Value::String("u".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("protocol".into(), Value::String("QUIC".into()));
        p.insert("quic".into(), Value::Bool(true));
        p.insert("servername".into(), Value::String("sni.example.com".into()));
        p.insert("skip-cert-verify".into(), Value::Bool(true));
        p.insert("client-fingerprint".into(), Value::String("chrome".into()));
        p.insert("alpn".into(), json!(["h3"]));
        p.insert("extra-headers".into(), json!({"X-Test": "1", "User-Agent": "demo"}));
        p.insert("insecure-concurrency".into(), Value::from(2));
        p.insert("udp-over-tcp".into(), Value::Bool(true));
        p.insert("udp-over-tcp-version".into(), Value::from(2));

        let s = sanitize_mihomo_proxy(&p, "n", true);
        assert_eq!(s.get("protocol").and_then(Value::as_str), Some("quic"));
        assert!(s.get("quic").is_none());
        assert_eq!(s.get("sni").and_then(Value::as_str), Some("sni.example.com"));
        assert!(s.get("servername").is_none());
        assert!(s.get("skip-cert-verify").is_none());
        assert!(s.get("client-fingerprint").is_none());
        assert!(s.get("alpn").is_none());
        assert!(s.get("tls").is_none());
        let eh = s.get("extra-headers").and_then(Value::as_str).unwrap_or_default();
        assert!(eh.contains("X-Test: 1") && eh.contains("User-Agent: demo") && eh.contains("\r\n"));
        assert_eq!(s.get("insecure-concurrency").and_then(Value::as_i64), Some(2));
        assert_eq!(s.get("udp-over-tcp-version").and_then(Value::as_i64), Some(2));
        assert_eq!(s.get("udp").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn mihomo_export_naive_supported_and_validated() {
        let mut p = base("naive");
        p.insert("username".into(), Value::String("u".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("sni".into(), Value::String("sni.example.com".into()));
        let node = |name: &str, dict: &IndexMap<String, Value>| NodeRecord {
            proto_type: "naive".into(), name: name.into(), server: "1.2.3.4".into(), port: 443,
            delay: None, speed: None, ai: String::new(), err_tip: String::new(),
            delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: Arc::new(dict.clone()),
        };
        let ok = node("ok", &p);
        let mut bad = p.clone();
        bad.insert("username".into(), Value::String(String::new()));
        let bad = node("bad", &bad);
        let (yaml, cnt, skipped) = export_clash_yaml_text(&[0, 1], &[ok, bad]);
        assert_eq!(cnt, 1);
        assert!(yaml.contains("\"type\":\"naive\""));
        assert!(yaml.contains("\"protocol\":\"https\""));
        assert!(yaml.contains("\"sni\":\"sni.example.com\""));
        assert!(yaml.contains("\"username\":\"u\""));
        assert!(skipped.iter().any(|(n, r)| n == "bad" && r.contains("认证信息不完整")));

        // 导出的 Naive 配置应能被自身解析器无损读回
        let (parsed, _, _) = crate::parser::parse_clash_yaml_data(&yaml);
        let back = parsed.iter().find(|n| n.name == "ok").expect("应解析出 naive 节点");
        assert_eq!(back.proxy_dict.get("type").and_then(Value::as_str), Some("naive"));
        assert_eq!(back.proxy_dict.get("protocol").and_then(Value::as_str), Some("https"));
        assert_eq!(back.proxy_dict.get("sni").and_then(Value::as_str), Some("sni.example.com"));
        assert!(back.proxy_dict.get("tls").is_none());
    }

    #[test]
    fn mihomo_naive_udp_over_tcp_object_from_singbox() {
        let mut p = base("naive");
        p.insert("udp-over-tcp".into(), json!({"enabled": false, "version": 2}));
        let s = sanitize_mihomo_proxy(&p, "n", false);
        assert_eq!(s.get("udp-over-tcp-version").and_then(Value::as_i64), Some(2));
        assert!(s.get("udp-over-tcp").is_none());
        assert!(s.get("udp").is_none());

        let mut on = base("naive");
        on.insert("udp-over-tcp".into(), json!({"enabled": true, "version": 1}));
        let s2 = sanitize_mihomo_proxy(&on, "n", false);
        assert_eq!(s2.get("udp-over-tcp").and_then(Value::as_bool), Some(true));
        assert_eq!(s2.get("udp-over-tcp-version").and_then(Value::as_i64), Some(1));
        assert_eq!(s2.get("udp").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn naive_share_link_protocol_parity() {
        let mut p = base("naive");
        p.insert("protocol".into(), Value::String("quic".into()));
        p.insert("username".into(), Value::String("u".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("sni".into(), Value::String("sni.example.com".into()));
        let link = mihomo_proxy_to_share_link(&p, "n").expect("应生成 naive+quic 链接");
        assert!(link.starts_with("naive+quic://u:pw@1.2.3.4:443?"));
        assert!(link.contains("sni=sni.example.com"));
        // 明文 HTTP 与 ECH 无法用分享链接完整表达
        let mut plain = base("naive");
        plain.insert("protocol".into(), Value::String("http".into()));
        assert!(mihomo_proxy_to_share_link(&plain, "n").is_none());
        let mut ech = base("naive");
        ech.insert("ech-opts".into(), json!({"enable": true}));
        assert!(mihomo_proxy_to_share_link(&ech, "n").is_none());
    }

    #[test]
    fn mihomo_xhttp_opts_skips_zero_numeric_defaults() {
        let xh = json!({"extra": {
            "xPaddingBytes": 0,
            "scMaxEachPostBytes": "0",
            "scMinPostsIntervalMs": 5
        }});
        let out = mihomo_xhttp_opts(&xh);
        let opts = out.as_object().expect("应为对象");
        assert!(!opts.contains_key("x-padding-bytes"), "Xray 默认 0 不应传给 Mihomo");
        assert!(!opts.contains_key("sc-max-each-post-bytes"), "字符串 0 也应跳过");
        assert_eq!(opts.get("sc-min-posts-interval-ms").and_then(Value::as_str), Some("5"));
    }

    #[test]
    fn sanitize_xhttp_strips_internal_extra_types() {
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("network".into(), Value::String("xhttp".into()));
        p.insert("xhttp-opts".into(), json!({
            "path": "/x",
            "extra": {"xPaddingBytes": 123}
        }));
        let s = sanitize_mihomo_proxy(&p, "n", false);
        let xh = s.get("xhttp-opts").and_then(Value::as_object).expect("xhttp-opts 应为对象");
        assert!(!xh.contains_key("x-extra-types"), "内部类型表不应泄漏到 Mihomo 配置");
        assert_eq!(xh.get("x-padding-bytes").and_then(Value::as_str), Some("123"));
    }

    #[test]
    fn clash_export_metadata_roundtrip() {
        use crate::model::NodeRecord;
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("network".into(), Value::String("xhttp".into()));
        p.insert("xhttp-opts".into(), json!({
            "path": "/x",
            "extra": {"xPaddingBytes": 2048, "downloadSettings": {"address": "d.example.com"}}
        }));
        let node = NodeRecord {
            proto_type: "vless".into(), name: "xh".into(), server: "1.2.3.4".into(), port: 443,
            delay: None, speed: None, ai: String::new(), err_tip: String::new(),
            delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: Arc::new(p),
        };
        let mut wg = base("wireguard");
        wg.insert("x-addresses".into(), json!(["10.0.0.2/32"]));
        let wg_node = NodeRecord {
            proto_type: "wireguard".into(), name: "wg".into(), server: "1.2.3.5".into(), port: 51820,
            delay: None, speed: None, ai: String::new(), err_tip: String::new(),
            delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: Arc::new(wg),
        };
        let (yaml, cnt, _) = export_clash_yaml_text(&[0, 1], &[node, wg_node]);
        assert_eq!(cnt, 2);
        assert!(yaml.contains("nodesCatch2-xhttp-extra-v1:"));
        assert!(yaml.contains("nodesCatch2-wireguard-address-v1:"));
        assert!(yaml.contains("nodesCatch2-custom-fields-v1:"));
        let (nodes, _, _) = crate::parser::parse_clash_yaml_data(&yaml);
        assert_eq!(nodes.len(), 2);
        let xh = nodes.iter().find(|n| n.name == "xh").unwrap();
        let opts = xh.proxy_dict.get("xhttp-opts").expect("应恢复 xhttp-opts");
        assert_eq!(opts["extra"]["xPaddingBytes"], 2048);
        assert_eq!(opts["extra"]["downloadSettings"]["address"], "d.example.com");
        assert_eq!(opts["x-extra-types"]["xPaddingBytes"], "int");
        let wg_n = nodes.iter().find(|n| n.name == "wg").unwrap();
        assert_eq!(wg_n.proxy_dict.get("x-addresses"), Some(&json!(["10.0.0.2/32"])));
    }

    #[test]
    fn clash_export_quotes_names_and_group_refs() {
        use crate::model::NodeRecord;
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        let node = NodeRecord {
            proto_type: "vless".into(),
            name: "123".into(),
            server: "1.2.3.4".into(),
            port: 443,
            delay: None,
            speed: None,
            ai: String::new(),
            err_tip: String::new(),
            delay_err: String::new(),
            speed_err: String::new(),
            ai_err: String::new(),
            raw_link: String::new(),
            proxy_dict: Arc::new(p),
        };
        let (yaml, cnt, skipped) = export_clash_yaml_text(&[0], std::slice::from_ref(&node));
        assert_eq!(cnt, 1);
        assert!(skipped.is_empty());
        assert!(yaml.contains("\"name\":\"123\""), "proxies 名称未加引号: {yaml}");
        assert!(yaml.contains("- \"123\""), "分组引用未加引号: {yaml}");

        let v: Value = serde_yaml_ng::from_str(&yaml).expect("导出结果应可被 YAML 解析");
        assert_eq!(v["proxies"][0]["name"].as_str(), Some("123"));
        let groups = v["proxy-groups"].as_array().expect("应有 proxy-groups");
        let mut types = Vec::new();
        for g in groups {
            assert!(g["name"].is_string(), "分组名应为字符串");
            types.push(g["type"].as_str().unwrap_or("").to_string());
            if let Some(arr) = g["proxies"].as_array() {
                for item in arr {
                    assert!(item.is_string(), "分组引用应为字符串: {item:?}");
                }
            }
        }
        for t in ["select", "url-test", "load-balance", "fallback"] {
            assert!(types.iter().any(|x| x == t), "缺少分组类型 {t}");
        }
        let rules = v["rules"].as_array().expect("应有 rules");
        assert!(rules.iter().all(|r| r.is_string()));
    }

    #[test]
    fn clash_export_numeric_name_passes_mihomo_check() {
        use crate::model::NodeRecord;
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        let node = NodeRecord {
            proto_type: "vless".into(),
            name: "123".into(),
            server: "1.2.3.4".into(),
            port: 443,
            delay: None,
            speed: None,
            ai: String::new(),
            err_tip: String::new(),
            delay_err: String::new(),
            speed_err: String::new(),
            ai_err: String::new(),
            raw_link: String::new(),
            proxy_dict: Arc::new(p),
        };
        let (yaml, _, _) = export_clash_yaml_text(&[0], std::slice::from_ref(&node));

        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            std::env::var("MIHOMO_EXE").ok().map(std::path::PathBuf::from),
            Some(manifest.join("../nodesCatch2/mihomo.exe")),
            Some(manifest.join("mihomo.exe")),
        ];
        let Some(exe) = candidates.into_iter().flatten().find(|p| p.is_file()) else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("nodescatch_export_check_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let cfg = dir.join("clash.yaml");
        std::fs::write(&cfg, &yaml).expect("写入导出配置");
        let out = std::process::Command::new(&exe)
            .arg("-t").arg("-d").arg(&dir).arg("-f").arg(&cfg)
            .output().expect("应能执行 mihomo");
        let _ = std::fs::remove_dir_all(&dir);
        let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "mihomo 校验失败: {log}");
    }

    #[test]
    fn sanitize_forces_insecure_when_enabled() {
        let mut p = base("trojan");
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("skip-cert-verify".into(), Value::Bool(false));
        let s = sanitize_mihomo_proxy(&p, "n1", true);
        assert_eq!(s.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn sanitize_wireguard_ipv6_dns_and_cert_pin() {
        let mut wg = base("wireguard");
        wg.insert("ipv6".into(), Value::String("2606:4700::1/128".into()));
        let s = sanitize_mihomo_proxy(&wg, "wg", false);
        let dns = s.get("dns").and_then(Value::as_array).cloned().unwrap_or_default();
        assert!(dns.iter().any(|v| v.as_str() == Some("2606:4700:4700::1111")), "仅 IPv6 时应补 IPv6 DNS: {dns:?}");

        let mut tr = base("trojan");
        tr.insert("password".into(), Value::String("pw".into()));
        tr.insert("x-pcs".into(), Value::String("aa".repeat(32)));
        let s = sanitize_mihomo_proxy(&tr, "t", false);
        let expected = "AA".repeat(32);
        assert_eq!(s.get("fingerprint").and_then(Value::as_str), Some(expected.as_str()));
        let mut bad = base("trojan");
        bad.insert("x-pcs".into(), Value::String("not-a-sha256".into()));
        let s = sanitize_mihomo_proxy(&bad, "t2", false);
        assert!(s.get("fingerprint").is_none(), "非法 x-pcs 不应写入 fingerprint");
    }

    #[test]
    fn singbox_applies_global_insecure() {
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("tls".into(), Value::Bool(true));
        p.insert("skip-cert-verify".into(), Value::Bool(false));
        let out = proxy_dict_to_singbox_outbound(&p, "n1", true).expect("应能转换");
        assert_eq!(out.get("tls").and_then(|t| t.get("insecure")).and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn singbox_supports_ss_obfs_plugin() {
        let mut p = base("ss");
        p.insert("cipher".into(), Value::String("aes-128-gcm".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("plugin".into(), Value::String("obfs".into()));
        p.insert("plugin-opts".into(), json!({"mode": "http", "host": "bing.com"}));
        let out = proxy_dict_to_singbox_outbound(&p, "n1", false).expect("应能转换");
        assert_eq!(out.get("plugin").and_then(Value::as_str), Some("obfs-local"));
        assert_eq!(out.get("plugin_opts").and_then(Value::as_str), Some("obfs=http;obfs-host=bing.com"));
    }

    #[test]
    fn singbox_rejects_unknown_ss_plugin() {
        let mut p = base("ss");
        p.insert("cipher".into(), Value::String("aes-128-gcm".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("plugin".into(), Value::String("unknown-plugin".into()));
        assert!(proxy_dict_to_singbox_outbound(&p, "n1", false).is_none());
    }

    #[test]
    fn singbox_keeps_hysteria2_salamander_obfs() {
        let mut p = base("hysteria2");
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("obfs".into(), Value::String("salamander".into()));
        p.insert("obfs-password".into(), Value::String("secret".into()));
        let out = proxy_dict_to_singbox_outbound(&p, "n1", false).expect("应能转换");
        let obfs = out.get("obfs").expect("obfs 不应被丢弃");
        assert_eq!(obfs.get("type").and_then(Value::as_str), Some("salamander"));
        assert_eq!(obfs.get("password").and_then(Value::as_str), Some("secret"));
    }

    #[test]
    fn wireguard_share_link_reads_preshared_key() {
        let mut p = base("wireguard");
        p.insert("private-key".into(), Value::String("priv".into()));
        p.insert("public-key".into(), Value::String("abc+def/ghi".into()));
        p.insert("preshared-key".into(), Value::String("psk+abc=".into()));
        p.insert("ip".into(), Value::String("10.0.0.2".into()));
        let link = mihomo_proxy_to_share_link(&p, "wg").expect("应能导出");
        assert!(link.contains("presharedkey=psk%2Babc%3D"), "{link}");
        assert!(link.contains("publickey=abc%2Bdef%2Fghi"), "{link}");
    }

    #[test]
    fn xray_applies_global_insecure() {
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("tls".into(), Value::Bool(true));
        let out = proxy_dict_to_xray_outbound(&p, "n1", true).expect("应能转换");
        assert_eq!(
            out.get("streamSettings").and_then(|s| s.get("tlsSettings")).and_then(|t| t.get("allowInsecure")).and_then(Value::as_bool),
            Some(true),
        );
    }

    #[test]
    fn vless_share_link_keeps_ws_and_alpn() {
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("tls".into(), Value::Bool(true));
        p.insert("network".into(), Value::String("ws".into()));
        p.insert("ws-opts".into(), json!({"path": "/ray", "headers": {"Host": "a.example.com"}}));
        p.insert("alpn".into(), json!(["h2", "http/1.1"]));
        let link = mihomo_proxy_to_share_link(&p, "n1").expect("应能导出");
        assert!(link.contains("type=ws"), "{link}");
        assert!(link.contains("alpn=h2"), "{link}");
        assert!(link.contains("path="), "{link}");
        assert!(link.contains("host=a.example.com"), "{link}");
    }

    #[test]
    fn ss_share_link_keeps_plugin() {
        let mut p = base("ss");
        p.insert("cipher".into(), Value::String("aes-128-gcm".into()));
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("plugin".into(), Value::String("obfs-local".into()));
        p.insert("plugin-opts".into(), json!({"mode": "http", "host": "bing.com"}));
        let link = mihomo_proxy_to_share_link(&p, "n1").expect("应能导出");
        assert!(link.contains("plugin=obfs-local"), "{link}");
    }

    fn opt_str(p: &IndexMap<String, Value>, k: &str) -> String {
        p.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string()
    }

    fn alpn_set(p: &IndexMap<String, Value>) -> Vec<String> {
        let mut v: Vec<String> = match p.get("alpn") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            Some(Value::String(s)) => s.split(',').map(str::to_string).collect(),
            _ => Vec::new(),
        }
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
        v.sort();
        v
    }

    #[test]
    fn protocol_share_link_roundtrip_fixture() {
        use crate::parser::parse_share_link_to_mihomo;
        let mut count = 0;
        for line in include_str!("../tools/fixtures/protocol_links.txt").lines() {
            let link = line.trim();
            if link.is_empty() || link.starts_with('#') { continue; }
            let (a, _) = parse_share_link_to_mihomo(link, true)
                .unwrap_or_else(|e| panic!("首次解析失败\n{link}\n{e}"));
            let exported = get_node_share_link(&a);
            assert!(!exported.is_empty(), "导出为空: {link}");
            let (b, _) = parse_share_link_to_mihomo(&exported, true)
                .unwrap_or_else(|e| panic!("二次解析失败\n{link}\n-> {exported}\n{e}"));

            assert_eq!(a.proto_type, b.proto_type, "协议丢失: {link}\n-> {exported}");
            assert_eq!(a.server, b.server, "服务器丢失: {link}\n-> {exported}");
            assert_eq!(a.port, b.port, "端口丢失: {link}\n-> {exported}");

            for key in ["network", "plugin", "sni"] {
                let x = opt_str(&a.proxy_dict, key);
                if !x.is_empty() {
                    assert_eq!(x, opt_str(&b.proxy_dict, key), "字段 {key} 丢失: {link}\n-> {exported}");
                }
            }
            if a.proxy_dict.get("tls").and_then(Value::as_bool).unwrap_or(false) {
                assert!(b.proxy_dict.get("tls").and_then(Value::as_bool).unwrap_or(false), "tls 丢失: {link}\n-> {exported}");
            }
            if a.proxy_dict.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) {
                assert!(b.proxy_dict.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false), "skip-cert-verify 丢失: {link}\n-> {exported}");
            }
            let a_alpn = alpn_set(&a.proxy_dict);
            if !a_alpn.is_empty() {
                assert_eq!(a_alpn, alpn_set(&b.proxy_dict), "alpn 不一致: {link}\n-> {exported}");
            }
            if let Some(ws) = a.proxy_dict.get("ws-opts").and_then(Value::as_object) {
                let b_ws = b.proxy_dict.get("ws-opts").and_then(Value::as_object)
                    .unwrap_or_else(|| panic!("ws-opts 丢失: {link}\n-> {exported}"));
                assert_eq!(
                    ws.get("path").and_then(Value::as_str).unwrap_or(""),
                    b_ws.get("path").and_then(Value::as_str).unwrap_or(""),
                    "ws path 丢失: {link}\n-> {exported}",
                );
                let a_host = ws.get("headers").and_then(|h| h.get("Host").or_else(|| h.get("host"))).and_then(Value::as_str).unwrap_or("");
                let b_host = b_ws.get("headers").and_then(|h| h.get("Host").or_else(|| h.get("host"))).and_then(Value::as_str).unwrap_or("");
                if !a_host.is_empty() {
                    assert_eq!(a_host, b_host, "ws host 丢失: {link}\n-> {exported}");
                }
            }
            if let Some(g) = a.proxy_dict.get("grpc-opts").and_then(Value::as_object) {
                let a_svc = g.get("grpc-service-name").or_else(|| g.get("serviceName")).and_then(Value::as_str).unwrap_or("");
                let b_svc = b.proxy_dict.get("grpc-opts").and_then(Value::as_object)
                    .and_then(|x| x.get("grpc-service-name").or_else(|| x.get("serviceName")))
                    .and_then(Value::as_str).unwrap_or("");
                if !a_svc.is_empty() {
                    assert_eq!(a_svc, b_svc, "grpc serviceName 丢失: {link}\n-> {exported}");
                }
            }
            count += 1;
        }
        assert!(count >= 5, "固定样本不足: {count}");
    }

    #[test]
    fn xray_outbound_tls_xhttp_wireguard_masque_fields() {
        let mut p = base("vless");
        p.insert("uuid".into(), Value::String("u".into()));
        p.insert("tls".into(), Value::Bool(true));
        p.insert("alpn".into(), json!(["h2", "http/1.1"]));
        p.insert("x-pcs".into(), Value::String("abc".into()));
        p.insert("x-vcn".into(), Value::String("vcn".into()));
        p.insert("client-fingerprint".into(), Value::String("firefox".into()));
        let out = proxy_dict_to_xray_outbound(&p, "n", false).unwrap();
        let tls = &out["streamSettings"]["tlsSettings"];
        assert_eq!(tls["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(tls["fingerprint"], "firefox");
        assert_eq!(tls["pinnedPeerCertSha256"], "abc");
        assert_eq!(tls["verifyPeerCertByName"], "vcn");

        let mut r = base("vless");
        r.insert("uuid".into(), Value::String("u".into()));
        r.insert("reality-opts".into(), json!({"public-key": "k", "short-id": "s"}));
        r.insert("x-spx".into(), Value::String("/spx".into()));
        let out = proxy_dict_to_xray_outbound(&r, "n", false).unwrap();
        assert_eq!(out["streamSettings"]["realitySettings"]["spiderX"], "/spx");

        let mut x = base("vless");
        x.insert("uuid".into(), Value::String("u".into()));
        x.insert("network".into(), Value::String("xhttp".into()));
        x.insert("xhttp-opts".into(), json!({
            "path": "/x", "x-padding-bytes": "2048",
            "reuse-settings": {"max-concurrency": 4}
        }));
        let out = proxy_dict_to_xray_outbound(&x, "n", false).unwrap();
        let extra = &out["streamSettings"]["xhttpSettings"]["extra"];
        assert_eq!(extra["xPaddingBytes"], "2048");
        assert_eq!(extra["xmux"]["maxConcurrency"], 4);

        let mut w = base("wireguard");
        w.insert("private-key".into(), Value::String("priv".into()));
        w.insert("public-key".into(), Value::String("pub".into()));
        w.insert("ip".into(), Value::String("10.0.0.2/32".into()));
        let out = proxy_dict_to_xray_outbound(&w, "n", false).unwrap();
        assert_eq!(out["protocol"], "wireguard");
        assert_eq!(out["settings"]["address"], json!(["10.0.0.2"]));
        assert_eq!(out["settings"]["peers"][0]["endpoint"], "1.2.3.4:443");

        let mut m = base("masque");
        m.insert("alpn".into(), json!(["h2"]));
        m.insert("x-pcs".into(), Value::String("pcs".into()));
        m.insert("private-key".into(), Value::String("priv".into()));
        m.insert("public-key".into(), Value::String("pub".into()));
        m.insert("ip".into(), Value::String("10.0.0.2".into()));
        let out = proxy_dict_to_xray_outbound(&m, "n", false).unwrap();
        assert_eq!(out["protocol"], "masque");
        assert_eq!(out["streamSettings"]["tlsSettings"]["alpn"], json!(["h2"]));
        assert_eq!(out["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], "pcs");
        assert_eq!(out["streamSettings"]["masqueSettings"]["warp"]["address"], json!(["10.0.0.2/32"]));
    }

    #[test]
    fn hysteria2_obfs_validation() {
        let mut p = base("hysteria2");
        p.insert("password".into(), Value::String("pw".into()));
        p.insert("obfs".into(), Value::String("salamander".into()));
        assert!(proxy_dict_to_singbox_outbound(&p, "n", false).is_none());
        assert!(proxy_dict_to_xray_outbound(&p, "n", false).is_none());
        p.insert("obfs".into(), Value::String("none".into()));
        assert!(proxy_dict_to_singbox_outbound(&p, "n", false).is_some());
        assert!(proxy_dict_to_xray_outbound(&p, "n", false).is_some());
    }

    #[test]
    fn singbox_outbound_extra_protocols_and_fields() {
        let mut s = base("socks4a");
        let out = proxy_dict_to_singbox_outbound(&s, "n", false).unwrap();
        assert_eq!(out["version"], "4a");

        s = base("tuic");
        s.insert("uuid".into(), Value::String("u".into()));
        s.insert("congestion-controller".into(), Value::String("new-reno".into()));
        s.insert("udp-relay-mode".into(), Value::String("quic".into()));
        s.insert("reduce-rtt".into(), Value::Bool(true));
        let out = proxy_dict_to_singbox_outbound(&s, "n", false).unwrap();
        assert_eq!(out["congestion_control"], "new_reno");
        assert_eq!(out["udp_relay_mode"], "quic");
        assert_eq!(out["zero_rtt_handshake"], true);

        s = base("snell");
        s.insert("psk".into(), Value::String("psk".into()));
        s.insert("version".into(), Value::from(6));
        s.insert("mode".into(), Value::String("unsafe-raw".into()));
        let out = proxy_dict_to_singbox_outbound(&s, "n", false).unwrap();
        assert_eq!(out["type"], "snell");
        assert_eq!(out["version"], 6);
        assert_eq!(out["mode"], "unsafe-raw");

        s = base("naive");
        s.insert("username".into(), Value::String("u".into()));
        s.insert("quic".into(), Value::Bool(true));
        let out = proxy_dict_to_singbox_outbound(&s, "n", false).unwrap();
        assert_eq!(out["type"], "naive");
        assert_eq!(out["quic"], true);
        assert_eq!(out["tls"], json!({"enabled": true, "server_name": "1.2.3.4"}));
    }

    #[test]
    fn singbox_endpoint_alpn_and_empty_psk() {
        let mut m = base("masque");
        m.insert("alpn".into(), json!(["h2"]));
        let out = proxy_dict_to_singbox_endpoint(&m, "n", false).unwrap();
        assert_eq!(out["tls"]["alpn"], json!(["h2"]));
        assert_eq!(out["version"], 2);
        m.insert("alpn".into(), json!(["H2", "H3"]));
        let out = proxy_dict_to_singbox_endpoint(&m, "n", false).unwrap();
        assert_eq!(out["tls"]["alpn"], json!(["h2", "h3"]));
        assert_eq!(out["version"], 3);
        m.remove("alpn");
        let out = proxy_dict_to_singbox_endpoint(&m, "n", true).unwrap();
        assert_eq!(out["tls"]["alpn"], json!(["h3"]));
        assert_eq!(out["version"], 3);
        assert_eq!(out["tls"]["insecure"], true);
        let mut w = base("wireguard");
        w.insert("private-key".into(), Value::String("priv".into()));
        w.insert("public-key".into(), Value::String("pub".into()));
        w.insert("ip".into(), Value::String("10.0.0.2".into()));
        w.insert("preshared-key".into(), Value::String("".into()));
        let out = proxy_dict_to_singbox_endpoint(&w, "n", false).unwrap();
        assert!(out["peers"][0].get("pre_shared_key").is_none());
    }
}