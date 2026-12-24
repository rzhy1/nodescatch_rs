use crate::converter::build_proxy_name_lookup;
use crate::model::NodeRecord;
use rayon::prelude::*;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const IGNORED_KEYS: &[&str] = &["name", "ps", "remark", "remarks", "x-import-id", "x-dep-only"];

fn is_ignored(key: &str) -> bool {
    IGNORED_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn is_lowercase_value_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("sni")
        || key.eq_ignore_ascii_case("servername")
        || key.eq_ignore_ascii_case("host")
}

fn normalize_server(raw: &str) -> String {
    let s = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if let Ok(ip) = s.parse::<IpAddr>() { ip.to_string() }
    else if s.is_ascii() { s.to_ascii_lowercase() }
    else { s.to_string() }
}

#[inline]
fn needs_json_escape(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\')
}

/// 绝大多数键/值是无需转义的普通文本，直接写入字节缓冲；
/// 只有含引号、反斜杠或控制字符时才退回 serde_json 做转义。
fn write_json_str(s: &str, out: &mut Vec<u8>) {
    if needs_json_escape(s) {
        let _ = serde_json::to_writer(&mut *out, s);
    } else {
        out.reserve(s.len() + 2);
        out.push(b'"');
        out.extend_from_slice(s.as_bytes());
        out.push(b'"');
    }
}

/// sni/servername/host 的 ASCII 值需要小写后再写出，同样走无转义快路径。
fn write_json_str_lower_ascii(s: &str, out: &mut Vec<u8>) {
    if !s.is_ascii() {
        write_json_str(s, out);
    } else if needs_json_escape(s) {
        let _ = serde_json::to_writer(&mut *out, &s.to_ascii_lowercase());
    } else {
        out.reserve(s.len() + 2);
        out.push(b'"');
        out.extend(s.bytes().map(|b| b.to_ascii_lowercase()));
        out.push(b'"');
    }
}

/// 指纹串通常有几百字节，标准库 HashMap 默认的 SipHash 会逐字节跑一遍，
/// 在去重这种纯哈希查找的场景里开销明显。这里换成按 8 字节分块的轻量混合：
/// 键仍是完整指纹串，哈希碰撞由 HashMap 自身的等价性比较兜底，语义不变。
const FP_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn fp_mix(mut h: u64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        h = (h.rotate_left(5) ^ w).wrapping_mul(FP_HASH_K);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(tail)).wrapping_mul(FP_HASH_K);
    }
    h
}

struct FingerprintHasher(u64);

impl Default for FingerprintHasher {
    #[inline]
    fn default() -> Self { Self(0xcbf2_9ce4_8422_2325) }
}

impl std::hash::Hasher for FingerprintHasher {
    #[inline]
    fn finish(&self) -> u64 { self.0 }
    #[inline]
    fn write(&mut self, bytes: &[u8]) { self.0 = fp_mix(self.0, bytes); }
}

type FingerprintMap = HashMap<String, usize, std::hash::BuildHasherDefault<FingerprintHasher>>;

/// 手写十进制整数输出，避免每个标量都走 serde_json 的序列化分发。
fn write_u64(mut v: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 { break; }
    }
    out.extend_from_slice(&buf[i..]);
}

fn write_i64(v: i64, out: &mut Vec<u8>) {
    if v < 0 {
        out.push(b'-');
        write_u64(v.unsigned_abs(), out);
    } else {
        write_u64(v as u64, out);
    }
}

/// 直接把 JSON 树按“键排序、忽略字段、lowercase 归一”写入字节缓冲，
/// 省掉原实现里两次整棵 Value 树的深拷贝。
fn write_canonical(value: &Value, parent_key: Option<&str>, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            // 忽略键只在顶层 canonicalize_proxy 过滤，嵌套对象中的 name/remark 等应保留
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 { out.push(b','); }
                write_json_str(k, out);
                out.push(b':');
                if let Some(v) = map.get(*k) {
                    write_canonical(v, Some(k), out);
                }
            }
            out.push(b'}');
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (i, v) in arr.iter().enumerate() {
                if i > 0 { out.push(b','); }
                write_canonical(v, parent_key, out);
            }
            out.push(b']');
        }
        Value::String(s) => {
            if parent_key.map(is_lowercase_value_key).unwrap_or(false) {
                write_json_str_lower_ascii(s, out);
            } else {
                write_json_str(s, out);
            }
        }
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Null => out.extend_from_slice(b"null"),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_u64(u, out);
            } else if let Some(i) = n.as_i64() {
                write_i64(i, out);
            } else {
                let _ = serde_json::to_writer(&mut *out, n);
            }
        }
    }
}

fn canonical_alpn(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |s: &str| {
        let t = s.trim().to_ascii_lowercase();
        if !t.is_empty() && !out.contains(&t) { out.push(t); }
    };
    match v {
        Value::String(s) => for part in s.split(',') { push(part); },
        Value::Array(a) => for x in a { if let Some(s) = x.as_str() { push(s); } },
        _ => {}
    }
    out
}

fn normalize_rate(v: &Value) -> Value {
    match v {
        Value::Number(_) => v.clone(),
        Value::String(_) => {
            let parsed = crate::parser::extract_mbps(Some(v), 0);
            if parsed > 0 { Value::from(parsed) } else { v.clone() }
        }
        _ => v.clone(),
    }
}

/// 与 Python 版 canonicalize_proxy 对齐：剔除协议默认值、统一传输层写法。
/// 返回 None 表示身份无法安全判定（例如 sni 与 servername 冲突），调用方应保留该节点。
fn is_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn canonicalize_proxy(n: &NodeRecord, proto: &str, server: &str) -> Option<Map<String, Value>> {
    let mut p: Map<String, Value> = Map::new();
    for (k, v) in n.proxy_dict.iter() {
        if is_ignored(k) || v.is_null() { continue; }
        p.insert(k.clone(), v.clone());
    }
    p.insert("type".into(), Value::String(proto.to_string()));
    p.insert("server".into(), Value::String(server.to_string()));
    p.insert("port".into(), Value::from(n.port));

    if let Some(dp) = p.get("dialer-proxy").and_then(Value::as_str).map(str::trim).map(str::to_string) {
        if dp.is_empty() { p.remove("dialer-proxy"); } else { p.insert("dialer-proxy".into(), Value::String(dp)); }
    }

    // sni 与 servername 同时存在且不一致时，无法判断哪个才是真实身份
    let sni_val = p.remove("sni").and_then(|v| v.as_str().map(str::trim).map(str::to_string));
    let srv_val = p.remove("servername").and_then(|v| v.as_str().map(str::trim).map(str::to_string));
    let mut candidates: Vec<String> = Vec::new();
    for c in [sni_val, srv_val].into_iter().flatten().filter(|s| !s.is_empty()) {
        let c = normalize_server(&c);
        if !candidates.contains(&c) { candidates.push(c); }
    }
    if candidates.len() > 1 { return None; }
    if let Some(s) = candidates.into_iter().next() { p.insert("sni".into(), Value::String(s)); }

    if let Some(v) = p.get("alpn").cloned() {
        let list = canonical_alpn(&v);
        if list.is_empty() { p.remove("alpn"); } else { p.insert("alpn".into(), Value::Array(list.into_iter().map(Value::String).collect())); }
    }
    if let Some(fp) = p.get("client-fingerprint").and_then(Value::as_str).map(str::trim).map(str::to_ascii_lowercase) {
        if fp.is_empty() { p.remove("client-fingerprint"); } else { p.insert("client-fingerprint".into(), Value::String(fp)); }
    }

    if let Some(Value::Object(r)) = p.get("reality-opts").cloned() {
        let mut r = r;
        let sid_empty = r.get("short-id").and_then(Value::as_str).map(|s| s.trim().is_empty()).unwrap_or(true);
        if sid_empty { r.remove("short-id"); }
        p.insert("reality-opts".into(), Value::Object(r));
        if proto == "vless" { p.insert("tls".into(), Value::Bool(true)); }
    }

    match proto {
        "ss" => {
            if let Some(c) = p.get("cipher").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
                p.insert("cipher".into(), Value::String(if c == "chacha20-poly1305" { "chacha20-ietf-poly1305".into() } else { c }));
            }
        }
        "vmess" => {
            let aid = p.get("alterId").and_then(|v| v.as_i64()).unwrap_or(0);
            let aid_str_zero = p.get("alterId").and_then(Value::as_str).map(|s| s.trim() == "0").unwrap_or(false);
            if aid == 0 || aid_str_zero { p.remove("alterId"); }
            if p.get("cipher").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("auto")).unwrap_or(true) {
                p.remove("cipher");
            }
            if !p.get("tls").and_then(Value::as_bool).unwrap_or(false) { p.remove("tls"); }
        }
        "vless" => {
            if p.get("encryption").and_then(Value::as_str).map(|s| {
                let t = s.trim();
                t.is_empty() || t.eq_ignore_ascii_case("none")
            }).unwrap_or(true) {
                p.remove("encryption");
            }
            if !p.get("tls").and_then(Value::as_bool).unwrap_or(false) && !p.contains_key("reality-opts") {
                p.remove("tls");
            }
        }
        "trojan" => { p.remove("tls"); }
        "hysteria" => {
            if p.get("protocol").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("udp")).unwrap_or(true) {
                p.remove("protocol");
            }
            for k in ["up", "down"] {
                if let Some(v) = p.get(k).cloned() { p.insert(k.into(), normalize_rate(&v)); }
                else { p.insert(k.into(), Value::from(50)); }
            }
        }
        "tuic" => {
            if p.get("congestion-controller").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("bbr")).unwrap_or(true) {
                p.remove("congestion-controller");
            }
            if p.get("udp-relay-mode").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("native")).unwrap_or(true) {
                p.remove("udp-relay-mode");
            }
        }
        "wireguard" => {
            let mut addrs: Vec<String> = Vec::new();
            let push = |raw: &str, addrs: &mut Vec<String>| {
                let k = crate::parser::wireguard_address_key(raw, true);
                if !k.is_empty() && !addrs.contains(&k) { addrs.push(k); }
            };
            if let Some(arr) = p.get("x-addresses").and_then(Value::as_array) {
                for v in arr { if let Some(s) = v.as_str() { push(s, &mut addrs); } }
            } else {
                for k in ["ip", "ipv6"] {
                    if let Some(s) = p.get(k).and_then(Value::as_str) {
                        for part in s.split(',') { push(part, &mut addrs); }
                    }
                }
            }
            addrs.sort_unstable();
            p.insert("x-addresses".into(), Value::Array(addrs.into_iter().map(Value::String).collect()));
            p.remove("ip");
            p.remove("ipv6");
        }
        "mieru" => {
            // 与 Python 版一致：单绑定的 x-port-bindings 与 port/x-port-range 重复时去冗余
            if let Some(Value::Array(xb)) = p.get("x-port-bindings") {
                if xb.len() == 1 {
                    if let Some(b0) = xb[0].as_object() {
                        let t0 = p.get("transport").and_then(Value::as_str).map(str::trim)
                            .filter(|s| !s.is_empty()).unwrap_or("TCP").to_ascii_uppercase();
                        let bproto = b0.get("protocol").and_then(Value::as_str).map(str::trim)
                            .unwrap_or("").to_ascii_uppercase();
                        if bproto == t0 {
                            let range = p.get("x-port-range").and_then(Value::as_str).map(str::trim)
                                .filter(|s| !s.is_empty());
                            let drop_xb = match range {
                                Some(r) => b0.get("portRange").and_then(Value::as_str).map(str::trim) == Some(r),
                                None => b0.get("port").and_then(Value::as_i64) == p.get("port").and_then(Value::as_i64),
                            };
                            if drop_xb { p.remove("x-port-bindings"); }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if matches!(proto, "vmess" | "vless" | "trojan") {
        let raw_net = p.get("network").and_then(Value::as_str).unwrap_or("tcp");
        let (mut net, _) = crate::parser::clean_net_name(raw_net, "tcp");
        if net == "kcp" { net = "mkcp".into(); }
        if let Some(k) = p.remove("kcp-opts") { p.entry("mkcp-opts").or_insert(k); }
        if net == "ws" {
            let upgrade = p.get("ws-opts").and_then(Value::as_object)
                .and_then(|w| w.get("v2ray-http-upgrade")).and_then(Value::as_bool).unwrap_or(false);
            if upgrade {
                if let Some(Value::Object(ws)) = p.remove("ws-opts") {
                    let mut hu = Map::new();
                    hu.insert("path".into(), ws.get("path").cloned().unwrap_or_else(|| Value::String("/".into())));
                    let host = ws.get("headers").and_then(Value::as_object)
                        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                        .and_then(|v| match v {
                            Value::String(s) => Some(s.trim().to_string()),
                            Value::Array(a) => a.first().and_then(Value::as_str).map(|s| s.trim().to_string()),
                            _ => None,
                        });
                    if let Some(h) = host.filter(|s| !s.is_empty()) { hu.insert("host".into(), Value::String(h)); }
                    p.insert("httpupgrade-opts".into(), Value::Object(hu));
                }
                net = "httpupgrade".into();
            }
        }
        if net.is_empty() || net == "tcp" { p.remove("network"); } else { p.insert("network".into(), Value::String(net.clone())); }
        match net.as_str() {
            "ws" => {
                if let Some(Value::Object(mut ws)) = p.get("ws-opts").cloned() {
                    let path = ws.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
                    ws.insert("path".into(), Value::String(path.into()));
                    let drop_ed = match ws.get("max-early-data") {
                        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) == 0,
                        Some(Value::String(s)) => s.trim() == "0",
                        Some(Value::Null) | None => true,
                        _ => false,
                    };
                    if drop_ed { ws.remove("max-early-data"); }
                    if let Some(Value::Object(h)) = ws.get("headers").cloned() {
                        let mut nh = Map::new();
                        for (k, v) in h {
                            let val = match v { Value::String(s) => s.trim().to_string(), other => other.to_string() };
                            if !val.is_empty() { nh.insert(k.to_ascii_lowercase(), Value::String(val)); }
                        }
                        if nh.is_empty() { ws.remove("headers"); } else { ws.insert("headers".into(), Value::Object(nh)); }
                    }
                    p.insert("ws-opts".into(), Value::Object(ws));
                }
            }
            "httpupgrade" => {
                if let Some(Value::Object(mut hu)) = p.get("httpupgrade-opts").cloned() {
                    let path = hu.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
                    hu.insert("path".into(), Value::String(path.into()));
                    let empty_host = hu.get("host").and_then(Value::as_str).map(|s| s.trim().is_empty()).unwrap_or(false);
                    if empty_host { hu.remove("host"); }
                    p.insert("httpupgrade-opts".into(), Value::Object(hu));
                }
            }
            "h2" => {
                if let Some(Value::Object(mut h2)) = p.get("h2-opts").cloned() {
                    let path = h2.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
                    h2.insert("path".into(), Value::String(path.into()));
                    if let Some(Value::String(s)) = h2.get("host").cloned() {
                        let list: Vec<Value> = s.split(',').map(str::trim).filter(|x| !x.is_empty())
                            .map(|x| Value::String(x.to_string())).collect();
                        h2.insert("host".into(), Value::Array(list));
                    }
                    p.insert("h2-opts".into(), Value::Object(h2));
                }
            }
            "http" => {
                if let Some(Value::Object(mut ho)) = p.get("http-opts").cloned() {
                    let paths: Vec<Value> = match ho.get("path") {
                        Some(Value::String(s)) => vec![Value::String(s.clone())],
                        Some(Value::Array(a)) => a.clone(),
                        _ => vec![Value::String("/".into())],
                    };
                    ho.insert("path".into(), Value::Array(paths));
                    if let Some(Value::Object(h)) = ho.get("headers").cloned() {
                        let mut nh = Map::new();
                        for (k, v) in h {
                            let list: Vec<Value> = match v {
                                Value::String(s) => vec![Value::String(s)],
                                Value::Array(a) => a,
                                _ => Vec::new(),
                            };
                            if !list.is_empty() { nh.insert(k.to_ascii_lowercase(), Value::Array(list)); }
                        }
                        if nh.is_empty() { ho.remove("headers"); } else { ho.insert("headers".into(), Value::Object(nh)); }
                    }
                    p.insert("http-opts".into(), Value::Object(ho));
                }
            }
            "xhttp" => {
                if let Some(xh_val @ Value::Object(_)) = p.get("xhttp-opts").cloned() {
                    // 与 Python 版一致：按 Mihomo 形态归一（extra 展开为 kebab-case 字段、
                    // 0 值忽略、数值/字符串统一），使分享链接导入与 Clash 配置导入的等价节点
                    // 得到同一指纹，避免漏去重。
                    let mut xh = match crate::converter::mihomo_xhttp_opts(&xh_val) {
                        Value::Object(m) => m,
                        _ => Map::new(),
                    };
                    let path = xh.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
                    xh.insert("path".into(), Value::String(path.into()));
                    xh.remove("x-extra-types");
                    // Mihomo 没有对应字段的 Xray extra（如 downloadSettings）也参与指纹，
                    // 否则仅该项不同的节点会被误合并。
                    if let Some(extra) = xh_val.get("extra").and_then(Value::as_object) {
                        const MAPPED: &[&str] = &[
                            "headers", "noGRPCHeader", "xPaddingBytes",
                            "scMaxEachPostBytes", "scMinPostsIntervalMs", "xmux",
                        ];
                        let mut unmapped = Map::new();
                        for (k, v) in extra {
                            if !MAPPED.contains(&k.as_str()) && !is_empty_json_value(v) {
                                unmapped.insert(k.clone(), v.clone());
                            }
                        }
                        if let Some(xmux) = extra.get("xmux").and_then(Value::as_object) {
                            const KNOWN_XMUX: &[&str] = &[
                                "maxConcurrency", "maxConnections", "cMaxReuseTimes",
                                "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod",
                            ];
                            let mut ux = Map::new();
                            for (k, v) in xmux {
                                if !KNOWN_XMUX.contains(&k.as_str()) { ux.insert(k.clone(), v.clone()); }
                            }
                            if !ux.is_empty() { unmapped.insert("xmux".into(), Value::Object(ux)); }
                        }
                        if !unmapped.is_empty() { xh.insert("x-extra-unmapped".into(), Value::Object(unmapped)); }
                    }
                    p.insert("xhttp-opts".into(), Value::Object(xh));
                }
            }
            "xdrive" => {
                // 与 Python 版一致：xdrive-opts 原样参与指纹（write_canonical 递归按键排序，
                // 数组保持原序）。service / remoteFolder 大小写敏感，secrets 顺序敏感，
                // 故不做小写化或重排，避免与 Python 去重结果产生分歧。
            }
            _ => {}
        }
    }
    Some(p)
}

/// 同名前置可能对应多个节点；只有配置完全一致时才允许安全选择第一个。
fn build_multi_lookup(
    nodes: &[NodeRecord],
) -> (HashMap<String, Vec<usize>>, HashMap<(String, String), Vec<usize>>) {
    let mut global: HashMap<String, Vec<usize>> = HashMap::new();
    let mut scoped: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
        let pname = n.proxy_dict.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let nname = Some(n.name.trim()).filter(|s| !s.is_empty());
        for name in if pname == nname { [pname, None] } else { [pname, nname] }.into_iter().flatten() {
            global.entry(name.to_string()).or_default().push(idx);
            if !scope.is_empty() {
                scoped.entry((scope.clone(), name.to_string())).or_default().push(idx);
            }
        }
    }
    (global, scoped)
}

fn resolve_dialer_index(
    node: &NodeRecord,
    dialer: &str,
    nodes: &[NodeRecord],
    lookup: &(HashMap<String, Vec<usize>>, HashMap<(String, String), Vec<usize>>),
) -> Option<usize> {
    let scope = node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
    let list = if scope.is_empty() {
        lookup.0.get(dialer)
    } else {
        lookup.1.get(&(scope.to_string(), dialer.to_string()))
    }?;
    if list.is_empty() { return None; }
    if list.len() > 1 {
        // 同名不同配置视为歧义，不能静默选择第一个
        let sig = |i: usize| -> Option<Vec<(String, Value)>> {
            let p = &nodes.get(i)?.proxy_dict;
            let mut v: Vec<(String, Value)> = p.iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("name") && !k.eq_ignore_ascii_case("x-import-id"))
                .map(|(k, val)| (k.clone(), val.clone()))
                .collect();
            v.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            Some(v)
        };
        let first = sig(list[0])?;
        if !list[1..].iter().all(|&i| sig(i).as_ref() == Some(&first)) {
            return None;
        }
    }
    Some(list[0])
}

const MAX_FINGERPRINT_DEPTH: usize = 128;

fn compute_fingerprint(
    idx: usize, nodes: &[NodeRecord],
    lookup: &(HashMap<String, Vec<usize>>, HashMap<(String, String), Vec<usize>>),
    visiting: &mut Vec<usize>,
    cache: Option<&Mutex<HashMap<usize, Option<String>>>>,
    depth: usize,
) -> Option<String> {
    if depth > MAX_FINGERPRINT_DEPTH { return None; }
    if let Some(c) = cache {
        if let Ok(g) = c.lock() {
            if let Some(v) = g.get(&idx) { return v.clone(); }
        }
    }
    let n = nodes.get(idx)?;
    let mut proto = n.proto_type.trim().to_ascii_lowercase();
    if proto == "socks" { proto = "socks5".into(); }
    let server = normalize_server(&n.server);
    // 缺少协议/服务器/端口属于残缺节点：原版 py 工具会直接保留、不参与去重。
    if proto.is_empty() || server.is_empty() || n.port == 0 { return None; }
    let mut map = canonicalize_proxy(n, &proto, &server)?;
    if let Some(dp) = map.get("dialer-proxy").and_then(Value::as_str).map(str::trim).map(str::to_string) {
        if !dp.is_empty() {
            let d_i = resolve_dialer_index(n, &dp, nodes, lookup)?;
            if d_i == idx || visiting.contains(&d_i) { return None; }
            visiting.push(idx);
            let dep_fp = compute_fingerprint(d_i, nodes, lookup, visiting, cache, depth + 1);
            visiting.pop();
            let dep_fp = dep_fp?;
            map.remove("dialer-proxy");
            map.insert("x-dialer-fp".into(), Value::String(dep_fp));
        }
    }

    let mut entries: Vec<(String, Value)> = map.into_iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::with_capacity(256);
    out.push(b'{');
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 { out.push(b','); }
        write_json_str(k, &mut out);
        out.push(b':');
        write_canonical(v, Some(k), &mut out);
    }
    out.push(b'}');
    let fp = String::from_utf8(out).ok();
    if let Some(c) = cache {
        if let Ok(mut g) = c.lock() {
            g.insert(idx, fp.clone());
        }
    }
    fp
}

pub fn deduplicate_nodes(nodes: &mut Vec<NodeRecord>, visible_indices: &[usize]) -> usize {
    if nodes.is_empty() || visible_indices.is_empty() { return 0; }
    // 可见性用位图而非 HashSet：并行阶段每个节点都要判断，省掉哈希开销
    let mut visible = vec![false; nodes.len()];
    for &i in visible_indices {
        if let Some(slot) = visible.get_mut(i) { *slot = true; }
    }
    // 只有存在 dialer-proxy 时才需要构建名称查找表；绝大多数订阅没有依赖节点
    let any_dialer = nodes.iter().any(|n| {
        n.proxy_dict.get("dialer-proxy").and_then(Value::as_str)
            .map(|s| !s.trim().is_empty()).unwrap_or(false)
    });
    let (global_map, scoped_map) = if any_dialer {
        build_multi_lookup(nodes)
    } else {
        (HashMap::new(), HashMap::new())
    };
    let lookup = (global_map, scoped_map);

    // 无链式依赖时不存在重复计算，跳过全局缓存，省掉每节点两次加锁
    let cache: Mutex<HashMap<usize, Option<String>>> = Mutex::new(HashMap::new());
    let cache_ref = if any_dialer { Some(&cache) } else { None };
    let fps: Vec<Option<String>> = (0..nodes.len()).into_par_iter().map(|i| {
        if !visible[i] { return None; }
        let mut visiting = Vec::new();
        compute_fingerprint(i, nodes, &lookup, &mut visiting, cache_ref, 0)
    }).collect();

    let mut fps = fps;
    let mut seen: FingerprintMap = HashMap::with_capacity_and_hasher(
        visible_indices.len(),
        std::hash::BuildHasherDefault::default(),
    );
    let mut removed_flags = vec![false; nodes.len()];
    let mut remapped_global: HashMap<String, (String, String)> = HashMap::new();
    let mut remapped_scoped: HashMap<(String, String), (String, String)> = HashMap::new();
    let mut removed = 0usize;

    // 依赖引用表：用于“保留节点名为空”或“重映射目标不唯一”时拒绝删除，避免断链/误改下游
    let mut refs_by_target: HashMap<usize, Vec<usize>> = HashMap::new();
    if any_dialer {
        for (ref_idx, n) in nodes.iter().enumerate() {
            let dp = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
            if dp.is_empty() { continue; }
            if let Some(target) = resolve_dialer_index(n, dp, nodes, &lookup) {
                refs_by_target.entry(target).or_default().push(ref_idx);
            }
        }
    }

    // 按当前表格顺序（visible_indices）决定保留代表：排序后保留排在前面的节点（与 Python 版一致）。
    // 直接 take 指纹，命中时无需再 clone 一份字符串。
    for &idx in visible_indices {
        let Some(fp) = fps.get_mut(idx).and_then(|slot| slot.take()) else { continue; };
        let Some(n) = nodes.get(idx) else { continue; };
        if let Some(&kept_idx) = seen.get(fp.as_str()) {
            let kept_node = &nodes[kept_idx];
            // 保留节点名为空时无法把下游引用重映射到它，宁可保留重复（与 Python 版一致）
            if any_dialer {
                let refs = refs_by_target.get(&idx);
                let has_refs = refs.map(|r| !r.is_empty()).unwrap_or(false);
                if kept_node.name.trim().is_empty() && has_refs { continue; }
                // 删除前校验每个下游引用按保留节点名解析时仍唯一指向 kept_idx，
                // 否则重映射会静默劫持或产生同名歧义（与 Python 版一致）
                if let Some(refs) = refs {
                    let kept_name = kept_node.name.trim();
                    let mut safe = true;
                    for &ref_idx in refs {
                        if ref_idx == kept_idx { continue; }
                        let Some(ref_node) = nodes.get(ref_idx) else { continue; };
                        let scope = ref_node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
                        let cands = if scope.is_empty() {
                            lookup.0.get(kept_name)
                        } else {
                            lookup.1.get(&(scope.to_string(), kept_name.to_string()))
                        };
                        if !matches!(cands, Some(list) if list.len() == 1 && list[0] == kept_idx) {
                            safe = false;
                            break;
                        }
                    }
                    if !safe { continue; }
                }
            }
            if any_dialer {
                let kept_scope = kept_node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
                let rem_scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
                if !kept_node.name.is_empty() && !n.name.is_empty() {
                    if !rem_scope.is_empty() { remapped_scoped.insert((rem_scope, n.name.clone()), (kept_node.name.clone(), kept_scope)); }
                    else { remapped_global.insert(n.name.clone(), (kept_node.name.clone(), kept_scope)); }
                }
            }
            removed_flags[idx] = true;
            removed += 1;
        } else {
            seen.insert(fp, idx);
        }
    }
    // 保持原存储顺序，隐藏节点与保留的代表节点原位不动
    let mut kept: Vec<NodeRecord> = std::mem::take(nodes).into_iter().enumerate()
        .filter_map(|(i, n)| if removed_flags.get(i).copied().unwrap_or(false) { None } else { Some(n) })
        .collect();
    if any_dialer && (!remapped_global.is_empty() || !remapped_scoped.is_empty()) {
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
                // 同作用域内已有同名目标时只能按作用域匹配，避免误改未删除节点的链式代理；
                // 仅当作用域内本就没有该目标（依赖全局）时才回退到全局重映射。
                let scoped_has = !scope.is_empty()
                    && lookup.1.contains_key(&(scope.clone(), dp.clone()));
                let mapped = if scoped_has {
                    remap.get(&(scope.clone(), dp.clone())).cloned()
                } else {
                    remap.get(&(scope.clone(), dp.clone()))
                        .or_else(|| remap.get(&(String::new(), dp.clone())))
                        .cloned()
                };
                let Some((new_dp, new_scope)) = mapped else { continue; };
                if new_scope != scope {
                    if new_scope.is_empty() { Arc::make_mut(&mut n.proxy_dict).shift_remove("x-import-id"); }
                    else { Arc::make_mut(&mut n.proxy_dict).insert("x-import-id".into(), Value::String(new_scope.clone())); }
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
                    Arc::make_mut(&mut n.proxy_dict).insert("dialer-proxy".into(), Value::String(new_dp));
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
                && scoped_map.get(&(sc.to_string(), dp.to_string())).copied().flatten()
                    .map(|i| removed_indices.contains(&i)).unwrap_or(false)
            { cnt += 1; }
        } else if !kept_global.contains(dp)
            && global_map.get(dp).copied().flatten()
                .map(|i| removed_indices.contains(&i)).unwrap_or(false)
        { cnt += 1; }
    }
    cnt
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_share_link_to_mihomo;
    use std::collections::BTreeMap;

    fn node(link: &str, scope: &str, dialer: Option<&str>) -> NodeRecord {
        let (mut n, _) = parse_share_link_to_mihomo(link, false).expect("链接应能解析");
        if !scope.is_empty() {
            Arc::make_mut(&mut n.proxy_dict).insert("x-import-id".into(), Value::String(scope.into()));
        }
        if let Some(d) = dialer {
            Arc::make_mut(&mut n.proxy_dict).insert("dialer-proxy".into(), Value::String(d.into()));
        }
        n
    }

    #[test]
    #[ignore]
    fn measure_sample_dedup() {
        let raw = std::fs::read_to_string("sub_merge_base64.txt").expect("样本文件不存在");
        let (mut nodes, _providers, stats) = crate::parser::parse_content_to_nodes(&raw, false);
        println!(
            "raw={} parsed={} invalid={} unsupported={}",
            stats.raw_records, nodes.len(), stats.invalid, stats.unsupported
        );
        let idx: Vec<usize> = (0..nodes.len()).collect();
        let removed = deduplicate_nodes(&mut nodes, &idx);
        println!("removed={removed} kept={}", nodes.len());
    }

    #[test]
    fn xhttp_extra_normalized_like_clash_form() {
        // 分享链接形态（extra 内嵌 Xray camelCase）应与 Clash 形态（Mihomo kebab-case）指纹一致
        let mut a = node("vless://u@1.2.3.4:443?encryption=none&security=tls&type=xhttp#A", "", None);
        a.proxy_dict = Arc::new({
            let mut m = (*a.proxy_dict).clone();
            m.insert(
                "xhttp-opts".into(),
                serde_json::json!({
                    "path": "/x", "mode": "auto",
                    "extra": {"xPaddingBytes": 2048, "scMinPostsIntervalMs": 0}
                }),
            );
            m
        });
        let mut b = a.clone();
        b.name = "B".into();
        if let Some(p) = Arc::make_mut(&mut b.proxy_dict).get_mut("name") { *p = Value::String("B".into()); }
        Arc::make_mut(&mut b.proxy_dict).insert(
            "xhttp-opts".into(),
            serde_json::json!({"path": "/x", "mode": "auto", "x-padding-bytes": "2048"}),
        );
        // 未映射 extra 不同则不能合并
        let mut c = a.clone();
        c.name = "C".into();
        Arc::make_mut(&mut c.proxy_dict).insert(
            "xhttp-opts".into(),
            serde_json::json!({"path": "/x", "mode": "auto", "extra": {"downloadSettings": {"address": "d.example.com"}}}),
        );
        let mut nodes = vec![a, b, c];
        let removed = deduplicate_nodes(&mut nodes, &[0, 1, 2]);
        assert_eq!(removed, 1, "等价 XHTTP 节点应合并，未映射 extra 不同应保留");
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().any(|n| n.name == "C"));
    }

    #[test]
    fn mieru_single_binding_dedup() {
        // 分享链接导入总带单绑定 x-port-bindings；Clash 配置通常没有，二者应视为同一节点
        let a = node("mieru://user:pass@1.2.3.4:443?port=443&protocol=TCP#A", "", None);
        let mut b = a.clone();
        b.name = "B".into();
        if let Some(p) = Arc::make_mut(&mut b.proxy_dict).get_mut("name") { *p = Value::String("B".into()); }
        Arc::make_mut(&mut b.proxy_dict).shift_remove("x-port-bindings");
        let mut nodes = vec![a, b];
        let removed = deduplicate_nodes(&mut nodes, &[0, 1]);
        assert_eq!(removed, 1);
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn keeps_representative_in_visible_order() {
        // 表格顺序优先：可见顺序把 B 排在前面时应保留 B（与 Python 版一致）
        let a = node("trojan://pw@1.2.3.4:443#A", "", None);
        let mut b = a.clone();
        b.name = "B".into();
        if let Some(p) = Arc::make_mut(&mut b.proxy_dict).get_mut("name") { *p = Value::String("B".into()); }
        let mut nodes = vec![a, b];
        let removed = deduplicate_nodes(&mut nodes, &[1, 0]);
        assert_eq!(removed, 1);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "B");
    }

    #[test]
    fn empty_kept_name_keeps_duplicate_with_dependent() {
        // 保留代表名为空时无法重映射下游，应保留重复节点
        let mut a = node("trojan://pw@1.2.3.4:443#A", "", None);
        a.name = String::new();
        a.proxy_dict = Arc::new({ let mut m = (*a.proxy_dict).clone(); m.insert("name".into(), Value::String(String::new())); m });
        let mut b = node("trojan://pw@1.2.3.4:443#B", "", None);
        b.name = "B".into();
        b.proxy_dict = Arc::new({ let mut m = (*b.proxy_dict).clone(); m.insert("name".into(), Value::String("B".into())); m });
        let c = node("trojan://pw@1.2.3.5:443#C", "", Some("B"));
        let mut nodes = vec![a, b, c];
        let removed = deduplicate_nodes(&mut nodes, &[0, 1, 2]);
        assert_eq!(removed, 0);
        assert_eq!(nodes.len(), 3);
    }

    #[test]
    fn cross_scope_remap_does_not_hijack_scoped_dependent() {
        // 全局 B 被去重迁到 A(imp_A)，但 X(imp_B) 依赖的是同作用域的 B2，不应被改写到 imp_A
        let mut nodes = vec![
            node("trojan://pw@1.2.3.4:443#A", "imp_A", None),
            node("trojan://pw@1.2.3.4:443#B", "", None),
            node("trojan://pw@1.2.3.5:443#B", "imp_B", None),
            node("trojan://pw@1.2.3.6:443#X", "imp_B", Some("B")),
        ];
        let removed = deduplicate_nodes(&mut nodes, &[0, 1, 2, 3]);
        assert_eq!(removed, 1);
        let x = nodes.iter().find(|n| n.name == "X").expect("X 应保留");
        assert_eq!(x.proxy_dict.get("dialer-proxy").and_then(Value::as_str), Some("B"));
        assert_eq!(x.proxy_dict.get("x-import-id").and_then(Value::as_str), Some("imp_B"));
    }

    #[test]
    fn cross_scope_dedup_keeps_chain_intact() {
        // A(imp_A) 与 B(全局) 完全重复；C(imp_B) 依赖 B，D(imp_B) 依赖 C。
        // B 被去重后 C 会被迁入 imp_A，D 必须跟着 C 一起迁移，否则 D 找不到前置（BUG-07）。
        let mut nodes = vec![
            node("trojan://pw@1.2.3.4:443#A", "imp_A", None),
            node("trojan://pw@1.2.3.4:443#B", "", None),
            node("trojan://pw@1.2.3.5:443#C", "imp_B", Some("B")),
            node("trojan://pw@1.2.3.6:443#D", "imp_B", Some("C")),
        ];
        let removed = deduplicate_nodes(&mut nodes, &[0, 1, 2, 3]);
        assert_eq!(removed, 1);
        let c = nodes.iter().find(|n| n.name == "C").expect("C 应保留");
        let d = nodes.iter().find(|n| n.name == "D").expect("D 应保留");
        assert_eq!(c.proxy_dict.get("dialer-proxy").and_then(Value::as_str), Some("A"));
        assert_eq!(c.proxy_dict.get("x-import-id").and_then(Value::as_str), Some("imp_A"));
        assert_eq!(d.proxy_dict.get("dialer-proxy").and_then(Value::as_str), Some("C"));
        assert_eq!(
            d.proxy_dict.get("x-import-id").and_then(Value::as_str),
            Some("imp_A"),
            "D 必须跟随 C 迁移到同一作用域"
        );
    }

    // 重构前的指纹实现，仅用于等价性校验
    fn legacy_canon(v: &Value, parent: Option<&str>) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, val) in map {
                    if IGNORED_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                        continue;
                    }
                    sorted.insert(k.clone(), legacy_canon(val, Some(k.as_str())));
                }
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(arr) => Value::Array(arr.iter().map(|x| legacy_canon(x, parent)).collect()),
            Value::String(s) => {
                if matches!(parent.map(|k| k.to_ascii_lowercase()).as_deref(), Some("sni" | "servername" | "host"))
                    && s.is_ascii()
                {
                    Value::String(s.to_ascii_lowercase())
                } else {
                    Value::String(s.clone())
                }
            }
            other => other.clone(),
        }
    }

    #[test]
    fn canonical_fingerprint_matches_serde_json() {
        let nodes = vec![
            node("trojan://pw@1.2.3.4:443?security=tls&sni=A.Example.com&alpn=h2,http/1.1#A", "imp_A", None),
            node("trojan://pw@1.2.3.4:443?security=tls&sni=a.example.com&alpn=H2,HTTP%2F1.1#B", "", None),
            node(
                "vless://u@1.2.3.5:443?encryption=none&security=tls&sni=x.com&type=ws&path=%2Fray&host=Host.Example.com#C",
                "imp_B",
                None,
            ),
            node("ss://YWVzLTEyOC1nY206cHc=@1.2.3.6:8388#D", "", None),
        ];
        let lookup = build_multi_lookup(&nodes);
        for i in 0..nodes.len() {
            let n = &nodes[i];
            let mut proto = n.proto_type.trim().to_ascii_lowercase();
            if proto == "socks" { proto = "socks5".into(); }
            let server = normalize_server(&n.server);
            let map = canonicalize_proxy(n, &proto, &server).expect("应能规范化");
            let expected = serde_json::to_string(&legacy_canon(&Value::Object(map), None)).unwrap();
            let mut v = Vec::new();
            let cache = Mutex::new(HashMap::new());
            assert_eq!(
                compute_fingerprint(i, &nodes, &lookup, &mut v, Some(&cache), 0),
                Some(expected),
                "节点 {i} 的快速序列化结果与 serde_json 不一致"
            );
        }
    }
}

