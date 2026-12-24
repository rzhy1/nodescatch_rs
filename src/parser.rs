use crate::model::{NodeRecord, ParseSample, ParseStats, ProviderItem};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn has_share_scheme(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)([A-Za-z][A-Za-z0-9+.-]*)://").unwrap())
        .is_match(text)
}

/// 仅匹配实际代理分享协议（排除 http/https 网页链接），用于 HTML 错误页识别。
pub fn has_proxy_scheme(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:^|[^A-Za-z0-9+.-])(?:vmess|vless|trojan|ss|ssr|tuic|socks5?|hysteria2?|hy2|anytls|wireguard|naive(?:\+https|\+quic)?|mierus?|masque)://").unwrap())
        .is_match(text)
}

pub fn has_clash_top_key(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^(?:proxies|proxy-providers)\s*:(?:\s|$|#)").unwrap())
        .is_match(text)
}

/// 分享链接里的 base64 段通常是规整的 ASCII，无需清洗即可直接解码。
/// 只有含 '-'、'_' 或空白时才分配新串做归一。
fn base64_clean(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c == '-' || c == '_' || c.is_whitespace()) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                _ => c,
            })
            .collect(),
    )
}

/// 补齐到 4 的倍数后解码；无填充时直接借用原串，避免额外分配。
fn base64_decode_padded(cleaned: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let pad = (4 - cleaned.len() % 4) % 4;
    if pad == 0 {
        return STANDARD.decode(cleaned.as_bytes());
    }
    let mut buf = Vec::with_capacity(cleaned.len() + pad);
    buf.extend_from_slice(cleaned.as_bytes());
    buf.resize(cleaned.len() + pad, b'=');
    STANDARD.decode(&buf)
}

pub fn base64_decode(s: &str) -> String {
    let cleaned = base64_clean(s);
    if cleaned.is_empty() {
        return String::new();
    }
    match base64_decode_padded(&cleaned) {
        Ok(b) => String::from_utf8(b)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        Err(_) => String::new(),
    }
}

pub fn base64_decode_strict(s: &str) -> String {
    let cleaned = base64_clean(s);
    if cleaned.is_empty() {
        return String::new();
    }
    base64_decode_padded(&cleaned)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

pub fn base64_encode(s: &str) -> String {
    STANDARD.encode(s.as_bytes())
}

pub fn base64_encode_urlsafe_nopad(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s.as_bytes())
}

pub fn valid_port(port: i64) -> bool {
    (1..=65535).contains(&port)
}

/// 查询参数里的布尔值（1/true[/yes]）：大小写不敏感，直接比较避免每次分配小写串。
fn param_is_true(v: &str) -> bool {
    v.eq_ignore_ascii_case("1") || v.eq_ignore_ascii_case("true")
}

fn param_is_true_yes(v: &str) -> bool {
    param_is_true(v) || v.eq_ignore_ascii_case("yes")
}

/// 严格解析端口：整数/纯数字字符串走快路径，拒绝 bool、小数和带字母的字符串。
pub(crate) fn parse_port_value_strict(val: Option<&Value>) -> Option<i64> {
    match val? {
        Value::Bool(_) => None,
        Value::Number(n) => {
            if !(n.is_i64() || n.is_u64()) { return None; }
            let p = n.as_i64()?;
            if (1..=65535).contains(&p) { Some(p) } else { None }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) { return None; }
            let p = t.parse::<i64>().ok()?;
            if (1..=65535).contains(&p) { Some(p) } else { None }
        }
        _ => None,
    }
}

/// 规范化 Clash/Mihomo YAML 节点（与 Python 版 normalize_yaml_proxy 对齐）。
fn normalize_yaml_proxy(mut p: IndexMap<String, Value>) -> IndexMap<String, Value> {
    let mut t = p.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if t == "https" {
        // Mihomo/Clash 没有独立的 https 类型，统一为 http + TLS
        t = "http".into();
        p.insert("tls".into(), Value::Bool(true));
    }
    if t == "socks" { t = "socks5".into(); }
    p.insert("type".into(), Value::String(t.clone()));
    if t == "wireguard" {
        if let Some(v) = p.get("pre-shared-key").cloned() {
            let has_psk = p.get("preshared-key").and_then(Value::as_str)
                .map(|s| !s.trim().is_empty()).unwrap_or(false);
            if !has_psk && !v.is_null() {
                p.insert("preshared-key".into(), v);
            }
            p.shift_remove("pre-shared-key");
        }
    }
    if t == "ss" {
        if let Some(c) = p.get("cipher").and_then(Value::as_str) {
            if c.trim().eq_ignore_ascii_case("chacha20-poly1305") {
                p.insert("cipher".into(), Value::String("chacha20-ietf-poly1305".into()));
            }
        }
    }
    let net = p.get("network").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if net == "raw" || net == "none" {
        p.insert("network".into(), Value::String("tcp".into()));
    } else if net == "kcp" {
        p.insert("network".into(), Value::String("mkcp".into()));
        if !p.contains_key("mkcp-opts") {
            if let Some(v) = p.shift_remove("kcp-opts") {
                p.insert("mkcp-opts".into(), v);
            }
        }
    }
    if let Some(alpn) = p.get("alpn").cloned() {
        match alpn {
            Value::Array(arr) => {
                let cleaned: Vec<Value> = arr.into_iter()
                    .map(|x| match x {
                        Value::String(s) => s.trim().to_string(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    })
                    .filter(|s| !s.is_empty())
                    .map(Value::String)
                    .collect();
                if cleaned.is_empty() { p.shift_remove("alpn"); }
                else { p.insert("alpn".into(), Value::Array(cleaned)); }
            }
            Value::String(s) => {
                if s.trim().is_empty() { p.shift_remove("alpn"); }
            }
            _ => {}
        }
    }
    p
}

/// 将 Mieru 的 port-range-only YAML 规整为内部首端口与完整范围字段（与 Python 版一致）。
fn prepare_mieru_yaml_proxy(mut p: IndexMap<String, Value>) -> Result<IndexMap<String, Value>, String> {
    let raw_range = match p.get("port-range") {
        Some(Value::Null) | None => return Ok(p),
        Some(Value::String(s)) if s.trim().is_empty() => return Ok(p),
        Some(v) => match v {
            Value::String(s) => s.trim().to_string(),
            other => other.to_string(),
        },
    };
    let port_present = match p.get("port") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    };
    if port_present { return Err("Mieru 的 port 与 port-range 不能同时填写".into()); }
    let (first_s, last_s) = raw_range.split_once('-').ok_or_else(|| format!("Mieru port-range 格式错误({raw_range})"))?;
    let valid_num = |s: &str| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit());
    if !valid_num(first_s) || !valid_num(last_s) {
        return Err(format!("Mieru port-range 格式错误({raw_range})"));
    }
    let first: i64 = first_s.parse().map_err(|_| format!("Mieru port-range 格式错误({raw_range})"))?;
    let last: i64 = last_s.parse().map_err(|_| format!("Mieru port-range 格式错误({raw_range})"))?;
    if !(1..=65535).contains(&first) || first > last || last > 65535 {
        return Err(format!("Mieru port-range 范围非法({raw_range})"));
    }
    let transport = p.get("transport").and_then(Value::as_str).map(str::trim)
        .filter(|s| !s.is_empty()).unwrap_or("TCP").to_ascii_uppercase();
    if transport != "TCP" && transport != "UDP" {
        return Err(format!("Mieru transport 非法({transport})"));
    }
    p.shift_remove("port-range");
    p.insert("port".into(), Value::from(first));
    p.insert("transport".into(), Value::String(transport.clone()));
    p.insert("x-port-range".into(), Value::String(raw_range.clone()));
    p.insert("x-port-bindings".into(), json!([{
        "protocol": transport,
        "portRange": raw_range,
    }]));
    Ok(p)
}

/// 纯数字提取：只取第一个整数片段，不做任何单位换算。
pub fn extract_int(val: Option<&Value>, default: i64) -> i64 {
    static RE_DIGITS: OnceLock<Regex> = OnceLock::new();
    let s = match val {
        Some(Value::Number(n)) => return n.as_i64().unwrap_or(default),
        Some(Value::String(s)) => s.as_str(),
        _ => return default,
    };
    RE_DIGITS
        .get_or_init(|| Regex::new(r"\d+").unwrap())
        .find(s)
        .and_then(|m| m.as_str().parse::<i64>().ok())
        .unwrap_or(default)
}

/// 带宽提取：支持小数与 Gbps/Mbps/Kbps（及 g/m/k）换算，结果至少为 1 Mbps。
pub fn extract_mbps(val: Option<&Value>, default: i64) -> i64 {
    static RE_UNIT: OnceLock<Regex> = OnceLock::new();
    let s = match val {
        Some(Value::Number(n)) => {
            return n.as_i64().or_else(|| n.as_f64().map(|f| f.round() as i64)).unwrap_or(default);
        }
        Some(Value::String(s)) => s.as_str(),
        _ => return default,
    };
    let re = RE_UNIT.get_or_init(|| {
        Regex::new(r"(?i)(\d+(?:\.\d+)?)\s*(gbps|mbps|kbps|gb|mb|kb|g|m|k)(?:\b|$)").unwrap()
    });
    if let Some(c) = re.captures(s) {
        let num: f64 = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0.0);
        let unit = c.get(2).map(|m| m.as_str().to_ascii_lowercase()).unwrap_or_default();
        let factor = if unit.starts_with('g') {
            1000.0
        } else if unit.starts_with('m') {
            1.0
        } else {
            0.001
        };
        let v = num * factor;
        if v > 0.0 {
            return (v.round() as i64).max(1);
        }
    }
    let base = s.trim().parse::<f64>().ok().map(|f| f.round() as i64).or_else(|| {
        s.find(|c: char| c.is_ascii_digit()).and_then(|idx| {
            let digits: String = s[idx..].chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<i64>().ok()
        })
    });
    base.unwrap_or(default)
}

pub fn decode_subscription_bytes(raw: &[u8], content_type: &str) -> Result<String, String> {
    let text = if raw.starts_with(&[0xff, 0xfe]) {
        let (cow, _, err) = encoding_rs::UTF_16LE.decode(&raw[2..]);
        if !err { cow.into_owned() } else { String::new() }
    } else if raw.starts_with(&[0xfe, 0xff]) {
        let (cow, _, err) = encoding_rs::UTF_16BE.decode(&raw[2..]);
        if !err { cow.into_owned() } else { String::new() }
    } else if let Ok(s) = std::str::from_utf8(raw) {
        s.trim_start_matches('\u{feff}').to_string()
    } else {
        let (cow, _, _) = encoding_rs::GB18030.decode(raw);
        cow.into_owned()
    };

    let stripped = text.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace()).to_ascii_lowercase();
    let ct_main = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let looks_html = stripped.starts_with("<!doctype html")
        || stripped.starts_with("<html")
        || stripped.starts_with("<head")
        || stripped.starts_with("<body");
    if looks_html || (ct_main == "text/html" && stripped.starts_with('<')) {
        // 排除 http/https 网页链接，否则几乎所有 HTML 错误页都能绕过检测
        let mut has_proxy = has_proxy_scheme(&text) || has_clash_top_key(&text);
        if !has_proxy {
            has_proxy = extract_share_link_tokens(&text)
                .iter()
                .any(|t| is_explicit_http_proxy_uri(t));
        }
        if !has_proxy {
            return Err("订阅地址返回了 HTML 网页（可能订阅已失效、需要登录或被拦截）".into());
        }
    }
    Ok(text)
}

/// 没有 '%' 时直接借用原串；绝大多数分享链接的凭证/域名段都不需要解码。
fn percent_decode(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

pub fn split_host_port(
    host_port: &str,
    default_port: u16,
    require_port: bool,
) -> Result<(String, u16), String> {
    let s = host_port.trim().split(['?', '#']).next().unwrap_or("").trim();
    // 全程借用切片，只有最终返回的 host 才分配一次
    let (host, port_text) = if s.starts_with('[') {
        let end = s.find(']').ok_or_else(|| "IPv6 地址缺少 \"]\"".to_string())?;
        let h = s[1..end].trim();
        let tail = s[end + 1..].split('/').next().unwrap_or("").trim();
        (h, tail.strip_prefix(':').unwrap_or("").trim())
    } else {
        let s = s.split('/').next().unwrap_or("").trim();
        let colons = s.matches(':').count();
        if colons == 1 {
            let (h, p) = s.rsplit_once(':').unwrap();
            (h.trim(), p.trim())
        } else if colons > 1 {
            if s.parse::<IpAddr>().is_ok() {
                (s, "")
            } else if let Some((ch, cp)) = s.rsplit_once(':') {
                let ch = ch.trim();
                let cp = cp.trim();
                if !cp.is_empty() && cp.chars().all(|c| c.is_ascii_digit()) && ch.parse::<IpAddr>().is_ok() {
                    (ch, cp)
                } else {
                    (s, "")
                }
            } else {
                (s, "")
            }
        } else {
            (s, "")
        }
    };

    if host.is_empty() {
        return Err("服务器地址为空".into());
    }
    if port_text.is_empty() {
        if default_port > 0 {
            return Ok((host.to_string(), default_port));
        }
        if !require_port {
            return Ok((host.to_string(), 0));
        }
        return Err("缺少端口".into());
    }
    let port: i64 = port_text.parse().map_err(|_| format!("端口非法({port_text})"))?;
    if !valid_port(port) {
        return Err(format!("端口超出范围({port})"));
    }
    Ok((host.to_string(), port as u16))
}

pub fn split_host_port_multi(host_port: &str) -> Result<(String, u16, String), String> {
    let s = host_port
        .trim()
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();

    let (host, port_text) = if s.starts_with('[') {
        let end = s.find(']').ok_or_else(|| "IPv6 地址缺少 \"]\"".to_string())?;
        let h = s[1..end].trim();
        let tail = s[end + 1..].trim();
        (h, tail.strip_prefix(':').unwrap_or("").trim())
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.rsplit_once(':').unwrap();
        (h.trim(), p.trim())
    } else {
        (s, "")
    };

    if host.is_empty() {
        return Err("服务器地址为空".into());
    }
    if port_text.is_empty() {
        return Ok((host.to_string(), 443, String::new()));
    }
    let mut first_port: Option<u16> = None;
    for seg in port_text.split(',').map(str::trim) {
        if !seg.is_empty() && seg.len() <= 5 && seg.chars().all(|c| c.is_ascii_digit()) {
            let p: i64 = seg.parse().unwrap_or(0);
            if !valid_port(p) {
                return Err(format!("端口超出范围({seg})"));
            }
            if first_port.is_none() {
                first_port = Some(p as u16);
            }
        } else if let Some((a, b)) = seg.split_once('-') {
            let an: i64 = a.parse().map_err(|_| format!("端口范围非法({seg})"))?;
            let bn: i64 = b.parse().map_err(|_| format!("端口范围非法({seg})"))?;
            if !(1 <= an && an <= bn && bn <= 65535) {
                return Err(format!("端口范围非法({seg})"));
            }
            if first_port.is_none() {
                first_port = Some(an as u16);
            }
        } else {
            return Err(format!("端口非法({port_text})"));
        }
    }
    let multi = if port_text.contains(',') || port_text.contains('-') {
        port_text.to_string()
    } else {
        String::new()
    };
    Ok((host.to_string(), first_port.unwrap_or(443), multi))
}

fn known_query_keys() -> &'static HashSet<&'static str> {
    static KEYS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    KEYS.get_or_init(|| {
        [
            "security", "sni", "peer", "fp", "alpn", "pbk", "sid", "spx", "flow", "type",
            "network", "path", "host", "mode", "extra", "encryption", "allowinsecure",
            "insecure", "allow_insecure", "headertype", "packetencoding", "servicename",
            "ed", "eh", "obfs", "obfs-password", "obfsparam", "mport", "plugin", "udp",
            "quic", "quic_congestion_control", "congestion_control", "udp_relay_mode",
            "disable_sni", "pcs", "vcn", "publickey", "public-key", "address", "ip",
            "reserved", "mtu", "presharedkey", "pre-shared-key", "dns", "transport",
            "protocol", "multiplexing", "handshake-mode", "traffic-pattern", "profile",
            "port", "username", "password", "upmbps", "downmbps", "auth", "pinsha256",
            "ech", "fast-open",
            // XDRIVE（VLESS 云盘传输）分享链接参数，供 #备注 截断恢复时识别
            "xdrive", "xdrivesettings", "service", "remotefolder", "remote_folder", "folder",
            "secrets", "s3", "template", "segmentbytes", "flushintervalms", "pollintervalms",
            "maxpollintervalms", "hole_timeout_ms", "sessionttlseconds", "stream_address", "stream_port",
        ]
        .into_iter()
        .collect()
    })
}

fn strong_query_keys() -> &'static HashSet<&'static str> {
    static KEYS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    KEYS.get_or_init(|| [
        "security", "sni", "peer", "fp", "alpn", "pbk", "sid", "spx", "flow", "type",
        "path", "host", "encryption", "headertype", "packetencoding", "servicename",
        "extra", "obfs", "obfs-password", "obfsparam", "mport", "plugin", "publickey",
        "public-key", "privatekey", "presharedkey", "pre-shared-key", "pinsha256",
        "auth", "address", "reserved", "xdrive",
    ].into_iter().collect())
}

fn is_known_query_key(k: &str) -> bool {
    let k = k.trim();
    let keys = known_query_keys();
    if k.bytes().any(|b| b.is_ascii_uppercase()) {
        keys.contains(k.to_ascii_lowercase().as_str())
    } else {
        keys.contains(k)
    }
}

/// 片段里是否含已知协议参数；require_strong 时要求至少一个强特征键或多个不同键，
/// 避免 #mode=fast、#port=443 之类单弱键备注污染真实 query。
fn looks_like_query(text: &str, require_strong: bool) -> bool {
    let first = text.split('&').next().unwrap_or("");
    let Some((first_key, _)) = first.split_once('=') else { return false; };
    if !is_known_query_key(first_key) { return false; }
    let mut known: Vec<String> = Vec::new();
    for part in text.split('&') {
        if let Some((k, _)) = part.split_once('=') {
            if is_known_query_key(k) {
                let lk = k.trim().to_ascii_lowercase();
                if !known.contains(&lk) { known.push(lk); }
            }
        }
    }
    if known.is_empty() { return false; }
    if require_strong {
        let strong = strong_query_keys();
        return known.iter().any(|k| strong.contains(k.as_str())) || known.len() >= 2;
    }
    true
}

fn query_key_set(q: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for part in q.split('&') {
        let (k, _) = part.split_once('=').unwrap_or((part, ""));
        let k = percent_decode(k).trim().to_lowercase();
        if !k.is_empty() { out.insert(k); }
    }
    out
}

fn split_main_and_remarks(rest: &str) -> (Cow<'_, str>, String, bool) {
    // 没有备注、或备注里不含查询参数时，主体可以整段借用，不必复制
    let Some(hash_idx) = rest.find('#') else {
        return (Cow::Borrowed(rest), String::new(), false);
    };
    let mut main: Cow<'_, str> = Cow::Borrowed(&rest[..hash_idx]);
    let mut remarks = String::new();
    let mut recovered = false;
    let mut existing_keys = query_key_set(main.split_once('?').map(|(_, q)| q).unwrap_or(""));

    for seg in rest[hash_idx + 1..].split('#') {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        let mut tail = "";
        let mut remark_cand = "";
        if looks_like_query(seg, true) {
            tail = seg;
        } else if let Some(idx) = seg.find('&') {
            if idx > 0 && looks_like_query(&seg[idx + 1..], true) {
                remark_cand = seg[..idx].trim();
                tail = &seg[idx + 1..];
            }
        }
        if !tail.is_empty() {
            let tail_keys = query_key_set(tail);
            // 不覆盖已在 query 中的同名参数，避免 #mode=xxx 之类备注污染真实配置
            if !tail_keys.is_disjoint(&existing_keys) {
                tail = "";
                remark_cand = "";
            } else {
                existing_keys.extend(tail_keys);
            }
        }
        if !tail.is_empty() {
            let m = main.to_mut();
            m.push(if m.contains('?') { '&' } else { '?' });
            m.push_str(tail);
            recovered = true;
            if !remark_cand.is_empty() && remarks.is_empty() {
                remarks = percent_decode(remark_cand).trim().to_string();
            }
        } else if remarks.is_empty() {
            remarks = percent_decode(seg).trim().to_string();
        }
    }
    (main, remarks, recovered)
}

/// 在 `i` 处匹配 `amp;`、`amp%3B`、`%3B`（大小写不敏感），返回需要跳过的字节数。
fn amp_entity_len(bytes: &[u8], i: usize) -> Option<usize> {
    fn starts_with_ci(bytes: &[u8], i: usize, pat: &[u8]) -> bool {
        bytes.len() >= i + pat.len()
            && bytes[i..i + pat.len()].iter().zip(pat).all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
    if starts_with_ci(bytes, i, b"amp;") { return Some(4); }
    if starts_with_ci(bytes, i, b"amp%3b") { return Some(6); }
    if starts_with_ci(bytes, i, b"%3b") { return Some(3); }
    None
}

/// 把查询串里的 `&amp;` / `&%3B` 归一成 `&`（原正则语义）。
/// 没有命中时返回借用，避免绝大多数链接白白复制一遍查询串。
fn normalize_query_str(q: &str) -> (Cow<'_, str>, bool) {
    let bytes = q.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let boundary = i == 0 || bytes[i - 1] == b'&';
        if boundary {
            if let Some(skip) = amp_entity_len(bytes, i) {
                let dst = out.get_or_insert_with(|| String::with_capacity(q.len()));
                dst.push_str(&q[last..i]);
                i += skip;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    match out {
        Some(mut s) => {
            s.push_str(&q[last..]);
            (Cow::Owned(s), true)
        }
        None => (Cow::Borrowed(q), false),
    }
}

/// 分享链接的查询参数一般只有十来个键，用线性小表代替 HashMap：
/// 键统一小写后可直接借用原串，值也只在有百分号转义时才分配。
#[derive(Default)]
struct QueryParams<'a> {
    items: Vec<(Cow<'a, str>, Cow<'a, str>)>,
}

impl<'a> QueryParams<'a> {
    #[inline]
    fn get(&self, key: &str) -> Option<&str> {
        self.items.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_ref())
    }

    #[inline]
    fn contains_key(&self, key: &str) -> bool {
        self.items.iter().any(|(k, _)| k == key)
    }

    /// 同名参数首次出现的值优先，与原 HashMap 的 `entry().or_insert()` 一致
    fn insert_first(&mut self, key: Cow<'a, str>, value: Cow<'a, str>) {
        if !self.contains_key(&key) {
            self.items.push((key, value));
        }
    }

    /// 覆盖同名参数（用于 alpn 多值合并）
    fn set(&mut self, key: &'a str, value: Cow<'a, str>) {
        if let Some(slot) = self.items.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            self.items.push((Cow::Borrowed(key), value));
        }
    }
}

fn parse_share_query(q: &str) -> QueryParams<'_> {
    let mut params = QueryParams::default();
    let mut alpn_vals: Vec<String> = Vec::new();
    // 分享链接的 query 不是 form-urlencoded：Base64 公钥/预共享密钥里的 '+' 必须原样保留。
    // 这里只按 & 与 = 切分并做百分号解码，不把 '+' 转成空格。
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
        let key: Cow<'_, str> = if raw_k.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(raw_k.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_k)
        };
        let v = percent_decode(raw_v);
        if key == "alpn" {
            let t = v.trim();
            if !t.is_empty() {
                alpn_vals.push(t.to_string());
            }
        }
        params.insert_first(key, v);
    }
    if alpn_vals.len() > 1 {
        params.set("alpn", Cow::Owned(alpn_vals.join(",")));
    }
    params
}

pub fn clean_net_name(raw: &str, default: &str) -> (String, bool) {
    let mut s = if raw.trim().is_empty() {
        default.to_string()
    } else {
        raw.trim().to_string()
    };
    let mut cleaned = false;
    if s.contains('%') {
        let dec = percent_decode(&s);
        if dec.as_ref() != s.as_str() {
            s = dec.into_owned();
            cleaned = true;
        }
    }
    s = s.to_ascii_lowercase();
    if let Some(pos) = s.find(['#', '?', '@', '¬']) {
        if pos > 0 {
            s = s[..pos].trim().to_string();
            cleaned = true;
        }
    }
    if matches!(s.as_str(), "" | "none" | "raw") {
        s = "tcp".into();
    } else if matches!(s.as_str(), "udp" | "tcp,udp" | "udp,tcp") {
        s = "tcp".into();
        cleaned = true;
    } else if s == "splithttp" {
        s = "xhttp".into();
        cleaned = true;
    }
    (s, cleaned)
}

/// 把 XDRIVE 分享链接参数归一为 Xray 的 xdriveSettings（Map）。
/// 兼容两种风格：
///   1. Hiddify：`xdrive=<JSON>` 或 `xdriveSettings=<JSON>`
///   2. 扁平 query：`service=...&remoteFolder=...&secrets=...`
///
/// 返回 `(None, dirty)` 表示存在 xdrive 原始 JSON 但解析失败（调用方应报错）；
/// 返回 `(Some(空 map), _)` 表示没有任何 xdrive 参数（调用方应报错缺少参数）。
/// `dirty` 表示是否修复了 `+` 号空格 JSON，用于标记链接已被改写。
fn parse_xdrive_opts(params: &QueryParams) -> (Option<serde_json::Map<String, Value>>, bool) {
    let mut dirty = false;
    // 1) Hiddify 风格：优先取内嵌 JSON
    let raw = params.get("xdrive").or_else(|| params.get("xdrivesettings"))
        .filter(|s| !s.trim().is_empty());
    if let Some(r) = raw {
        let (obj, repaired) = repair_plus_spaced_json(r);
        dirty |= repaired;
        return match obj {
            Some(Value::Object(m)) => (Some(m), dirty),
            _ => (None, dirty),
        };
    }
    // 2) 扁平 query 参数风格
    let mut xd = serde_json::Map::new();
    if let Some(svc) = params.get("service").map(str::trim).filter(|s| !s.is_empty()) {
        xd.insert("service".into(), Value::String(svc.to_string()));
    }
    if let Some(folder) = params.get("remotefolder")
        .or_else(|| params.get("remote_folder"))
        .or_else(|| params.get("folder"))
        .map(str::trim).filter(|s| !s.is_empty())
    {
        xd.insert("remoteFolder".into(), Value::String(folder.to_string()));
    }
    if let Some(sec_raw) = params.get("secrets").map(str::trim).filter(|s| !s.is_empty()) {
        if sec_raw.starts_with('[') {
            // 数组格式 ["id","sec","tok"]：repair_plus_spaced_json 仅接受对象，这里直接解析；
            // 聚合器可能把空格替换成 '+'，解析失败时回退到修复后再试。
            let try_arr = |s: &str| serde_json::from_str::<Value>(s).ok()
                .and_then(|v| if let Value::Array(a) = v { Some(a) } else { None });
            // 仅把引号外的 '+' 还原为空格，保护引号内 Base64 的 '+'
            let mut fixed = String::with_capacity(sec_raw.len());
            let (mut in_str, mut esc) = (false, false);
            for c in sec_raw.chars() {
                if esc { fixed.push(c); esc = false; continue; }
                if c == '\\' && in_str { fixed.push(c); esc = true; continue; }
                if c == '"' { in_str = !in_str; fixed.push(c); continue; }
                if c == '+' && !in_str { fixed.push(' '); } else { fixed.push(c); }
            }
            let parsed_arr = if let Some(a) = try_arr(sec_raw) {
                Some(a)
            } else if let Some(a) = try_arr(&fixed) {
                dirty = true;
                Some(a)
            } else {
                None
            };
            if let Some(a) = parsed_arr {
                xd.insert("secrets".into(), Value::Array(a));
            } else {
                return (None, dirty);
            }
        } else {
            let (obj, repaired) = repair_plus_spaced_json(sec_raw);
            dirty |= repaired;
            match obj {
                Some(Value::Array(a)) => { xd.insert("secrets".into(), Value::Array(a)); }
                _ => {
                    let list: Vec<Value> = sec_raw.split(',')
                        .map(str::trim).filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string())).collect();
                    if !list.is_empty() { xd.insert("secrets".into(), Value::Array(list)); }
                }
            }
        }
    }
    for key in ["s3", "template"] {
        if let Some(raw_val) = params.get(key).map(str::trim).filter(|s| !s.is_empty()) {
            let (obj, repaired) = repair_plus_spaced_json(raw_val);
            dirty |= repaired;
            match obj {
                Some(v) => { xd.insert(key.into(), v); }
                None => { xd.insert(key.into(), Value::String(raw_val.to_string())); }
            }
        }
    }
    // 数值字段：扁平参数名（下划线小写）→ Xray xdriveSettings 字段名
    let numeric: &[(&str, &str)] = &[
        ("segmentbytes", "segmentBytes"),
        ("flushintervalms", "flushIntervalMs"),
        ("pollintervalms", "pollIntervalMs"),
        ("maxpollintervalms", "maxPollIntervalMs"),
        ("hole_timeout_ms", "hole_timeout_ms"),
        ("sessionttlseconds", "sessionTTLSeconds"),
    ];
    for (src, dst) in numeric {
        if let Some(v) = params.get(src).map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(n) = v.parse::<i64>() {
                xd.insert((*dst).into(), Value::from(n));
            }
        }
    }
    (Some(xd), dirty)
}

/// 对备注做严格百分号编码，避免备注中的 '#' 截断重新拼出的分享链接。
fn pct_encode_remarks(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn normalize_alpn_vec(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn repair_plus_spaced_json(text: &str) -> (Option<Value>, bool) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (None, false);
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return (if v.is_object() { Some(v) } else { None }, false);
    }
    if !trimmed.contains('+') {
        return (None, false);
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut changed = false;
    for ch in trimmed.chars() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            out.push(ch);
        } else if ch == '+' {
            out.push(' ');
            changed = true;
        } else {
            out.push(ch);
        }
    }
    if !changed {
        return (None, false);
    }
    match serde_json::from_str::<Value>(&out) {
        Ok(v) if v.is_object() => (Some(v), true),
        _ => (None, false),
    }
}

fn recover_watermarked_vmess_json(rest: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let (prefix, fragment) = rest.split_once('#')?;
    if !prefix.trim_start().starts_with('{') || fragment.is_empty() {
        return None;
    }
    let suffix = percent_decode(fragment);
    let re = RE.get_or_init(|| {
        Regex::new(r"(?:\\u[0-9a-fA-F]{4}){1,4}[0-9]{1,6}@[A-Za-z0-9][A-Za-z0-9_.-]{1,63}").unwrap()
    });
    if !re.is_match(&suffix) {
        return None;
    }
    let cleaned = re.replace(&suffix, "").into_owned();
    let t = cleaned.trim_start();
    if !(t.starts_with('"') || t.starts_with('}') || t.starts_with(',')) {
        return None;
    }
    let candidate = format!("{prefix}{cleaned}");
    let val: Value = serde_json::from_str(&candidate).ok()?;
    let obj = val.as_object()?;
    for k in ["add", "port", "id"] {
        let ok = obj.get(k).map(|v| {
            v.is_number() || v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false)
        }).unwrap_or(false);
        if !ok {
            return None;
        }
    }
    Some(candidate)
}

pub fn wireguard_address_key(raw: &str, include_prefix: bool) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let (host, suffix) = match raw.split_once('/') {
        Some((h, p)) => (h.trim(), if include_prefix { format!("/{}", p.trim()) } else { String::new() }),
        None => (raw, String::new()),
    };
    let norm = host.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_else(|_| host.to_ascii_lowercase());
    format!("{norm}{suffix}")
}

pub fn wireguard_addresses(proxy: &IndexMap<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen_exact = HashSet::new();
    let mut seen_hosts = HashSet::new();
    if let Some(Value::Array(arr)) = proxy.get("x-addresses") {
        for v in arr {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let ek = wireguard_address_key(s, true);
                if !ek.is_empty() && seen_exact.insert(ek) {
                    seen_hosts.insert(wireguard_address_key(s, false));
                    out.push(s.to_string());
                }
            }
        }
    }
    for k in ["ip", "ipv6"] {
        if let Some(s) = proxy.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            let hk = wireguard_address_key(s, false);
            if !hk.is_empty() && seen_hosts.insert(hk) {
                seen_exact.insert(wireguard_address_key(s, true));
                out.push(s.to_string());
            }
        }
    }
    out
}

pub fn set_wireguard_address_fields(proxy: &mut IndexMap<String, Value>, addresses: &[String]) {
    let clean: Vec<String> = addresses.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    proxy.insert("x-addresses".into(), Value::Array(clean.iter().cloned().map(Value::String).collect()));
    proxy.shift_remove("ip");
    proxy.shift_remove("ipv6");
    for addr in clean {
        let host = addr.split('/').next().unwrap_or("").trim();
        let key = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => "ip",
            Ok(IpAddr::V6(_)) => "ipv6",
            Err(_) => if !proxy.contains_key("ip") { "ip" } else { "ipv6" },
        };
        if !proxy.contains_key(key) {
            proxy.insert(key.into(), Value::String(host.to_string()));
        }
    }
}

/// 从 ws path 中剥离 `?ed=N`，并返回 early-data 长度
fn split_path_early_data(path: &str) -> (String, Option<String>) {
    if let Some((p, q)) = path.split_once('?') {
        let ed = q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k.eq_ignore_ascii_case("ed") { Some(v.to_string()) } else { None }
        });
        (p.to_string(), ed)
    } else {
        (path.to_string(), None)
    }
}

fn apply_ws_opts(
    ws: &mut serde_json::Map<String, Value>,
    path: &str,
    host: &str,
    ed: Option<&str>,
    eh: Option<&str>,
) {
    // 与 Python 版一致：path 原样保留（包括 ?ed=xxx），同时把 ed 提取成 max-early-data。
    // 不要从 path 中删除 ed，否则与参考实现的节点身份不一致，会多删一批节点。
    let (_, path_ed) = split_path_early_data(path);
    ws.insert(
        "path".into(),
        Value::String(if path.is_empty() { "/".into() } else { path.to_string() }),
    );
    if let Some(ed) = ed.map(str::to_string).or(path_ed) {
        if let Ok(n) = ed.trim().parse::<u32>() {
            ws.insert("max-early-data".into(), Value::from(n));
        }
    }
    if let Some(eh) = eh.filter(|s| !s.trim().is_empty()) {
        ws.insert("early-data-header-name".into(), Value::String(eh.trim().into()));
    }
    if !host.is_empty() {
        let mut h = serde_json::Map::new();
        h.insert("Host".into(), Value::String(host.to_string()));
        ws.insert("headers".into(), Value::Object(h));
    }
}

fn supported_share_schemes() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "vmess", "vless", "trojan", "ss", "ssr", "tuic", "socks", "socks5",
            "hysteria", "hysteria2", "hy2", "anytls", "http", "https", "wireguard",
            "naive", "naive+https", "naive+quic", "mieru", "mierus", "masque",
        ].into_iter().collect()
    })
}

fn ss_ciphers() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb", "aes-192-cfb",
            "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-ofb",
            "aes-192-ofb", "aes-256-ofb", "chacha20", "chacha20-ietf", "xchacha20",
            "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "rc4", "rc4-md5",
            "rc4-md5-6", "salsa20", "bf-cfb", "cast5-cfb", "des-cfb", "idea-cfb",
            "seed-cfb", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
            "sm4-gcm", "sm4-cfb", "sm4-ctr", "sm4-ofb", "table", "none", "plain",
            "dummy", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305", "chacha20-poly1305",
        ].into_iter().collect()
    })
}

fn is_explicit_http_proxy_uri(link: &str) -> bool {
    let Ok(parsed) = url::Url::parse(link.trim()) else { return false };
    if !matches!(parsed.scheme().to_ascii_lowercase().as_str(), "http" | "https") || parsed.host_str().is_none() {
        return false;
    }
    let has_auth = !parsed.username().is_empty() || parsed.password().is_some();
    let has_proxy_path = matches!(parsed.path(), "" | "/");
    // 注意：url::Url::port() 会把 443/80 这类默认端口归一化成 None，
    // 所以这里要直接看原始 authority 里是否写了 ":端口"，否则 https://IP:443 会被误判成网页 URL。
    let authority = link.trim().split("://").nth(1).unwrap_or("")
        .split(['/', '?', '#']).next().unwrap_or("");
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    let port_text = if host_part.starts_with('[') {
        host_part.find(']').and_then(|i| host_part[i + 1..].strip_prefix(':'))
    } else {
        host_part.split_once(':').map(|(_, p)| p).filter(|_| host_part.matches(':').count() == 1)
    };
    // 端口必须是非空纯数字，避免 https://example.com: 被误判成显式代理
    let has_port_text = port_text.map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).unwrap_or(false);
    (has_auth || has_port_text) && has_proxy_path
}

pub fn parse_share_link_to_mihomo(raw_link: &str, default_insecure: bool) -> Result<(NodeRecord, Vec<String>), String> {
    static RE_HTML: OnceLock<Regex> = OnceLock::new();
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    let re_html = RE_HTML.get_or_init(|| Regex::new(r"&(?:amp|lt|gt|quot|apos|#\d+|#[xX][0-9a-fA-F]+);").unwrap());
    // 没有 HTML 实体时保持借用，避免每条链接都整体复制一遍
    let link_cow = re_html.replace_all(raw_link.trim(), |caps: &regex::Captures| {
        html_escape::decode_html_entities(&caps[0]).into_owned()
    });
    let link: &str = link_cow.as_ref();

    let (source_proto_raw, rest) = link.split_once("://").ok_or_else(|| "格式缺少协议头'://'".to_string())?;
    let source_proto = if source_proto_raw.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(source_proto_raw.to_ascii_lowercase())
    } else {
        Cow::Borrowed(source_proto_raw)
    };
    let quic_mode = source_proto == "naive+quic";
    let proto = match source_proto.as_ref() {
        "hy2" => "hysteria2",
        "socks" => "socks5",
        "https" => "http",
        "naive+https" | "naive+quic" => "naive",
        "mierus" => "mieru",
        other => other,
    };

    if proto == "http" && !is_explicit_http_proxy_uri(&link) {
        return Err("普通 HTTP/HTTPS 网页 URL 不符合代理分享链接特征".into());
    }

    let (mut main_part, mut remarks, mut raw_link_dirty) = split_main_and_remarks(rest);
    if let Some((head, q_tail)) = main_part.split_once('?') {
        let (q_clean, changed) = normalize_query_str(q_tail);
        if changed {
            main_part = Cow::Owned(format!("{head}?{q_clean}"));
            raw_link_dirty = true;
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut proxy: IndexMap<String, Value> = IndexMap::new();

    match proto {
        "vmess" => {
            let (b64_raw, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let mut b64_part = b64_raw.trim().to_string();
            if b64_part.contains('%') { b64_part = percent_decode(&b64_part).into_owned(); }
            let is_plain = b64_part.starts_with('{');
            if is_plain && rest.contains('#') {
                if let Some(rec) = recover_watermarked_vmess_json(rest) {
                    b64_part = rec;
                    remarks.clear();
                    raw_link_dirty = true;
                }
            }
            let dec_str = if is_plain { b64_part } else { base64_decode(&b64_part) };
            let brace = dec_str.find('{').ok_or_else(|| "VMess内容非合法JSON".to_string())?;
            let cfg: Value = serde_json::from_str(&dec_str[brace..]).map_err(|_| "VMess JSON格式错误".to_string())?;
            let obj = cfg.as_object().ok_or_else(|| "VMess JSON 不是对象".to_string())?;
            let server_raw = obj.get("add").and_then(Value::as_str).unwrap_or("").trim();
            let server = if server_raw.starts_with('[') && server_raw.ends_with(']') {
                server_raw[1..server_raw.len() - 1].trim().to_string()
            } else {
                server_raw.to_string()
            };
            let port_i = match obj.get("port") {
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
                Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
                _ => 0,
            };
            let uuid = obj.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if server.is_empty() || !valid_port(port_i) || uuid.is_empty() {
                return Err("VMess 缺少服务器/端口或UUID".into());
            }
            if remarks.is_empty() {
                remarks = obj.get("ps").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                    .map(ToString::to_string).unwrap_or_else(|| format!("{server}:{port_i}"));
            }
            let aid = extract_int(obj.get("aid"), 0);
            // VMess JSON 的 tls 既可能是字符串 "tls"/"1"，也可能是布尔 true
            let tls_on = match obj.get("tls") {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => {
                    let t = s.trim();
                    param_is_true(t) || t.eq_ignore_ascii_case("tls")
                }
                _ => false,
            };

            proxy.insert("type".into(), Value::String("vmess".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port_i));
            proxy.insert("uuid".into(), Value::String(uuid));
            proxy.insert("alterId".into(), Value::from(aid));
            proxy.insert("cipher".into(), Value::String(obj.get("scy").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("auto").into()));
            proxy.insert("udp".into(), Value::Bool(true));
            proxy.insert("tls".into(), Value::Bool(tls_on));
            // VMess JSON 自带的 insecure 优先于全局开关，否则同服务器节点会被错误归一
            let vm_insecure = match obj.get("insecure") {
                Some(Value::Bool(b)) => *b,
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
                Some(Value::String(s)) if !s.trim().is_empty() => param_is_true(s),
                _ => default_insecure,
            };
            proxy.insert("skip-cert-verify".into(), Value::Bool(vm_insecure));

            if let Some(sni) = obj.get("sni").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("servername".into(), Value::String(sni.trim().into()));
            }
            if let Some(fp) = obj.get("fp").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("client-fingerprint".into(), Value::String(fp.trim().into()));
            }
            match obj.get("alpn") {
                Some(Value::String(alpn)) if !alpn.trim().is_empty() => {
                    proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
                }
                Some(Value::Array(arr)) => {
                    let list: Vec<Value> = arr.iter()
                        .map(|x| match x {
                            Value::String(s) => s.trim().to_string(),
                            other => other.to_string(),
                        })
                        .filter(|s| !s.is_empty())
                        .map(Value::String)
                        .collect();
                    if !list.is_empty() { proxy.insert("alpn".into(), Value::Array(list)); }
                }
                _ => {}
            }
            if let Some(pcs) = obj.get("pcs").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("x-pcs".into(), Value::String(pcs.trim().into()));
            }
            if let Some(vcn) = obj.get("vcn").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("x-vcn".into(), Value::String(vcn.trim().into()));
            }
            let q_params = if q_str.is_empty() { QueryParams::default() } else { parse_share_query(q_str) };
            let (mut net, net_dirty) = clean_net_name(obj.get("net").and_then(Value::as_str).unwrap_or("tcp"), "tcp");
            raw_link_dirty |= net_dirty;
            if net == "tcp" && obj.get("type").and_then(Value::as_str).map(|s| s.eq_ignore_ascii_case("http")).unwrap_or(false) {
                net = "http".into();
            }
            if !net.is_empty() && net != "tcp" && net != "raw" {
                let path = obj.get("path").and_then(Value::as_str).unwrap_or("/").to_string();
                let host = obj.get("host").and_then(Value::as_str).unwrap_or("").trim().to_string();
                proxy.insert("network".into(), Value::String(if net == "kcp" { "mkcp".into() } else { net.clone() }));
                if net == "ws" {
                    let mut ws = serde_json::Map::new();
                    apply_ws_opts(
                        &mut ws,
                        &path,
                        &host,
                        q_params.get("ed").or_else(|| obj.get("ed").and_then(Value::as_str)),
                        q_params.get("eh").or_else(|| obj.get("eh").and_then(Value::as_str)),
                    );
                    proxy.insert("ws-opts".into(), Value::Object(ws));
                } else if net == "grpc" && !path.is_empty() {
                    let mut g = serde_json::Map::new();
                    g.insert("grpc-service-name".into(), Value::String(path));
                    proxy.insert("grpc-opts".into(), Value::Object(g));
                } else if net == "xhttp" {
                    let mut xh = serde_json::Map::new();
                    let xh_path = obj.get("path").and_then(Value::as_str)
                        .or_else(|| q_params.get("path"))
                        .unwrap_or("/").trim();
                    xh.insert("path".into(), Value::String(if xh_path.is_empty() { "/".into() } else { xh_path.into() }));
                    let xh_host = obj.get("host").and_then(Value::as_str)
                        .or_else(|| q_params.get("host")).unwrap_or("").trim();
                    if !xh_host.is_empty() { xh.insert("host".into(), Value::String(xh_host.into())); }
                    let xh_mode = obj.get("mode").and_then(Value::as_str)
                        .or_else(|| q_params.get("mode")).unwrap_or("").trim();
                    if !xh_mode.is_empty() { xh.insert("mode".into(), Value::String(xh_mode.into())); }
                    if let Some(extra) = obj.get("extra") {
                        xh.insert("extra".into(), extra.clone());
                    } else if let Some(s) = q_params.get("extra") {
                        let (parsed, repaired) = repair_plus_spaced_json(s);
                        if let Some(v) = parsed { xh.insert("extra".into(), v); raw_link_dirty |= repaired; }
                    }
                    proxy.insert("xhttp-opts".into(), Value::Object(xh));
                } else if net == "h2" {
                    let mut h2 = serde_json::Map::new();
                    h2.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path }));
                    if !host.is_empty() {
                        h2.insert("host".into(), Value::Array(
                            host.split(',').map(str::trim).filter(|s| !s.is_empty())
                                .map(|s| Value::String(s.to_string())).collect(),
                        ));
                    }
                    proxy.insert("h2-opts".into(), Value::Object(h2));
                } else if net == "http" {
                    let mut ho = serde_json::Map::new();
                    let paths: Vec<Value> = path.split(',').map(str::trim).filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string())).collect();
                    ho.insert("path".into(), Value::Array(if paths.is_empty() { vec![Value::String("/".into())] } else { paths }));
                    if !host.is_empty() {
                        let hosts: Vec<Value> = host.split(',').map(str::trim)
                            .filter(|s| !s.is_empty()).map(|s| Value::String(s.to_string())).collect();
                        if !hosts.is_empty() { ho.insert("headers".into(), json!({"Host": hosts})); }
                    }
                    proxy.insert("http-opts".into(), Value::Object(ho));
                } else if net == "kcp" {
                    let ht = obj.get("type").and_then(Value::as_str)
                        .or_else(|| q_params.get("headertype")).unwrap_or("").trim();
                    let seed = obj.get("path").and_then(Value::as_str)
                        .or_else(|| q_params.get("seed")).unwrap_or("").trim();
                    let mut mk = serde_json::Map::new();
                    if !ht.is_empty() && !ht.eq_ignore_ascii_case("none") {
                        mk.insert("header-type".into(), Value::String(ht.into()));
                    }
                    if !seed.is_empty() { mk.insert("seed".into(), Value::String(seed.into())); }
                    if !mk.is_empty() { proxy.insert("mkcp-opts".into(), Value::Object(mk)); }
                } else if net == "httpupgrade" {
                    let mut hu = serde_json::Map::new();
                    hu.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path }));
                    if !host.is_empty() { hu.insert("host".into(), Value::String(host)); }
                    proxy.insert("httpupgrade-opts".into(), Value::Object(hu));
                }
            }
        }
        "vless" | "trojan" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'分隔符".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let cred = percent_decode(user_part).trim().to_string();
            if cred.is_empty() {
                return Err(if proto == "vless" { "缺少UUID" } else { "缺少密码" }.into());
            }
            let params = parse_share_query(q_str);
            let sec = params.get("security").unwrap_or("");
            let pbk = params.get("pbk").or_else(|| params.get("publickey")).or_else(|| params.get("public-key")).unwrap_or_default();
            if sec.eq_ignore_ascii_case("reality") && pbk.is_empty() {
                return Err("Reality缺少必填公钥(pbk)".into());
            }
            let insecure = params.get("allowinsecure").or_else(|| params.get("insecure"))
                .or_else(|| params.get("allow_insecure"))
                .map(|v| param_is_true(v))
                .unwrap_or(default_insecure);

            proxy.insert("type".into(), Value::String(proto.into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("udp".into(), Value::Bool(params.get("udp").map(|v| param_is_true_yes(v)).unwrap_or(true)));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));

            if proto == "vless" {
                proxy.insert("uuid".into(), Value::String(cred));
                if let Some(flow) = params.get("flow").filter(|s| !s.is_empty()) { proxy.insert("flow".into(), Value::String(flow.to_string())); }
                if let Some(enc) = params.get("encryption").map(|s| s.trim()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")) {
                    proxy.insert("encryption".into(), Value::String(enc.to_string()));
                }
            } else {
                proxy.insert("password".into(), Value::String(cred));
            }
            if let Some(pe) = params.get("packetencoding").filter(|s| !s.trim().is_empty()) {
                proxy.insert("packet-encoding".into(), Value::String(pe.trim().into()));
            }
            if proto == "trojan" || sec.eq_ignore_ascii_case("tls") || sec.eq_ignore_ascii_case("reality") {
                proxy.insert("tls".into(), Value::Bool(true));
                if let Some(sni) = params.get("sni").or_else(|| params.get("peer")).or_else(|| params.get("servername")) {
                    proxy.insert(if proto == "vless" { "servername" } else { "sni" }.into(), Value::String(sni.to_string()));
                }
                if let Some(fp) = params.get("fp").filter(|s| !s.is_empty()) { proxy.insert("client-fingerprint".into(), Value::String(fp.to_string())); }
                if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                    proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
                }
                if let Some(pcs) = params.get("pcs").filter(|s| !s.trim().is_empty()) {
                    proxy.insert("x-pcs".into(), Value::String(pcs.trim().into()));
                }
                if let Some(vcn) = params.get("vcn").filter(|s| !s.trim().is_empty()) {
                    proxy.insert("x-vcn".into(), Value::String(vcn.trim().into()));
                }
                if sec.eq_ignore_ascii_case("reality") {
                    let mut r = serde_json::Map::new();
                    r.insert("public-key".into(), Value::String(pbk.to_string()));
                    r.insert("short-id".into(), Value::String(params.get("sid").or_else(|| params.get("shortid")).or_else(|| params.get("short-id")).unwrap_or_default().to_string()));
                    proxy.insert("reality-opts".into(), Value::Object(r));
                    if let Some(spx) = params.get("spx").filter(|s| !s.is_empty()) { proxy.insert("x-spx".into(), Value::String(spx.to_string())); }
                }
            }
            let (mut net, net_dirty) = clean_net_name(params.get("type").unwrap_or("tcp"), "tcp");
            raw_link_dirty |= net_dirty;
            // VLESS/Trojan 的 type=tcp + headerType=http 表示 TCP HTTP 伪装，
            // 内部统一成 Mihomo 的 network=http + http-opts。
            if (net == "tcp" || net == "raw")
                && params.get("headertype").map(|v| v.eq_ignore_ascii_case("http")).unwrap_or(false)
            {
                net = "http".into();
            }
            if net != "tcp" && net != "raw" {
                proxy.insert("network".into(), Value::String(if net == "kcp" { "mkcp".into() } else { net.clone() }));
                let path = params.get("path").filter(|s| !s.is_empty()).unwrap_or("/").to_string();
                let host = params.get("host").unwrap_or("").to_string();
                match net.as_str() {
                    "ws" => {
                        let mut ws = serde_json::Map::new();
                        apply_ws_opts(
                            &mut ws,
                            &path,
                            &host,
                            params.get("ed"),
                            params.get("eh"),
                        );
                        proxy.insert("ws-opts".into(), Value::Object(ws));
                    }
                    "grpc" => {
                        if let Some(svc) = params.get("servicename").filter(|s| !s.is_empty()) {
                            let mut g = serde_json::Map::new();
                            g.insert("grpc-service-name".into(), Value::String(svc.to_string()));
                            proxy.insert("grpc-opts".into(), Value::Object(g));
                        }
                    }
                    "xhttp" => {
                        let mut xh = serde_json::Map::new();
                        xh.insert("path".into(), Value::String(path));
                        if !host.is_empty() { xh.insert("host".into(), Value::String(host)); }
                        if let Some(m) = params.get("mode").filter(|s| !s.is_empty()) { xh.insert("mode".into(), Value::String(m.to_string())); }
                        if let Some(extra_raw) = params.get("extra").filter(|s| !s.trim().is_empty()) {
                            let (extra_obj, repaired) = repair_plus_spaced_json(extra_raw);
                            if let Some(v) = extra_obj { xh.insert("extra".into(), v); raw_link_dirty |= repaired; }
                            else { warnings.push("extra 参数 JSON 无效，未写入配置".into()); }
                        }
                        proxy.insert("xhttp-opts".into(), Value::Object(xh));
                    }
                    "httpupgrade" => {
                        let mut hu = serde_json::Map::new();
                        hu.insert("path".into(), Value::String(path));
                        if !host.is_empty() { hu.insert("host".into(), Value::String(host)); }
                        proxy.insert("httpupgrade-opts".into(), Value::Object(hu));
                    }
                    "h2" => {
                        let mut h2 = serde_json::Map::new();
                        h2.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path }));
                        if !host.is_empty() {
                            h2.insert("host".into(), Value::Array(
                                host.split(',').map(str::trim).filter(|s| !s.is_empty())
                                    .map(|s| Value::String(s.to_string())).collect(),
                            ));
                        }
                        proxy.insert("h2-opts".into(), Value::Object(h2));
                    }
                    "http" => {
                        // Xray 分享链接 type=http 表示 HTTP/2 传输（对应 Mihomo h2）；
                        // 仅 headerType=http 时才是 TCP + HTTP header 伪装。
                        let ht_is_http = params.get("headertype")
                            .map(|v| v.trim().eq_ignore_ascii_case("http")).unwrap_or(false);
                        if ht_is_http {
                            let mut ho = serde_json::Map::new();
                            let paths: Vec<Value> = path.split(',').map(str::trim).filter(|s| !s.is_empty())
                                .map(|s| Value::String(s.to_string())).collect();
                            ho.insert("path".into(), Value::Array(if paths.is_empty() { vec![Value::String("/".into())] } else { paths }));
                            if !host.is_empty() {
                                ho.insert("headers".into(), json!({"Host": host.split(',').map(str::trim)
                                    .filter(|s| !s.is_empty()).collect::<Vec<_>>()}));
                            }
                            proxy.insert("network".into(), Value::String("http".into()));
                            proxy.insert("http-opts".into(), Value::Object(ho));
                        } else {
                            let mut h2 = serde_json::Map::new();
                            h2.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path }));
                            if !host.is_empty() {
                                h2.insert("host".into(), Value::Array(
                                    host.split(',').map(str::trim).filter(|s| !s.is_empty())
                                        .map(|s| Value::String(s.to_string())).collect(),
                                ));
                            }
                            proxy.insert("network".into(), Value::String("h2".into()));
                            proxy.insert("h2-opts".into(), Value::Object(h2));
                        }
                    }
                    "kcp" => {
                        let ht = params.get("headertype").unwrap_or("").trim();
                        let seed = params.get("seed").unwrap_or("").trim();
                        let mut mk = serde_json::Map::new();
                        if !ht.is_empty() && !ht.eq_ignore_ascii_case("none") {
                            mk.insert("header-type".into(), Value::String(ht.into()));
                        }
                        if !seed.is_empty() { mk.insert("seed".into(), Value::String(seed.into())); }
                        if !mk.is_empty() { proxy.insert("mkcp-opts".into(), Value::Object(mk)); }
                    }
                    "xdrive" => {
                        if proto != "vless" {
                            return Err("XDRIVE 传输仅支持 VLESS 协议".into());
                        }
                        let (xd, xd_dirty) = parse_xdrive_opts(&params);
                        raw_link_dirty |= xd_dirty;
                        let Some(xd_map) = xd.filter(|m| !m.is_empty()) else {
                            return Err("XDRIVE 缺少 xdriveSettings 参数".into());
                        };
                        proxy.insert("xdrive-opts".into(), Value::Object(xd_map));
                        // Xray 明确禁止 XDRIVE 搭配 VLESS flow
                        proxy.shift_remove("flow");
                        if let Some(sa) = params.get("stream_address").map(str::trim).filter(|s| !s.is_empty()) {
                            proxy.insert("stream_address".into(), Value::String(sa.to_string()));
                        }
                        if let Some(sp) = params.get("stream_port").and_then(|s| s.trim().parse::<i64>().ok()).filter(|&n| n > 0) {
                            proxy.insert("stream_port".into(), Value::from(sp));
                        }
                    }
                    _ => {}
                }
            }
        }
        "ss" => {
            let (body_part, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let mut params = parse_share_query(q_str);
            let (cred, server, port) = if let Some((cred_part, host_port)) = body_part.rsplit_once('@') {
                let cred_dec = percent_decode(cred_part);
                let re_uuid = RE_UUID.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap());
                if re_uuid.is_match(cred_dec.trim()) && (params.contains_key("security") || params.contains_key("pbk")) && !params.contains_key("plugin") {
                    let mut fixed = format!("vless://{main_part}");
                    if !remarks.is_empty() { fixed.push('#'); fixed.push_str(&pct_encode_remarks(&remarks)); }
                    return parse_share_link_to_mihomo(&fixed, default_insecure);
                }
                let (srv, prt) = split_host_port(host_port, 0, true)?;
                let final_cred = if cred_dec.contains(':') { cred_dec.into_owned() } else {
                    let strict = base64_decode_strict(&cred_dec);
                    if strict.len() >= 5 && strict.as_bytes()[..5].eq_ignore_ascii_case(b"ss://") {
                        let mut nested = strict;
                        if !nested.split_once("://").unwrap().1.contains('@') {
                            nested = format!("{}@{}", nested.trim_end_matches('@'), host_port);
                        }
                        let (mut n_node, w) = parse_share_link_to_mihomo(&nested, default_insecure)?;
                        if !remarks.is_empty() { n_node.name = remarks.clone(); Arc::make_mut(&mut n_node.proxy_dict).insert("name".into(), Value::String(remarks)); }
                        n_node.raw_link.clear();
                        return Ok((n_node, w));
                    }
                    if !strict.contains(':') { return Err("SS凭证Base64损坏或不是 method:password".into()); }
                    strict
                };
                (final_cred, srv, prt)
            } else {
                let mut raw_b = percent_decode(body_part).into_owned();
                let mut dec = base64_decode_strict(&raw_b);
                if dec.is_empty() { dec = base64_decode(&raw_b); }
                // 兼容旧式 ss://BASE64/ 末尾分隔符：解码结果缺少 '@' 时去掉一个斜杠重试
                if !dec.contains('@') && raw_b.ends_with('/') {
                    raw_b = raw_b[..raw_b.len() - 1].to_string();
                    dec = base64_decode_strict(&raw_b);
                    if dec.is_empty() { dec = base64_decode(&raw_b); }
                }
                let (d_main, inner_q) = dec.split_once('?').unwrap_or((&dec, ""));
                if !inner_q.is_empty() {
                    // 内层参数借用自临时解码串，必须转成自有数据后才能并入外层参数表
                    for (k, v) in parse_share_query(inner_q).items {
                        params.insert_first(Cow::Owned(k.into_owned()), Cow::Owned(v.into_owned()));
                    }
                }
                let (c, hp) = d_main.rsplit_once('@').ok_or_else(|| "SS格式损坏，缺少'@'".to_string())?;
                let (srv, prt) = split_host_port(hp, 0, true)?;
                (c.to_string(), srv, prt)
            };
            let (cipher_raw, password) = cred.split_once(':').unwrap_or((&cred, ""));
            let mut cipher = cipher_raw.trim().to_string();
            if cipher.is_empty() || password.is_empty() { return Err("缺少加密方式或密码".into()); }
            if password.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
                return Err("密码含控制字符，链接可能已损坏".into());
            }
            let clow = cipher.to_ascii_lowercase();
            if !ss_ciphers().contains(clow.as_str()) { return Err(format!("加密方式非法({cipher})")); }
            if clow == "chacha20-poly1305" { cipher = "chacha20-ietf-poly1305".into(); }

            proxy.insert("type".into(), Value::String("ss".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("cipher".into(), Value::String(cipher));
            proxy.insert("password".into(), Value::String(password.to_string()));
            proxy.insert("udp".into(), Value::Bool(true));
            if let Some(plg) = params.get("plugin").filter(|s| !s.is_empty()) {
                let mut parts = plg.split(';');
                if let Some(pname) = parts.next() {
                    let mut opts = serde_json::Map::new();
                    for kv in parts {
                        if kv.trim().is_empty() { continue; }
                        if let Some((k, v)) = kv.split_once('=') {
                            if !k.trim().is_empty() { opts.insert(k.trim().to_string(), Value::String(v.into())); }
                        } else { opts.insert(kv.trim().to_string(), Value::Bool(true)); }
                    }
                    // SIP002 的 obfs-local/simple-obfs 与 Mihomo 的 obfs 字段名不同：
                    // obfs -> mode、obfs-host -> host，否则导出的 Mihomo 配置无法生效。
                    let pname_trim = pname.trim();
                    let (plugin_name, plugin_opts) =
                        if matches!(pname_trim.to_ascii_lowercase().as_str(), "obfs" | "obfs-local" | "simple-obfs") {
                            let mut o = serde_json::Map::new();
                            let find_ci = |keys: &[&str]| -> Option<Value> {
                                opts.iter().find(|(k, _)| keys.iter().any(|x| k.eq_ignore_ascii_case(x)))
                                    .map(|(_, v)| v.clone())
                            };
                            if let Some(v) = find_ci(&["obfs", "mode"]) {
                                o.insert("mode".into(), v);
                            }
                            if let Some(v) = find_ci(&["obfs-host", "host"]) {
                                o.insert("host".into(), v);
                            }
                            ("obfs", o)
                        } else {
                            (pname_trim, opts)
                        };
                    proxy.insert("plugin".into(), Value::String(plugin_name.into()));
                    if !plugin_opts.is_empty() { proxy.insert("plugin-opts".into(), Value::Object(plugin_opts)); }
                }
            }
        }
        "ssr" => {
            let (ssr_main, ssr_query) = if let Some((b64_m, sq)) = main_part.split_once("/?") {
                (base64_decode(b64_m), sq.to_string())
            } else if let Some((b64_m, sq)) = main_part.split_once('?') {
                (base64_decode(b64_m), sq.to_string())
            } else {
                let dec = base64_decode(&main_part);
                if let Some((m, q)) = dec.split_once("/?") {
                    (m.to_string(), q.to_string())
                } else if let Some((m, q)) = dec.split_once('?') {
                    (m.to_string(), q.to_string())
                } else {
                    (dec, String::new())
                }
            };
            let parts: Vec<&str> = ssr_main.rsplitn(6, ':').collect();
            if parts.len() != 6 { return Err("SSR参数段不满足6段".into()); }
            let (pwd_b64, obfs, cipher, ssr_proto, port_s, server_raw) = (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
            let server = server_raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
            let port: i64 = port_s.trim().parse().unwrap_or(0);
            let password = base64_decode(pwd_b64);
            if server.is_empty() || !valid_port(port) || password.is_empty()
                || cipher.trim().is_empty() || ssr_proto.trim().is_empty() || obfs.trim().is_empty()
            {
                return Err("SSR 缺少服务器、端口、密码或加密/协议/混淆字段".into());
            }
            let q = parse_share_query(&ssr_query);
            if remarks.is_empty() {
                if let Some(r) = q.get("remarks") { remarks = base64_decode(r); }
            }
            proxy.insert("type".into(), Value::String("ssr".into()));
            proxy.insert("server".into(), Value::String(server.trim().into()));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("cipher".into(), Value::String(cipher.trim().into()));
            proxy.insert("password".into(), Value::String(password));
            proxy.insert("protocol".into(), Value::String(ssr_proto.trim().into()));
            proxy.insert("obfs".into(), Value::String(obfs.trim().into()));
            proxy.insert("udp".into(), Value::Bool(true));
            if let Some(op) = q.get("obfsparam") { let v = base64_decode(op); if !v.is_empty() { proxy.insert("obfs-param".into(), Value::String(v)); } }
            if let Some(pp) = q.get("protoparam") { let v = base64_decode(pp); if !v.is_empty() { proxy.insert("protocol-param".into(), Value::String(v)); } }
        }
        "hysteria2" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port, multi) = split_host_port_multi(host_port)?;
            let password = percent_decode(user_part).trim().to_string();
            if password.is_empty() { return Err("缺少密码".into()); }
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .or_else(|| params.get("allow_insecure"))
                .map(|v| param_is_true(v)).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("hysteria2".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("password".into(), Value::String(password));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if !multi.is_empty() { proxy.insert("ports".into(), Value::String(multi)); raw_link_dirty = true; }
            else if let Some(mp) = params.get("mport").filter(|s| !s.is_empty()) { proxy.insert("ports".into(), Value::String(mp.to_string())); }
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")).or_else(|| params.get("servername")) { proxy.insert("sni".into(), Value::String(sni.to_string())); }
            if let Some(up) = params.get("upmbps").or_else(|| params.get("up")).filter(|s| !s.is_empty()) { proxy.insert("up".into(), Value::String(up.to_string())); }
            if let Some(down) = params.get("downmbps").or_else(|| params.get("down")).filter(|s| !s.is_empty()) { proxy.insert("down".into(), Value::String(down.to_string())); }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
            if let Some(obfs) = params.get("obfs").filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("none")) { proxy.insert("obfs".into(), Value::String(obfs.to_string())); }
            if let Some(opw) = params.get("obfs-password").filter(|s| !s.is_empty()) { proxy.insert("obfs-password".into(), Value::String(opw.to_string())); }
            if let Some(pin) = params.get("pinsha256").filter(|s| !s.is_empty()) { proxy.insert("x-pcs".into(), Value::String(pin.to_string())); }
        }
        "hysteria" => {
            let (host_port, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (server, port, multi) = split_host_port_multi(host_port)?;
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .or_else(|| params.get("allow_insecure"))
                .map(|v| param_is_true(v)).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("hysteria".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("auth-str".into(), Value::String(params.get("auth").or_else(|| params.get("auth_str")).unwrap_or_default().to_string()));
            proxy.insert("up".into(), Value::String(params.get("upmbps").or_else(|| params.get("up")).unwrap_or("50").to_string()));
            proxy.insert("down".into(), Value::String(params.get("downmbps").or_else(|| params.get("down")).unwrap_or("50").to_string()));
            proxy.insert("protocol".into(), Value::String(params.get("protocol").unwrap_or("udp").to_string()));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if !multi.is_empty() { proxy.insert("ports".into(), Value::String(multi)); raw_link_dirty = true; }
            if let Some(sni) = params.get("peer").or_else(|| params.get("sni")).or_else(|| params.get("servername")) { proxy.insert("sni".into(), Value::String(sni.to_string())); }
            if let Some(mp) = params.get("mport").filter(|s| !s.is_empty()) { proxy.insert("ports".into(), Value::String(mp.to_string())); }
            let obfs_val = params.get("obfsparam")
                .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("none"))
                .or_else(|| params.get("obfs").filter(|s| {
                    let t = s.trim();
                    !t.is_empty() && !t.eq_ignore_ascii_case("none") && !t.eq_ignore_ascii_case("xplus")
                }));
            if let Some(obfs) = obfs_val {
                proxy.insert("obfs".into(), Value::String(obfs.to_string()));
            }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
        }
        "tuic" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let user_dec = percent_decode(user_part);
            let params = parse_share_query(q_str);
            let insecure = params.get("allow_insecure").or_else(|| params.get("insecure"))
                .or_else(|| params.get("allowinsecure"))
                .map(|v| param_is_true(v)).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("tuic".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("congestion-controller".into(), Value::String(params.get("congestion_control").unwrap_or("bbr").to_string()));
            proxy.insert("udp-relay-mode".into(), Value::String(params.get("udp_relay_mode").unwrap_or("native").to_string()));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if let Some((u, pw)) = user_dec.split_once(':') {
                if u.trim().is_empty() || pw.trim().is_empty() { return Err("TUIC UUID/密码为空".into()); }
                proxy.insert("uuid".into(), Value::String(u.trim().into()));
                proxy.insert("password".into(), Value::String(pw.into()));
            } else {
                if user_dec.trim().is_empty() { return Err("TUIC token 为空".into()); }
                proxy.insert("token".into(), Value::String(user_dec.trim().into()));
            }
            if let Some(sni) = params.get("sni") { proxy.insert("sni".into(), Value::String(sni.to_string())); }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
            if params.get("disable_sni").map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true")).unwrap_or(false) {
                proxy.insert("disable-sni".into(), Value::Bool(true));
            }
        }
        "wireguard" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let priv_k = percent_decode(user_part).trim().to_string();
            let params = parse_share_query(q_str);
            let pub_k = params.get("publickey").or_else(|| params.get("public-key")).map(str::trim).unwrap_or("").to_string();
            let addrs: Vec<String> = params.get("address").or_else(|| params.get("ip"))
                .map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(ToString::to_string).collect()).unwrap_or_default();
            if priv_k.is_empty() || pub_k.is_empty() || addrs.is_empty() { return Err("缺少私钥/公钥/分配IP".into()); }
            proxy.insert("type".into(), Value::String("wireguard".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("private-key".into(), Value::String(priv_k));
            proxy.insert("public-key".into(), Value::String(pub_k));
            proxy.insert("udp".into(), Value::Bool(
                params.get("udp").map(|v| param_is_true_yes(v)).unwrap_or(true),
            ));
            set_wireguard_address_fields(&mut proxy, &addrs);
            proxy.insert("remote-dns-resolve".into(), Value::Bool(true));
            // 补齐 Cloudflare WARP 等链接常用参数
            if let Some(psk) = params.get("presharedkey").or_else(|| params.get("pre-shared-key")) {
                if !psk.trim().is_empty() {
                    // 与 Mihomo/sing-box 转换器读取的字段名保持一致
                    proxy.insert("preshared-key".into(), Value::String(psk.trim().into()));
                }
            }
            if let Some(res) = params.get("reserved") {
                let res = res.trim().trim_start_matches('[').trim_end_matches(']');
                let parsed: Vec<Option<u32>> = res.split(',').map(|x| x.trim().parse::<u32>().ok()).collect();
                // 与 Python 版一致：reserved 必须是 3 个 0-255 的整数，非法项不能被静默丢弃
                if parsed.len() != 3 || parsed.iter().any(|v| v.map(|x| x > 255).unwrap_or(true)) {
                    return Err("WireGuard reserved 字段格式错误".into());
                }
                let vals: Vec<u32> = parsed.into_iter().flatten().collect();
                proxy.insert("reserved".into(), Value::Array(vals.into_iter().map(Value::from).collect()));
            }
            if let Some(mtu) = params.get("mtu").and_then(|s| s.trim().parse::<u32>().ok()) {
                if mtu > 0 {
                    proxy.insert("mtu".into(), Value::from(mtu));
                }
            }
            if let Some(dns) = params.get("dns") {
                let list: Vec<Value> = dns
                    .split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(|x| Value::String(x.to_string()))
                    .collect();
                if !list.is_empty() {
                    proxy.insert("dns".into(), Value::Array(list));
                }
            }
            if !proxy.contains_key("dns") {
                // 与 Python 版一致：未显式指定 DNS 时补默认值，避免同节点跨来源被判为不同
                let defaults = if proxy.contains_key("ipv6") {
                    vec!["1.1.1.1", "2606:4700:4700::1111"]
                } else {
                    vec!["1.1.1.1", "8.8.8.8"]
                };
                proxy.insert("dns".into(), Value::Array(defaults.into_iter().map(|s| Value::String(s.into())).collect()));
            }
        }
        "socks5" | "http" | "naive" => {
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (mut u, mut p) = (String::new(), String::new());
            let hp: String = if let Some((cp, hp)) = raw_main.rsplit_once('@') {
                let cred = percent_decode(cp);
                let mut handled = false;
                if let Some((a, b)) = cred.as_ref().split_once(':') { u = a.into(); p = b.into(); handled = true; }
                // SOCKS5 常见 Base64(user:pass) 凭证
                if !handled && proto == "socks5" {
                    let dec = base64_decode_strict(cred.as_ref());
                    if let Some((a, b)) = dec.split_once(':') { u = a.trim().into(); p = b.into(); handled = true; }
                }
                if !handled { u = cred.into_owned(); }
                hp.to_string()
            } else {
                // SOCKS5 兼容整体 Base64(user:pass@host:port) 形式
                if proto == "socks5" {
                    let dec = base64_decode_strict(raw_main);
                    if let Some((cp, hp)) = dec.rsplit_once('@') {
                        if let Some((a, b)) = cp.split_once(':') { u = a.trim().into(); p = b.into(); }
                        else { u = cp.trim().into(); }
                        hp.to_string()
                    } else { raw_main.to_string() }
                } else { raw_main.to_string() }
            };
            let def_port = if proto == "socks5" { 1080 } else if source_proto == "https" || proto == "naive" { 443 } else { 80 };
            let (server, port) = split_host_port(&hp, def_port, true)?;
            let params = parse_share_query(q_str);
            proxy.insert("type".into(), Value::String(proto.into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            if !u.is_empty() { proxy.insert("username".into(), Value::String(u)); }
            if !p.is_empty() { proxy.insert("password".into(), Value::String(p)); }
            if proto == "socks5" {
                proxy.insert("udp".into(), Value::Bool(
                    params.get("udp").map(|v| param_is_true_yes(v)).unwrap_or(true),
                ));
            }
            if proto == "naive" {
                // 与 Python 版一致：Mihomo/Naive 用 protocol 表示 https/http/quic 传输模式
                let is_quic = quic_mode || params.get("quic").map(|s| param_is_true(s)).unwrap_or(false);
                proxy.insert("protocol".into(), Value::String(if is_quic { "quic".into() } else { "https".into() }));
                if let Some(cc) = params.get("quic_congestion_control").filter(|s| !s.trim().is_empty()) {
                    proxy.insert("quic-congestion-control".into(), Value::String(cc.trim().into()));
                }
                if let Some(v) = params.get("insecure-concurrency").map(str::trim).filter(|s| !s.is_empty()) {
                    match v.parse::<i64>() {
                        Ok(n) if n >= 0 => { proxy.insert("insecure-concurrency".into(), Value::from(n)); }
                        _ => return Err("Naive insecure-concurrency 必须是非负整数".into()),
                    }
                }
                if let Some(v) = params.get("extra-headers").map(str::trim).filter(|s| !s.is_empty()) {
                    proxy.insert("extra-headers".into(), Value::String(v.into()));
                }
                let uot_on = params.get("udp-over-tcp")
                    .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                    .unwrap_or(false);
                if uot_on {
                    proxy.insert("udp-over-tcp".into(), Value::Bool(true));
                    proxy.insert("udp".into(), Value::Bool(true));
                }
                if let Some(v) = params.get("udp-over-tcp-version").map(str::trim).filter(|s| !s.is_empty()) {
                    match v.parse::<i64>() {
                        Ok(n) if matches!(n, 1 | 2) => { proxy.insert("udp-over-tcp-version".into(), Value::from(n)); }
                        _ => return Err("Naive udp-over-tcp-version 仅支持 1 或 2".into()),
                    }
                }
                for key in ["idle-timeout", "tunnel-timeout"] {
                    if let Some(v) = params.get(key).map(str::trim).filter(|s| !s.is_empty()) {
                        match v.parse::<i64>() {
                            Ok(n) if n >= 0 => { proxy.insert(key.into(), Value::from(n)); }
                            _ => return Err(format!("Naive {key} 必须是非负整数")),
                        }
                    }
                }
                if let Some(ca) = params.get("ca").map(str::trim).filter(|s| !s.is_empty()) {
                    proxy.insert("ca".into(), Value::String(ca.into()));
                }
            }
            if proto == "http" && (source_proto == "https" || params.get("tls").map(|s| param_is_true(s)).unwrap_or(false)) {
                proxy.insert("tls".into(), Value::Bool(true));
            }
            // 链接里显式写了跳过证书校验时按节点保存；没写则跟随全局开关
            if proto == "http" {
                let insecure = params.get("skip-cert-verify")
                    .or_else(|| params.get("allowinsecure"))
                    .or_else(|| params.get("insecure"))
                    .or_else(|| params.get("allow_insecure"))
                    .map(|v| param_is_true(v))
                    .unwrap_or(default_insecure);
                proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            }
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")) { proxy.insert("sni".into(), Value::String(sni.to_string())); }
        }
        "anytls" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let password = percent_decode(user_part).trim().to_string();
            if password.is_empty() { return Err("缺少密码".into()); }
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .or_else(|| params.get("allow_insecure"))
                .map(|v| param_is_true(v)).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("anytls".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("password".into(), Value::String(password));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")).or_else(|| params.get("servername")) { proxy.insert("sni".into(), Value::String(sni.to_string())); }
            if let Some(fp) = params.get("fp") { proxy.insert("client-fingerprint".into(), Value::String(fp.to_string())); }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
        }
        "mieru" => {
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (mut u, mut pw) = (String::new(), String::new());
            let hp = if let Some((cp, h)) = raw_main.rsplit_once('@') {
                let cred = percent_decode(cp);
                if let Some((a, b)) = cred.split_once(':') { u = a.into(); pw = b.into(); } else { u = cred.into_owned(); }
                h
            } else { raw_main };
            let (server, auth_port) = split_host_port(hp, 0, false)?;
            // 不能用 form_urlencoded::parse：它会把字面 '+' 当成空格，破坏 Base64 凭据
            let pairs: Vec<(String, String)> = q_str.split('&').filter(|s| !s.is_empty()).map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (percent_decode(k).trim().to_string(), percent_decode(v).trim().to_string())
            }).collect();
            if u.is_empty() || pw.is_empty() { return Err("Mieru 参数不完整".into()); }

            // 多端口：URI 里可能重复出现 port/protocol，按顺序配对成端口绑定
            let port_vals: Vec<String> = pairs.iter()
                .filter(|(k, v)| k.eq_ignore_ascii_case("port") && !v.is_empty())
                .map(|(_, v)| v.clone())
                .collect();
            let mut proto_vals: Vec<String> = Vec::new();
            for (k, v) in pairs.iter().filter(|(k, v)| k.eq_ignore_ascii_case("protocol") && !v.is_empty()) {
                let _ = k;
                let p = v.to_ascii_uppercase();
                if !matches!(p.as_str(), "TCP" | "UDP") {
                    return Err(format!("Mieru protocol 非法({v})"));
                }
                proto_vals.push(p);
            }
            if !proto_vals.is_empty() && proto_vals.len() != port_vals.len() {
                return Err("Mieru port 与 protocol 数量不匹配".into());
            }

            let mut bindings: Vec<Value> = Vec::new();
            let mut first_port: Option<u16> = None;
            let mut first_proto = String::from("TCP");
            let mut first_range: Option<String> = None;
            for (i, raw) in port_vals.iter().enumerate() {
                let proto = proto_vals.get(i).cloned().unwrap_or_else(|| "TCP".to_string());
                if raw.contains('-') {
                    let (a, b) = raw.split_once('-').unwrap();
                    match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        (Ok(s), Ok(e)) if valid_port(s as i64) && s <= e => {
                            if first_port.is_none() { first_port = Some(s); first_proto = proto.clone(); first_range = Some(raw.clone()); }
                            bindings.push(json!({"protocol": proto, "portRange": raw}));
                        }
                        _ => return Err(format!("Mieru 端口范围非法({raw})")),
                    }
                } else {
                    let p = raw.parse::<u16>().map_err(|_| format!("Mieru 端口非法({raw})"))?;
                    if !valid_port(p as i64) { return Err(format!("Mieru 端口非法({raw})")); }
                    if first_port.is_none() { first_port = Some(p); first_proto = proto.clone(); }
                    bindings.push(json!({"protocol": proto, "port": p}));
                }
            }
            if bindings.is_empty() {
                if !valid_port(auth_port as i64) { return Err("Mieru 缺少端口".into()); }
                first_port = Some(auth_port);
                bindings.push(json!({"protocol": "TCP", "port": auth_port}));
            }

            proxy.insert("type".into(), Value::String("mieru".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(first_port.unwrap_or(auth_port)));
            proxy.insert("username".into(), Value::String(u));
            proxy.insert("password".into(), Value::String(pw));
            proxy.insert("transport".into(), Value::String(first_proto));
            proxy.insert("udp".into(), Value::Bool(true));
            proxy.insert("x-port-bindings".into(), Value::Array(bindings));
            if let Some(pr) = first_range {
                proxy.insert("x-port-range".into(), Value::String(pr));
            }
            for key in ["multiplexing", "handshake-mode", "traffic-pattern"] {
                if let Some((_, v)) = pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                    let v = v.trim();
                    if !v.is_empty() {
                        let val = if key == "handshake-mode" { v.to_ascii_uppercase() } else { v.to_string() };
                        proxy.insert(key.into(), Value::String(val));
                    }
                }
            }
            if let Some((_, v)) = pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case("mtu")) {
                if let Ok(n) = v.trim().parse::<u32>() {
                    if n > 0 { proxy.insert("mtu".into(), Value::from(n)); }
                }
            }
        }
        "masque" => {
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((main_part.as_ref(), ""));
            let (cred, host_part) = match raw_main.rsplit_once('@') {
                Some((c, h)) => (percent_decode(c.trim()).trim().to_string(), h),
                None => (String::new(), raw_main),
            };
            let (server, port) = split_host_port(host_part, 443, true)?;
            let params = parse_share_query(q_str);
            let priv_k = params.get("privatekey").or_else(|| params.get("private-key")).unwrap_or_default();
            let pub_k = params.get("publickey").or_else(|| params.get("public-key")).unwrap_or_default();
            let has_warp_keys = !priv_k.is_empty() && !pub_k.is_empty();
            if !has_warp_keys && cred.is_empty() {
                return Err("MASQUE 缺少必要参数(privateKey/publicKey 或 username:password)".into());
            }
            proxy.insert("type".into(), Value::String("masque".into()));
            proxy.insert("server".into(), Value::String(server.clone()));
            proxy.insert("port".into(), Value::from(port));
            if !cred.is_empty() {
                if let Some((u, pw)) = cred.split_once(':') {
                    proxy.insert("username".into(), Value::String(u.to_string()));
                    proxy.insert("password".into(), Value::String(pw.to_string()));
                } else {
                    proxy.insert("username".into(), Value::String(cred.clone()));
                }
            }
            if has_warp_keys {
                proxy.insert("private-key".into(), Value::String(priv_k.to_string()));
                proxy.insert("public-key".into(), Value::String(pub_k.to_string()));
                proxy.insert("ip".into(), Value::String(params.get("ip").unwrap_or("172.16.0.2").to_string()));
            } else if let Some(ip) = params.get("ip").filter(|s| !s.trim().is_empty()) {
                proxy.insert("ip".into(), Value::String(ip.trim().into()));
            }
            proxy.insert("udp".into(), Value::Bool(
                params.get("udp").map(|v| param_is_true_yes(v)).unwrap_or(true),
            ));
            if let Some(ip6) = params.get("ipv6").filter(|s| !s.trim().is_empty()) {
                proxy.insert("ipv6".into(), Value::String(ip6.trim().into()));
            }
            if let Some(mtu) = params.get("mtu").and_then(|s| s.trim().parse::<u32>().ok()) {
                if mtu > 0 { proxy.insert("mtu".into(), Value::from(mtu)); }
            }
            if let Some(dns) = params.get("dns") {
                let list: Vec<Value> = dns.split(',').map(str::trim).filter(|x| !x.is_empty())
                    .map(|x| Value::String(x.to_string())).collect();
                if !list.is_empty() { proxy.insert("dns".into(), Value::Array(list)); }
            }
            proxy.insert("remote-dns-resolve".into(), Value::Bool(true));
            if let Some(sni) = params.get("sni").filter(|s| !s.is_empty()) { proxy.insert("sni".into(), Value::String(sni.to_string())); }
            else if has_warp_keys && (server.contains("162.159.") || server.contains("2606:4700:")) { proxy.insert("sni".into(), Value::String("zt-masque.cloudflareclient.com".into())); }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
            if let Some(pcs) = params.get("pcs").filter(|s| !s.trim().is_empty()) {
                proxy.insert("x-pcs".into(), Value::String(pcs.trim().into()));
            }
            if let Some(vcn) = params.get("vcn").filter(|s| !s.trim().is_empty()) {
                proxy.insert("x-vcn".into(), Value::String(vcn.trim().into()));
            }
            let insec_keys = ["skip-cert-verify", "insecure", "allowinsecure", "allow_insecure"];
            if let Some(v) = insec_keys.iter().find_map(|k| params.get(k)) {
                proxy.insert("skip-cert-verify".into(), Value::Bool(param_is_true(v)));
            }
        }
        _ => return Err("未知不支持协议".into()),
    }

    let server = proxy.get("server").and_then(Value::as_str).unwrap_or("").to_string();
    let port = proxy.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    if remarks.is_empty() { remarks = format!("{server}:{port}"); }
    proxy.entry("name".into()).or_insert_with(|| Value::String(remarks.clone()));

    Ok((NodeRecord {
        proto_type: proto.to_string(),
        name: remarks,
        server,
        port,
        delay: None, speed: None, ai: String::new(),
        err_tip: String::new(), delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
        raw_link: if raw_link_dirty { String::new() } else { link.to_string() },
        proxy_dict: Arc::new(proxy),
    }, warnings))
}

fn extract_share_link_tokens(raw_text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?im)(?:^|[\s,;，；])([A-Za-z][A-Za-z0-9+.-]*://)|((?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|tuic|anytls|wireguard|naive(?:\+https|\+quic)?|mieru|mierus|masque)://)").unwrap()
    });
    let mut starts: Vec<usize> = Vec::new();
    for c in re.captures_iter(raw_text) {
        let Some(m) = c.get(1).or_else(|| c.get(2)) else { continue };
        let start = m.start();
        // 备注里可能带 t.me 之类的 URL：同一行内一旦出现 '#'，后面的内容都属于
        // 备注文本；但换行后是新链接，必须重新允许识别。
        let line_start = raw_text[..start].rfind(['\r', '\n']).map(|p| p + 1).unwrap_or(0);
        if raw_text[line_start..start].contains('#') {
            continue;
        }
        starts.push(start);
    }
    let mut tokens = Vec::with_capacity(starts.len());
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(raw_text.len());
        let mut seg = &raw_text[start..end];
        if let Some(hp) = seg.find('#') {
            let pre = &seg[..hp];
            if let Some(ws) = pre.find(char::is_whitespace) { seg = &pre[..ws]; }
            else if let Some(nl) = seg[hp..].find(['\r', '\n']) { seg = &seg[..hp + nl]; }
        } else if let Some(ws) = seg.find(char::is_whitespace) {
            seg = &seg[..ws];
        }
        let tok = seg.trim().trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | '，' | ',' | '；' | ';'));
        if !tok.is_empty() { tokens.push(tok.to_string()); }
    }
    tokens
}

pub fn yaml_value_to_json(v: serde_yaml_ng::Value) -> Value {
    match v {
        serde_yaml_ng::Value::Null => Value::Null,
        serde_yaml_ng::Value::Bool(b) => Value::Bool(b),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() { Value::from(i) }
            else if let Some(u) = n.as_u64() { Value::from(u) }
            else if let Some(f) = n.as_f64() { serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null) }
            else { Value::Null }
        }
        serde_yaml_ng::Value::String(s) => Value::String(s),
        serde_yaml_ng::Value::Sequence(seq) => Value::Array(seq.into_iter().map(yaml_value_to_json).collect()),
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in map {
                let ks = match k {
                    serde_yaml_ng::Value::String(s) => s,
                    serde_yaml_ng::Value::Number(n) => n.to_string(),
                    serde_yaml_ng::Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                obj.insert(ks, yaml_value_to_json(val));
            }
            Value::Object(obj)
        }
        serde_yaml_ng::Value::Tagged(t) => yaml_value_to_json(t.value),
    }
}

const YAML_MAX_ALIASES: usize = 5000;

/// 在交给 YAML 解析器前做廉价预检，拦截别名炸弹与极端深嵌套（与 Python 版一致）。
fn yaml_precheck(raw_text: &str) -> Result<(), String> {
    if raw_text.is_empty() { return Ok(()); }
    static RE_DEEP_FLOW: OnceLock<Regex> = OnceLock::new();
    let re_deep = RE_DEEP_FLOW.get_or_init(|| Regex::new(r"[\[{]{100,}").unwrap());
    if re_deep.is_match(raw_text) {
        return Err("YAML 嵌套层级超过安全上限".into());
    }
    static RE_ALIAS: OnceLock<Regex> = OnceLock::new();
    let re_alias = RE_ALIAS.get_or_init(|| Regex::new(r"(?m)(?:^[ \t]*(?:-[ \t]+)?|[:\[{,][ \t]*)\*[A-Za-z0-9_-]+").unwrap());
    let mut count = 0usize;
    for _ in re_alias.find_iter(raw_text) {
        count += 1;
        if count > YAML_MAX_ALIASES {
            return Err("YAML 别名数量超过安全上限".into());
        }
    }
    Ok(())
}

fn parse_wrapped_proxies_yaml(wrapped: &str) -> Option<Vec<Value>> {
    if yaml_precheck(wrapped).is_err() { return None; }
    let yv: serde_yaml_ng::Value = serde_yaml_ng::from_str(wrapped).ok()?;
    let j = yaml_value_to_json(yv);
    j.get("proxies").and_then(Value::as_array).cloned()
}

/// 当完整 YAML 因个别行乱码粘连报错时，逐块提取 proxies 里的合法节点（与 Python 版一致）。
fn extract_proxies_lenient(raw_text: &str) -> Vec<Value> {
    static RE_START: OnceLock<Regex> = OnceLock::new();
    static RE_NEXT_KEY: OnceLock<Regex> = OnceLock::new();
    static RE_GLUE: OnceLock<Regex> = OnceLock::new();
    static RE_ITEM: OnceLock<Regex> = OnceLock::new();
    let re_start = RE_START.get_or_init(|| Regex::new(r"(?m)^proxies:[ \t]*(?:#.*)?$").unwrap());
    let Some(m) = re_start.find(raw_text) else { return Vec::new(); };
    let after = &raw_text[m.end()..];
    let re_next = RE_NEXT_KEY.get_or_init(|| Regex::new(r"(?m)^[A-Za-z0-9_-]+:\s*").unwrap());
    let proxies_block = match re_next.find(after) {
        Some(e) => &after[..e.start()],
        None => after,
    };
    let wrapped = format!("proxies:\n{proxies_block}");
    if let Some(list) = parse_wrapped_proxies_yaml(&wrapped) {
        return list;
    }
    // 仅在原始块解析失败时才尝试修复行间粘连，避免误伤名称中含两个空格和 "type:" 等字样的合法 YAML
    let re_glue = RE_GLUE.get_or_init(|| {
        Regex::new(r"(\S)[ \t]{2,}(network:|port:|server:|type:|uuid:|password:|proxies:)").unwrap()
    });
    let repaired = re_glue.replace_all(proxies_block, "$1\n  $2");
    let wrapped = format!("proxies:\n{repaired}");
    if let Some(list) = parse_wrapped_proxies_yaml(&wrapped) {
        return list;
    }
    // 按最外层列表项的缩进切块，保留原始缩进再重新包进 proxies:，
    // 既兼容常见两空格缩进，也不会把节点内部更深缩进的列表项误当成分隔点。
    let re_item = RE_ITEM.get_or_init(|| Regex::new(r"(?m)^([ \t]*)-[ \t]+").unwrap());
    let starts: Vec<_> = re_item.captures_iter(proxies_block).collect();
    if starts.is_empty() { return Vec::new(); }
    let base_indent = starts[0].get(1).map(|c| c.as_str().to_string()).unwrap_or_default();
    let starts: Vec<usize> = starts.iter()
        .filter(|c| c.get(1).map(|g| g.as_str()) == Some(base_indent.as_str()))
        .filter_map(|c| c.get(0).map(|g| g.start()))
        .collect();
    let mut result = Vec::new();
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(proxies_block.len());
        let chunk = proxies_block[start..end].trim_end();
        if chunk.is_empty() { continue; }
        let wrapped = format!("proxies:\n{chunk}");
        if let Some(items) = parse_wrapped_proxies_yaml(&wrapped) {
            for item in items {
                if item.is_object() { result.push(item); }
            }
        }
    }
    result
}

const XHTTP_EXTRA_TYPE_METADATA_KEY: &str = "__nodesCatch2_extra_types__";
const XHTTP_TYPED_EXTRA_FIELDS: &[&str] = &["xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs"];

fn decode_yaml_meta_token(token: &str) -> Option<Value> {
    let raw = base64_decode_strict(token);
    if raw.is_empty() { return None; }
    serde_json::from_str::<Value>(&raw).ok()
}

/// 单次扫描 proxies 列表行，提取 XHTTP / 自定义字段 / WireGuard 三类注释元数据。
fn extract_yaml_proxy_metadata(raw_text: &str) -> (
    HashMap<usize, Map<String, Value>>,
    HashMap<usize, Map<String, Value>>,
    HashMap<usize, Vec<String>>,
) {
    static RE_PROXIES: OnceLock<Regex> = OnceLock::new();
    static RE_ITEM: OnceLock<Regex> = OnceLock::new();
    static RE_ITEM0: OnceLock<Regex> = OnceLock::new();
    static RE_XHTTP: OnceLock<Regex> = OnceLock::new();
    static RE_CUSTOM: OnceLock<Regex> = OnceLock::new();
    static RE_WG: OnceLock<Regex> = OnceLock::new();
    let re_proxies = RE_PROXIES.get_or_init(|| Regex::new(r"^proxies\s*:\s*(?:#.*)?$").unwrap());
    let re_item = RE_ITEM.get_or_init(|| Regex::new(r"^(\s*)-\s+").unwrap());
    let re_item0 = RE_ITEM0.get_or_init(|| Regex::new(r"^-\s+").unwrap());
    let re_xhttp = RE_XHTTP.get_or_init(|| Regex::new(r"# nodesCatch2-xhttp-extra-v1:([A-Za-z0-9_-]+)(?:\s|$)").unwrap());
    let re_custom = RE_CUSTOM.get_or_init(|| Regex::new(r"(?:^|\s)nodesCatch2-custom-fields-v1:([A-Za-z0-9_-]+)(?:\s|$)").unwrap());
    let re_wg = RE_WG.get_or_init(|| Regex::new(r"nodesCatch2-wireguard-address-v1:([A-Za-z0-9_-]+)").unwrap());
    let mut xhttp_meta = HashMap::new();
    let mut custom_meta = HashMap::new();
    let mut wg_meta = HashMap::new();
    let mut in_proxies = false;
    let mut item_indent: Option<usize> = None;
    let mut proxy_index = 0usize;
    for line in raw_text.lines() {
        if !in_proxies {
            if re_proxies.is_match(line) { in_proxies = true; }
            continue;
        }
        if !line.is_empty()
            && !line.chars().next().map(|c| c.is_whitespace()).unwrap_or(false)
            && !line.starts_with('#')
            && !re_item0.is_match(line)
        {
            break;
        }
        let Some(cap) = re_item.captures(line) else { continue };
        let indent = cap.get(1).map(|m| m.as_str().len()).unwrap_or(0);
        let expected = *item_indent.get_or_insert(indent);
        if indent != expected { continue; }
        if let Some(m) = re_xhttp.captures(line) {
            if let Some(v) = decode_yaml_meta_token(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
                if let Some(o) = v.as_object() { xhttp_meta.insert(proxy_index, o.clone()); }
            }
        }
        if let Some(m) = re_custom.captures(line) {
            if let Some(v) = decode_yaml_meta_token(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
                if let Some(o) = v.as_object() { custom_meta.insert(proxy_index, o.clone()); }
            }
        }
        if let Some(m) = re_wg.captures(line) {
            if let Some(v) = decode_yaml_meta_token(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
                if let Some(arr) = v.as_array() {
                    if arr.iter().all(|x| x.is_string()) {
                        wg_meta.insert(proxy_index, arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect());
                    }
                }
            }
        }
        proxy_index += 1;
    }
    (xhttp_meta, custom_meta, wg_meta)
}

fn restore_xhttp_yaml_metadata(proxy: &mut IndexMap<String, Value>, metadata: &Map<String, Value>) {
    let is_xhttp = proxy.get("network").and_then(Value::as_str)
        .map(|s| s.eq_ignore_ascii_case("xhttp")).unwrap_or(false);
    if !is_xhttp { return; }
    let Some(mut xh) = proxy.get("xhttp-opts").and_then(Value::as_object).cloned() else { return; };
    let mut extra = xh.get("extra").and_then(Value::as_object).cloned().unwrap_or_default();
    for (key, value) in metadata {
        if key == XHTTP_EXTRA_TYPE_METADATA_KEY {
            if let Some(obj) = value.as_object() {
                let mut filtered = Map::new();
                for (tk, tv) in obj {
                    if XHTTP_TYPED_EXTRA_FIELDS.contains(&tk.as_str()) {
                        if let Some(ts) = tv.as_str() {
                            if matches!(ts, "int" | "float" | "bool" | "str") {
                                filtered.insert(tk.clone(), tv.clone());
                            }
                        }
                    }
                }
                xh.insert("x-extra-types".into(), Value::Object(filtered));
            }
        } else if key == "xmux" {
            if let Some(obj) = value.as_object() {
                let mut xmux = extra.get("xmux").and_then(Value::as_object).cloned().unwrap_or_default();
                for (k, v) in obj { xmux.entry(k.clone()).or_insert_with(|| v.clone()); }
                if !xmux.is_empty() { extra.insert("xmux".into(), Value::Object(xmux)); }
            }
        } else {
            extra.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    if !extra.is_empty() { xh.insert("extra".into(), Value::Object(extra)); }
    proxy.insert("xhttp-opts".into(), Value::Object(xh));
}

fn restore_wireguard_yaml_metadata(proxy: &mut IndexMap<String, Value>, addresses: &[String]) {
    let is_wg = proxy.get("type").and_then(Value::as_str)
        .map(|s| s.eq_ignore_ascii_case("wireguard")).unwrap_or(false);
    if !is_wg || addresses.is_empty() { return; }
    let clean: Vec<String> = addresses.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if clean.is_empty() { return; }
    proxy.insert("x-addresses".into(), Value::Array(clean.iter().cloned().map(Value::String).collect()));
    proxy.shift_remove("ip");
    proxy.shift_remove("ipv6");
    for value in &clean {
        let host = value.split('/').next().unwrap_or("").trim();
        let version = match host.parse::<IpAddr>() {
            Ok(ip) => if ip.is_ipv4() { 4 } else { 6 },
            Err(_) => if !proxy.contains_key("ip") { 4 } else { 6 },
        };
        let key = if version == 4 { "ip" } else { "ipv6" };
        if !proxy.contains_key(key) {
            proxy.insert(key.into(), Value::String(host.to_string()));
        }
    }
}

fn restore_custom_yaml_metadata(proxy: &mut IndexMap<String, Value>, metadata: &Map<String, Value>) {
    let is_xhttp = proxy.get("network").and_then(Value::as_str)
        .map(|s| s.eq_ignore_ascii_case("xhttp")).unwrap_or(false);
    for (key, value) in metadata {
        if key == "__xhttp_opts__" && is_xhttp {
            let current_xh = proxy.get("xhttp-opts").and_then(Value::as_object).cloned();
            let Some(mut restored) = value.as_object().cloned() else {
                proxy.insert("xhttp-opts".into(), value.clone());
                continue;
            };
            if let Some(cur) = current_xh {
                let cur_types = cur.get("x-extra-types").and_then(Value::as_object);
                let restored_types = restored.get("x-extra-types").and_then(Value::as_object);
                if let Some(ct) = cur_types {
                    let mut merged = ct.clone();
                    if let Some(rt) = restored_types {
                        for (k, v) in rt { merged.insert(k.clone(), v.clone()); }
                    }
                    restored.insert("x-extra-types".into(), Value::Object(merged));
                }
            }
            proxy.insert("xhttp-opts".into(), Value::Object(restored));
        } else if key.starts_with("x-") {
            proxy.insert(key.clone(), value.clone());
        }
    }
}

pub fn parse_clash_yaml_data(raw_text: &str) -> (Vec<NodeRecord>, Vec<ProviderItem>, ParseStats) {
    let mut stats = ParseStats { format: "Clash YAML".into(), ..Default::default() };
    let parsed_doc = match yaml_precheck(raw_text) {
        Err(msg) => { stats.yaml_error = msg; None }
        Ok(()) => match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw_text) {
            Ok(yv) => Some(yaml_value_to_json(yv)),
            Err(e) => { stats.yaml_error = e.to_string().lines().next().unwrap_or("").chars().take(180).collect(); None }
        },
    };
    let mut raw_proxies = parsed_doc.as_ref().and_then(|d| d.get("proxies")).and_then(Value::as_array).cloned().unwrap_or_default();
    let mut used_lenient = false;
    if parsed_doc.as_ref().map(|d| !d.is_object()).unwrap_or(true) && has_clash_top_key(raw_text) {
        let lenient = extract_proxies_lenient(raw_text);
        if !lenient.is_empty() {
            raw_proxies = lenient;
            used_lenient = true;
        }
    }
    let raw_providers = parsed_doc.as_ref().and_then(|d| d.get("proxy-providers")).and_then(Value::as_object).cloned().unwrap_or_default();

    let has_chain = raw_proxies.iter().any(|p| p.get("dialer-proxy").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false))
        || raw_providers.values().any(|pc| pc.get("override").and_then(|o| o.get("dialer-proxy")).and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false));
    let import_scope = if has_chain {
        // 时间戳在时钟粒度较粗或连续导入时可能重复，追加进程内自增序号兜底
        static IMPORT_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = IMPORT_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(
            "imp_{}_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos(),
            seq
        )
    } else { String::new() };

    let mut providers = Vec::new();
    for (pname, pcfg) in raw_providers {
        if let Some(url) = pcfg.get("url").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            let ov = pcfg.get("override").and_then(Value::as_object);
            providers.push(ProviderItem {
                name: pname,
                url: url.to_string(),
                prefix: ov.and_then(|o| o.get("additional-prefix")).and_then(Value::as_str).unwrap_or("").into(),
                suffix: ov.and_then(|o| o.get("additional-suffix")).and_then(Value::as_str).unwrap_or("").into(),
                dialer_proxy: ov.and_then(|o| o.get("dialer-proxy")).and_then(Value::as_str).unwrap_or("").trim().into(),
                exclude: pcfg.get("exclude-filter").and_then(Value::as_str).unwrap_or("").into(),
                parent_scope: import_scope.clone(),
            });
        }
    }

    // lenient 解析会跳过损坏节点块导致索引错位，此时不能再按行号挂载元数据注释
    let (xhttp_meta, custom_meta, wg_meta): (
        HashMap<usize, Map<String, Value>>,
        HashMap<usize, Map<String, Value>>,
        HashMap<usize, Vec<String>>,
    ) = if used_lenient {
        (HashMap::new(), HashMap::new(), HashMap::new())
    } else {
        extract_yaml_proxy_metadata(raw_text)
    };
    let mut nodes = Vec::with_capacity(raw_proxies.len());
    for (proxy_index, item) in raw_proxies.iter().enumerate() {
        let Some(obj) = item.as_object() else { stats.invalid += 1; continue };
        let raw_type = obj.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        *stats.protocols.entry(if raw_type.is_empty() { "unknown".into() } else { raw_type.clone() }).or_default() += 1;
        let server = obj.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if raw_type.is_empty() || server.is_empty() { stats.invalid += 1; continue; }
        let mut p_map = IndexMap::new();
        for (k, v) in obj { if !v.is_null() { p_map.insert(k.clone(), v.clone()); } }
        p_map.insert("server".into(), Value::String(server.clone()));
        p_map = normalize_yaml_proxy(p_map);
        if raw_type == "mieru" {
            match prepare_mieru_yaml_proxy(p_map) {
                Ok(m) => p_map = m,
                Err(_) => { stats.invalid += 1; continue; }
            }
        }
        let Some(port_i) = parse_port_value_strict(p_map.get("port")) else { stats.invalid += 1; continue; };
        let ptype = p_map.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if ptype.is_empty() { stats.invalid += 1; continue; }
        p_map.insert("type".into(), Value::String(ptype.clone()));
        p_map.insert("port".into(), Value::from(port_i));
        if let Some(m) = xhttp_meta.get(&proxy_index) { restore_xhttp_yaml_metadata(&mut p_map, m); }
        if let Some(a) = wg_meta.get(&proxy_index) { restore_wireguard_yaml_metadata(&mut p_map, a); }
        if let Some(m) = custom_meta.get(&proxy_index) { restore_custom_yaml_metadata(&mut p_map, m); }
        if !import_scope.is_empty() { p_map.insert("x-import-id".into(), Value::String(import_scope.clone())); }
        let name = p_map.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            .map(ToString::to_string).unwrap_or_else(|| format!("{server}:{port_i}"));
        nodes.push(NodeRecord {
            proto_type: ptype, name, server, port: port_i as u16,
            delay: None, speed: None, ai: String::new(),
            err_tip: String::new(), delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: Arc::new(p_map),
        });
    }
    stats.raw_records = raw_proxies.len();
    stats.parsed = nodes.len();
    stats.providers = providers.len();
    (nodes, providers, stats)
}

/// 从 Xray JSON 配置（`{"outbounds":[...]}` 或出站数组）中提取 XDRIVE over VLESS 出站。
/// Xray 官方没有统一的 vless:// XDRIVE 分享标准，3X-UI / OneXray 等面板多直接导出 Xray JSON。
/// 非 Xray JSON 或不含 XDRIVE 出站时返回 None，交由后续 clash / 分享链接流程处理。
fn try_parse_xray_json_nodes(raw_text: &str, default_insecure: bool) -> Option<(Vec<NodeRecord>, ParseStats)> {
    let text = raw_text.trim();
    let first = text.chars().next()?;
    if first != '{' && first != '[' { return None; }
    let data: Value = serde_json::from_str(text).ok()?;
    let arr = match &data {
        Value::Object(o) => o.get("outbounds")?.as_array()?,
        Value::Array(a) => a,
        _ => return None,
    };
    let (nodes, stats) = build_xray_json_xdrive_nodes(arr, default_insecure);
    if nodes.is_empty() { None } else { Some((nodes, stats)) }
}

fn build_xray_json_xdrive_nodes(arr: &[Value], default_insecure: bool) -> (Vec<NodeRecord>, ParseStats) {
    let mut nodes = Vec::new();
    for ob in arr {
        let Some(ob) = ob.as_object() else { continue };
        let proto = ob.get("protocol").and_then(Value::as_str).unwrap_or("").trim();
        if !proto.eq_ignore_ascii_case("vless") { continue; }
        let Some(ss) = ob.get("streamSettings").and_then(Value::as_object) else { continue };
        if !ss.get("network").and_then(Value::as_str).unwrap_or("").trim().eq_ignore_ascii_case("xdrive") { continue; }
        let vnext = ob.get("settings").and_then(|s| s.get("vnext")).and_then(Value::as_array);
        let ep = vnext.and_then(|v| v.first()).and_then(Value::as_object);
        let user = ep.and_then(|e| e.get("users")).and_then(Value::as_array)
            .and_then(|u| u.first()).and_then(Value::as_object);
        let server = ep.and_then(|e| e.get("address")).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let port = ep.and_then(|e| e.get("port"))
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
        let uuid = user.and_then(|u| u.get("id")).and_then(Value::as_str).unwrap_or("").trim().to_string();
        if server.is_empty() || !valid_port(port) || uuid.is_empty() { continue; }
        let Some(xd) = ss.get("xdriveSettings").and_then(Value::as_object) else { continue };
        if xd.is_empty() { continue; }

        let mut p = IndexMap::new();
        p.insert("type".into(), Value::String("vless".into()));
        p.insert("server".into(), Value::String(server.clone()));
        p.insert("port".into(), Value::from(port));
        p.insert("uuid".into(), Value::String(uuid));
        p.insert("udp".into(), Value::Bool(true));
        p.insert("network".into(), Value::String("xdrive".into()));
        p.insert("skip-cert-verify".into(), Value::Bool(default_insecure));
        p.insert("xdrive-opts".into(), Value::Object(xd.clone()));
        if let Some(enc) = user.and_then(|u| u.get("encryption")).and_then(Value::as_str)
            .map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        {
            p.insert("encryption".into(), Value::String(enc.to_string()));
        }
        if let Some(sa) = ss.get("address").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            p.insert("stream_address".into(), Value::String(sa.to_string()));
        }
        if let Some(sp) = ss.get("port")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .filter(|&n| valid_port(n))
        {
            p.insert("stream_port".into(), Value::from(sp));
        }
        if let Some(tls_set) = ss.get("tlsSettings").and_then(Value::as_object) {
            p.insert("tls".into(), Value::Bool(true));
            if let Some(sni) = tls_set.get("serverName").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                p.insert("sni".into(), Value::String(sni.to_string()));
            }
            if let Some(fp) = tls_set.get("fingerprint").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                p.insert("client-fingerprint".into(), Value::String(fp.to_string()));
            }
            if let Some(alpn) = tls_set.get("alpn") {
                let list = match alpn {
                    Value::Array(a) => a.clone(),
                    Value::String(s) if !s.trim().is_empty() => normalize_alpn_vec(s).into_iter().map(Value::String).collect(),
                    _ => Vec::new(),
                };
                if !list.is_empty() { p.insert("alpn".into(), Value::Array(list)); }
            }
            if let Some(ai) = tls_set.get("allowInsecure") {
                let b = match ai {
                    Value::Bool(b) => *b,
                    Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
                    Value::String(s) => param_is_true(s),
                    _ => false,
                };
                p.insert("skip-cert-verify".into(), Value::Bool(b));
            }
        }
        let name = ob.get("tag").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            .map(ToString::to_string).unwrap_or_else(|| format!("{server}:{port}"));
        nodes.push(NodeRecord {
            proto_type: "vless".into(),
            name,
            server,
            port: port as u16,
            delay: None, speed: None, ai: String::new(),
            err_tip: String::new(), delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(),
            proxy_dict: Arc::new(p),
        });
    }
    let cnt = nodes.len();
    let mut stats = ParseStats {
        format: "Xray JSON".into(),
        raw_records: cnt,
        parsed: cnt,
        ..Default::default()
    };
    if cnt > 0 { stats.protocols.insert("vless".into(), cnt); }
    (nodes, stats)
}

pub fn parse_content_to_nodes(raw_text: &str, default_insecure: bool) -> (Vec<NodeRecord>, Vec<ProviderItem>, ParseStats) {
    let text = raw_text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() { return (vec![], vec![], ParseStats { format: "empty".into(), ..Default::default() }); }

    let mut source = text.to_string();
    let mut from_b64 = false;
    if !has_clash_top_key(&source) && !has_share_scheme(&source) {
        let compact: String = source.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.is_empty() {
            let dec = base64_decode(&compact).trim_start_matches('\u{feff}').to_string();
            if has_clash_top_key(&dec) || has_share_scheme(&dec) { source = dec; from_b64 = true; }
        }
    }

    // Xray 官方无统一 vless:// XDRIVE 分享标准，面板多直接导出 Xray JSON
    if let Some((nodes, stats)) = try_parse_xray_json_nodes(&source, default_insecure) {
        return (nodes, vec![], stats);
    }

    if has_clash_top_key(&source) {
        let (nodes, providers, stats) = parse_clash_yaml_data(&source);
        if !nodes.is_empty() || !providers.is_empty() || !stats.yaml_error.is_empty() || !has_share_scheme(&source) {
            return (nodes, providers, stats);
        }
    }

    let input_lines = source.lines().filter(|l| !l.trim().is_empty()).count();
    let tokens = extract_share_link_tokens(&source);
    let mut nodes = Vec::with_capacity(tokens.len());
    let mut stats = ParseStats {
        format: if from_b64 { "Base64".into() } else { "分享链接".into() },
        input_lines, raw_records: tokens.len(),
        unrecognized_lines: input_lines.saturating_sub(tokens.len()),
        ..Default::default()
    };

    static RE_SCHEME: OnceLock<Regex> = OnceLock::new();
    let re_scheme = RE_SCHEME.get_or_init(|| Regex::new(r"(?i)^([A-Za-z][A-Za-z0-9+.-]*)://").unwrap());

    for tok in tokens {
        let Some(caps) = re_scheme.captures(&tok) else { continue };
        let scheme = caps[1].to_ascii_lowercase();
        *stats.protocols.entry(scheme.clone()).or_default() += 1;
        if !supported_share_schemes().contains(scheme.as_str()) {
            *stats.unsupported_protocols.entry(scheme.clone()).or_default() += 1;
            stats.unsupported += 1;
            if stats.failed_samples.iter().filter(|s| s.protocol == scheme).count() < 10 {
                stats.failed_samples.push(ParseSample { protocol: scheme, reason: "工具暂不支持此协议Scheme".into(), link: tok });
            }
            continue;
        }
        match parse_share_link_to_mihomo(&tok, default_insecure) {
            Ok((node, warns)) => {
                for w in warns {
                    *stats.warning_protocols.entry(scheme.clone()).or_default() += 1;
                    if stats.warning_samples.iter().filter(|s| s.protocol == scheme).count() < 10 {
                        stats.warning_samples.push(ParseSample { protocol: scheme.clone(), reason: w, link: tok.clone() });
                    }
                }
                nodes.push(node);
            }
            Err(reason) => {
                *stats.failed_protocols.entry(scheme.clone()).or_default() += 1;
                stats.invalid += 1;
                if stats.failed_samples.iter().filter(|s| s.protocol == scheme).count() < 10 {
                    stats.failed_samples.push(ParseSample { protocol: scheme, reason, link: tok });
                }
            }
        }
    }
    stats.parsed = nodes.len();
    (nodes, vec![], stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::converter::{mihomo_proxy_to_share_link, proxy_dict_to_xray_outbound};

    fn parse(link: &str) -> NodeRecord {
        parse_share_link_to_mihomo(link, false).expect("链接应能解析").0
    }

    #[test]
    fn extract_mbps_handles_decimals_and_units() {
        assert_eq!(extract_mbps(Some(&json!("1.5 Gbps")), 0), 1500);
        assert_eq!(extract_mbps(Some(&json!("500 kbps")), 0), 1);
        assert_eq!(extract_mbps(Some(&json!("100 Mbps")), 0), 100);
        assert_eq!(extract_mbps(Some(&json!("2g")), 0), 2000);
        assert_eq!(extract_int(Some(&json!("1.5 Gbps")), 0), 1);
    }

    fn xdrive_link() -> String {
        let xd = r#"{"service":"s3","remoteFolder":"mybucket/path","s3":{"region":"us-east-1"},"segmentBytes":4096}"#;
        format!(
            "vless://b1d3e8f9-0000-0000-0000-000000000001@example.com:443?type=xdrive&security=none&encryption=mlkem768x25519&xdrive={xd}&stream_address=cdn.example.com&stream_port=8443&flow=xtls-rprx-vision#xdrive-test"
        )
    }

    #[test]
    fn xdrive_parse_normalizes_and_drops_flow() {
        let n = parse(&xdrive_link());
        let p = &n.proxy_dict;
        assert_eq!(p.get("network").and_then(Value::as_str), Some("xdrive"));
        assert_eq!(p.get("encryption").and_then(Value::as_str), Some("mlkem768x25519"));
        assert!(p.get("flow").is_none(), "xdrive 必须剔除 flow");
        let xd = p.get("xdrive-opts").and_then(Value::as_object).expect("应有 xdrive-opts");
        assert_eq!(xd.get("service").and_then(Value::as_str), Some("s3"));
        assert_eq!(xd.get("remoteFolder").and_then(Value::as_str), Some("mybucket/path"));
        assert_eq!(xd.get("segmentBytes").and_then(Value::as_i64), Some(4096));
        assert_eq!(p.get("stream_address").and_then(Value::as_str), Some("cdn.example.com"));
        assert_eq!(p.get("stream_port").and_then(Value::as_i64), Some(8443));
    }

    #[test]
    fn xdrive_xray_outbound_has_settings_mux_and_no_flow() {
        let n = parse(&xdrive_link());
        let out = proxy_dict_to_xray_outbound(&n.proxy_dict, "probe", false).expect("应能生成 Xray 出站");
        let ss = out.get("streamSettings").and_then(Value::as_object).unwrap();
        assert_eq!(ss.get("network").and_then(Value::as_str), Some("xdrive"));
        let xd = ss.get("xdriveSettings").and_then(Value::as_object).unwrap();
        assert_eq!(xd.get("service").and_then(Value::as_str), Some("s3"));
        assert_eq!(ss.get("address").and_then(Value::as_str), Some("cdn.example.com"));
        assert_eq!(ss.get("port").and_then(Value::as_i64), Some(8443));
        let user = out.get("settings").and_then(|s| s.get("vnext")).and_then(|v| v.get(0))
            .and_then(|e| e.get("users")).and_then(|u| u.get(0)).and_then(Value::as_object).unwrap();
        assert!(user.get("flow").is_none(), "XDRIVE 出站 user 不得含 flow");
        assert_eq!(out.get("mux").and_then(|m| m.get("enabled")).and_then(Value::as_bool), Some(true));
        assert_eq!(out.get("mux").and_then(|m| m.get("concurrency")).and_then(Value::as_i64), Some(8));
    }

    #[test]
    fn xdrive_without_encryption_is_config_invalid() {
        let mut n = parse(&xdrive_link());
        n.proxy_dict = { let mut m = (*n.proxy_dict).clone(); m.insert("encryption".into(), Value::String("none".into())); Arc::new(m) };
        assert!(proxy_dict_to_xray_outbound(&n.proxy_dict, "probe", false).is_none(),
            "encryption=none 的 xdrive 不得生成出站");
    }

    #[test]
    fn xdrive_share_link_roundtrip_preserves_opts() {
        let n = parse(&xdrive_link());
        let link2 = mihomo_proxy_to_share_link(&n.proxy_dict, &n.name).expect("应能导出分享链接");
        assert!(link2.contains("type=xdrive"), "导出链接应含 type=xdrive: {link2}");
        assert!(link2.contains("stream_address=cdn.example.com"));
        assert!(link2.contains("stream_port=8443"));
        assert!(!link2.contains("flow="), "导出链接不得含 flow");
        let n2 = parse(&link2);
        assert_eq!(n2.proxy_dict.get("xdrive-opts"), n.proxy_dict.get("xdrive-opts"),
            "xdrive-opts 往返应一致");
        assert_eq!(n2.proxy_dict.get("stream_address"), n.proxy_dict.get("stream_address"));
        assert_eq!(n2.proxy_dict.get("stream_port"), n.proxy_dict.get("stream_port"));
    }

    #[test]
    fn xdrive_flat_params_parse() {
        let link = "vless://u@1.2.3.4:443?type=xdrive&security=none&encryption=aes-128-gcm&service=local&remoteFolder=/tmp/xd&segmentbytes=2048&secrets=a,b#xd";
        let n = parse(link);
        let xd = n.proxy_dict.get("xdrive-opts").and_then(Value::as_object).unwrap();
        assert_eq!(xd.get("service").and_then(Value::as_str), Some("local"));
        assert_eq!(xd.get("remoteFolder").and_then(Value::as_str), Some("/tmp/xd"));
        assert_eq!(xd.get("segmentBytes").and_then(Value::as_i64), Some(2048));
        let sec = xd.get("secrets").and_then(Value::as_array).unwrap();
        assert_eq!(sec.len(), 2);
    }

    #[test]
    fn xdrive_xray_json_import() {
        let json = r#"{
          "outbounds": [{
            "tag": "xd-1",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "u1", "encryption": "mlkem768x25519"}]}]},
            "streamSettings": {"network": "xdrive", "xdriveSettings": {"service": "local", "remoteFolder": "/tmp/r"}}
          }]
        }"#;
        let (nodes, _providers, _stats) = parse_content_to_nodes(json, false);
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.proto_type, "vless");
        assert_eq!(n.proxy_dict.get("network").and_then(Value::as_str), Some("xdrive"));
        assert_eq!(n.proxy_dict.get("encryption").and_then(Value::as_str), Some("mlkem768x25519"));
        let xd = n.proxy_dict.get("xdrive-opts").and_then(Value::as_object).unwrap();
        assert_eq!(xd.get("service").and_then(Value::as_str), Some("local"));
    }

    #[test]
    fn https_proxy_with_default_port_is_recognized() {
        // 回归：url::Url 会把 :443 归一化成 None，曾导致这批节点被当成普通网页 URL
        let n = parse("https://82.147.71.46:443/?skip-cert-verify=true#RU-HTTP-01");
        assert_eq!(n.proto_type, "http");
        assert_eq!(n.server, "82.147.71.46");
        assert_eq!(n.port, 443);
        assert_eq!(n.name, "RU-HTTP-01");
        assert_eq!(n.proxy_dict.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn https_proxy_default_port_follows_global_insecure() {
        let (n, _) = parse_share_link_to_mihomo("https://1.2.3.4:443", true).unwrap();
        assert_eq!(n.proxy_dict.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn plain_web_urls_are_rejected() {
        assert!(parse_share_link_to_mihomo("https://www.google.com/", false).is_err());
        assert!(parse_share_link_to_mihomo("https://github.com/user/repo", false).is_err());
    }

    #[test]
    fn mieru_multiport_bindings_preserved() {
        let n = parse("mieru://user:pass@1.2.3.4:9000?port=9000&protocol=TCP&port=9001&protocol=UDP#m");
        let arr = n.proxy_dict.get("x-port-bindings").and_then(Value::as_array).expect("应有端口绑定");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["protocol"], "TCP");
        assert_eq!(arr[0]["port"], 9000);
        assert_eq!(arr[1]["protocol"], "UDP");
        assert_eq!(arr[1]["port"], 9001);
        assert_eq!(n.proxy_dict.get("port").and_then(Value::as_u64), Some(9000));
    }

    #[test]
    fn wireguard_optional_fields_preserved() {
        let n = parse("wireguard://priv@1.2.3.4:51820?publickey=pub&address=10.0.0.2%2F32&udp=false&mtu=1280&reserved=1,2,3#wg");
        assert_eq!(n.proxy_dict.get("udp").and_then(Value::as_bool), Some(false));
        assert_eq!(n.proxy_dict.get("mtu").and_then(Value::as_u64), Some(1280));
        assert_eq!(n.proxy_dict.get("reserved").and_then(Value::as_array).map(|a| a.len()), Some(3));
    }

    #[test]
    fn share_tokens_keep_all_links_after_remarks() {
        // 备注里的 URL 不能把后续链接吞掉，换行后的链接必须继续识别
        let text = "vless://u@1.2.3.4:443?security=tls#频道 https://t.me/abc\n\
                    vless://u@5.6.7.8:443?security=tls#第二个节点\n\
                    trojan://pw@9.9.9.9:443#第三个节点";
        let tokens = extract_share_link_tokens(text);
        assert_eq!(tokens.len(), 3, "{tokens:?}");
        assert!(tokens[0].contains("频道 https://t.me/abc"), "{}", tokens[0]);
        assert!(tokens[1].ends_with("#第二个节点"), "{}", tokens[1]);
        let (nodes, _, stats) = parse_content_to_nodes(text, false);
        assert_eq!(nodes.len(), 3);
        assert_eq!(stats.invalid + stats.unsupported, 0);
    }

    #[test]
    fn masque_optional_fields_preserved() {
        let n = parse("masque://1.2.3.4:443?privatekey=priv&publickey=pub&ip=172.16.0.2&udp=false&ipv6=2606%3A4700%3A%3A1&mtu=1280&dns=1.1.1.1,8.8.8.8&sni=example.com#m");
        assert_eq!(n.proxy_dict.get("udp").and_then(Value::as_bool), Some(false));
        assert_eq!(n.proxy_dict.get("ipv6").and_then(Value::as_str), Some("2606:4700::1"));
        assert_eq!(n.proxy_dict.get("mtu").and_then(Value::as_u64), Some(1280));
        assert_eq!(n.proxy_dict.get("dns").and_then(Value::as_array).map(|a| a.len()), Some(2));
    }

    #[test]
    fn wireguard_base64_plus_and_psk_preserved() {
        // '+' 是 Base64 的合法字符，不能被当成空格解码
        let n = parse("wireguard://priv@1.2.3.4:51820?publickey=abc+def%2Fghi&presharedkey=psk+abc%3D&address=10.0.0.2%2F32#wg");
        assert_eq!(n.proxy_dict.get("public-key").and_then(Value::as_str), Some("abc+def/ghi"));
        assert_eq!(n.proxy_dict.get("preshared-key").and_then(Value::as_str), Some("psk+abc="));
    }

    #[test]
    fn ss_obfs_plugin_normalized_for_mihomo() {
        let n = parse("ss://YWVzLTEyOC1nY206cHc=@1.2.3.4:8388?plugin=obfs-local%3Bobfs%3Dhttp%3BOBFS-host%3Dbing.com#ss");
        assert_eq!(n.proxy_dict.get("plugin").and_then(Value::as_str), Some("obfs"));
        let opts = n.proxy_dict.get("plugin-opts").and_then(Value::as_object).expect("应有插件参数");
        assert_eq!(opts.get("mode").and_then(Value::as_str), Some("http"));
        assert_eq!(opts.get("host").and_then(Value::as_str), Some("bing.com"));
    }

    #[test]
    fn vless_h2_http_and_kcp_transport_opts_preserved() {
        let h2 = parse("vless://u@1.2.3.4:443?security=tls&type=h2&path=%2Fh2&host=a.com#h2");
        assert_eq!(h2.proxy_dict.get("network").and_then(Value::as_str), Some("h2"));
        assert_eq!(
            h2.proxy_dict.get("h2-opts").and_then(|v| v.get("path")).and_then(Value::as_str),
            Some("/h2")
        );
        let http = parse("vless://u@1.2.3.4:443?security=tls&type=tcp&headerType=http&path=%2Fsecret&host=a.com#http");
        assert_eq!(http.proxy_dict.get("network").and_then(Value::as_str), Some("http"));
        assert_eq!(
            http.proxy_dict.get("http-opts").and_then(|v| v.get("headers"))
                .and_then(|v| v.get("Host")).and_then(Value::as_array).map(|a| a.len()),
            Some(1)
        );
        // type=http 且无 headerType 表示 HTTP/2 传输，应映射为 h2 而非 TCP HTTP 伪装
        let h2 = parse("vless://u@1.2.3.4:443?security=tls&type=http&path=%2Fh2&host=b.com#h2");
        assert_eq!(h2.proxy_dict.get("network").and_then(Value::as_str), Some("h2"));
        assert!(h2.proxy_dict.get("h2-opts").is_some(), "type=http 应生成 h2-opts");
        assert!(h2.proxy_dict.get("http-opts").is_none());
        let kcp = parse("vless://u@1.2.3.4:443?security=tls&type=kcp&headerType=wechat-video&seed=abc#kcp");
        assert_eq!(kcp.proxy_dict.get("network").and_then(Value::as_str), Some("mkcp"));
        assert_eq!(
            kcp.proxy_dict.get("mkcp-opts").and_then(|v| v.get("header-type")).and_then(Value::as_str),
            Some("wechat-video")
        );
        assert_eq!(
            kcp.proxy_dict.get("mkcp-opts").and_then(|v| v.get("seed")).and_then(Value::as_str),
            Some("abc")
        );
    }

    #[test]
    fn yaml_precheck_blocks_alias_bomb_and_deep_nesting() {
        // 正常 YAML 应通过
        assert!(yaml_precheck("proxies:\n  - name: a\n    type: vless\n").is_ok());
        // 流式嵌套超过 100 层应拒绝
        let deep = format!("proxies: {}{}", "[".repeat(120), "]".repeat(120));
        assert_eq!(yaml_precheck(&deep).unwrap_err(), "YAML 嵌套层级超过安全上限");
        // 别名数量超过 5000 应拒绝
        let bomb = (0..5001).map(|i| format!("k{i}: *a\n")).collect::<String>();
        assert_eq!(yaml_precheck(&bomb).unwrap_err(), "YAML 别名数量超过安全上限");
    }

    #[test]
    fn yaml_normalization_mieru_and_strict_port() {
        let text = r#"proxies:
  - name: h
    type: https
    server: 1.2.3.4
    port: "8443"
    username: u
    password: p
  - name: s
    type: ss
    server: 1.2.3.5
    port: 8388
    cipher: chacha20-poly1305
    password: pw
    network: raw
  - name: m
    type: mieru
    server: 1.2.3.6
    port-range: 9000-9010
    transport: tcp
    username: u
    password: p
  - name: badport
    type: vless
    server: 1.2.3.7
    port: "443abc"
    uuid: u
"#;
        let (nodes, _, stats) = parse_clash_yaml_data(text);
        assert_eq!(nodes.len(), 3, "坏端口节点应被拒绝");
        assert_eq!(stats.invalid, 1);
        let h = nodes.iter().find(|n| n.name == "h").unwrap();
        assert_eq!(h.proto_type, "http");
        assert_eq!(h.port, 8443);
        assert_eq!(h.proxy_dict.get("tls").and_then(Value::as_bool), Some(true));
        let s = nodes.iter().find(|n| n.name == "s").unwrap();
        assert_eq!(s.proxy_dict.get("cipher").and_then(Value::as_str), Some("chacha20-ietf-poly1305"));
        assert_eq!(s.proxy_dict.get("network").and_then(Value::as_str), Some("tcp"));
        let m = nodes.iter().find(|n| n.name == "m").unwrap();
        assert_eq!(m.port, 9000);
        assert_eq!(m.proxy_dict.get("x-port-range").and_then(Value::as_str), Some("9000-9010"));
        assert_eq!(m.proxy_dict.get("transport").and_then(Value::as_str), Some("TCP"));
        assert!(m.proxy_dict.get("x-port-bindings").and_then(Value::as_array).map(|a| a.len()) == Some(1));
    }

    #[test]
    fn lenient_extracts_proxies_when_yaml_has_broken_line() {
        // 整体 YAML 因末尾坏行失败时，容错提取应仍能拿到 proxies 中的合法节点
        let text = "proxies:\n  - name: a\n    type: vless\n    server: 1.2.3.4\n    port: 443\n  - name: b\n    type: trojan\n    server: 1.2.3.5\n    port: 443\n    password: pw\nbad: [unclosed\n";
        let (nodes, _providers, _stats) = parse_clash_yaml_data(text);
        assert_eq!(nodes.len(), 2, "容错提取应保留 2 个节点");
        assert_eq!(nodes[0].name, "a");
        assert_eq!(nodes[1].proto_type, "trojan");
    }
}
