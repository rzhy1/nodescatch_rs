use crate::model::{NodeRecord, ParseSample, ParseStats, ProviderItem};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use url::form_urlencoded;

pub fn has_share_scheme(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)([A-Za-z][A-Za-z0-9+.-]*)://").unwrap())
        .is_match(text)
}

pub fn has_clash_top_key(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^(?:proxies|proxy-providers)\s*:(?:\s|$|#)").unwrap())
        .is_match(text)
}

pub fn base64_decode(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            _ => c,
        })
        .collect();
    if cleaned.is_empty() {
        return String::new();
    }
    let pad = (4 - cleaned.len() % 4) % 4;
    let padded = format!("{}{}", cleaned, "=".repeat(pad));
    STANDARD
        .decode(padded.as_bytes())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

pub fn base64_decode_strict(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            _ => c,
        })
        .collect();
    if cleaned.is_empty() {
        return String::new();
    }
    let pad = (4 - cleaned.len() % 4) % 4;
    let padded = format!("{}{}", cleaned, "=".repeat(pad));
    STANDARD
        .decode(padded.as_bytes())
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
    if (looks_html || (ct_main == "text/html" && stripped.starts_with('<')))
        && !has_share_scheme(&text)
        && !has_clash_top_key(&text)
    {
        return Err("订阅地址返回了 HTML 网页（可能订阅已失效、需要登录或被拦截）".into());
    }
    Ok(text)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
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
    String::from_utf8_lossy(&out).into_owned()
}

pub fn split_host_port(
    host_port: &str,
    default_port: u16,
    require_port: bool,
) -> Result<(String, u16), String> {
    let s = host_port.trim().split(['?', '#']).next().unwrap_or("").trim();
    let (host, port_text) = if s.starts_with('[') {
        let end = s.find(']').ok_or_else(|| "IPv6 地址缺少 \"]\"".to_string())?;
        let h = s[1..end].trim().to_string();
        let tail = s[end + 1..].split('/').next().unwrap_or("").trim();
        let p = tail.strip_prefix(':').unwrap_or("").trim().to_string();
        (h, p)
    } else {
        let s = s.split('/').next().unwrap_or("").trim();
        let colons = s.matches(':').count();
        if colons == 1 {
            let (h, p) = s.rsplit_once(':').unwrap();
            (h.trim().to_string(), p.trim().to_string())
        } else if colons > 1 {
            if s.parse::<IpAddr>().is_ok() {
                (s.to_string(), String::new())
            } else if let Some((ch, cp)) = s.rsplit_once(':') {
                let ch = ch.trim();
                let cp = cp.trim();
                if !cp.is_empty() && cp.chars().all(|c| c.is_ascii_digit()) && ch.parse::<IpAddr>().is_ok() {
                    (ch.to_string(), cp.to_string())
                } else {
                    (s.to_string(), String::new())
                }
            } else {
                (s.to_string(), String::new())
            }
        } else {
            (s.to_string(), String::new())
        }
    };

    if host.is_empty() {
        return Err("服务器地址为空".into());
    }
    if port_text.is_empty() {
        if default_port > 0 {
            return Ok((host, default_port));
        }
        if !require_port {
            return Ok((host, 0));
        }
        return Err("缺少端口".into());
    }
    let port: i64 = port_text.parse().map_err(|_| format!("端口非法({port_text})"))?;
    if !valid_port(port) {
        return Err(format!("端口超出范围({port})"));
    }
    Ok((host, port as u16))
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
        let h = s[1..end].trim().to_string();
        let tail = s[end + 1..].trim();
        let p = tail.strip_prefix(':').unwrap_or("").trim().to_string();
        (h, p)
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.rsplit_once(':').unwrap();
        (h.trim().to_string(), p.trim().to_string())
    } else {
        (s.to_string(), String::new())
    };

    if host.is_empty() {
        return Err("服务器地址为空".into());
    }
    if port_text.is_empty() {
        return Ok((host, 443, String::new()));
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
        port_text
    } else {
        String::new()
    };
    Ok((host, first_port.unwrap_or(443), multi))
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
        ]
        .into_iter()
        .collect()
    })
}

fn looks_like_query(text: &str) -> bool {
    text.split('&').any(|part| {
        part.split_once('=')
            .map(|(k, _)| known_query_keys().contains(k.trim().to_ascii_lowercase().as_str()))
            .unwrap_or(false)
    })
}

fn split_main_and_remarks(rest: &str) -> (String, String, bool) {
    if !rest.contains('#') {
        return (rest.to_string(), String::new(), false);
    }
    let mut segs = rest.split('#');
    let mut main = segs.next().unwrap_or("").to_string();
    let mut remarks = String::new();
    let mut recovered = false;

    for seg in segs {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        let mut tail = "";
        let mut remark_cand = "";
        if looks_like_query(seg) {
            tail = seg;
        } else if let Some(idx) = seg.find('&') {
            if idx > 0 && looks_like_query(&seg[idx + 1..]) {
                remark_cand = seg[..idx].trim();
                tail = &seg[idx + 1..];
            }
        }
        if !tail.is_empty() {
            main.push(if main.contains('?') { '&' } else { '?' });
            main.push_str(tail);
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

fn normalize_query_str(q: &str) -> (String, bool) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)(^|&)(?:amp(?:;|%3[bB])|%3[bB])").unwrap());
    let cleaned = re.replace_all(q, "$1").into_owned();
    let changed = cleaned != q;
    (cleaned, changed)
}

fn parse_share_query(q: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    let mut alpn_vals = Vec::new();
    for (k, v) in form_urlencoded::parse(q.as_bytes()) {
        let ks = k.into_owned();
        let vs = v.into_owned();
        let kl = ks.to_ascii_lowercase();
        if kl == "alpn" && !vs.trim().is_empty() {
            alpn_vals.push(vs.trim().to_string());
        }
        params.entry(ks).or_insert_with(|| vs.clone());
        params.entry(kl).or_insert(vs);
    }
    if alpn_vals.len() > 1 {
        params.insert("alpn".into(), alpn_vals.join(","));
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
        if dec != s {
            s = dec;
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
    let (clean_path, path_ed) = split_path_early_data(path);
    ws.insert(
        "path".into(),
        Value::String(if clean_path.is_empty() { "/".into() } else { clean_path }),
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
    let has_port_text = if host_part.starts_with('[') {
        host_part.find(']').map(|i| host_part[i + 1..].starts_with(':')).unwrap_or(false)
    } else {
        host_part.matches(':').count() == 1
    };
    (has_auth || has_port_text) && has_proxy_path
}

pub fn parse_share_link_to_mihomo(raw_link: &str, default_insecure: bool) -> Result<(NodeRecord, Vec<String>), String> {
    static RE_HTML: OnceLock<Regex> = OnceLock::new();
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    let re_html = RE_HTML.get_or_init(|| Regex::new(r"&(?:amp|lt|gt|quot|apos|#\d+|#[xX][0-9a-fA-F]+);").unwrap());
    let link = re_html.replace_all(raw_link.trim(), |caps: &regex::Captures| {
        html_escape::decode_html_entities(&caps[0]).into_owned()
    }).into_owned();

    let (source_proto_raw, rest) = link.split_once("://").ok_or_else(|| "格式缺少协议头'://'".to_string())?;
    let source_proto = source_proto_raw.to_ascii_lowercase();
    let quic_mode = source_proto == "naive+quic";
    let proto = match source_proto.as_str() {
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
            main_part = format!("{head}?{q_clean}");
            raw_link_dirty = true;
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut proxy: IndexMap<String, Value> = IndexMap::new();

    match proto {
        "vmess" => {
            let (b64_raw, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let mut b64_part = b64_raw.trim().to_string();
            if b64_part.contains('%') { b64_part = percent_decode(&b64_part); }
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
            let server = obj.get("add").and_then(Value::as_str).unwrap_or("").trim().to_string();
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
                Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "tls" | "true" | "1"),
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
            proxy.insert("skip-cert-verify".into(), Value::Bool(default_insecure));

            if let Some(sni) = obj.get("sni").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("servername".into(), Value::String(sni.trim().into()));
            }
            if let Some(fp) = obj.get("fp").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("client-fingerprint".into(), Value::String(fp.trim().into()));
            }
            if let Some(alpn) = obj.get("alpn").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
            }
            let q_params = if q_str.is_empty() { HashMap::new() } else { parse_share_query(q_str) };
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
                        q_params.get("ed").map(String::as_str).or_else(|| obj.get("ed").and_then(Value::as_str)),
                        q_params.get("eh").map(String::as_str).or_else(|| obj.get("eh").and_then(Value::as_str)),
                    );
                    proxy.insert("ws-opts".into(), Value::Object(ws));
                } else if net == "grpc" && !path.is_empty() {
                    let mut g = serde_json::Map::new();
                    g.insert("grpc-service-name".into(), Value::String(path));
                    proxy.insert("grpc-opts".into(), Value::Object(g));
                } else if net == "xhttp" {
                    let mut xh = serde_json::Map::new();
                    xh.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path }));
                    if !host.is_empty() { xh.insert("host".into(), Value::String(host)); }
                    if let Some(s) = q_params.get("extra") {
                        let (parsed, repaired) = repair_plus_spaced_json(s);
                        if let Some(v) = parsed { xh.insert("extra".into(), v); raw_link_dirty |= repaired; }
                    }
                    proxy.insert("xhttp-opts".into(), Value::Object(xh));
                }
            }
        }
        "vless" | "trojan" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'分隔符".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let cred = percent_decode(user_part).trim().to_string();
            if cred.is_empty() {
                return Err(if proto == "vless" { "缺少UUID" } else { "缺少密码" }.into());
            }
            let params = parse_share_query(q_str);
            let sec = params.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let pbk = params.get("pbk").or_else(|| params.get("publickey")).or_else(|| params.get("public-key")).cloned().unwrap_or_default();
            if sec == "reality" && pbk.is_empty() {
                return Err("Reality缺少必填公钥(pbk)".into());
            }
            let insecure = params.get("allowinsecure").or_else(|| params.get("insecure"))
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"))
                .unwrap_or(default_insecure);

            proxy.insert("type".into(), Value::String(proto.into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("udp".into(), Value::Bool(params.get("udp").map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")).unwrap_or(true)));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));

            if proto == "vless" {
                proxy.insert("uuid".into(), Value::String(cred));
                if let Some(flow) = params.get("flow").filter(|s| !s.is_empty()) { proxy.insert("flow".into(), Value::String(flow.clone())); }
                if let Some(enc) = params.get("encryption").map(|s| s.trim()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")) {
                    proxy.insert("encryption".into(), Value::String(enc.to_string()));
                }
            } else {
                proxy.insert("password".into(), Value::String(cred));
            }
            if proto == "trojan" || matches!(sec.as_str(), "tls" | "reality") {
                proxy.insert("tls".into(), Value::Bool(true));
                if let Some(sni) = params.get("sni").or_else(|| params.get("peer")).or_else(|| params.get("servername")) {
                    proxy.insert(if proto == "vless" { "servername" } else { "sni" }.into(), Value::String(sni.clone()));
                }
                if let Some(fp) = params.get("fp").filter(|s| !s.is_empty()) { proxy.insert("client-fingerprint".into(), Value::String(fp.clone())); }
                if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                    proxy.insert("alpn".into(), Value::Array(normalize_alpn_vec(alpn).into_iter().map(Value::String).collect()));
                }
                if sec == "reality" {
                    let mut r = serde_json::Map::new();
                    r.insert("public-key".into(), Value::String(pbk));
                    r.insert("short-id".into(), Value::String(params.get("sid").or_else(|| params.get("shortid")).or_else(|| params.get("short-id")).cloned().unwrap_or_default()));
                    proxy.insert("reality-opts".into(), Value::Object(r));
                    if let Some(spx) = params.get("spx").filter(|s| !s.is_empty()) { proxy.insert("x-spx".into(), Value::String(spx.clone())); }
                }
            }
            let (net, net_dirty) = clean_net_name(params.get("type").map(String::as_str).unwrap_or("tcp"), "tcp");
            raw_link_dirty |= net_dirty;
            if net != "tcp" && net != "raw" {
                proxy.insert("network".into(), Value::String(if net == "kcp" { "mkcp".into() } else { net.clone() }));
                let path = params.get("path").cloned().unwrap_or_else(|| "/".into());
                let host = params.get("host").cloned().unwrap_or_default();
                match net.as_str() {
                    "ws" => {
                        let mut ws = serde_json::Map::new();
                        apply_ws_opts(
                            &mut ws,
                            &path,
                            &host,
                            params.get("ed").map(String::as_str),
                            params.get("eh").map(String::as_str),
                        );
                        proxy.insert("ws-opts".into(), Value::Object(ws));
                    }
                    "grpc" => {
                        if let Some(svc) = params.get("servicename").filter(|s| !s.is_empty()) {
                            let mut g = serde_json::Map::new();
                            g.insert("grpc-service-name".into(), Value::String(svc.clone()));
                            proxy.insert("grpc-opts".into(), Value::Object(g));
                        }
                    }
                    "xhttp" => {
                        let mut xh = serde_json::Map::new();
                        xh.insert("path".into(), Value::String(path));
                        if !host.is_empty() { xh.insert("host".into(), Value::String(host)); }
                        if let Some(m) = params.get("mode").filter(|s| !s.is_empty()) { xh.insert("mode".into(), Value::String(m.clone())); }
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
                    _ => {}
                }
            }
        }
        "ss" => {
            let (body_part, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let mut params = parse_share_query(q_str);
            let (cred, server, port) = if let Some((cred_part, host_port)) = body_part.rsplit_once('@') {
                let cred_dec = percent_decode(cred_part);
                let re_uuid = RE_UUID.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap());
                if re_uuid.is_match(cred_dec.trim()) && (params.contains_key("security") || params.contains_key("pbk")) && !params.contains_key("plugin") {
                    let mut fixed = format!("vless://{main_part}");
                    if !remarks.is_empty() { fixed.push('#'); fixed.push_str(&remarks); }
                    return parse_share_link_to_mihomo(&fixed, default_insecure);
                }
                let (srv, prt) = split_host_port(host_port, 0, true)?;
                let final_cred = if cred_dec.contains(':') { cred_dec } else {
                    let strict = base64_decode_strict(&cred_dec);
                    if strict.to_ascii_lowercase().starts_with("ss://") {
                        let mut nested = strict;
                        if !nested.split_once("://").unwrap().1.contains('@') {
                            nested = format!("{}@{}", nested.trim_end_matches('@'), host_port);
                        }
                        let (mut n_node, w) = parse_share_link_to_mihomo(&nested, default_insecure)?;
                        if !remarks.is_empty() { n_node.name = remarks.clone(); n_node.proxy_dict.insert("name".into(), Value::String(remarks)); }
                        n_node.raw_link.clear();
                        return Ok((n_node, w));
                    }
                    if !strict.contains(':') { return Err("SS凭证Base64损坏或不是 method:password".into()); }
                    strict
                };
                (final_cred, srv, prt)
            } else {
                let raw_b = percent_decode(body_part);
                let mut dec = base64_decode_strict(&raw_b);
                if dec.is_empty() { dec = base64_decode(&raw_b); }
                let (d_main, inner_q) = dec.split_once('?').unwrap_or((&dec, ""));
                if !inner_q.is_empty() {
                    for (k, v) in parse_share_query(inner_q) { params.entry(k).or_insert(v); }
                }
                let (c, hp) = d_main.rsplit_once('@').ok_or_else(|| "SS格式损坏，缺少'@'".to_string())?;
                let (srv, prt) = split_host_port(hp, 0, true)?;
                (c.to_string(), srv, prt)
            };
            let (cipher_raw, password) = cred.split_once(':').unwrap_or((&cred, ""));
            let mut cipher = cipher_raw.trim().to_string();
            if cipher.is_empty() || password.is_empty() { return Err("缺少加密方式或密码".into()); }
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
                    proxy.insert("plugin".into(), Value::String(pname.trim().into()));
                    let mut opts = serde_json::Map::new();
                    for kv in parts {
                        if kv.trim().is_empty() { continue; }
                        if let Some((k, v)) = kv.split_once('=') {
                            if !k.trim().is_empty() { opts.insert(k.trim().into(), Value::String(v.into())); }
                        } else { opts.insert(kv.trim().into(), Value::Bool(true)); }
                    }
                    if !opts.is_empty() { proxy.insert("plugin-opts".into(), Value::Object(opts)); }
                }
            }
        }
        "ssr" => {
            let (ssr_main, ssr_query) = if let Some((b64_m, sq)) = main_part.split_once("/?") {
                (base64_decode(b64_m), sq.to_string())
            } else {
                let dec = base64_decode(&main_part);
                let (m, q) = dec.split_once("/?").unwrap_or((&dec, ""));
                (m.to_string(), q.to_string())
            };
            let parts: Vec<&str> = ssr_main.rsplitn(6, ':').collect();
            if parts.len() != 6 { return Err("SSR参数段不满足6段".into()); }
            let (pwd_b64, obfs, cipher, ssr_proto, port_s, server) = (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
            let port: i64 = port_s.trim().parse().unwrap_or(0);
            let password = base64_decode(pwd_b64);
            if server.trim().is_empty() || !valid_port(port) || password.is_empty() {
                return Err("SSR 缺少服务器、端口或密码".into());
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
            let (auth, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port, multi) = split_host_port_multi(host_port)?;
            let password = percent_decode(user_part).trim().to_string();
            if password.is_empty() { return Err("缺少密码".into()); }
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true")).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("hysteria2".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("password".into(), Value::String(password));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if !multi.is_empty() { proxy.insert("ports".into(), Value::String(multi)); raw_link_dirty = true; }
            else if let Some(mp) = params.get("mport").filter(|s| !s.is_empty()) { proxy.insert("ports".into(), Value::String(mp.clone())); }
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")) { proxy.insert("sni".into(), Value::String(sni.clone())); }
            if let Some(obfs) = params.get("obfs").filter(|s| !s.is_empty()) { proxy.insert("obfs".into(), Value::String(obfs.clone())); }
            if let Some(opw) = params.get("obfs-password").filter(|s| !s.is_empty()) { proxy.insert("obfs-password".into(), Value::String(opw.clone())); }
            if let Some(pin) = params.get("pinsha256").filter(|s| !s.is_empty()) { proxy.insert("x-pcs".into(), Value::String(pin.clone())); }
        }
        "hysteria" => {
            let (host_port, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (server, port, multi) = split_host_port_multi(host_port)?;
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true")).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("hysteria".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("auth-str".into(), Value::String(params.get("auth").or_else(|| params.get("auth_str")).cloned().unwrap_or_default()));
            proxy.insert("up".into(), Value::String(params.get("upmbps").or_else(|| params.get("up")).cloned().unwrap_or_else(|| "50".into())));
            proxy.insert("down".into(), Value::String(params.get("downmbps").or_else(|| params.get("down")).cloned().unwrap_or_else(|| "50".into())));
            proxy.insert("protocol".into(), Value::String(params.get("protocol").cloned().unwrap_or_else(|| "udp".into())));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if !multi.is_empty() { proxy.insert("ports".into(), Value::String(multi)); raw_link_dirty = true; }
            if let Some(sni) = params.get("peer").or_else(|| params.get("sni")) { proxy.insert("sni".into(), Value::String(sni.clone())); }
        }
        "tuic" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let user_dec = percent_decode(user_part);
            let params = parse_share_query(q_str);
            let insecure = params.get("allow_insecure").or_else(|| params.get("insecure"))
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true")).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("tuic".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("congestion-controller".into(), Value::String(params.get("congestion_control").cloned().unwrap_or_else(|| "bbr".into())));
            proxy.insert("udp-relay-mode".into(), Value::String(params.get("udp_relay_mode").cloned().unwrap_or_else(|| "native".into())));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if let Some((u, pw)) = user_dec.split_once(':') {
                proxy.insert("uuid".into(), Value::String(u.trim().into()));
                proxy.insert("password".into(), Value::String(pw.into()));
            } else {
                proxy.insert("token".into(), Value::String(user_dec.trim().into()));
            }
            if let Some(sni) = params.get("sni") { proxy.insert("sni".into(), Value::String(sni.clone())); }
        }
        "wireguard" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let priv_k = percent_decode(user_part).trim().to_string();
            let params = parse_share_query(q_str);
            let pub_k = params.get("publickey").or_else(|| params.get("public-key")).map(|s| s.trim().to_string()).unwrap_or_default();
            let addrs: Vec<String> = params.get("address").or_else(|| params.get("ip"))
                .map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(ToString::to_string).collect()).unwrap_or_default();
            if priv_k.is_empty() || pub_k.is_empty() || addrs.is_empty() { return Err("缺少私钥/公钥/分配IP".into()); }
            proxy.insert("type".into(), Value::String("wireguard".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("private-key".into(), Value::String(priv_k));
            proxy.insert("public-key".into(), Value::String(pub_k));
            proxy.insert("udp".into(), Value::Bool(
                params.get("udp").map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")).unwrap_or(true),
            ));
            set_wireguard_address_fields(&mut proxy, &addrs);
            proxy.insert("remote-dns-resolve".into(), Value::Bool(true));
            // 补齐 Cloudflare WARP 等链接常用参数
            if let Some(psk) = params.get("presharedkey").or_else(|| params.get("pre-shared-key")) {
                if !psk.trim().is_empty() {
                    proxy.insert("pre-shared-key".into(), Value::String(psk.trim().into()));
                }
            }
            if let Some(res) = params.get("reserved") {
                let vals: Vec<Value> = res
                    .split(',')
                    .filter_map(|x| x.trim().parse::<u32>().ok())
                    .map(Value::from)
                    .collect();
                if !vals.is_empty() {
                    proxy.insert("reserved".into(), Value::Array(vals));
                }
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
        }
        "socks5" | "http" | "naive" => {
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (mut u, mut p) = (String::new(), String::new());
            let hp = if let Some((cp, hp)) = raw_main.rsplit_once('@') {
                let cred = percent_decode(cp);
                if let Some((a, b)) = cred.split_once(':') { u = a.into(); p = b.into(); } else { u = cred; }
                hp
            } else { raw_main };
            let def_port = if proto == "socks5" { 1080 } else if source_proto == "https" || proto == "naive" { 443 } else { 80 };
            let (server, port) = split_host_port(hp, def_port, true)?;
            let params = parse_share_query(q_str);
            proxy.insert("type".into(), Value::String(proto.into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            if !u.is_empty() { proxy.insert("username".into(), Value::String(u)); }
            if !p.is_empty() { proxy.insert("password".into(), Value::String(p)); }
            if proto == "socks5" { proxy.insert("udp".into(), Value::Bool(true)); }
            if proto == "naive" && (quic_mode || params.get("quic").map(|s| s == "1" || s == "true").unwrap_or(false)) {
                proxy.insert("quic".into(), Value::Bool(true));
            }
            if proto == "http" && (source_proto == "https" || params.get("tls").map(|s| s == "1" || s == "true").unwrap_or(false)) {
                proxy.insert("tls".into(), Value::Bool(true));
            }
            // 链接里显式写了跳过证书校验时按节点保存；没写则跟随全局开关
            if proto == "http" {
                let insecure = params.get("skip-cert-verify")
                    .or_else(|| params.get("allowinsecure"))
                    .or_else(|| params.get("insecure"))
                    .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"))
                    .unwrap_or(default_insecure);
                proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            }
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")) { proxy.insert("sni".into(), Value::String(sni.clone())); }
        }
        "anytls" => {
            let (auth, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (user_part, host_port) = auth.rsplit_once('@').ok_or_else(|| "缺少'@'".to_string())?;
            let (server, port) = split_host_port(host_port, 0, true)?;
            let password = percent_decode(user_part).trim().to_string();
            if password.is_empty() { return Err("缺少密码".into()); }
            let params = parse_share_query(q_str);
            let insecure = params.get("insecure").or_else(|| params.get("allowinsecure"))
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true")).unwrap_or(default_insecure);
            proxy.insert("type".into(), Value::String("anytls".into()));
            proxy.insert("server".into(), Value::String(server));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("password".into(), Value::String(password));
            proxy.insert("skip-cert-verify".into(), Value::Bool(insecure));
            if let Some(sni) = params.get("sni").or_else(|| params.get("peer")) { proxy.insert("sni".into(), Value::String(sni.clone())); }
            if let Some(fp) = params.get("fp") { proxy.insert("client-fingerprint".into(), Value::String(fp.clone())); }
        }
        "mieru" => {
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (mut u, mut pw) = (String::new(), String::new());
            let hp = if let Some((cp, h)) = raw_main.rsplit_once('@') {
                let cred = percent_decode(cp);
                if let Some((a, b)) = cred.split_once(':') { u = a.into(); pw = b.into(); } else { u = cred; }
                h
            } else { raw_main };
            let (server, auth_port) = split_host_port(hp, 0, false)?;
            let pairs: Vec<(String, String)> =
                form_urlencoded::parse(q_str.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
            if u.is_empty() || pw.is_empty() { return Err("Mieru 参数不完整".into()); }

            // 多端口：URI 里可能重复出现 port/protocol，按顺序配对成端口绑定
            let port_vals: Vec<&str> = pairs.iter()
                .filter(|(k, v)| k.eq_ignore_ascii_case("port") && !v.trim().is_empty())
                .map(|(_, v)| v.trim())
                .collect();
            let proto_vals: Vec<String> = pairs.iter()
                .filter(|(k, v)| k.eq_ignore_ascii_case("protocol") && !v.trim().is_empty())
                .map(|(_, v)| {
                    let p = v.trim().to_ascii_uppercase();
                    if matches!(p.as_str(), "TCP" | "UDP") { p } else { "TCP".to_string() }
                })
                .collect();

            let mut bindings: Vec<Value> = Vec::new();
            let mut first_port: Option<u16> = None;
            let mut first_proto = String::from("TCP");
            for (i, raw) in port_vals.iter().enumerate() {
                let proto = proto_vals.get(i).cloned().unwrap_or_else(|| "TCP".to_string());
                if raw.contains('-') {
                    let (a, b) = raw.split_once('-').unwrap();
                    match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        (Ok(s), Ok(e)) if valid_port(s as i64) && s <= e => {
                            if first_port.is_none() { first_port = Some(s); first_proto = proto.clone(); }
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
            proxy.insert("udp".into(), Value::Bool(bindings.iter().any(|b| {
                b.get("protocol").and_then(Value::as_str) == Some("UDP")
            })));
            proxy.insert("x-port-bindings".into(), Value::Array(bindings));
            for key in ["multiplexing", "handshake-mode", "traffic-pattern"] {
                if let Some((_, v)) = pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                    let v = v.trim();
                    if !v.is_empty() {
                        let val = if key == "handshake-mode" { v.to_ascii_lowercase() } else { v.to_string() };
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
            let (raw_main, q_str) = main_part.split_once('?').unwrap_or((&main_part, ""));
            let (server, port) = split_host_port(raw_main, 443, true)?;
            let params = parse_share_query(q_str);
            let priv_k = params.get("privatekey").or_else(|| params.get("private-key")).cloned().unwrap_or_default();
            let pub_k = params.get("publickey").or_else(|| params.get("public-key")).cloned().unwrap_or_default();
            if priv_k.is_empty() || pub_k.is_empty() { return Err("MASQUE 缺少 privateKey 或 publicKey".into()); }
            proxy.insert("type".into(), Value::String("masque".into()));
            proxy.insert("server".into(), Value::String(server.clone()));
            proxy.insert("port".into(), Value::from(port));
            proxy.insert("private-key".into(), Value::String(priv_k));
            proxy.insert("public-key".into(), Value::String(pub_k));
            proxy.insert("ip".into(), Value::String(params.get("ip").cloned().unwrap_or_else(|| "172.16.0.2".into())));
            proxy.insert("udp".into(), Value::Bool(
                params.get("udp").map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")).unwrap_or(true),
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
            if let Some(sni) = params.get("sni").filter(|s| !s.is_empty()) { proxy.insert("sni".into(), Value::String(sni.clone())); }
            else if server.contains("162.159.") || server.contains("2606:4700:") { proxy.insert("sni".into(), Value::String("zt-masque.cloudflareclient.com".into())); }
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
        raw_link: if raw_link_dirty { String::new() } else { link },
        proxy_dict: proxy,
    }, warnings))
}

fn extract_share_link_tokens(raw_text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?im)(?:^|[\s,;，；])([A-Za-z][A-Za-z0-9+.-]*://)|((?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|tuic|anytls|wireguard|naive(?:\+https|\+quic)?|mieru|mierus|masque)://)").unwrap()
    });
    let starts: Vec<usize> = re.captures_iter(raw_text).filter_map(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.start())).collect();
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

pub fn parse_clash_yaml_data(raw_text: &str) -> (Vec<NodeRecord>, Vec<ProviderItem>, ParseStats) {
    let mut stats = ParseStats { format: "Clash YAML".into(), ..Default::default() };
    let parsed_doc = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw_text) {
        Ok(yv) => Some(yaml_value_to_json(yv)),
        Err(e) => { stats.yaml_error = e.to_string().lines().next().unwrap_or("").chars().take(180).collect(); None }
    };
    let raw_proxies = parsed_doc.as_ref().and_then(|d| d.get("proxies")).and_then(Value::as_array).cloned().unwrap_or_default();
    let raw_providers = parsed_doc.as_ref().and_then(|d| d.get("proxy-providers")).and_then(Value::as_object).cloned().unwrap_or_default();

    let has_chain = raw_proxies.iter().any(|p| p.get("dialer-proxy").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false))
        || raw_providers.values().any(|pc| pc.get("override").and_then(|o| o.get("dialer-proxy")).and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false));
    let import_scope = if has_chain {
        format!("imp_{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos())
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

    let mut nodes = Vec::with_capacity(raw_proxies.len());
    for item in &raw_proxies {
        let Some(obj) = item.as_object() else { stats.invalid += 1; continue };
        let mut ptype = obj.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if ptype == "socks" { ptype = "socks5".into(); }
        *stats.protocols.entry(if ptype.is_empty() { "unknown".into() } else { ptype.clone() }).or_default() += 1;
        let server = obj.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let port_i = extract_int(obj.get("port"), 0);
        if ptype.is_empty() || server.is_empty() || !valid_port(port_i) { stats.invalid += 1; continue; }
        let mut p_map = IndexMap::new();
        for (k, v) in obj { if !v.is_null() { p_map.insert(k.clone(), v.clone()); } }
        p_map.insert("type".into(), Value::String(ptype.clone()));
        p_map.insert("server".into(), Value::String(server.clone()));
        p_map.insert("port".into(), Value::from(port_i));
        if !import_scope.is_empty() { p_map.insert("x-import-id".into(), Value::String(import_scope.clone())); }
        let name = obj.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            .map(ToString::to_string).unwrap_or_else(|| format!("{server}:{port_i}"));
        nodes.push(NodeRecord {
            proto_type: ptype, name, server, port: port_i as u16,
            delay: None, speed: None, ai: String::new(),
            err_tip: String::new(), delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: p_map,
        });
    }
    stats.raw_records = raw_proxies.len();
    stats.parsed = nodes.len();
    stats.providers = providers.len();
    (nodes, providers, stats)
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