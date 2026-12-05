use crate::model::{NodeRecord, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING};
use crate::parser::{base64_encode, base64_encode_urlsafe_nopad, extract_int, valid_port, wireguard_addresses};
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

pub const VALID_UTLS_FPS: &[&str] = &[
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized",
];

pub fn build_proxy_name_lookup(nodes: &[NodeRecord]) -> (HashMap<String, usize>, HashMap<(String, String), usize>) {
    let mut global_map = HashMap::new();
    let mut scoped_map = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let scope = n.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
        for cand in [n.proxy_dict.get("name").and_then(Value::as_str), Some(n.name.as_str())] {
            if let Some(name) = cand.map(str::trim).filter(|s| !s.is_empty()) {
                global_map.entry(name.to_string()).or_insert(idx);
                if !scope.is_empty() {
                    scoped_map.entry((scope.clone(), name.to_string())).or_insert(idx);
                }
            }
        }
    }
    (global_map, scoped_map)
}

pub fn find_dialer_target(
    node: &NodeRecord,
    dialer: &str,
    global_map: &HashMap<String, usize>,
    scoped_map: &HashMap<(String, String), usize>,
) -> Option<usize> {
    let scope = node.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
    if !scope.is_empty() {
        scoped_map.get(&(scope.to_string(), dialer.to_string())).copied()
    } else {
        global_map.get(dialer).copied()
    }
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
        g: &HashMap<String, usize>, sc: &HashMap<(String, String), usize>,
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

/// 把含 Xray `extra` 的 xhttp-opts 规整为 Mihomo v1.19.22+ 兼容格式。
fn mihomo_xhttp_opts(xh: &Value) -> Value {
    let Some(src) = xh.as_object() else { return xh.clone() };
    let mut out = Map::new();
    for (k, v) in src {
        if k != "extra" { out.insert(k.clone(), v.clone()); }
    }
    if let Some(extra) = src.get("extra").and_then(Value::as_object) {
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
                    out.insert(mk.into(), Value::String(json_scalar_to_string(v)));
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

pub fn sanitize_mihomo_proxy(p: &IndexMap<String, Value>, name: &str, skip_verify: bool) -> IndexMap<String, Value> {
    let mut clean = IndexMap::new();
    clean.insert("name".into(), Value::String(name.to_string()));
    let pinned = p.get("x-pcs").and_then(Value::as_str).map(str::to_string);
    for (k, v) in p {
        if k != "name" && !k.starts_with("x-") { clean.insert(k.clone(), v.clone()); }
    }
    let mut t = clean.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if t == "socks" { t = "socks5".into(); }
    clean.insert("type".into(), Value::String(t.clone()));
    // 工具栏“跳过证书验证”是全局开关：开启时强制覆盖导入时写入的旧值
    if skip_verify {
        clean.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    // hysteria2 的证书固定参数在导入时存为 x-pcs，导出到 Mihomo 需映射为 fingerprint
    if t == "hysteria2" {
        if let Some(pin) = pinned {
            clean.insert("fingerprint".into(), Value::String(pin));
        }
    }
    let fp_ok = clean.get("client-fingerprint").and_then(Value::as_str)
        .map(|s| VALID_UTLS_FPS.contains(&s.trim().to_ascii_lowercase().as_str())).unwrap_or(false);
    if !fp_ok { clean.shift_remove("client-fingerprint"); }
    if t == "hysteria2" && clean.contains_key("obfs") && clean.get("obfs-password").and_then(Value::as_str).unwrap_or("").is_empty() {
        clean.shift_remove("obfs");
    }
    // 传输层归一：与 Python 原版保持一致，避免 Mihomo 识别不了网络类型导致延迟/测速全部失败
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
            // Mihomo 用 ws + v2ray-http-upgrade 表示 httpupgrade
            let hu = clean.shift_remove("httpupgrade-opts").unwrap_or_else(|| json!({}));
            let mut ws = Map::new();
            let path = hu.get("path").and_then(Value::as_str).map(str::trim)
                .filter(|s| !s.is_empty()).unwrap_or("/");
            ws.insert("path".into(), Value::String(path.to_string()));
            ws.insert("v2ray-http-upgrade".into(), Value::Bool(true));
            if let Some(host) = hu.get("host").and_then(Value::as_str).map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut headers = Map::new();
                headers.insert("Host".into(), Value::String(host.to_string()));
                ws.insert("headers".into(), Value::Object(headers));
            }
            clean.insert("network".into(), Value::String("ws".into()));
            clean.insert("ws-opts".into(), Value::Object(ws));
        }
        "xhttp" => {
            if let Some(opts) = clean.get("xhttp-opts").cloned() {
                clean.insert("xhttp-opts".into(), mihomo_xhttp_opts(&opts));
            }
        }
        _ => {}
    }
    // WireGuard 需要远端 DNS 解析参数，否则 Mihomo 无法建连（与原版一致）
    if t == "wireguard" {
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
            let dns = if clean.get("ipv6").and_then(Value::as_bool).unwrap_or(false) {
                json!(["1.1.1.1", "2606:4700:4700::1111"])
            } else {
                json!(["1.1.1.1", "8.8.8.8"])
            };
            clean.insert("dns".into(), dns);
        }
    }
    clean
}

pub fn export_clash_yaml_text(target_indices: &[usize], all_nodes: &[NodeRecord]) -> (String, usize, Vec<(String, String)>) {
    let (valid_indices, dep_indices, dep_map, chain_invalid) = resolve_chain_for_batch(target_indices, all_nodes);
    let skipped: Vec<(String, String)> = chain_invalid.into_iter()
        .map(|(i, _, tip)| (all_nodes.get(i).map(|n| n.name.clone()).unwrap_or_default(), tip)).collect();
    let valid_set: HashSet<usize> = valid_indices.iter().copied().collect();
    let export_indices: Vec<usize> = valid_indices.into_iter().chain(dep_indices).collect();

    let mut used_names = HashSet::new();
    let mut name_by_idx = HashMap::new();
    let mut ordered = Vec::new();
    for idx in export_indices {
        let Some(node) = all_nodes.get(idx) else { continue };
        let base = if node.name.trim().is_empty() { format!("{}:{}", node.server, node.port) } else { node.name.trim().to_string() };
        let mut name = base.clone();
        let mut k = 2;
        while used_names.contains(&name) { name = format!("{base}_{k}"); k += 1; }
        used_names.insert(name.clone());
        name_by_idx.insert(idx, name.clone());
        ordered.push((idx, node, name));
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
            if let Some(dep_name) = name_by_idx.get(&dep_idx) {
                proxy.insert("dialer-proxy".into(), Value::String(dep_name.clone()));
            }
        }
        let val = Value::Object(proxy.into_iter().collect());
        lines.push(format!("  - {}", serde_json::to_string(&val).unwrap_or_else(|_| "{}".into())));
        if valid_set.contains(&idx) { proxy_names.push(name); }
    }

    let mut select_proxies: Vec<String> = ["♻️ 自动选择", "🔮 负载均衡", "🔯 故障转移", "DIRECT"]
        .into_iter()
        .map(String::from)
        .collect();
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
    lines.push(serde_yaml_ng::to_string(&groups_val).unwrap_or_default().trim_end().to_string());
    lines.push("rules:\n  - MATCH,🐟 漏网之鱼".to_string());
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
        o.get("path").and_then(Value::as_str)
    }.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    let mut host = o.get("host").and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if host.is_none() {
        if let Some(hs) = o.get("headers").and_then(Value::as_object) {
            for k in ["Host", "host"] {
                if let Some(h) = hs.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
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

fn ws_early_data(p: &IndexMap<String, Value>) -> (Option<String>, Option<String>) {
    let Some(o) = p.get("ws-opts").and_then(Value::as_object) else { return (None, None) };
    let ed = o.get("max-early-data").and_then(|v| {
        v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(str::to_string))
    }).filter(|s| !s.is_empty());
    let eh = o.get("early-data-header-name").and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    (ed, eh)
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
            let net = opt_str(p, "network").unwrap_or("tcp");
            let (path, host) = transport_link_parts(p);
            let mut cfg = json!({
                "v": "2", "ps": remarks, "add": server, "port": port_u,
                "id": p.get("uuid").and_then(Value::as_str).unwrap_or(""),
                "aid": extract_int(p.get("alterId"), 0),
                "scy": p.get("cipher").and_then(Value::as_str).unwrap_or("auto"),
                "net": net,
                "type": "none",
                "tls": if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { "tls" } else { "" },
                "sni": p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(""),
                "alpn": alpn_join(p.get("alpn")).unwrap_or_default(),
                "fp": opt_str(p, "client-fingerprint").unwrap_or(""),
                "path": path.unwrap_or_default(),
                "host": host.unwrap_or_default(),
            });
            // WS Early Data 用非标准扩展字段 ed/eh 保留，便于再次导入
            let (ed, eh) = ws_early_data(p);
            if let Some(o) = cfg.as_object_mut() {
                if let Some(ed) = ed { o.insert("ed".into(), Value::String(ed)); }
                if let Some(eh) = eh { o.insert("eh".into(), Value::String(eh)); }
            }
            Some(format!("vmess://{}", base64_encode(&cfg.to_string())))
        }
        "vless" => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("type", opt_str(p, "network").unwrap_or("tcp"));
            let is_reality = p.get("reality-opts").and_then(Value::as_object).is_some();
            let is_tls = p.get("tls").and_then(Value::as_bool).unwrap_or(false) || is_reality;
            ser.append_pair("security", if is_reality { "reality" } else if is_tls { "tls" } else { "none" });
            if let Some(flow) = opt_str(p, "flow") { ser.append_pair("flow", flow); }
            if let Some(sni) = opt_str(p, "servername").or_else(|| opt_str(p, "sni")) { ser.append_pair("sni", sni); }
            if let Some(fp) = opt_str(p, "client-fingerprint") { ser.append_pair("fp", fp); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            if let Some(enc) = opt_str(p, "encryption").filter(|s| !s.eq_ignore_ascii_case("none")) {
                ser.append_pair("encryption", enc);
            }
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) {
                ser.append_pair("allowInsecure", "1");
            }
            if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
                if let Some(pbk) = r.get("public-key").and_then(Value::as_str) { ser.append_pair("pbk", pbk); }
                if let Some(sid) = r.get("short-id").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("sid", sid); }
            }
            if let Some(spx) = opt_str(p, "x-spx") { ser.append_pair("spx", spx); }
            let (path, host) = transport_link_parts(p);
            if let Some(path) = path {
                // VLESS 的 gRPC 服务名在 URI 中标准字段是 servicename，不是 path
                if opt_str(p, "network").map(|n| n.eq_ignore_ascii_case("grpc")).unwrap_or(false) {
                    ser.append_pair("servicename", &path);
                } else {
                    ser.append_pair("path", &path);
                }
            }
            if let Some(host) = host { ser.append_pair("host", &host); }
            if let Some(mode) = p.get("xhttp-opts").and_then(Value::as_object).and_then(|o| o.get("mode")).and_then(Value::as_str) {
                ser.append_pair("mode", mode);
            }
            if let Some(extra) = p.get("xhttp-opts").and_then(Value::as_object).and_then(|o| o.get("extra")) {
                ser.append_pair("extra", &extra.to_string());
            }
            let (ed, eh) = ws_early_data(p);
            if let Some(ed) = ed { ser.append_pair("ed", &ed); }
            if let Some(eh) = eh { ser.append_pair("eh", &eh); }
            let uuid = p.get("uuid").and_then(Value::as_str).unwrap_or("");
            Some(format!("vless://{uuid}@{hp}?{}#{rem_enc}", ser.finish()))
        }
        "trojan" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            let net = opt_str(p, "network").unwrap_or("tcp");
            if net != "tcp" && net != "raw" { ser.append_pair("type", net); }
            if let Some(sni) = opt_str(p, "sni").or_else(|| opt_str(p, "servername")) { ser.append_pair("sni", sni); }
            if let Some(alpn) = alpn_join(p.get("alpn")) { ser.append_pair("alpn", &alpn); }
            if let Some(fp) = opt_str(p, "client-fingerprint") { ser.append_pair("fp", fp); }
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) {
                ser.append_pair("allowInsecure", "1");
            }
            let (path, host) = transport_link_parts(p);
            if let Some(path) = path {
                if net.eq_ignore_ascii_case("grpc") { ser.append_pair("servicename", &path); }
                else { ser.append_pair("path", &path); }
            }
            if let Some(host) = host { ser.append_pair("host", &host); }
            let q = ser.finish();
            Some(if q.is_empty() { format!("trojan://{pw}@{hp}#{rem_enc}") } else { format!("trojan://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "ss" => {
            let cred = format!("{}:{}", p.get("cipher").and_then(Value::as_str).unwrap_or(""), p.get("password").and_then(Value::as_str).unwrap_or(""));
            // SIP002 插件写法：?plugin=obfs-local;obfs=http;obfs-host=xxx
            let mut query = String::new();
            if let Some(plugin) = opt_str(p, "plugin") {
                let mut plg = plugin.to_string();
                if let Some(opts) = p.get("plugin-opts").and_then(Value::as_object) {
                    for (k, v) in opts {
                        match v {
                            Value::Bool(true) => { plg.push(';'); plg.push_str(k); }
                            Value::String(s) if !s.is_empty() => { plg.push(';'); plg.push_str(k); plg.push('='); plg.push_str(s); }
                            Value::Number(n) => { plg.push(';'); plg.push_str(k); plg.push('='); plg.push_str(&n.to_string()); }
                            _ => {}
                        }
                    }
                }
                query = format!("/?plugin={}", pct_encode(&plg));
            }
            Some(format!("ss://{}@{hp}{query}#{rem_enc}", base64_encode_urlsafe_nopad(&cred)))
        }
        "ssr" => {
            // SSR 格式：ssr://base64(server:port:protocol:cipher:obfs:base64pwd/?obfsparam=...&protoparam=...&remarks=...)
            let pwd_b64 = base64_encode_urlsafe_nopad(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let ssr_main = format!("{}:{}:{}:{}:{}:{}",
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
            let full = format!("{ssr_main}/?{}", q_parts.join("&"));
            Some(format!("ssr://{}", base64_encode_urlsafe_nopad(&full)))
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
            // uuid:password@host:port 或 token@host:port
            let auth = if let Some(uuid) = p.get("uuid").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                format!("{uuid}:{}", pct_encode(p.get("password").and_then(Value::as_str).unwrap_or("")))
            } else {
                p.get("token").and_then(Value::as_str).unwrap_or("").to_string()
            };
            Some(format!("tuic://{auth}@{hp}?{}#{rem_enc}", ser.finish()))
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
            let q = ser.finish();
            Some(if q.is_empty() { format!("hy2://{pw}@{hp}#{rem_enc}") } else { format!("hy2://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "hysteria" => {
            // Hysteria v1 格式：hysteria://host:port?protocol=...&auth=...&upmbps=...&downmbps=...
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("protocol", p.get("protocol").and_then(Value::as_str).unwrap_or("udp"));
            ser.append_pair("auth", p.get("auth-str").and_then(Value::as_str).unwrap_or(""));
            ser.append_pair("upmbps", &extract_int(p.get("up"), 50).to_string());
            ser.append_pair("downmbps", &extract_int(p.get("down"), 50).to_string());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("peer", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            if let Some(mport) = p.get("ports").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("mport", mport); }
            if let Some(obfs) = p.get("obfs").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("obfs", obfs); }
            Some(format!("hysteria://{hp}?{}#{rem_enc}", ser.finish()))
        }
        "naive" => {
            // naive+quic:// 或 naive+https://
            let scheme = if p.get("quic").and_then(Value::as_bool).unwrap_or(false) { "naive+quic" } else { "naive+https" };
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            let auth = if !u.is_empty() && !pw.is_empty() {
                format!("{}:{}@", pct_encode(u), pct_encode(pw))
            } else if !u.is_empty() {
                format!("{}@", pct_encode(u))
            } else {
                String::new()
            };
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(cc) = p.get("quic-congestion-control").and_then(Value::as_str) { ser.append_pair("quic_congestion_control", cc); }
            let q = ser.finish();
            Some(if q.is_empty() { format!("{scheme}://{auth}{hp}#{rem_enc}") } else { format!("{scheme}://{auth}{hp}?{q}#{rem_enc}") })
        }
        "anytls" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            if let Some(fp) = p.get("client-fingerprint").and_then(Value::as_str) { ser.append_pair("fp", fp); }
            let q = ser.finish();
            Some(if q.is_empty() { format!("anytls://{pw}@{hp}#{rem_enc}") } else { format!("anytls://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "mieru" => {
            // Mieru 格式：mierus://user:pass@host?profile=default&port=...&protocol=...
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if u.is_empty() || pw.is_empty() { return None; }
            let host = if server.contains(':') && !server.starts_with('[') { format!("[{server}]") } else { server.to_string() };
            // 从 x-port-bindings 重建完整绑定列表，回退到单个 port/transport
            let bindings: Vec<Value> = p.get("x-port-bindings")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| {
                    let proto = p.get("transport").and_then(Value::as_str).unwrap_or("TCP").to_ascii_uppercase();
                    vec![json!({"protocol": proto, "port": port_u})]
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
                } else { return None; }
                params.push(("protocol".to_string(), proto));
            }
            for key in &[("multiplexing", "multiplexing"), ("handshake-mode", "handshake-mode")] {
                if let Some(v) = p.get(key.0).and_then(Value::as_str) { params.push((key.1.to_string(), v.to_ascii_lowercase())); }
            }
            if let Some(tp) = p.get("traffic-pattern").and_then(Value::as_str) { params.push(("traffic-pattern".to_string(), tp.to_string())); }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()) {
                if mtu > 0 { params.push(("mtu".to_string(), mtu.to_string())); }
            }
            let query: String = params.iter().map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v))).collect::<Vec<_>>().join("&");
            Some(format!("mierus://{}:{}@{host}?{query}#{rem_enc}", pct_encode(u), pct_encode(pw)))
        }
        "masque" => {
            // MASQUE 格式：masque://host:port?publicKey=...&privateKey=...&ip=...
            let priv_k = p.get("private-key").and_then(Value::as_str)?;
            let pub_k = p.get("public-key").and_then(Value::as_str)?;
            if priv_k.is_empty() || pub_k.is_empty() { return None; }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("publicKey", pub_k);
            ser.append_pair("privateKey", priv_k);
            ser.append_pair("ip", p.get("ip").and_then(Value::as_str).unwrap_or("172.16.0.2"));
            ser.append_pair("udp", if p.get("udp").and_then(Value::as_bool).unwrap_or(true) { "1" } else { "0" });
            if let Some(ip6) = p.get("ipv6").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("ipv6", ip6); }
            if let Some(sni) = p.get("sni").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("sni", sni); }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()) { ser.append_pair("mtu", &mtu.to_string()); }
            if let Some(dns) = p.get("dns") {
                let dns_str = if let Some(arr) = dns.as_array() {
                    arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(",")
                } else { dns.as_str().unwrap_or("").to_string() };
                if !dns_str.is_empty() { ser.append_pair("dns", &dns_str); }
            }
            Some(format!("masque://{hp}?{}#{rem_enc}", ser.finish()))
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
            if let Some(psk) = p.get("preshared-key").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("presharedkey", psk); }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64()) { ser.append_pair("mtu", &mtu.to_string()); }
            if let Some(dns) = p.get("dns") {
                let dns_str = if let Some(arr) = dns.as_array() {
                    arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(",")
                } else { dns.as_str().unwrap_or("").to_string() };
                if !dns_str.is_empty() { ser.append_pair("dns", &dns_str); }
            }
            Some(format!("wireguard://{}@{hp}/?{}#{rem_enc}", pct_encode(priv_k), ser.finish()))
        }
        _ => None,
    }
}

pub fn get_node_share_link(n: &NodeRecord) -> String {
    if !n.raw_link.is_empty() { return n.raw_link.clone(); }
    mihomo_proxy_to_share_link(&n.proxy_dict, &n.name).unwrap_or_default()
}

pub fn explain_share_link_skip(n: &NodeRecord) -> String {
    if let Some(dp) = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        return format!("链式代理节点(dialer-proxy: {dp})没有标准单节点分享链接格式，请改用 Clash YAML 导出");
    }
    "该节点不支持生成分享链接".into()
}

pub fn proxy_dict_to_singbox_outbound(p: &IndexMap<String, Value>, tag: &str, default_insecure: bool) -> Option<Value> {
    let t = p.get("type")?.as_str()?.to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.to_string();
    let port = extract_int(p.get("port"), 0);
    // masque 走 endpoint 而非 outbound，仍拒绝；wireguard 在 match 分支里处理
    if !valid_port(port) || t == "masque" { return None; }

    let mut ob = Map::new();
    ob.insert("tag".into(), Value::String(tag.into()));
    ob.insert("server".into(), Value::String(server.clone()));
    ob.insert("server_port".into(), Value::from(port));

    let build_tls = || {
        let mut tls = Map::new();
        tls.insert("enabled".into(), Value::Bool(true));
        tls.insert("server_name".into(), Value::String(p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(&server).into()));
        tls.insert("insecure".into(), Value::Bool(p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) || default_insecure));
        if p.get("disable-sni").and_then(Value::as_bool).unwrap_or(false) {
            tls.insert("disable_sni".into(), Value::Bool(true));
        }
        if let Some(alpn) = p.get("alpn") {
            let arr: Vec<Value> = match alpn {
                Value::Array(a) => a.clone(),
                Value::String(s) if !s.trim().is_empty() => vec![Value::String(s.clone())],
                _ => Vec::new(),
            };
            if !arr.is_empty() {
                tls.insert("alpn".into(), Value::Array(arr));
            }
        }
        // 与 Python 版一致：非 Reality 节点也要保留 uTLS 指纹
        let fp = p.get("client-fingerprint").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        if VALID_UTLS_FPS.contains(&fp.as_str()) {
            tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
        }
        if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
            if !tls.contains_key("utls") {
                tls.insert("utls".into(), json!({"enabled": true, "fingerprint": "chrome"}));
            }
            tls.insert("reality".into(), json!({"enabled": true, "public_key": r.get("public-key").and_then(Value::as_str).unwrap_or(""), "short_id": r.get("short-id").and_then(Value::as_str).unwrap_or("")}));
        }
        Value::Object(tls)
    };
    
    // sing-box 不支持 xhttp / mkcp 等传输层：直接判为无法转换，
    // 避免静默退化成裸 TCP 去测（会得到“超时”而不是“不支持”）
    let net0 = p.get("network").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if !net0.is_empty()
        && !matches!(
            net0.as_str(),
            "tcp" | "raw" | "ws" | "grpc" | "http" | "h2" | "httpupgrade" | "quic"
        )
    {
        return None;
    }

    let build_transport = || -> Option<Value> {
        let net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").to_ascii_lowercase();
        match net.as_str() {
            "ws" => {
                let ws = p.get("ws-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                if ws.get("v2ray-http-upgrade").and_then(Value::as_bool).unwrap_or(false) {
                    let mut tr = Map::new();
                    tr.insert("type".into(), Value::String("httpupgrade".into()));
                    tr.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        if let Some(host) = headers.get("Host").and_then(Value::as_str) {
                            tr.insert("host".into(), Value::String(host.into()));
                        }
                    }
                    Some(Value::Object(tr))
                } else {
                    let mut tr = Map::new();
                    tr.insert("type".into(), Value::String("ws".into()));
                    tr.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        tr.insert("headers".into(), Value::Object(headers.clone()));
                    }
                    Some(Value::Object(tr))
                }
            },
            "grpc" => {
                let grpc = p.get("grpc-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                let mut tr = Map::new();
                tr.insert("type".into(), Value::String("grpc".into()));
                tr.insert("service_name".into(), Value::String(grpc.get("grpc-service-name").and_then(Value::as_str).unwrap_or("").into()));
                Some(Value::Object(tr))
            },
            "http" | "h2" => {
                let opts = if net == "h2" { p.get("h2-opts") } else { p.get("http-opts") }
                    .and_then(Value::as_object).cloned().unwrap_or_default();
                let path = if net == "h2" {
                    opts.get("path").and_then(Value::as_str).unwrap_or("/").to_string()
                } else {
                    match opts.get("path") {
                        Some(arr) if arr.is_array() => arr.as_array().and_then(|a| a.iter().filter_map(Value::as_str).next()).unwrap_or("/").to_string(),
                        Some(v) => v.as_str().unwrap_or("/").to_string(),
                        None => "/".to_string(),
                    }
                };
                let mut tr = Map::new();
                tr.insert("type".into(), Value::String("http".into()));
                tr.insert("path".into(), Value::String(path));
                if let Some(host) = opts.get("host") {
                    tr.insert("host".into(), host.clone());
                } else if net == "http" {
                    if let Some(headers) = opts.get("headers").and_then(Value::as_object) {
                        if let Some(host_h) = headers.get("Host") {
                            tr.insert("host".into(), host_h.clone());
                        }
                    }
                }
                Some(Value::Object(tr))
            },
            "httpupgrade" => {
                let hu = p.get("httpupgrade-opts").and_then(Value::as_object).cloned().unwrap_or_default();
                let mut tr = Map::new();
                tr.insert("type".into(), Value::String("httpupgrade".into()));
                tr.insert("path".into(), Value::String(hu.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = hu.get("host").and_then(Value::as_str) {
                    tr.insert("host".into(), Value::String(host.into()));
                }
                Some(Value::Object(tr))
            },
            "quic" => Some(json!({"type": "quic"})),
            _ => None,
        }
    };

    match t.as_str() {
        "vmess" => {
            ob.insert("type".into(), Value::String("vmess".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            ob.insert("security".into(), json!(p.get("cipher").and_then(Value::as_str).unwrap_or("auto")));
            ob.insert("alter_id".into(), Value::from(extract_int(p.get("alterId"), 0)));
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        "vless" => {
            ob.insert("type".into(), Value::String("vless".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            if let Some(f) = p.get("flow") { ob.insert("flow".into(), f.clone()); }
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        "trojan" => {
            ob.insert("type".into(), Value::String("trojan".into()));
            ob.insert("password".into(), p.get("password")?.clone());
            ob.insert("tls".into(), build_tls());
            if let Some(tr) = build_transport() { ob.insert("transport".into(), tr); }
        }
        // sing-box 不支持 shadowsocks 的 obfs / v2ray-plugin：带插件时直接判为不支持，
        // 避免剥离插件后裸连导致全网超时（与 Xray 分支保持一致）。
        "ss" if !p.contains_key("plugin") => { ob.insert("type".into(), Value::String("shadowsocks".into())); ob.insert("method".into(), p.get("cipher")?.clone()); ob.insert("password".into(), p.get("password")?.clone()); }
        "hysteria2" => { ob.insert("type".into(), Value::String("hysteria2".into())); ob.insert("password".into(), p.get("password")?.clone()); ob.insert("tls".into(), build_tls()); }
        "tuic" => { ob.insert("type".into(), Value::String("tuic".into())); ob.insert("uuid".into(), p.get("uuid")?.clone()); ob.insert("password".into(), json!(p.get("password").and_then(Value::as_str).unwrap_or(""))); ob.insert("tls".into(), build_tls()); }
        "anytls" => { ob.insert("type".into(), Value::String("anytls".into())); ob.insert("password".into(), p.get("password")?.clone()); ob.insert("tls".into(), build_tls()); }
        "socks5" | "socks" => {
            ob.insert("type".into(), Value::String("socks".into()));
            ob.insert("version".into(), Value::String("5".into()));
            if let Some(u) = p.get("username").filter(|v| !v.is_null()) { ob.insert("username".into(), u.clone()); }
            if let Some(pw) = p.get("password").filter(|v| !v.is_null()) { ob.insert("password".into(), pw.clone()); }
        }
        // HTTP/HTTPS 代理（分享链接里的 https://IP:443）
        "http" => {
            ob.insert("type".into(), Value::String("http".into()));
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) {
                ob.insert("tls".into(), build_tls());
            }
            if let Some(u) = p.get("username").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ob.insert("username".into(), Value::String(u.into()));
            }
            if let Some(pw) = p.get("password").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ob.insert("password".into(), Value::String(pw.into()));
            }
        }
        // WireGuard：sing-box 旧式 outbound 格式（server/server_port 已在 ob 中）
        "wireguard" => {
            let raw_addrs = wireguard_addresses(p);
            if raw_addrs.is_empty() { return None; }
            let priv_k = p.get("private-key").and_then(Value::as_str).unwrap_or("");
            let pub_k = p.get("public-key").and_then(Value::as_str).unwrap_or("");
            if priv_k.is_empty() || pub_k.is_empty() { return None; }
            // sing-box wireguard outbound 要求 local_address 为 CIDR 格式
            let addresses: Vec<Value> = raw_addrs.iter().map(|a| {
                let s = a.trim();
                if s.contains('/') { return Value::String(s.to_string()); }
                use std::net::IpAddr;
                let cidr = match s.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => format!("{s}/32"),
                    Ok(IpAddr::V6(_)) => format!("{s}/128"),
                    Err(_) => s.to_string(),
                };
                Value::String(cidr)
            }).collect();
            ob.insert("type".into(), Value::String("wireguard".into()));
            ob.insert("local_address".into(), Value::Array(addresses));
            ob.insert("private_key".into(), Value::String(priv_k.into()));
            ob.insert("peer_public_key".into(), Value::String(pub_k.into()));
            if let Some(psk) = p.get("preshared-key").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ob.insert("pre_shared_key".into(), Value::String(psk.into()));
            }
            if let Some(res) = p.get("reserved").and_then(Value::as_array) {
                ob.insert("reserved".into(), Value::Array(res.clone()));
            }
            if let Some(mtu) = p.get("mtu").and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))) {
                ob.insert("mtu".into(), Value::from(mtu));
            }
        }
        _ => return None,
    }
    Some(Value::Object(ob))
}

pub fn proxy_dict_to_xray_outbound(p: &IndexMap<String, Value>, tag: &str, default_insecure: bool) -> Option<Value> {
    let t = p.get("type")?.as_str()?.to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.to_string();
    let port = extract_int(p.get("port"), 0);
    if !valid_port(port) { return None; }
    let mut stream = Map::new();
    let net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").to_ascii_lowercase();
    let net_norm = if net == "h2" { "http" } else if net == "mkcp" || net == "kcp" { "kcp" } else { net.as_str() };
    stream.insert("network".into(), Value::String(net_norm.to_string()));
    
    // TLS/Reality 配置
    if p.get("tls").and_then(Value::as_bool).unwrap_or(false) || t == "trojan" {
        if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
            stream.insert("security".into(), Value::String("reality".into()));
            stream.insert("realitySettings".into(), json!({
                "serverName": p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(&server),
                "fingerprint": p.get("client-fingerprint").and_then(Value::as_str).unwrap_or("chrome"),
                "publicKey": r.get("public-key").and_then(Value::as_str).unwrap_or(""),
                "shortId": r.get("short-id").and_then(Value::as_str).unwrap_or(""),
            }));
        } else {
            let mut tls_set = Map::new();
            tls_set.insert("serverName".into(), Value::String(p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(&server).into()));
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) || default_insecure { tls_set.insert("allowInsecure".into(), Value::Bool(true)); }
            stream.insert("security".into(), Value::String("tls".into()));
            stream.insert("tlsSettings".into(), Value::Object(tls_set));
        }
    }
    
    // 传输层字段构建（P0 修复核心）
    match net.as_str() {
        "ws" => {
            if let Some(ws) = p.get("ws-opts").and_then(Value::as_object) {
                if ws.get("v2ray-http-upgrade").and_then(Value::as_bool).unwrap_or(false) {
                    // HTTP Upgrade 伪装
                    let mut hu_set = Map::new();
                    hu_set.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        if let Some(host) = headers.get("Host").and_then(Value::as_str) {
                            hu_set.insert("host".into(), Value::String(host.into()));
                        }
                    }
                    stream.insert("network".into(), Value::String("httpupgrade".into()));
                    stream.insert("httpupgradeSettings".into(), Value::Object(hu_set));
                } else {
                    // 标准 WebSocket
                    let mut ws_set = Map::new();
                    ws_set.insert("path".into(), Value::String(ws.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                    if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                        ws_set.insert("headers".into(), Value::Object(headers.clone()));
                    }
                    if let Some(ed) = ws.get("max-early-data") {
                        if let Some(ed_int) = ed.as_i64().or_else(|| ed.as_str().and_then(|s| s.parse::<i64>().ok())) {
                            ws_set.insert("maxEarlyData".into(), Value::from(ed_int));
                        }
                    }
                    if let Some(hdr_name) = ws.get("early-data-header-name").and_then(Value::as_str) {
                        ws_set.insert("earlyDataHeaderName".into(), Value::String(hdr_name.into()));
                    }
                    stream.insert("wsSettings".into(), Value::Object(ws_set));
                }
            }
        },
        "grpc" => {
            if let Some(grpc) = p.get("grpc-opts").and_then(Value::as_object) {
                let mut grpc_set = Map::new();
                grpc_set.insert("serviceName".into(), Value::String(grpc.get("grpc-service-name").and_then(Value::as_str).unwrap_or("").into()));
                stream.insert("grpcSettings".into(), Value::Object(grpc_set));
            }
        },
        "h2" => {
            if let Some(h2) = p.get("h2-opts").and_then(Value::as_object) {
                let mut h2_set = Map::new();
                h2_set.insert("path".into(), Value::String(h2.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = h2.get("host") {
                    h2_set.insert("host".into(), host.clone());
                }
                stream.insert("httpSettings".into(), Value::Object(h2_set));
            }
        },
        "httpupgrade" => {
            if let Some(hu) = p.get("httpupgrade-opts").and_then(Value::as_object) {
                let mut hu_set = Map::new();
                hu_set.insert("path".into(), Value::String(hu.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = hu.get("host").and_then(Value::as_str) {
                    hu_set.insert("host".into(), Value::String(host.into()));
                }
                stream.insert("httpupgradeSettings".into(), Value::Object(hu_set));
            }
        },
        "xhttp" => {
            if let Some(xh) = p.get("xhttp-opts").and_then(Value::as_object) {
                let mut xh_set = Map::new();
                xh_set.insert("path".into(), Value::String(xh.get("path").and_then(Value::as_str).unwrap_or("/").into()));
                if let Some(host) = xh.get("host").and_then(Value::as_str) {
                    xh_set.insert("host".into(), Value::String(host.into()));
                }
                if let Some(mode) = xh.get("mode").and_then(Value::as_str) {
                    xh_set.insert("mode".into(), Value::String(mode.into()));
                }
                if let Some(extra) = xh.get("extra") {
                    xh_set.insert("extra".into(), extra.clone());
                }
                stream.insert("xhttpSettings".into(), Value::Object(xh_set));
            }
        },
        _ => {}
    }
    match t.as_str() {
        "vless" => {
            let user = json!({
                "id": p.get("uuid").and_then(Value::as_str).unwrap_or(""),
                "encryption": p.get("encryption").and_then(Value::as_str).unwrap_or("none"),
                "flow": p.get("flow").and_then(Value::as_str).unwrap_or(""),
            });
            Some(json!({"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": server, "port": port, "users": [user]}]}, "streamSettings": stream}))
        },
        "vmess" => Some(json!({"tag": tag, "protocol": "vmess", "settings": {"vnext": [{"address": server, "port": port, "users": [{"id": p.get("uuid").and_then(Value::as_str).unwrap_or(""), "alterId": extract_int(p.get("alterId"), 0), "security": p.get("cipher").and_then(Value::as_str).unwrap_or("auto")}]}]}, "streamSettings": stream})),
        "trojan" => Some(json!({"tag": tag, "protocol": "trojan", "settings": {"servers": [{"address": server, "port": port, "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]}, "streamSettings": stream})),
        "ss" if !p.contains_key("plugin") => Some(json!({"tag": tag, "protocol": "shadowsocks", "settings": {"servers": [{"address": server, "port": port, "method": p.get("cipher").and_then(Value::as_str).unwrap_or(""), "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]}})),
        // P2 新增：Hysteria2 → Xray 的 "hysteria" protocol（version:2）
        // salamander obfs 通过 finalmask 传递；其他 obfs 类型不支持
        "hysteria2" => {
            let obfs = p.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
            let obfs_pwd = p.get("obfs-password").and_then(Value::as_str).unwrap_or("");
            if !obfs.is_empty() && obfs != "salamander" { return None; }
            let password = p.get("password").and_then(Value::as_str).unwrap_or("");
            if password.is_empty() { return None; }
            let sni = p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str).unwrap_or(&server);
            let mut tls_set = Map::new();
            tls_set.insert("serverName".into(), Value::String(sni.into()));
            tls_set.insert("alpn".into(), json!(["h3"]));
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) || default_insecure {
                tls_set.insert("allowInsecure".into(), Value::Bool(true));
            }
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
        },
        // HTTP/HTTPS 代理（分享链接里的 https://IP:443）
        "http" => {
            let mut srv = Map::new();
            srv.insert("address".into(), Value::String(server.clone()));
            srv.insert("port".into(), Value::from(port));
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if !u.is_empty() || !pw.is_empty() {
                srv.insert("users".into(), json!([{"user": u, "pass": pw}]));
            }
            Some(json!({"tag": tag, "protocol": "http", "settings": {"servers": [srv]}, "streamSettings": stream}))
        },
        "socks5" | "socks" => {
            let mut srv = Map::new();
            srv.insert("address".into(), Value::String(server.clone()));
            srv.insert("port".into(), Value::from(port));
            let u = p.get("username").and_then(Value::as_str).unwrap_or("");
            let pw = p.get("password").and_then(Value::as_str).unwrap_or("");
            if !u.is_empty() || !pw.is_empty() {
                srv.insert("users".into(), json!([{"user": u, "pass": pw}]));
            }
            Some(json!({"tag": tag, "protocol": "socks", "settings": {"servers": [srv]}}))
        },
        _ => None,
    }
}

/// 确保 IP 地址带有 CIDR 前缀标记（Python 原版 _ensure_cidr）
/// 若已有前缀则原样返回，否则 IPv4 补 /32、IPv6 补 /128
#[allow(dead_code)]
fn ensure_cidr(addr: &str) -> String {
    let s = addr.trim();
    if s.contains('/') { return s.to_string(); }
    use std::net::IpAddr;
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("{s}/32"),
        Ok(IpAddr::V6(_)) => format!("{s}/128"),
        Err(_) => s.to_string(),
    }
}

/// 生成 sing-box 1.11+ 的 WireGuard endpoint 或 1.15+ 的 MASQUE-client endpoint 配置。
/// 对应 Python 原版 proxy_dict_to_singbox_endpoint。
/// 返回的 JSON 对象应放入 sing-box 配置的 "endpoints" 数组而非 "outbounds" 数组。
#[allow(dead_code)]
pub fn proxy_dict_to_singbox_endpoint(p: &IndexMap<String, Value>, tag: &str) -> Option<Value> {
    let t = p.get("type")?.as_str()?.to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.trim().to_string();
    let port = extract_int(p.get("port"), 0);
    if server.is_empty() || !valid_port(port) { return None; }

    match t.as_str() {
        // WireGuard endpoint（sing-box 1.11+）
        "wireguard" => {
            let priv_key = p.get("private-key").and_then(Value::as_str)?;
            let pub_key = p.get("public-key").and_then(Value::as_str)?;
            let raw_addrs = wireguard_addresses(p);
            if raw_addrs.is_empty() { return None; }
            // sing-box endpoint 要求 CIDR 格式
            let addresses: Vec<Value> = raw_addrs.iter().map(|a| Value::String(ensure_cidr(a))).collect();
            let mut peer = Map::new();
            peer.insert("address".into(), Value::String(server.clone()));
            peer.insert("port".into(), Value::from(port));
            peer.insert("public_key".into(), Value::String(pub_key.into()));
            peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
            if let Some(psk) = p.get("preshared-key").and_then(Value::as_str) {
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
            if let Some(mtu) = p.get("mtu") {
                if let Some(m) = mtu.as_i64().or_else(|| mtu.as_str().and_then(|s| s.parse().ok())) {
                    ep.insert("mtu".into(), Value::from(m));
                }
            }
            Some(Value::Object(ep))
        },
        // MASQUE-client endpoint（sing-box 1.15+）
        "masque" => {
            let sni = p.get("sni").or_else(|| p.get("servername"))
                .and_then(Value::as_str)
                .unwrap_or("zt-masque.cloudflareclient.com");
            let mut tls = Map::new();
            tls.insert("enabled".into(), Value::Bool(true));
            tls.insert("server_name".into(), Value::String(sni.into()));
            tls.insert("alpn".into(), json!(["h3"]));
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(false) {
                tls.insert("insecure".into(), Value::Bool(true));
            }
            if let Some(pcs) = p.get("x-pcs").and_then(Value::as_str) {
                tls.insert("certificate_sha256".into(), json!([pcs]));
            }
            let mtu = p.get("mtu").and_then(|v| v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(1280);
            let mut ep = Map::new();
            ep.insert("type".into(), Value::String("masque-client".into()));
            ep.insert("tag".into(), Value::String(tag.into()));
            ep.insert("server".into(), Value::String(server));
            ep.insert("server_port".into(), Value::from(port));
            ep.insert("version".into(), Value::from(3i64));
            ep.insert("mtu".into(), Value::from(mtu));
            ep.insert("tls".into(), Value::Object(tls));
            if let Some(u) = p.get("username").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ep.insert("username".into(), Value::String(u.into()));
            }
            if let Some(pw) = p.get("password").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                ep.insert("password".into(), Value::String(pw.into()));
            }
            Some(Value::Object(ep))
        },
        _ => None,
    }
}
