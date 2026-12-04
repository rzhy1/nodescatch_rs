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

pub fn sanitize_mihomo_proxy(p: &IndexMap<String, Value>, name: &str, skip_verify: bool) -> IndexMap<String, Value> {
    let mut clean = IndexMap::new();
    clean.insert("name".into(), Value::String(name.to_string()));
    for (k, v) in p {
        if k != "name" && !k.starts_with("x-") { clean.insert(k.clone(), v.clone()); }
    }
    let mut t = clean.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if t == "socks" { t = "socks5".into(); }
    clean.insert("type".into(), Value::String(t.clone()));
    if !clean.contains_key("skip-cert-verify") && skip_verify { clean.insert("skip-cert-verify".into(), Value::Bool(true)); }
    let fp_ok = clean.get("client-fingerprint").and_then(Value::as_str)
        .map(|s| VALID_UTLS_FPS.contains(&s.trim().to_ascii_lowercase().as_str())).unwrap_or(false);
    if !fp_ok { clean.shift_remove("client-fingerprint"); }
    if t == "hysteria2" && clean.contains_key("obfs") && clean.get("obfs-password").and_then(Value::as_str).unwrap_or("").is_empty() {
        clean.shift_remove("obfs");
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
            let cfg = json!({
                "v": "2", "ps": remarks, "add": server, "port": port_u,
                "id": p.get("uuid").and_then(Value::as_str).unwrap_or(""),
                "aid": extract_int(p.get("alterId"), 0),
                "scy": p.get("cipher").and_then(Value::as_str).unwrap_or("auto"),
                "net": p.get("network").and_then(Value::as_str).unwrap_or("tcp"),
                "type": "none",
                "tls": if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { "tls" } else { "" },
                "sni": p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(""),
            });
            Some(format!("vmess://{}", base64_encode(&cfg.to_string())))
        }
        "vless" => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("type", p.get("network").and_then(Value::as_str).unwrap_or("tcp"));
            let is_reality = p.get("reality-opts").and_then(Value::as_object).is_some();
            let is_tls = p.get("tls").and_then(Value::as_bool).unwrap_or(false);
            ser.append_pair("security", if is_reality { "reality" } else if is_tls { "tls" } else { "none" });
            if let Some(sni) = p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(fp) = p.get("client-fingerprint").and_then(Value::as_str) { ser.append_pair("fp", fp); }
            if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
                if let Some(pbk) = r.get("public-key").and_then(Value::as_str) { ser.append_pair("pbk", pbk); }
                if let Some(sid) = r.get("short-id").and_then(Value::as_str).filter(|s| !s.is_empty()) { ser.append_pair("sid", sid); }
            }
            let uuid = p.get("uuid").and_then(Value::as_str).unwrap_or("");
            Some(format!("vless://{uuid}@{hp}?{}#{rem_enc}", ser.finish()))
        }
        "trojan" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").or_else(|| p.get("servername")).and_then(Value::as_str) { ser.append_pair("sni", sni); }
            let q = ser.finish();
            Some(if q.is_empty() { format!("trojan://{pw}@{hp}#{rem_enc}") } else { format!("trojan://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "ss" => {
            let cred = format!("{}:{}", p.get("cipher").and_then(Value::as_str).unwrap_or(""), p.get("password").and_then(Value::as_str).unwrap_or(""));
            Some(format!("ss://{}@{hp}#{rem_enc}", base64_encode_urlsafe_nopad(&cred)))
        }
        "hysteria2" => {
            let pw = pct_encode(p.get("password").and_then(Value::as_str).unwrap_or(""));
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(sni) = p.get("sni").and_then(Value::as_str) { ser.append_pair("sni", sni); }
            if let Some(ins) = p.get("skip-cert-verify").and_then(Value::as_bool) { ser.append_pair("insecure", if ins { "1" } else { "0" }); }
            let q = ser.finish();
            Some(if q.is_empty() { format!("hy2://{pw}@{hp}#{rem_enc}") } else { format!("hy2://{pw}@{hp}?{q}#{rem_enc}") })
        }
        "wireguard" => {
            let priv_k = p.get("private-key").and_then(Value::as_str)?;
            let pub_k = p.get("public-key").and_then(Value::as_str)?;
            let addrs = wireguard_addresses(p);
            if addrs.is_empty() { return None; }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("publickey", pub_k);
            ser.append_pair("address", &addrs.join(","));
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
    if !valid_port(port) || matches!(t.as_str(), "masque" | "wireguard") { return None; }

    let mut ob = Map::new();
    ob.insert("tag".into(), Value::String(tag.into()));
    ob.insert("server".into(), Value::String(server.clone()));
    ob.insert("server_port".into(), Value::from(port));

    let build_tls = || {
        let mut tls = Map::new();
        tls.insert("enabled".into(), Value::Bool(true));
        tls.insert("server_name".into(), Value::String(p.get("servername").or_else(|| p.get("sni")).and_then(Value::as_str).unwrap_or(&server).into()));
        tls.insert("insecure".into(), Value::Bool(p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(default_insecure)));
        if let Some(r) = p.get("reality-opts").and_then(Value::as_object) {
            let fp = p.get("client-fingerprint").and_then(Value::as_str).unwrap_or("chrome");
            tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
            tls.insert("reality".into(), json!({"enabled": true, "public_key": r.get("public-key").and_then(Value::as_str).unwrap_or(""), "short_id": r.get("short-id").and_then(Value::as_str).unwrap_or("")}));
        }
        Value::Object(tls)
    };

    match t.as_str() {
        "vmess" => {
            ob.insert("type".into(), Value::String("vmess".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            ob.insert("security".into(), json!(p.get("cipher").and_then(Value::as_str).unwrap_or("auto")));
            ob.insert("alter_id".into(), Value::from(extract_int(p.get("alterId"), 0)));
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
        }
        "vless" => {
            ob.insert("type".into(), Value::String("vless".into()));
            ob.insert("uuid".into(), p.get("uuid")?.clone());
            if let Some(f) = p.get("flow") { ob.insert("flow".into(), f.clone()); }
            if p.get("tls").and_then(Value::as_bool).unwrap_or(false) { ob.insert("tls".into(), build_tls()); }
        }
        "trojan" => { ob.insert("type".into(), Value::String("trojan".into())); ob.insert("password".into(), p.get("password")?.clone()); ob.insert("tls".into(), build_tls()); }
        "ss" => { ob.insert("type".into(), Value::String("shadowsocks".into())); ob.insert("method".into(), p.get("cipher")?.clone()); ob.insert("password".into(), p.get("password")?.clone()); }
        "hysteria2" => { ob.insert("type".into(), Value::String("hysteria2".into())); ob.insert("password".into(), p.get("password")?.clone()); ob.insert("tls".into(), build_tls()); }
        "tuic" => { ob.insert("type".into(), Value::String("tuic".into())); ob.insert("uuid".into(), p.get("uuid")?.clone()); ob.insert("password".into(), json!(p.get("password").and_then(Value::as_str).unwrap_or(""))); ob.insert("tls".into(), build_tls()); }
        "anytls" => { ob.insert("type".into(), Value::String("anytls".into())); ob.insert("password".into(), p.get("password")?.clone()); ob.insert("tls".into(), build_tls()); }
        "socks5" | "socks" => { ob.insert("type".into(), Value::String("socks".into())); ob.insert("version".into(), Value::String("5".into())); }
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
    stream.insert("network".into(), Value::String(p.get("network").and_then(Value::as_str).unwrap_or("tcp").to_ascii_lowercase()));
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
            if p.get("skip-cert-verify").and_then(Value::as_bool).unwrap_or(default_insecure) { tls_set.insert("allowInsecure".into(), Value::Bool(true)); }
            stream.insert("security".into(), Value::String("tls".into()));
            stream.insert("tlsSettings".into(), Value::Object(tls_set));
        }
    }
    match t.as_str() {
        "vless" => Some(json!({"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": server, "port": port, "users": [{"id": p.get("uuid").and_then(Value::as_str).unwrap_or(""), "encryption": p.get("encryption").and_then(Value::as_str).unwrap_or("none")}]}]}, "streamSettings": stream})),
        "vmess" => Some(json!({"tag": tag, "protocol": "vmess", "settings": {"vnext": [{"address": server, "port": port, "users": [{"id": p.get("uuid").and_then(Value::as_str).unwrap_or(""), "alterId": extract_int(p.get("alterId"), 0), "security": p.get("cipher").and_then(Value::as_str).unwrap_or("auto")}]}]}, "streamSettings": stream})),
        "trojan" => Some(json!({"tag": tag, "protocol": "trojan", "settings": {"servers": [{"address": server, "port": port, "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]}, "streamSettings": stream})),
        "ss" if !p.contains_key("plugin") => Some(json!({"tag": tag, "protocol": "shadowsocks", "settings": {"servers": [{"address": server, "port": port, "method": p.get("cipher").and_then(Value::as_str).unwrap_or(""), "password": p.get("password").and_then(Value::as_str).unwrap_or("")}]}})),
        _ => None,
    }
}