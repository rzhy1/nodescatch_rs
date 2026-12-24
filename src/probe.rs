use crate::converter::{
    proxy_dict_to_singbox_endpoint, proxy_dict_to_singbox_outbound_caps, proxy_dict_to_xray_outbound_caps,
    resolve_chain_for_batch, sanitize_mihomo_proxy,
};
use crate::model::{
    result_state_label, NodeRecord, ParseStats, ProviderItem, BLOCKED_REGION_CODES,
    MAX_SUB_BYTES, RESULT_CONFIG_INVALID, RESULT_ENV_FAILED, RESULT_TIMEOUT, RESULT_UNSUPPORTED,
};
use crate::parser::{decode_subscription_bytes, parse_content_to_nodes};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use indexmap::IndexMap;
use tempfile::TempDir;

/// UI 重绘通知回调：核心引擎不再依赖 egui，命令行/其他 UI 也可复用
pub type Notify = Arc<dyn Fn() + Send + Sync + 'static>;

/// sing-box 1.11+ 起 WireGuard/MASQUE 只能作为 endpoint 挂载，
/// 旧式 outbound 在 1.13+ 已被移除。返回 (配置, 是否为 endpoint)。
fn singbox_node_item(
    p: &IndexMap<String, Value>,
    tag: &str,
    default_insecure: bool,
    modern: bool,
    ver_112: bool,
    masque: bool,
) -> Option<(Value, bool)> {
    let t = p.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if modern && (t == "wireguard" || (t == "masque" && masque)) {
        proxy_dict_to_singbox_endpoint(p, tag, default_insecure).map(|v| (v, true))
    } else {
        proxy_dict_to_singbox_outbound_caps(p, tag, default_insecure, modern, ver_112, masque)
            .map(|v| (v, false))
    }
}
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

/// 错误模式匹配：将内核 stderr 文本重分类为 UNSUPPORTED 或 ENV_FAILED
fn reclassify_error(stderr: &str, _core_type: &str) -> Option<(i64, String)> {
    let lower = stderr.to_ascii_lowercase();
    
    // 明确的不支持特性错误（内核版本太旧或编译时未启用）
    if lower.contains("xhttp") && (lower.contains("unknown") || lower.contains("unsupported") || lower.contains("migrated")) {
        return Some((RESULT_UNSUPPORTED, "当前内核不支持 xhttp 传输（需 Xray >= 1.9.0 或 Mihomo >= 1.19.22）".into()));
    }
    if lower.contains("vless") && lower.contains("encryption") && (lower.contains("unknown") || lower.contains("unsupported")) {
        return Some((RESULT_UNSUPPORTED, "当前内核不支持 VLESS 原生加密（需 Mihomo >= 1.19.34 或 Xray）".into()));
    }
    if (lower.contains("unknown") || lower.contains("unsupported")) && lower.contains("proxy type") {
        return Some((RESULT_UNSUPPORTED, "当前内核不支持该协议类型".into()));
    }
    if lower.contains("http transport") && lower.contains("removed") {
        return Some((RESULT_UNSUPPORTED, "Xray 已移除 HTTP(h2) 传输，请用 Mihomo/sing-box 测试".into()));
    }
    if lower.contains("reality only supports") {
        return Some((RESULT_UNSUPPORTED, "Xray Reality 仅支持 TCP/XHTTP/gRPC 传输".into()));
    }
    if lower.contains("unknown cipher method") {
        return Some((RESULT_UNSUPPORTED, "Xray 不支持该 SS 加密方式".into()));
    }
    if lower.contains("vless without tls") && lower.contains("prohibited") {
        return Some((RESULT_UNSUPPORTED, "Xray 禁止公网使用无 TLS 的裸 VLESS".into()));
    }
    if (lower.contains("xdrive") || lower.contains("xdrivesettings"))
        && (lower.contains("unknown") || lower.contains("unsupported") || lower.contains("unrecognized") || lower.contains("not supported"))
    {
        return Some((RESULT_UNSUPPORTED, "当前 Xray 内核版本过低，不支持 XDRIVE（需 v26.10.10+，S3 后端需 v26.10.29+）".into()));
    }

    // 环境依赖缺失错误（不是配置问题，是运行环境问题）
    if lower.contains("cronet") && (lower.contains("cannot") || lower.contains("failed")) {
        return Some((RESULT_ENV_FAILED, "缺少 libcronet 依赖库（sing-box naive 需要）".into()));
    }
    
    // 未匹配任何已知模式，返回 None 保持原始 CONFIG_INVALID
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capability {
    Supported,
    Unsupported,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct XrayCaps {
    allow_insecure: Capability,
    hysteria2: Capability,
    mkcp_legacy: Capability,
    h2: Capability,
    xdrive: Capability,
}

impl Default for XrayCaps {
    fn default() -> Self {
        Self {
            allow_insecure: Capability::Unknown,
            hysteria2: Capability::Unknown,
            mkcp_legacy: Capability::Unknown,
            h2: Capability::Unknown,
            xdrive: Capability::Unknown,
        }
    }
}

/// Xray 能力探针的进程级缓存，按 (exe 路径, 文件大小, 修改时间) 键化。
static XRAY_CAPS_CACHE: std::sync::OnceLock<Mutex<HashMap<String, XrayCaps>>> = std::sync::OnceLock::new();
fn xray_caps_cache() -> &'static Mutex<HashMap<String, XrayCaps>> {
    XRAY_CAPS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 与 Python 版一致的探测用 VLESS Encryption（mlkem768x25519 格式），
/// 确保探针走通 XDRIVE + 原生加密 + mux 的完整校验路径。
const XDRIVE_PROBE_ENCRYPTION: &str =
    "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.50-0-3333.ptjHQxBQxTJ9MWr2cd5qWIflBSACHOevTauCQwa_71U";
const XDRIVE_UNSUPPORTED_MSG: &str =
    "当前 Xray 内核版本过低，不支持 XDRIVE（需 v26.10.10+，S3 后端需 v26.10.29+）";

fn exe_cache_key(exe: &str) -> String {
    match std::fs::metadata(exe) {
        Ok(m) => {
            let size = m.len();
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{exe}|{size}|{mtime}")
        }
        Err(_) => exe.to_string(),
    }
}

#[derive(Debug, Clone, Copy)]
struct SingboxCaps {
    modern: bool,
    ver_112: bool,
    naive: bool,
    snell: bool,
    masque: bool,
}

impl Default for SingboxCaps {
    fn default() -> Self {
        Self { modern: false, ver_112: false, naive: false, snell: false, masque: false }
    }
}

/// sing-box 版本/特性探针的进程级缓存，避免反复执行 version 命令。
static SB_CAPS_CACHE: std::sync::OnceLock<Mutex<HashMap<String, SingboxCaps>>> = std::sync::OnceLock::new();
fn sb_caps_cache() -> &'static Mutex<HashMap<String, SingboxCaps>> {
    SB_CAPS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn singbox_caps(exe: &str) -> SingboxCaps {
    let key = exe_cache_key(exe);
    if let Some(v) = sb_caps_cache().lock().ok().and_then(|g| g.get(&key).copied()) {
        return v;
    }
    let caps = singbox_caps_uncached(exe).await;
    if caps.parsed_ok {
        if let Ok(mut g) = sb_caps_cache().lock() {
            g.insert(key, caps.caps);
        }
    }
    caps.caps
}

struct ParsedSbCaps {
    caps: SingboxCaps,
    parsed_ok: bool,
}

async fn singbox_caps_uncached(exe: &str) -> ParsedSbCaps {
    let mut cmd = Command::new(exe);
    cmd.arg("version").stdout(Stdio::piped()).stderr(Stdio::piped());
    // Windows Release 无控制台时直接 output() 会闪黑框，与 spawn_hidden_cmd 一致用 CREATE_NO_WINDOW
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
    }
    let mut caps = SingboxCaps::default();
    let out = match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(o)) => o,
        _ => return ParsedSbCaps { caps, parsed_ok: false },
    };
    let s = String::from_utf8_lossy(&out.stdout).to_string() + "\n" + &String::from_utf8_lossy(&out.stderr);
    let parsed_ok = if let Some((major, minor)) = parse_singbox_version(&s) {
        let ver = (major, minor);
        caps.modern = ver >= (1, 11);
        caps.ver_112 = ver >= (1, 12);
        caps.snell = ver >= (1, 14);
        caps.masque = ver >= (1, 15);
        caps.naive = ver >= (1, 13) && s.contains("with_naive_outbound");
        true
    } else {
        false
    };
    ParsedSbCaps { caps, parsed_ok }
}

/// Mihomo 内核能力（Naive outbound 自 v1.19.36 起支持，no_naive 构建除外）。
#[derive(Debug, Clone, Copy, Default)]
struct MihomoCaps {
    version: Option<(u32, u32, u32)>,
    no_naive: Option<bool>,
}

static MH_CAPS_CACHE: std::sync::OnceLock<Mutex<HashMap<String, MihomoCaps>>> = std::sync::OnceLock::new();
fn mh_caps_cache() -> &'static Mutex<HashMap<String, MihomoCaps>> {
    MH_CAPS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn parse_mihomo_version(s: &str) -> Option<(u32, u32, u32)> {
    let lower = s.to_ascii_lowercase();
    let idx = lower.find("mihomo")?;
    let rest = &s[idx..];
    let vpos = rest.find(" v").map(|i| i + 1)?;
    let ver = rest[vpos..].trim_start_matches('v');
    let end = ver.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(ver.len());
    let parts: Vec<&str> = ver[..end].split('.').collect();
    if parts.len() < 3 { return None; }
    Some((parts[0].parse().ok()?, parts[1].parse().ok()?, parts[2].parse().ok()?))
}

fn parse_mihomo_no_naive(s: &str) -> Option<bool> {
    let lower = s.to_ascii_lowercase();
    let idx = lower.find("use tags:")?;
    let line = s[idx..].lines().next().unwrap_or("");
    Some(line["use tags:".len()..].split(',').any(|t| t.trim().eq_ignore_ascii_case("no_naive")))
}

async fn mihomo_caps(exe: &str) -> Option<MihomoCaps> {
    let key = exe_cache_key(exe);
    if let Some(v) = mh_caps_cache().lock().ok().and_then(|g| g.get(&key).copied()) {
        return Some(v);
    }
    let mut cmd = Command::new(exe);
    cmd.arg("-v").stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
    }
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await.ok()?.ok()?;
    let s = String::from_utf8_lossy(&out.stdout).to_string() + "\n" + &String::from_utf8_lossy(&out.stderr);
    let caps = MihomoCaps {
        version: parse_mihomo_version(&s),
        no_naive: parse_mihomo_no_naive(&s),
    };
    if caps.version.is_some() || caps.no_naive.is_some() {
        if let Ok(mut g) = mh_caps_cache().lock() {
            g.insert(key, caps);
        }
    }
    Some(caps)
}

/// 返回内核不支持 Naive 的原因；支持时返回 None。
async fn mihomo_naive_reject(exe: &str) -> Option<String> {
    let caps = mihomo_caps(exe).await;
    match caps {
        Some(c) if c.no_naive == Some(true) => Some(
            "内置 Mihomo 内核启用了 no_naive 标签，不支持 Naive 协议；请换用 v1.19.36+ 且未启用 no_naive 的内核".into(),
        ),
        Some(c) => match c.version {
            Some(v) if v >= (1, 19, 36) => None,
            Some(v) => Some(format!(
                "内置 Mihomo 内核 v{}.{}.{} 低于支持 Naive 的 v1.19.36，请升级内核，或换用 sing-box(1.13+ 含 with_naive_outbound) 测试",
                v.0, v.1, v.2
            )),
            None => Some(
                "无法识别内置 Mihomo 内核版本，Naive 需要 v1.19.36 或更高版本；请升级内核，或换用 sing-box(1.13+) 测试".into(),
            ),
        },
        None => Some(
            "无法识别内置 Mihomo 内核版本，Naive 需要 v1.19.36 或更高版本；请升级内核，或换用 sing-box(1.13+) 测试".into(),
        ),
    }
}

fn parse_singbox_version(s: &str) -> Option<(u32, u32)> {    let i = s.find("sing-box version")?;
    let rest = s[i + "sing-box version".len()..].trim_start();
    let dot = rest.find('.')?;
    let major: u32 = rest[..dot].parse().ok()?;
    let after = &rest[dot + 1..];
    let end = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
    let minor: u32 = after[..end].parse().ok()?;
    Some((major, minor))
}

fn is_xdrive_node(node: &NodeRecord) -> bool {
    node.proxy_dict
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("xdrive")
}

fn classify_core_probe(st: std::process::ExitStatus, msg: &str) -> Capability {
    if st.success() { return Capability::Supported; }
    let lower = msg.to_ascii_lowercase();
    const EXPLICIT: &[&str] = &[
        "unknown field", "unrecognized field", "unsupported", "not supported",
        "unknown transport", "unknown protocol", "invalid finalmask",
        "finalmask is not supported", "allowinsecure is not supported",
        "has been removed", "migrated to xhttp",
    ];
    if EXPLICIT.iter().any(|t| lower.contains(t)) {
        Capability::Unsupported
    } else {
        Capability::Unknown
    }
}

/// 运行单个 Xray 配置探针；返回 (能力判定, 是否超时, 是否取消)。
async fn run_xray_cap_probe(
    exe: &str,
    probe_dir: &Path,
    name: &str,
    cfg: Value,
    token: &CancellationToken,
) -> (Capability, bool, bool) {
    if token.is_cancelled() {
        return (Capability::Unknown, false, true);
    }
    let p = probe_dir.join(format!("cap_{name}.json"));
    if tokio::fs::write(&p, cfg.to_string()).await.is_err() {
        return (Capability::Unknown, false, false);
    }
    let cfg_path = p.to_string_lossy().to_string();
    let args = ["run", "-test", "-c", cfg_path.as_str()];
    let mut child = match spawn_hidden_cmd(exe, &args) {
        Ok(c) => c,
        Err(_) => return (Capability::Unknown, false, false),
    };
    let (out_tail, mut out_h) = take_drain(child.stdout.take());
    let (err_tail, mut err_h) = take_drain(child.stderr.take());
    let res = tokio::select! {
        _ = token.cancelled() => {
            kill_child(&mut child).await;
            join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
            return (Capability::Unknown, false, true);
        }
        r = tokio::time::timeout(Duration::from_secs(8), child.wait()) => r,
    };
    match res {
        Ok(Ok(st)) if st.success() => {
            join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
            (Capability::Supported, false, false)
        }
        Ok(Ok(st)) => {
            join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
            let msg = format_core_output(&out_tail, &err_tail, 1600);
            (classify_core_probe(st, &msg), false, false)
        }
        Ok(Err(_)) => {
            join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
            (Capability::Unknown, false, false)
        }
        Err(_) => {
            kill_child(&mut child).await;
            join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
            (Capability::Unknown, true, false)
        }
    }
}

/// 探测 Xray 的 allow_insecure / hysteria2 / mkcp_legacy / h2 / xdrive 能力。
/// 至少一个探针有明确结果且无超时/取消时缓存，全部 Unknown 视为暂态不缓存。
async fn probe_xray_caps(exe: &str, dir: &Path, token: &CancellationToken) -> XrayCaps {
    let key = exe_cache_key(exe);
    if let Some(c) = xray_caps_cache().lock().ok().and_then(|g| g.get(&key).copied()) {
        return c;
    }
    let mut caps = XrayCaps::default();
    let Ok(probe_tmp) = tempfile::Builder::new().prefix("xray_cap_").tempdir_in(dir) else {
        return caps;
    };
    let probe_dir = probe_tmp.path();
    let remote = probe_dir.join("xdrive");
    let _ = tokio::fs::create_dir_all(&remote).await;
    let mut timed_out_seen = false;
    let mut cancelled = false;
    let mk_in = |p: u16| json!([{"listen": "127.0.0.1", "port": p, "protocol": "http", "tag": "in"}]);
    let mut free_ports = get_free_ports(5).into_iter();
    let mut port = || free_ports.next().unwrap_or(0);
    let vless_out = |extra_stream: Value| json!({
        "tag": "out", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
            "users": [{"id": "00000000-0000-0000-0000-000000000000", "encryption": "none"}]}]},
        "streamSettings": extra_stream
    });

    let probes: [(&str, Value); 5] = [
        ("allow_insecure", json!({
            "log": {"loglevel": "none"}, "inbounds": mk_in(port()),
            "outbounds": [vless_out(json!({"network": "tcp", "security": "tls",
                "tlsSettings": {"serverName": "example.com", "allowInsecure": true}}))]
        })),
        ("hysteria2", json!({
            "log": {"loglevel": "none"}, "inbounds": mk_in(port()),
            "outbounds": [{
                "tag": "out", "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": 443},
                "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2, "auth": "test"},
                    "security": "tls", "tlsSettings": {"serverName": "example.com"},
                    "finalmask": {"udp": [{"type": "salamander", "settings": {"password": "test"}}],
                        "quicParams": {"congestion": "bbr"}}}
            }]
        })),
        ("mkcp_legacy", json!({
            "log": {"loglevel": "none"}, "inbounds": mk_in(port()),
            "outbounds": [vless_out(json!({"network": "kcp", "kcpSettings": {
                "mtu": 1350, "tti": 50, "uplinkCapacity": 12, "downlinkCapacity": 100,
                "cwndMultiplier": 1, "maxSendingWindow": 2097152},
                "finalmask": {"udp": [
                    {"type": "mkcp-legacy", "settings": {"value": "test"}},
                    {"type": "mkcp-legacy", "settings": {"header": "wechat"}}]}}))]
        })),
        ("h2", json!({
            "log": {"loglevel": "none"}, "inbounds": mk_in(port()),
            "outbounds": [vless_out(json!({"network": "http", "security": "tls",
                "tlsSettings": {"serverName": "example.com"}, "httpSettings": {"path": "/"}}))]
        })),
        ("xdrive", json!({
            "log": {"loglevel": "none"}, "inbounds": mk_in(port()),
            "outbounds": [{
                "tag": "out", "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                    "users": [{"id": "00000000-0000-0000-0000-000000000000", "encryption": XDRIVE_PROBE_ENCRYPTION}]}]},
                "streamSettings": {"network": "xdrive", "security": "none",
                    "xdriveSettings": {"service": "local", "remoteFolder": remote.to_string_lossy()}},
                "mux": {"enabled": true, "concurrency": 1}
            }]
        })),
    ];
    let results = futures_util::future::join_all(probes.into_iter().map(|(name, cfg)| async move {
        (name, run_xray_cap_probe(exe, probe_dir, name, cfg, token).await)
    })).await;
    for (name, (cap, timed_out, was_cancelled)) in results {
        if token.is_cancelled() || was_cancelled { cancelled = true; }
        if timed_out { timed_out_seen = true; }
        match name {
            "allow_insecure" => caps.allow_insecure = cap,
            "hysteria2" => caps.hysteria2 = cap,
            "mkcp_legacy" => caps.mkcp_legacy = cap,
            "h2" => caps.h2 = cap,
            "xdrive" => caps.xdrive = cap,
            _ => {}
        }
    }
    let any_known = [caps.allow_insecure, caps.hysteria2, caps.mkcp_legacy, caps.h2, caps.xdrive]
        .iter()
        .any(|c| *c != Capability::Unknown);
    if !cancelled && !timed_out_seen && any_known {
        if let Ok(mut g) = xray_caps_cache().lock() {
            g.insert(key, caps);
        }
    }
    caps
}

fn xray_outbound_for_caps(
    p: &IndexMap<String, Value>,
    tag: &str,
    default_insecure: bool,
    caps: &XrayCaps,
) -> Option<Value> {
    proxy_dict_to_xray_outbound_caps(
        p,
        tag,
        default_insecure,
        caps.allow_insecure == Capability::Supported,
        caps.mkcp_legacy == Capability::Supported,
    )
}

const XRAY_LEGACY_SS: &[&str] = &[
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-192-gcm",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-ofb", "aes-192-ofb", "aes-256-ofb",
    "chacha20", "chacha20-ietf", "xchacha20",
    "rc4", "rc4-md5", "rc4-md5-6", "salsa20",
    "bf-cfb", "cast5-cfb", "des-cfb", "idea-cfb", "seed-cfb",
    "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
    "sm4-gcm", "sm4-cfb", "sm4-ctr", "sm4-ofb", "table", "plain", "dummy",
];

fn mihomo_static_unsupported_reason(node: &NodeRecord, naive_reject: Option<&str>) -> Option<String> {
    let p = &node.proxy_dict;
    let ntype = node.proto_type.to_ascii_lowercase();
    let net_raw = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
    let net = if net_raw.is_empty() { "tcp".to_string() } else { net_raw };
    const SUPPORTED: &[&str] = &["", "tcp", "raw", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "kcp", "mkcp", "quic"];
    if matches!(ntype.as_str(), "vmess" | "vless" | "trojan") && !SUPPORTED.contains(&net.as_str()) {
        return Some(format!("mihomo 内核暂未适配 {net} 传输"));
    }
    if ntype == "naive" {
        if let Some(reason) = naive_reject {
            return Some(reason.to_string());
        }
    }
    if net == "quic" {
        return Some("Mihomo 内核不支持 V2Ray QUIC 传输".into());
    }
    if matches!(net.as_str(), "kcp" | "mkcp") && ntype != "vmess" {
        return Some("Mihomo 仅 VMess 支持 mKCP 传输，VLESS/Trojan 不支持".into());
    }
    None
}

/// 共享 rustls 配置，避免每个节点重建 Client 时重复加载根证书库。
fn shared_tls_config() -> Option<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Option<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let roots: rustls::RootCertStore =
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(cfg)
    })
    .clone()
}

fn tls_client_builder() -> reqwest::ClientBuilder {
    let b = Client::builder();
    match shared_tls_config() {
        Some(cfg) => b.use_preconfigured_tls(cfg),
        None => b,
    }
}

#[derive(Debug, Clone)]
pub enum ProbeEvent {
    Delay { idx: usize, delay: i64, err: String },
    Speed { idx: usize, speed: f64, err: String },
    Ai { idx: usize, ai: String, err: String },
    Step { done: usize, total: usize, ok: usize },
    AutoStep {
        d_done: usize,
        total: usize,
        d_ok: usize,
        s_done: usize,
        s_ok: usize,
        a_done: usize,
        gpt_ok: usize,
        gem_ok: usize,
    },
    UrlFetched { text: String },
    UrlError { err: String },
    Imported {
        nodes: Vec<NodeRecord>,
        providers: Vec<ProviderItem>,
        stats: ParseStats,
    },
    ProviderStep { done: usize, total: usize, name: String },
    ProviderDone {
        nodes: Vec<NodeRecord>,
        ok_cnt: usize,
        fail_cnt: usize,
        errors: Vec<String>,
    },
    SaveDone {
        ok: bool,
        count: usize,
        gen: u64,
        err: String,
    },
    /// 后台去重完成，携带去重后的完整节点表
    DedupDone {
        nodes: Vec<NodeRecord>,
        removed: usize,
    },
    /// 后台任务完成（导出等），msg 为最终提示文本
    JobDone {
        ok: bool,
        msg: String,
    },
    Done { msg: String },
}

/// 稀疏克隆：整批节点都不含 dialer-proxy 依赖时，只复制被选中的节点，
/// 避免“只测 5 个却深拷贝全表”。返回 (子集节点, 子集下标 -> 原下标)。
/// 存在依赖节点时返回 None，调用方退回全量快照，保证解析语义不变。
pub fn build_probe_subset(
    nodes: &[NodeRecord],
    targets: &[usize],
) -> Option<(Vec<NodeRecord>, Vec<usize>)> {
    if targets.len() >= nodes.len() {
        return None;
    }
    let any_dialer = nodes.iter().any(|n| {
        n.proxy_dict.get("dialer-proxy").and_then(Value::as_str)
            .map(|s| !s.trim().is_empty()).unwrap_or(false)
    });
    if any_dialer {
        return None;
    }
    let mut subset = Vec::with_capacity(targets.len());
    for &i in targets {
        subset.push(nodes.get(i)?.clone());
    }
    Some((subset, targets.to_vec()))
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub mode: String,
    pub delay_core: String,
    pub delay_exe: String,
    pub dl_core: String,
    pub dl_exe: String,
    pub indices: Vec<usize>,
    pub delay_url: String,
    pub dl_url: String,
    pub timeout_ms: u64,
    pub delay_threads: usize,
    pub dl_threads: usize,
    pub default_insecure: bool,
}

fn get_free_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        if let Ok(l) = TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = l.local_addr() {
                ports.push(addr.port());
                listeners.push(l);
            }
        }
    }
    ports
}

/// Windows Job Object 兜底：主进程 abort/被强杀时由系统自动清理所有测试内核子进程。
#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use tokio::process::Child;

    type Handle = *mut c_void;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_SET_QUOTA: u32 = 0x0100;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: BasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
    }

    fn job_handle() -> Option<Handle> {
        static JOB: OnceLock<usize> = OnceLock::new();
        let raw = *JOB.get_or_init(|| unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() { return 0; }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return 0;
            }
            job as usize
        });
        if raw == 0 { None } else { Some(raw as Handle) }
    }

    pub(super) fn attach(child: &Child) {
        let Some(pid) = child.id() else { return; };
        let Some(job) = job_handle() else { return; };
        unsafe {
            let proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc.is_null() { return; }
            AssignProcessToJobObject(job, proc);
            CloseHandle(proc);
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn struct_size_matches_win32_abi() {
            let expected = if cfg!(target_pointer_width = "64") { 144 } else { 112 };
            assert_eq!(std::mem::size_of::<super::JobObjectExtendedLimitInformation>(), expected);
        }
    }
}

fn spawn_hidden_cmd(exe: &str, args: &[&str]) -> std::io::Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    let child = cmd.spawn()?;
    #[cfg(windows)]
    win_job::attach(&child);
    Ok(child)
}

/// 后台持续读走子进程 stdout/stderr，只保留末尾一段。
/// Mihomo/Xray 的校验错误可能写在 stdout（Mihomo 的 level=error/test failed）或 stderr（Xray 的部分输出），
/// 两个管道都必须持续 drain，否则日志写满管道缓冲会阻塞子进程。
fn drain_pipe<R>(mut pipe: R) -> (Arc<Mutex<String>>, tokio::task::JoinHandle<()>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let tail = Arc::new(Mutex::new(String::new()));
    let out = tail.clone();
    let handle = tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut s = out.lock().unwrap();
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    // 只保留最后 16KB，防止无限增长
                    if s.len() > 16384 {
                        let mut cut = s.len() - 16384;
                        while cut < s.len() && !s.is_char_boundary(cut) { cut += 1; }
                        s.drain(..cut);
                    }
                }
            }
        }
    });
    (tail, handle)
}

fn take_drain<R>(pipe: Option<R>) -> (Arc<Mutex<String>>, Option<tokio::task::JoinHandle<()>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    match pipe {
        Some(p) => {
            let (tail, handle) = drain_pipe(p);
            (tail, Some(handle))
        }
        None => (Arc::new(Mutex::new(String::new())), None),
    }
}

async fn join_drains(handles: &mut [Option<&mut tokio::task::JoinHandle<()>>]) {
    for h in handles.iter_mut() {
        if let Some(handle) = h.take() {
            let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
        }
    }
}

fn last_chars(s: &str, max: usize) -> String {
    let trimmed = s.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= max {
        trimmed.to_string()
    } else {
        chars[chars.len() - max..].iter().collect()
    }
}

/// 合并 stdout/stderr 末尾文本，供配置校验失败和启动超时展示。
fn format_core_output(
    out: &Arc<Mutex<String>>,
    err: &Arc<Mutex<String>>,
    max_chars: usize,
) -> String {
    let out_s = out.lock().map(|g| g.clone()).unwrap_or_default();
    let err_s = err.lock().map(|g| g.clone()).unwrap_or_default();
    let mut merged = String::new();
    for part in [out_s, err_s] {
        let p = part.trim();
        if !p.is_empty() {
            if !merged.is_empty() { merged.push('\n'); }
            merged.push_str(p);
        }
    }
    last_chars(&merged, max_chars)
}

async fn kill_child(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id().and_then(|p| i32::try_from(p).ok());
        if let Some(pid) = pid {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
        }
        if tokio::time::timeout(Duration::from_millis(400), child.wait()).await.is_err() {
            if let Some(pid) = pid {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
        }
    }
    #[cfg(windows)]
    {
        // Windows 下直接终止，避免每批都要空等进程自然退出
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(400), child.wait()).await;
    }
    let _ = child.kill().await;
}

async fn wait_http_api_ready(
    client: &Client,
    api_base: &str,
    child: &mut Child,
    token: &CancellationToken,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if token.is_cancelled() || matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        if let Ok(resp) = client
            .get(format!("{api_base}/version"))
            .timeout(Duration::from_millis(400))
            .send()
            .await
        {
            if resp.status().is_success() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    false
}

async fn wait_all_ports_ready(
    ports: &[u16],
    child: &mut Child,
    token: &CancellationToken,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut pending: Vec<u16> = ports.to_vec();
    while !pending.is_empty() && Instant::now() < deadline {
        if token.is_cancelled() || matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        // 并发探测本轮所有端口：Windows 上连接未监听端口会等满 50ms 超时，
        // 串行探测 100+ 端口会直接耗尽总超时，误判为内核启动失败。
        let checks = pending.iter().map(|&p| async move {
            matches!(
                tokio::time::timeout(
                    Duration::from_millis(50),
                    tokio::net::TcpStream::connect(("127.0.0.1", p)),
                )
                .await,
                Ok(Ok(_))
            )
        });
        let results = futures_util::future::join_all(checks).await;
        let mut next = Vec::new();
        for (i, ok) in results.into_iter().enumerate() {
            if !ok { next.push(pending[i]); }
        }
        pending = next;
        if !pending.is_empty() {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }
    pending.is_empty()
}

/// 通过本地监听端口（隧道模式）测延迟：先预热建连，再复用长连接测一次往返耗时。
/// 用于 Mihomo 下 wireguard / masque / 带 dialer-proxy 的节点，以及 Xray 全部节点，
/// 避免冷启动握手被误判为超时。预热与正式测延迟使用独立超时（与 Python 版一致）：
/// 预热 = warmup_ms（剥离握手，不计入延迟），正式 = max(timeout_ms, 3000)。
async fn measure_via_local(
    port: u16,
    url: &str,
    timeout_ms: u64,
    warmup_ms: u64,
    token: &CancellationToken,
) -> (i64, String) {
    if token.is_cancelled() {
        return (RESULT_TIMEOUT, String::new());
    }
    let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
        return (RESULT_TIMEOUT, "代理构造失败".into());
    };
    let Ok(client) = tls_client_builder()
        .proxy(px)
        .redirect(reqwest::redirect::Policy::none())
        .build() else {
        return (RESULT_TIMEOUT, "测延迟客户端初始化失败".into());
    };
    let warm_dur = Duration::from_millis(warmup_ms);
    let real_dur = Duration::from_millis(timeout_ms.max(3000));
    let expect_204 = url.to_ascii_lowercase().contains("generate_204");
    let ok_code = |code: u16| if expect_204 { code == 204 } else { (200..300).contains(&code) };
    // 1. 预热建连（不计入延迟）
    let warm = tokio::select! {
        _ = token.cancelled() => return (RESULT_TIMEOUT, String::new()),
        r = client.get(url).timeout(warm_dur).send() => r,
    };
    match warm {
        Ok(mut r) => {
            let code = r.status().as_u16();
            if !ok_code(code) {
                return (RESULT_TIMEOUT, format!("预热 HTTP {code}"));
            }
            // 非 204 预热响应消费一小段正文，避免直接 drop 导致连接无法复用
            if !expect_204 {
                let drain = async {
                    let mut got = 0usize;
                    while let Ok(Some(c)) = r.chunk().await {
                        got += c.len();
                        if got >= 64 * 1024 { break; }
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(500), drain).await;
            }
        }
        Err(e) => return (RESULT_TIMEOUT, format!("预热失败: {e}")),
    }
    // 2. 复用长连接测纯往返延迟：第1次通了再测第2次求稳，抖动大时测第3次取中位数
    async fn sample(
        client: &Client,
        url: &str,
        real_dur: Duration,
        expect_204: bool,
        token: &CancellationToken,
    ) -> Result<i64, String> {
        let t0 = Instant::now();
        let resp = tokio::select! {
            _ = token.cancelled() => return Err(String::new()),
            r = client.get(url).timeout(real_dur).send() => r,
        };
        match resp {
            Ok(r) => {
                let ms = (t0.elapsed().as_millis().max(1)) as i64;
                let code = r.status().as_u16();
                let ok = if expect_204 { code == 204 } else { (200..300).contains(&code) };
                if ok { Ok(ms) } else { Err(format!("HTTP {code}")) }
            }
            Err(e) => Err(format!("测延迟请求失败: {e}")),
        }
    }
    let first = match sample(&client, url, real_dur, expect_204, token).await {
        Ok(v) => v,
        Err(e) => return (RESULT_TIMEOUT, e),
    };
    if token.is_cancelled() {
        return (first, String::new());
    }
    let second = match sample(&client, url, real_dur, expect_204, token).await {
        Ok(v) => v,
        Err(_) => return (first, String::new()),
    };
    if token.is_cancelled() {
        return (first, String::new());
    }
    let diff = (first - second).abs();
    if diff > 50.max((first.min(second) as f64 * 0.20) as i64) {
        if let Ok(third) = sample(&client, url, real_dur, expect_204, token).await {
            let mut vals = [first, second, third];
            vals.sort_unstable();
            return (vals[1], String::new());
        }
    }
    ((first + second + 1) / 2, String::new())
}

const AI_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
const AI_GOOGLE_CONSENT: &str = "CONSENT=YES+1";
const AI_GOOGLE_SOCS: &str = "SOCS=CAISHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg";
const AI_BLOCKED_GPT_GEO: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"];

fn ai_host(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase())).unwrap_or_default()
}

fn ai_blocked_body(low: &str) -> bool {
    [
        "not available in your country", "not available in your region",
        "isn't available in your country", "isn’t available in your country",
        "is not available in your country", "unsupported_country", "unsupported country",
        "not supported in your country", "currently unavailable in your region",
        "地区不可用", "不支持您所在的国家", "不支持你所在的国家",
    ].iter().any(|w| low.contains(w))
}

fn ai_challenge(final_url: &str, low: &str) -> bool {
    final_url.contains("google.com/sorry")
        || final_url.contains("consent.google.com")
        || low.contains("challenge-platform")
        || low.contains("cf-chl-")
        || low.contains("just a moment...")
        || low.contains("verify you are human")
}

/// 从 Gemini 页面提取 3 位地区码（与 Python 版 `,2,1,200,"XXX"` 规则一致）
fn ai_region_code(body: &str) -> Option<String> {
    let pos = body.find(",2,1,200,\"")?;
    let code: String = body[pos + 10..].chars().take(3).collect();
    if code.len() == 3 && code.chars().all(|c| c.is_ascii_uppercase()) { Some(code) } else { None }
}

/// 流式读取响应正文，最多 max_bytes，且总读取时间不超过 budget。
/// 避免 Python 版会读完正文而 Rust 5 秒超时导致“地区信息未返回”的假阴性。
async fn ai_read_body(
    resp: reqwest::Response,
    max_bytes: usize,
    idle_budget: Duration,
    token: &CancellationToken,
) -> (String, bool) {
    let mut stream = resp.bytes_stream();
    // 与 Python 版一致：单阶段总墙钟预算不超过 stage_budget，避免慢速滴流拖住检测线程。
    let hard_deadline = Instant::now() + idle_budget;
    let mut buf: Vec<u8> = Vec::new();
    let mut complete = false;
    loop {
        let rem = hard_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() { break; }
        let step = tokio::select! {
            _ = token.cancelled() => break,
            r = tokio::time::timeout(rem, stream.next()) => r,
        };
        match step {
            Ok(Some(Ok(chunk))) => {
                buf.extend_from_slice(&chunk);
                if buf.len() >= max_bytes { buf.truncate(max_bytes); complete = true; break; }
            }
            Ok(None) => { complete = true; break; }
            _ => break,
        }
    }
    (String::from_utf8_lossy(&buf).into_owned(), complete)
}

fn ai_request(client: &Client, url: &str, cookie: Option<&str>) -> reqwest::RequestBuilder {
    let rb = client.get(url)
        .header("User-Agent", AI_UA)
        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        .header("Accept-Language", "en-US,en;q=0.9,zh-CN;q=0.7")
        .header("Cache-Control", "no-cache");
    match cookie { Some(c) => rb.header("Cookie", c), None => rb }
}

/// 发请求并读取正文；返回 (状态码, 最终URL, 正文)。
/// 连接与读取分开计时，贴近 Python requests 的 (connect, read) 语义。
async fn ai_get(
    client: &Client,
    url: &str,
    cookie: Option<&str>,
    send_budget: Duration,
    read_budget: Duration,
    token: &CancellationToken,
) -> Result<(u16, String, String, bool), String> {
    // 请求与读取共享同一阶段总预算，避免慢响应头 + 慢正文叠加到 2 倍预算
    let deadline = Instant::now() + send_budget.max(read_budget);
    let send_rem = deadline.saturating_duration_since(Instant::now()).min(send_budget);
    if send_rem.is_zero() { return Err("检测超时".into()); }
    let resp = tokio::select! {
        _ = token.cancelled() => return Err("已取消".into()),
        r = tokio::time::timeout(send_rem, ai_request(client, url, cookie).send()) => match r {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(if e.is_timeout() { "检测超时".into() } else { "连接失败".into() }),
            Err(_) => return Err("检测超时".into()),
        },
    };
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string().to_ascii_lowercase();
    let read_rem = deadline.saturating_duration_since(Instant::now()).min(read_budget);
    if read_rem.is_zero() { return Err("检测超时".into()); }
    let (body, complete) = ai_read_body(resp, 6 * 1024 * 1024, read_rem, token).await;
    if token.is_cancelled() { return Err("已取消".into()); }
    Ok((status, final_url, body, complete))
}

fn classify_gpt(status: u16, final_url: &str, body: &str) -> (&'static str, String) {
    let low = body.to_ascii_lowercase();
    if ai_blocked_body(&low) { return ("blocked", "地区限制".into()); }
    if ai_challenge(final_url, &low) { return ("challenge", "验证拦截".into()); }
    if matches!(status, 401 | 403 | 429) { return ("error", format!("HTTP{status}")); }
    if status != 200 { return ("error", format!("HTTP{status}")); }
    let host = ai_host(final_url);
    let allowed = host == "chatgpt.com" || host.ends_with(".chatgpt.com")
        || host == "auth.openai.com" || host.ends_with(".auth.openai.com");
    if !allowed { return ("error", "跳转异常".into()); }
    if host == "auth.openai.com" || final_url.contains("/auth/login") { return ("login", "需登录".into()); }
    // 与 Python 版一致：正文为空说明页面实际没返回内容，不能当作可用
    if body.trim().is_empty() { return ("unknown", "网页内容为空".into()); }
    ("ok", "网页可访问".into())
}

fn classify_gemini(status: u16, final_url: &str, body: &str) -> (&'static str, String) {
    let low = body.to_ascii_lowercase();
    if ai_blocked_body(&low) { return ("blocked", "地区限制".into()); }
    if ai_challenge(final_url, &low) { return ("challenge", "验证拦截".into()); }
    if matches!(status, 401 | 403 | 429) { return ("error", format!("HTTP{status}")); }
    // 与 Python 版一致：Gemini 只接受最终 200，3xx 不能当作可用
    if status != 200 { return ("error", format!("HTTP{status}")); }
    if final_url.contains("gemini.google.com/faq") { return ("blocked", "地区/服务限制页".into()); }
    let host = ai_host(final_url);
    if host == "accounts.google.com" || host.ends_with(".accounts.google.com") {
        return ("login", "需Google登录".into());
    }
    if host != "gemini.google.com" && !host.ends_with(".gemini.google.com") {
        return ("error", "跳转异常".into());
    }
    match ai_region_code(body) {
        Some(code) if BLOCKED_REGION_CODES.contains(&code.as_str()) => {
            ("blocked", format!("地区限制:{code}"))
        }
        Some(code) => ("ok", format!("地区:{code}")),
        None => ("unknown", "地区信息未返回".into()),
    }
}

fn merge_parse_stats(acc: &mut ParseStats, s: ParseStats) {
    acc.input_lines += s.input_lines;
    acc.raw_records += s.raw_records;
    acc.parsed += s.parsed;
    acc.unrecognized_lines += s.unrecognized_lines;
    acc.invalid += s.invalid;
    acc.unsupported += s.unsupported;
    acc.providers += s.providers;
    for (k, v) in s.protocols { *acc.protocols.entry(k).or_default() += v; }
    for (k, v) in s.failed_protocols { *acc.failed_protocols.entry(k).or_default() += v; }
    for (k, v) in s.unsupported_protocols { *acc.unsupported_protocols.entry(k).or_default() += v; }
    for (k, v) in s.warning_protocols { *acc.warning_protocols.entry(k).or_default() += v; }
    acc.failed_samples.extend(s.failed_samples);
    acc.warning_samples.extend(s.warning_samples);
    if acc.failed_samples.len() > 200 { acc.failed_samples.truncate(200); }
    if acc.warning_samples.len() > 200 { acc.warning_samples.truncate(200); }
    if !s.yaml_error.is_empty() {
        if !acc.yaml_error.is_empty() { acc.yaml_error.push('\n'); }
        acc.yaml_error.push_str(&s.yaml_error);
    }
    if !s.format.is_empty() {
        if acc.format.is_empty() { acc.format = s.format; }
        else if acc.format != s.format { acc.format = "多文件".into(); }
    }
}

pub struct ProbeEngine {
    /// Option 便于 Drop 时 take 出来后调用 shutdown_timeout，让内核与临时目录有机会收尾
    rt: Option<tokio::runtime::Runtime>,
    events: Arc<Mutex<Vec<ProbeEvent>>>,
    token: Mutex<Option<CancellationToken>>,
}

impl Drop for ProbeEngine {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            // 取消后给正在执行的任务一点时间 kill 子进程并清理 TempDir
            rt.shutdown_timeout(Duration::from_millis(800));
        }
    }
}

impl ProbeEngine {
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio Runtime 启动失败");
        Self {
            rt: Some(rt),
            events: Arc::new(Mutex::new(Vec::new())),
            token: Mutex::new(None),
        }
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("Tokio Runtime 已关闭")
    }

    pub fn cancel(&self) {
        if let Some(t) = self.token.lock().unwrap().as_ref() {
            t.cancel();
        }
    }

    pub fn drain_events(&self) -> Vec<ProbeEvent> {
        let mut g = self.events.lock().unwrap();
        std::mem::take(&mut *g)
    }

    /// 在后台线程解析粘贴/文件/订阅内容，避免阻塞 UI 线程
    pub fn start_parse_import(&self, text: String, insecure: bool, notify: Notify) {
        let events = self.events.clone();
        let ui_ctx = Some(notify);
        self.rt().spawn_blocking(move || {
            let (nodes, providers, stats) = parse_content_to_nodes(&text, insecure);
            Self::emit(&events, &ui_ctx, ProbeEvent::Imported { nodes, providers, stats });
        });
    }

    /// 多文件导入：逐个文件独立解析后合并，单个文件失败只记录诊断并跳过
    pub fn start_parse_import_files(
        &self,
        paths: Vec<PathBuf>,
        max_bytes: u64,
        insecure: bool,
        notify: Notify,
    ) {
        let events = self.events.clone();
        let ui_ctx = Some(notify);
        self.rt().spawn_blocking(move || {
            let mut nodes = Vec::new();
            let mut providers = Vec::new();
            let mut total = ParseStats::default();
            for path in paths {
                let file_name = path.file_name().and_then(|s| s.to_str())
                    .unwrap_or("文件").to_string();
                let res: Result<_, String> = (|| {
                    if std::fs::metadata(&path).map(|m| m.len() > max_bytes).unwrap_or(false) {
                        return Err(format!("文件超过 {}MB 上限，无法导入", max_bytes / 1024 / 1024));
                    }
                    let bytes = std::fs::read(&path).map_err(|e| format!("读取文件失败: {e}"))?;
                    if bytes.len() as u64 > max_bytes {
                        return Err(format!("文件超过 {}MB 上限，无法导入", max_bytes / 1024 / 1024));
                    }
                    let text = decode_subscription_bytes(&bytes, "")?;
                    Ok(parse_content_to_nodes(&text, insecure))
                })();
                match res {
                    Ok((mut n, mut p, st)) => {
                        nodes.append(&mut n);
                        providers.append(&mut p);
                        merge_parse_stats(&mut total, st);
                    }
                    Err(e) => {
                        total.invalid += 1;
                        *total.failed_protocols.entry("file".into()).or_default() += 1;
                        total.failed_samples.push(crate::model::ParseSample {
                            protocol: "file".into(),
                            reason: format!("{file_name}: {e}"),
                            link: path.display().to_string(),
                        });
                    }
                }
            }
            Self::emit(&events, &ui_ctx, ProbeEvent::Imported { nodes, providers, stats: total });
        });
    }

    fn emit(events: &Arc<Mutex<Vec<ProbeEvent>>>, notify: &Option<Notify>, ev: ProbeEvent) {
        {
            let mut g = events.lock().unwrap();
            // 进度事件只保留最新一条，避免极端场景下队列堆积
            match &ev {
                ProbeEvent::Step { .. } => g.retain(|e| !matches!(e, ProbeEvent::Step { .. })),
                ProbeEvent::AutoStep { .. } => g.retain(|e| !matches!(e, ProbeEvent::AutoStep { .. })),
                _ => {}
            }
            g.push(ev);
        }
        if let Some(f) = notify {
            f();
        }
    }

    // 整批节点因内核/端口启动失败时，统一回传环境失败，避免进度卡死
    fn emit_env_failed(
        events: &Arc<Mutex<Vec<ProbeEvent>>>,
        ctx: &Option<Notify>,
        idx: usize,
        mode: &str,
        msg: &str,
    ) {
        if mode == "speed" {
            Self::emit(
                events,
                ctx,
                ProbeEvent::Speed {
                    idx,
                    speed: RESULT_ENV_FAILED as f64,
                    err: msg.to_string(),
                },
            );
        } else {
            Self::emit(
                events,
                ctx,
                ProbeEvent::Ai {
                    idx,
                    ai: result_state_label(RESULT_ENV_FAILED).to_string(),
                    err: msg.to_string(),
                },
            );
        }
    }

    pub fn spawn_save_session(
        &self,
        session_path: std::path::PathBuf,
        settings: HashMap<String, Value>,
        nodes: Vec<NodeRecord>,
        gen: u64,
        notify: Notify,
    ) {
        let events = self.events.clone();
        self.rt().spawn_blocking(move || {
            match crate::session::save_session_atomic(&session_path, &settings, &nodes) {
                Ok(cnt) => Self::emit(
                    &events,
                    &Some(notify),
                    ProbeEvent::SaveDone {
                        ok: true,
                        count: cnt,
                        gen,
                        err: String::new(),
                    },
                ),
                Err(e) => Self::emit(
                    &events,
                    &Some(notify),
                    ProbeEvent::SaveDone {
                        ok: false,
                        count: 0,
                        gen,
                        err: e,
                    },
                ),
            }
        });
    }

    /// 把耗时任务丢到后台线程，完成后回传一条事件，避免卡住 UI
    pub fn spawn_job(&self, notify: Notify, job: impl FnOnce() -> ProbeEvent + Send + 'static) {
        let events = self.events.clone();
        self.rt().spawn_blocking(move || {
            let ev = job();
            Self::emit(&events, &Some(notify), ev);
        });
    }

    pub fn start_url_fetch(&self, url: String, proxy_url: String, notify: Notify) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();
        self.rt().spawn(async move {
            let res = Self::fetch_text_limited(&url, &proxy_url, &tok).await;
            if tok.is_cancelled() {
                return;
            }
            match res {
                Ok(text) => Self::emit(&events, &Some(notify), ProbeEvent::UrlFetched { text }),
                Err(err) => Self::emit(&events, &Some(notify), ProbeEvent::UrlError { err }),
            }
        });
    }

    pub fn start_providers(
        &self,
        providers: Vec<ProviderItem>,
        default_insecure: bool,
        proxy_url: String,
        notify: Notify,
    ) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();

        self.rt().spawn(async move {
            let sem = Arc::new(Semaphore::new(4));
            let total = providers.len();
            let mut futs = FuturesUnordered::new();
            for prov in providers {
                let s = sem.clone();
                let tk = tok.clone();
                let px = proxy_url.clone();
                futs.push(tokio::spawn(async move {
                    let _permit = s.acquire().await.ok();
                    let text = Self::fetch_text_limited(&prov.url, &px, &tk)
                        .await
                        .map_err(|e| (prov.name.clone(), e))?;
                    let (mut nodes, _, _) = parse_content_to_nodes(&text, default_insecure);
                    let mut exclude_error: Option<String> = None;
                    if !prov.exclude.trim().is_empty() {
                        // rust regex 原生支持 (?i)，不要去掉内联标志
                        match regex::Regex::new(prov.exclude.trim()) {
                            Ok(re) => nodes.retain(|n| !re.is_match(&n.name)),
                            Err(e) => exclude_error = Some(format!("{}: 排除规则异常: {e}", prov.name)),
                        }
                    }
                    if !prov.prefix.is_empty() || !prov.suffix.is_empty() {
                        // 名称已变，旧分享链接的 #备注 不再匹配，需要清空；同时重写订阅内部的链式代理引用
                        let raw_names: std::collections::HashSet<String> = nodes.iter().map(|n| {
                            n.proxy_dict.get("name").and_then(Value::as_str)
                                .map(str::trim).filter(|s| !s.is_empty())
                                .unwrap_or(n.name.trim()).to_string()
                        }).collect();
                        for n in &mut nodes {
                            n.name = format!("{}{}{}", prov.prefix, n.name, prov.suffix);
                            Arc::make_mut(&mut n.proxy_dict).insert("name".into(), Value::String(n.name.clone()));
                            n.raw_link.clear();
                            let dp = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str)
                                .unwrap_or("").trim().to_string();
                            if !dp.is_empty() && raw_names.contains(&dp) {
                                Arc::make_mut(&mut n.proxy_dict).insert(
                                    "dialer-proxy".into(),
                                    Value::String(format!("{}{}{}", prov.prefix, dp, prov.suffix)),
                                );
                            }
                        }
                    }
                    if !prov.parent_scope.is_empty() {
                        // 同一 provider 的所有节点都应带上作用域，而不只是被注入 dialer 的节点
                        for n in &mut nodes {
                            let has = n.proxy_dict.get("x-import-id").and_then(Value::as_str)
                                .map(|s| !s.trim().is_empty()).unwrap_or(false);
                            if !has {
                                Arc::make_mut(&mut n.proxy_dict).insert("x-import-id".into(), Value::String(prov.parent_scope.clone()));
                            }
                        }
                    }
                    if !prov.dialer_proxy.is_empty() {
                        for n in &mut nodes {
                            if n.proxy_dict
                                .get("dialer-proxy")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .is_empty()
                            {
                                Arc::make_mut(&mut n.proxy_dict).insert(
                                    "dialer-proxy".into(),
                                    Value::String(prov.dialer_proxy.clone()),
                                );
                            }
                        }
                    }
                    Ok::<_, (String, String)>((prov.name, nodes, exclude_error))
                }));
            }

            let (mut all_nodes, mut ok_cnt, mut fail_cnt, mut done) =
                (Vec::new(), 0usize, 0usize, 0usize);
            let mut errors = Vec::new();
            // 任意订阅完成即更新进度，避免按提交顺序等待第一个慢订阅阻塞全部进度
            while let Some(res) = futs.next().await {
                done += 1;
                match res {
                    Ok(Ok((pname, nodes, excl_err))) => {
                        if let Some(e) = excl_err { errors.push(e); }
                        ok_cnt += 1;
                        all_nodes.extend(nodes);
                        Self::emit(
                            &events,
                            &Some(notify.clone()),
                            ProbeEvent::ProviderStep {
                                done,
                                total,
                                name: pname,
                            },
                        );
                    }
                    Ok(Err((pname, err))) => {
                        fail_cnt += 1;
                        errors.push(format!("{pname}: {err}"));
                        Self::emit(
                            &events,
                            &Some(notify.clone()),
                            ProbeEvent::ProviderStep {
                                done,
                                total,
                                name: pname,
                            },
                        );
                    }
                    Err(e) => {
                        fail_cnt += 1;
                        errors.push(e.to_string());
                    }
                }
            }
            // 用户已点击“取消下载”时不再回传结果，避免覆盖状态栏并重新写入节点
            if tok.is_cancelled() {
                return;
            }
            Self::emit(
                &events,
                &Some(notify),
                ProbeEvent::ProviderDone {
                    nodes: all_nodes,
                    ok_cnt,
                    fail_cnt,
                    errors,
                },
            );
        });
    }
    fn redact_url_credentials(text: &str) -> String {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        RE.get_or_init(|| regex::Regex::new(r"(?i)\b(https?|socks5h?|socks4a?)://[^/\s:@]+:[^/\s@]+@").unwrap())
            .replace_all(text, "${1}://***:***@")
            .to_string()
    }

    async fn fetch_text_limited(
        url: &str,
        proxy_url: &str,
        token: &CancellationToken,
    ) -> Result<String, String> {
        let mut builder = tls_client_builder()
            .timeout(Duration::from_secs(15))
            .user_agent("clash-verge/v1.7.7");
        if !proxy_url.trim().is_empty() {
            let p = reqwest::Proxy::all(proxy_url.trim())
                .map_err(|e| format!("代理格式错误: {}", Self::redact_url_credentials(&e.to_string())))?;
            builder = builder.proxy(p);
        } else {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| Self::redact_url_credentials(&e.to_string()))?;
        let resp = tokio::select! {
            _ = token.cancelled() => return Err("下载已取消".into()),
            r = client.get(url).send() => r.map_err(|e| Self::redact_url_credentials(&e.to_string()))?,
        };
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if let Some(cl) = resp.content_length() {
            if cl as usize > MAX_SUB_BYTES {
                return Err("订阅文件超过 20MB 上限".into());
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        loop {
            let chunk = tokio::select! {
                _ = token.cancelled() => return Err("下载已取消".into()),
                c = stream.next() => match c {
                    Some(c) => c,
                    None => break,
                },
            };
            let ch = chunk.map_err(|e| Self::redact_url_credentials(&e.to_string()))?;
            if buf.len() + ch.len() > MAX_SUB_BYTES {
                return Err("订阅文件超过 20MB 上限".into());
            }
            buf.extend_from_slice(&ch);
        }
        decode_subscription_bytes(&buf, &ct)
    }

    pub fn start_probe(&self, nodes: Vec<NodeRecord>, cfg: ProbeConfig, notify: Notify) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();
        let ui_ctx = Some(notify);

        self.rt().spawn(async move {
            match cfg.mode.as_str() {
                "delay" => Self::run_delay_only(nodes, cfg, tok, events, ui_ctx).await,
                "speed" | "ai" => Self::run_speed_or_ai(nodes, cfg, tok, events, ui_ctx).await,
                "auto" => Self::run_auto_pipeline(nodes, cfg, tok, events, ui_ctx).await,
                _ => {}
            }
        });
    }

    async fn run_check_once(
        core_type: &str,
        exe: &str,
        dir: &Path,
        indices: &[usize],
        all_nodes: &[NodeRecord],
        default_insecure: bool,
        token: &CancellationToken,
    ) -> Result<(), (i64, String)> {
        if indices.is_empty() {
            return Ok(());
        }
        let ports = get_free_ports(3);
        if ports.len() < 3 {
            return Err((RESULT_ENV_FAILED, "无法分配本地测试端口".into()));
        }
        let args: Vec<String> = match core_type {
            "mihomo" => {
                let (valid, deps, dep_map, invalids) = resolve_chain_for_batch(indices, all_nodes);
                if let Some((_, code, msg)) = invalids.first() {
                    return Err((*code, msg.clone()));
                }
                let mut proxies = Vec::new();
                for i in valid.iter().chain(deps.iter()) {
                    let mut p = sanitize_mihomo_proxy(
                        &all_nodes[*i].proxy_dict,
                        &format!("node_{i}"),
                        default_insecure,
                    );
                    if let Some(d) = dep_map.get(i) {
                        p.insert("dialer-proxy".into(), Value::String(format!("node_{d}")));
                    }
                    proxies.push(Value::Object(p.into_iter().collect()));
                }
                let first = valid[0];
                let cfg = json!({
                    "mixed-port": ports[0],
                    "allow-lan": false,
                    "mode": "rule",
                    "log-level": "error",
                    "external-controller": format!("127.0.0.1:{}", ports[1]),
                    "proxies": proxies,
                    "proxy-groups": [{"name": "TEST", "type": "select", "proxies": valid.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}],
                    "listeners": [{"name": format!("in_{first}"), "type": "mixed", "port": ports[2], "proxy": format!("node_{first}")}],
                    "rules": ["MATCH,TEST"]
                });
                let p = dir.join("check.yaml");
                tokio::fs::write(&p, serde_yaml_ng::to_string(&cfg).unwrap_or_default())
                    .await
                    .map_err(|e| (RESULT_ENV_FAILED, e.to_string()))?;
                vec![
                    "-t".into(),
                    "-d".into(),
                    dir.to_string_lossy().into(),
                    "-f".into(),
                    p.to_string_lossy().into(),
                ]
            }
            "singbox" => {
                let sb_caps = singbox_caps(exe).await;
                let mut obs = Vec::new();
                let mut eps = Vec::new();
                for &i in indices {
                    let (item, is_endpoint) = singbox_node_item(
                        &all_nodes[i].proxy_dict,
                        &format!("node_{i}"),
                        default_insecure,
                        sb_caps.modern,
                        sb_caps.ver_112,
                        sb_caps.masque,
                    )
                    .ok_or_else(|| {
                        (
                            RESULT_UNSUPPORTED,
                            format!("sing-box 不支持 {}", all_nodes[i].proto_type),
                        )
                    })?;
                    if is_endpoint { eps.push(item); } else { obs.push(item); }
                }
                let first = indices[0];
                obs.push(json!({"type": "selector", "tag": "TEST", "outbounds": indices.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}));
                obs.push(json!({"type": "direct", "tag": "direct"}));
                let mut cfg = json!({
                    "log": {"level": "error"},
                    "inbounds": [{"type": "mixed", "tag": format!("in_{first}"), "listen": "127.0.0.1", "listen_port": ports[0]}],
                    "outbounds": obs,
                    "route": {"rules": [{"inbound": [format!("in_{first}")], "action": "route", "outbound": format!("node_{first}")}]}
                });
                if !eps.is_empty() {
                    cfg["endpoints"] = Value::Array(eps);
                }
                // 1.12+ 需补充默认域名解析器，与 run 配置保持一致（与 Python 版一致）
                if sb_caps.ver_112 {
                    cfg["dns"] = json!({"servers": [{"type": "local", "tag": "dns-local"}]});
                    cfg["route"]["default_domain_resolver"] = json!("dns-local");
                }
                let p = dir.join("check_sb.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| (RESULT_ENV_FAILED, e.to_string()))?;
                vec!["check".into(), "-c".into(), p.to_string_lossy().into()]
            }
            _ => {
                let caps = probe_xray_caps(exe, dir, token).await;
                let mut obs = Vec::new();
                for &i in indices {
                    obs.push(
                        xray_outbound_for_caps(
                            &all_nodes[i].proxy_dict,
                            &format!("node_{i}"),
                            default_insecure,
                            &caps,
                        )
                        .ok_or_else(|| {
                            (
                                RESULT_UNSUPPORTED,
                                format!("Xray 不支持 {}", all_nodes[i].proto_type),
                            )
                        })?,
                    );
                }
                obs.push(json!({"tag": "direct", "protocol": "freedom"}));
                let first = indices[0];
                let cfg = json!({
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"listen": "127.0.0.1", "port": ports[0], "protocol": "http", "tag": format!("in_{first}")}],
                    "outbounds": obs,
                    "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": [format!("in_{first}")], "outboundTag": format!("node_{first}")}]}
                });
                let p = dir.join("check_xray.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| (RESULT_ENV_FAILED, e.to_string()))?;
                vec![
                    "run".into(),
                    "-test".into(),
                    "-c".into(),
                    p.to_string_lossy().into(),
                ]
            }
        };

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut child = spawn_hidden_cmd(exe, &arg_refs)
            .map_err(|e| (RESULT_ENV_FAILED, format!("内核启动失败: {e}")))?;
        let (out_tail, mut out_h) = take_drain(child.stdout.take());
        let (err_tail, mut err_h) = take_drain(child.stderr.take());

        tokio::select! {
            _ = token.cancelled() => {
                kill_child(&mut child).await;
                join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
                Err((RESULT_ENV_FAILED, "已取消".into()))
            }
            out = tokio::time::timeout(Duration::from_secs(20), child.wait()) => match out {
                Ok(Ok(st)) if st.success() => Ok(()),
                Ok(Ok(_)) => {
                    // wait() 返回后等后台读取任务读到 EOF，确保拿到完整 stdout/stderr 末尾
                    join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
                    let tail = format_core_output(&out_tail, &err_tail, 800);
                    Err((RESULT_CONFIG_INVALID, tail))
                }
                Ok(Err(e)) => Err((RESULT_ENV_FAILED, e.to_string())),
                Err(_) => {
                    kill_child(&mut child).await;
                    join_drains(&mut [out_h.as_mut(), err_h.as_mut()]).await;
                    let tail = format_core_output(&out_tail, &err_tail, 600);
                    let msg = if tail.is_empty() {
                        format!("{core_type} 配置校验超时")
                    } else {
                        format!("{core_type} 配置校验超时：\n{tail}")
                    };
                    Err((RESULT_ENV_FAILED, msg))
                }
            }
        }
    }

    async fn validate_part(
        core_type: &str,
        exe: &str,
        dir: &Path,
        indices: Vec<usize>,
        all_nodes: &[NodeRecord],
        default_insecure: bool,
        token: &CancellationToken,
    ) -> (Vec<usize>, Vec<(usize, i64, String)>) {
        let mut stack = vec![indices];
        let mut valid = Vec::new();
        let mut invalid = Vec::new();
        while let Some(chunk) = stack.pop() {
            if token.is_cancelled() || chunk.is_empty() {
                break;
            }
            match Self::run_check_once(
                core_type,
                exe,
                dir,
                &chunk,
                all_nodes,
                default_insecure,
                token,
            )
            .await
            {
                Ok(()) => valid.extend(chunk),
                Err((code, msg)) => {
                    if code == RESULT_ENV_FAILED || chunk.len() == 1 {
                        for idx in &chunk {
                            // P1 修复：单节点失败时对 stderr 文本进行错误模式匹配重分类
                            // 目的：区分"内核不支持"和"真正的配置无效"，防止误删节点
                            let (final_code, final_msg) = if code != RESULT_ENV_FAILED && chunk.len() == 1 {
                                if let Some((recode, remsg)) = reclassify_error(&msg, core_type) {
                                    (recode, remsg)
                                } else {
                                    (code, msg.clone())
                                }
                            } else {
                                (code, msg.clone())
                            };
                            invalid.push((*idx, final_code, final_msg));
                        }
                    } else {
                        let mid = chunk.len() / 2;
                        stack.push(chunk[mid..].to_vec());
                        stack.push(chunk[..mid].to_vec());
                    }
                }
            }
        }
        (valid, invalid)
    }

    async fn filter_valid_nodes(
        core_type: &str,
        exe: &str,
        dir: &Path,
        indices: &[usize],
        all_nodes: &[NodeRecord],
        default_insecure: bool,
        token: &CancellationToken,
        on_invalid: &mut (dyn FnMut(usize, i64, String) + Send),
    ) -> Vec<usize> {
        if indices.is_empty() {
            return Vec::new();
        }
        // 先按内核能力剔除明确不支持的节点，避免大量不支持的节点触发无谓的内核二分启动
        let mut buildable: Vec<usize> = Vec::with_capacity(indices.len());
        let mut pre_invalid: Vec<(usize, i64, String)> = Vec::new();
        match core_type {
            "xray" => {
                let caps = probe_xray_caps(exe, dir, token).await;
                if token.is_cancelled() {
                    return Vec::new();
                }
                let supported = ["vmess", "vless", "trojan", "ss", "socks5", "socks", "wireguard", "hysteria2", "http", "https", "masque"];
                let supported_nets = ["", "tcp", "raw", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "kcp", "mkcp", "xdrive"];
                for &i in indices {
                    let p = &all_nodes[i].proxy_dict;
                    let ntype = all_nodes[i].proto_type.to_ascii_lowercase();
                    let net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
                    let dp = p.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
                    if !dp.is_empty() {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "Xray 模式暂未适配 dialer-proxy 链式代理，请用 Mihomo 内核测试".into()));
                        continue;
                    }
                    if !supported.contains(&ntype.as_str()) {
                        let msg = match ntype.as_str() {
                            "hysteria" => "Xray 不支持 Hysteria v1 协议，请用 Mihomo 或 sing-box 内核测试".to_string(),
                            "tuic" => "Xray 不支持 TUIC 协议，请用 Mihomo 或 sing-box 内核测试".to_string(),
                            "anytls" => "Xray 不支持 AnyTLS 协议，请用 Mihomo 或 sing-box 内核测试".to_string(),
                            "naive" => "Xray 不支持 Naive 协议，请用 sing-box(1.13+) 内核测试".to_string(),
                            "ssr" => "Xray 不支持 SSR 协议，请用 Mihomo 内核测试".to_string(),
                            _ => format!("Xray 模式暂未适配 {} 协议，请用 Mihomo/sing-box 测试", ntype.to_ascii_uppercase()),
                        };
                        pre_invalid.push((i, RESULT_UNSUPPORTED, msg));
                        continue;
                    }
                    let obfs = p.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                    if ntype == "hysteria2" && caps.hysteria2 == Capability::Unsupported {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "当前 Xray 内核版本不支持 Hysteria2（需 26.1.23+），请升级 Xray 或换用 Mihomo/sing-box 测试".into()));
                        continue;
                    }
                    if ntype == "hysteria2" && !obfs.is_empty() && obfs != "none" && obfs != "salamander" {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            format!("Xray 模式暂不支持 {} 混淆的 Hysteria2，请用 Mihomo/sing-box 测试", p.get("obfs").and_then(Value::as_str).unwrap_or(""))));
                        continue;
                    }
                    if ntype == "hysteria2" && !obfs.is_empty() && obfs != "none"
                        && p.get("obfs-password").and_then(Value::as_str).unwrap_or("").trim().is_empty()
                    {
                        pre_invalid.push((i, RESULT_CONFIG_INVALID, "Hysteria2 缺少混淆密码，配置不完整".into()));
                        continue;
                    }
                    if net == "xdrive" && ntype != "vless" {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, "Xray XDRIVE 仅支持 VLESS 协议".into()));
                        continue;
                    }
                    if net == "xdrive" && caps.xdrive == Capability::Unsupported {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, XDRIVE_UNSUPPORTED_MSG.into()));
                        continue;
                    }
                    if net == "xdrive" {
                        let enc = p.get("encryption").and_then(Value::as_str).unwrap_or("").trim();
                        if enc.is_empty() || enc.eq_ignore_ascii_case("none") {
                            pre_invalid.push((i, RESULT_CONFIG_INVALID, "XDRIVE 必须启用 VLESS Encryption（不能为 none）".into()));
                            continue;
                        }
                        let xd_ok = p.get("xdrive-opts").and_then(Value::as_object).map(|o| {
                            !o.get("service").and_then(Value::as_str).unwrap_or("").trim().is_empty()
                                && !o.get("remoteFolder").and_then(Value::as_str).unwrap_or("").trim().is_empty()
                        }).unwrap_or(false);
                        if !xd_ok {
                            pre_invalid.push((i, RESULT_CONFIG_INVALID, "XDRIVE 缺少必填参数 service 或 remoteFolder".into()));
                            continue;
                        }
                    }
                    if ntype == "ss" && p.get("plugin").and_then(Value::as_str)
                        .map(|s| !s.trim().is_empty()).unwrap_or(false)
                    {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, "Xray 模式暂未适配带 plugin 的 SS 节点".into()));
                        continue;
                    }
                    let cipher = p.get("cipher").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                    if ntype == "ss" && XRAY_LEGACY_SS.contains(&cipher.as_str()) {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            format!("Xray 不支持旧版 SS 加密 ({})，请用 Mihomo/sing-box 测试", p.get("cipher").and_then(Value::as_str).unwrap_or(""))));
                        continue;
                    }
                    if p.get("reality-opts").is_some() && !matches!(net.as_str(), "" | "tcp" | "raw" | "xhttp" | "grpc") {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            format!("Xray 内核的 REALITY 仅支持 TCP/XHTTP/gRPC，不支持 {} 传输", net.to_ascii_uppercase())));
                        continue;
                    }
                    if ntype != "hysteria2" && net == "h2" && caps.h2 == Capability::Unsupported {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "当前 Xray 内核已移除 HTTP(h2) 传输，请换用 Mihomo/sing-box 测试".into()));
                        continue;
                    }
                    if ntype != "hysteria2" && !supported_nets.contains(&net.as_str()) {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, format!("Xray 模式暂未适配 {net} 传输")));
                        continue;
                    }
                    if xray_outbound_for_caps(p, "probe", default_insecure, &caps).is_some() {
                        buildable.push(i);
                    } else {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            format!("Xray 不支持 {} 协议或插件", ntype.to_ascii_uppercase())));
                    }
                }
            }
            "singbox" => {
                let sb_caps = singbox_caps(exe).await;
                let supported_stream_nets = ["", "tcp", "raw", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "kcp", "mkcp", "quic"];
                for &i in indices {
                    let p = &all_nodes[i].proxy_dict;
                    let ntype = all_nodes[i].proto_type.to_ascii_lowercase();
                    let net = p.get("network").and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase();
                    let dp = p.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
                    let reject = |code: i64, msg: String| (i, code, msg);
                    if !dp.is_empty() {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "sing-box 模式暂未适配 dialer-proxy 链式代理，请用 Mihomo 内核测试".into()));
                        continue;
                    }
                    if net == "xdrive" {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "官方 sing-box 内核不支持 XDRIVE，请切换 Xray(26.10.10+) 内核测试".into()));
                        continue;
                    }
                    if matches!(ntype.as_str(), "vmess" | "vless" | "trojan") && !supported_stream_nets.contains(&net.as_str()) {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, format!("sing-box 内核暂未适配 {net} 传输")));
                        continue;
                    }
                    if matches!(net.as_str(), "kcp" | "mkcp") {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 内核不支持 mKCP 传输".into()));
                        continue;
                    }
                    if net == "http" {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 不支持 Mihomo 的 TCP HTTP 伪装(network=http)，请换用 Mihomo 或 Xray 内核测试".into()));
                        continue;
                    }
                    if net == "xhttp" {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 内核暂不支持 xhttp 传输，请换用 Mihomo(v1.19.22+) 或 Xray 内核测试".into()));
                        continue;
                    }
                    if ntype == "vless" {
                        let enc = p.get("encryption").and_then(Value::as_str).unwrap_or("").trim();
                        if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
                            pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 内核暂不支持 VLESS 原生加密，请换用 Mihomo(v1.19.34+) 或 Xray 内核测试".into()));
                            continue;
                        }
                    }
                    if ntype == "anytls" && !sb_caps.ver_112 {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "当前 sing-box 版本不支持 AnyTLS（需 1.12.0+），或换用 Mihomo 测试".into()));
                        continue;
                    }
                    if ntype == "hysteria" {
                        let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("udp").trim().to_ascii_lowercase();
                        if !proto.is_empty() && proto != "udp" {
                            pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 的 Hysteria v1 仅支持 UDP 传输模式，请换用 Mihomo 测试".into()));
                            continue;
                        }
                    }
                    if ntype == "hysteria2" {
                        let obfs = p.get("obfs").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                        if !obfs.is_empty() && obfs != "none" {
                            let pwd = p.get("obfs-password").and_then(Value::as_str).unwrap_or("").trim();
                            if !matches!(obfs.as_str(), "salamander" | "gecko") || pwd.is_empty() {
                                pre_invalid.push(reject(RESULT_UNSUPPORTED, "sing-box 不支持该 Hysteria2 混淆类型或缺少混淆密码，请换用 Mihomo 测试".into()));
                                continue;
                            }
                        }
                    }
                    if ntype == "snell" && !sb_caps.snell {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "当前 sing-box 版本不支持 Snell（需 1.14.0+），或换用 Mihomo 测试".into()));
                        continue;
                    }
                    if ntype == "naive" && !sb_caps.naive {
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, "当前 sing-box 未启用 with_naive_outbound 或版本低于 1.13.0，不支持 Naive 协议".into()));
                        continue;
                    }
                    let has_warp_key = p.get("private-key").map(|v| match v {
                        Value::Null => false,
                        Value::Bool(b) => *b,
                        Value::String(s) => !s.trim().is_empty(),
                        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
                        _ => true,
                    }).unwrap_or(false);
                    if ntype == "masque" && (!sb_caps.masque || has_warp_key) {
                        let msg = if has_warp_key {
                            "sing-box masque-client 不支持 WARP 密钥认证，请换用 Mihomo 测试".to_string()
                        } else {
                            "当前 sing-box 版本过低，不支持 MASQUE 协议（需 1.15.0+）".to_string()
                        };
                        pre_invalid.push(reject(RESULT_UNSUPPORTED, msg));
                        continue;
                    }
                    if singbox_node_item(p, "probe", default_insecure, sb_caps.modern, sb_caps.ver_112, sb_caps.masque).is_some() {
                        buildable.push(i);
                    } else {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, format!("sing-box 不支持 {}", all_nodes[i].proto_type)));
                    }
                }
            }
            _ => {
                let (mut chain_valid, dep_indices, dep_map, chain_invalid) =
                    resolve_chain_for_batch(indices, all_nodes);
                pre_invalid.extend(chain_invalid);
                // Naive 仅在 Mihomo v1.19.36+（且未启用 no_naive）时可用，按内核能力放行
                let has_naive = chain_valid.iter().chain(dep_indices.iter()).any(|&i| {
                    all_nodes.get(i).map(|n| n.proto_type.eq_ignore_ascii_case("naive")).unwrap_or(false)
                });
                let naive_reject = if has_naive { mihomo_naive_reject(exe).await } else { None };
                // Mihomo 链式前置预检：先单独校验去重后的前置节点，避免坏前置导致大量链式节点重复二分
                if !dep_indices.is_empty() {
                    let mut dep_fail: HashMap<usize, (i64, String)> = HashMap::new();
                    let mut dep_check_items = Vec::new();
                    for &d_idx in &dep_indices {
                        let d_node = &all_nodes[d_idx];
                        if let Some(reason) = mihomo_static_unsupported_reason(d_node, naive_reject.as_deref()) {
                            dep_fail.insert(d_idx, (RESULT_UNSUPPORTED, format!("前置代理({})不支持: {reason}", d_node.name)));
                        } else {
                            dep_check_items.push(d_idx);
                        }
                    }
                    if !dep_check_items.is_empty() && !token.is_cancelled() {
                        let dep_dir = dir.join(format!("chk_deps_{}", chain_valid.first().copied().unwrap_or(0)));
                        let _ = tokio::fs::create_dir_all(&dep_dir).await;
                        let (_dv, dep_inv) = Self::validate_part(
                            "mihomo", exe, &dep_dir, dep_check_items, all_nodes, default_insecure, token,
                        ).await;
                        for (d_idx, code, tip) in dep_inv {
                            let name = all_nodes.get(d_idx).map(|n| n.name.clone()).unwrap_or_else(|| d_idx.to_string());
                            dep_fail.entry(d_idx).or_insert((code, format!("前置代理({name})不可用: {tip}")));
                        }
                    }
                    if !dep_fail.is_empty() {
                        let mut kept = Vec::new();
                        for idx in chain_valid {
                            let mut cur = idx;
                            let mut seen = HashSet::new();
                            let mut hit = None;
                            while let Some(&next) = dep_map.get(&cur) {
                                if !seen.insert(cur) { break; }
                                cur = next;
                                if let Some(e) = dep_fail.get(&cur) {
                                    hit = Some(e.clone());
                                    break;
                                }
                            }
                            if let Some((code, msg)) = hit {
                                pre_invalid.push((idx, code, msg));
                            } else {
                                kept.push(idx);
                            }
                        }
                        chain_valid = kept;
                    }
                }
                for i in chain_valid {
                    if is_xdrive_node(&all_nodes[i]) {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "Mihomo 不支持 XDRIVE 传输，请切换为 Xray 内核（v26.10.10+）测试".into()));
                    } else if let Some(reason) = mihomo_static_unsupported_reason(&all_nodes[i], naive_reject.as_deref()) {
                        pre_invalid.push((i, RESULT_UNSUPPORTED, reason));
                    } else {
                        buildable.push(i);
                    }
                }
            }
        }
        for (idx, code, msg) in pre_invalid {
            on_invalid(idx, code, msg);
        }
        if token.is_cancelled() || buildable.is_empty() {
            return Vec::new();
        }
        // 每 80 个一组、最多 4 组并行二分校验：
        // 避免大量无效/不支持节点时，整批串行二分导致内核进程反复启动、耗时极长。
        let sub_size = if core_type == "xray" { 50 } else { 80 };
        let sem = Arc::new(Semaphore::new(4));
        let mut jobs = FuturesUnordered::new();
        for (i, part) in buildable.chunks(sub_size).enumerate() {
            let part = part.to_vec();
            let s = sem.clone();
            let tk = token.clone();
            let sub_dir = dir.join(format!("vchk_{i}"));
            jobs.push(async move {
                let _permit = s.acquire().await;
                let _ = tokio::fs::create_dir_all(&sub_dir).await;
                Self::validate_part(
                    core_type,
                    exe,
                    &sub_dir,
                    part,
                    all_nodes,
                    default_insecure,
                    &tk,
                )
                .await
            });
        }
        let mut valid = Vec::new();
        while let Some((part_valid, part_invalid)) = jobs.next().await {
            for (idx, code, msg) in part_invalid {
                on_invalid(idx, code, msg);
            }
            valid.extend(part_valid);
        }
        valid
    }

    async fn run_delay_batch(
        core_type: &str,
        exe: &str,
        dir: &Path,
        valid_batch: &[usize],
        all_nodes: &[NodeRecord],
        delay_url: &str,
        timeout_ms: u64,
        concurrency: usize,
        default_insecure: bool,
        token: &CancellationToken,
        on_result: &(dyn Fn(usize, i64, String) + Send + Sync),
    ) {
        if core_type == "xray" {
            let ports = get_free_ports(valid_batch.len());
            if ports.len() < valid_batch.len() {
                for &i in valid_batch {
                    on_result(i, RESULT_ENV_FAILED, "无法分配本地测试端口".into());
                }
                return;
            }
            let port_map: HashMap<usize, u16> = valid_batch.iter().copied().zip(ports).collect();
            let mut child = match Self::start_bound_core(
                "xray",
                exe,
                dir,
                valid_batch,
                all_nodes,
                &port_map,
                default_insecure,
                token,
            )
            .await
            {
                Ok(c) => c,
                Err(msg) => {
                    let tip = if msg.trim().is_empty() { "Xray 启动失败".to_string() } else { format!("Xray 启动失败：{msg}") };
                    for &i in valid_batch {
                        on_result(i, RESULT_ENV_FAILED, tip.clone());
                    }
                    return;
                }
            };
            let sem = Arc::new(Semaphore::new(concurrency.max(1)));
            let mut tasks = FuturesUnordered::new();
            for &idx in valid_batch {
                let s = sem.clone();
                let tk = token.clone();
                let port = port_map[&idx];
                let url = delay_url.to_string();
                let xdrive = is_xdrive_node(&all_nodes[idx]);
                tasks.push(async move {
                    let task_idx = idx;
                    let res = tokio::spawn(async move {
                        let _p = s.acquire().await.ok();
                        if tk.is_cancelled() {
                            return (idx, RESULT_TIMEOUT, String::new());
                        }
                        // 预热剥离冷启动握手，正式测纯往返；generate_204 严格要求 204（measure_via_local 内部已校验）。
                        // XDRIVE 首次云盘建连/鉴权较慢，预热放宽到 8s；其余按 Python 版预热 5s、正式 max(timeout,3s)。
                        let warm = if xdrive { timeout_ms.max(8000) } else { timeout_ms.max(5000) };
                        let (d, e) = measure_via_local(port, &url, timeout_ms, warm, &tk).await;
                        (idx, d, e)
                    }).await;
                    (task_idx, res)
                });
            }
            // 按完成顺序回收结果，避免慢节点阻塞其它已完成节点的展示
            while let Some((idx, res)) = tasks.next().await {
                if !token.is_cancelled() {
                    match res {
                        Ok((i, d, e)) => on_result(i, d, e),
                        Err(_) => on_result(idx, RESULT_ENV_FAILED, "测速子任务异常退出".into()),
                    }
                }
            }
            kill_child(&mut child).await;
            return;
        }

        // 隧道类节点改走本地监听 + 预热（与 Python 原版一致），其余节点继续走 Clash API。
        // - Mihomo：仅 masque/wireguard + dialer-proxy 链式节点；
        // - sing-box：无 unified-delay，QUIC/AnyTLS 与 L3 隧道（hysteria/tuic/anytls/masque/wireguard）统一走预热，避免首包超时误杀。
        let mut effective: Vec<usize> = valid_batch.to_vec();
        if core_type == "mihomo" || core_type == "singbox" {
            let is_tunnel = |i: usize| {
                let n = &all_nodes[i];
                let t = n.proto_type.to_ascii_lowercase();
                let base = if core_type == "singbox" {
                    matches!(t.as_str(), "masque" | "wireguard" | "hysteria" | "hysteria2" | "tuic" | "anytls")
                } else {
                    matches!(t.as_str(), "masque" | "wireguard")
                };
                base || (core_type == "mihomo"
                    && n.proxy_dict
                        .get("dialer-proxy")
                        .and_then(Value::as_str)
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false))
            };
            let (tunnel, normal): (Vec<usize>, Vec<usize>) =
                valid_batch.iter().copied().partition(|&i| is_tunnel(i));
            for chunk in tunnel.chunks(80) {
                if token.is_cancelled() {
                    break;
                }
                let ports = get_free_ports(chunk.len());
                if ports.len() < chunk.len() {
                    for &i in chunk {
                        on_result(i, RESULT_ENV_FAILED, "无法分配本地测试端口".into());
                    }
                    continue;
                }
                let port_map: HashMap<usize, u16> =
                    chunk.iter().copied().zip(ports).collect();
                match Self::start_bound_core(
                    core_type, exe, dir, chunk, all_nodes, &port_map, default_insecure, token,
                )
                .await
                {
                    Ok(mut child) => {
                        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
                        let mut tasks = FuturesUnordered::new();
                        for &idx in chunk {
                            let s = sem.clone();
                            let tk = token.clone();
                            let port = port_map[&idx];
                            let url = delay_url.to_string();
                            let ms = timeout_ms;
                            tasks.push(async move {
                                let task_idx = idx;
                                let res = tokio::spawn(async move {
                                    let _p = s.acquire().await.ok();
                                    let (d, e) = measure_via_local(port, &url, ms, ms.max(5000), &tk).await;
                                    (idx, d, e)
                                }).await;
                                (task_idx, res)
                            });
                        }
                        while let Some((idx, res)) = tasks.next().await {
                            if !token.is_cancelled() {
                                match res {
                                    Ok((i, d, e)) => on_result(i, d, e),
                                    Err(_) => on_result(idx, RESULT_ENV_FAILED, "测速子任务异常退出".into()),
                                }
                            }
                        }
                        kill_child(&mut child).await;
                    }
                    Err(msg) => {
                        if !token.is_cancelled() {
                            let tip = if msg.trim().is_empty() {
                                format!("{core_type} 隧道节点监听端口启动超时")
                            } else {
                                format!("{core_type} 启动失败：{msg}")
                            };
                            for &i in chunk {
                                on_result(i, RESULT_ENV_FAILED, tip.clone());
                            }
                        }
                    }
                }
            }
            effective = normal;
            if effective.is_empty() || token.is_cancelled() {
                return;
            }
        }
        let valid_batch: &[usize] = &effective;

        let ports = get_free_ports(2);
        if ports.len() < 2 {
            for &i in valid_batch {
                on_result(i, RESULT_ENV_FAILED, "无法分配本地测试端口".into());
            }
            return;
        }
        let api_port = ports[1];
        let args: Vec<String> = if core_type == "mihomo" {
            let (_v, deps, dep_map, _) = resolve_chain_for_batch(valid_batch, all_nodes);
            let mut proxies = Vec::new();
            for i in valid_batch.iter().chain(deps.iter()) {
                let mut p = sanitize_mihomo_proxy(
                    &all_nodes[*i].proxy_dict,
                    &format!("node_{i}"),
                    default_insecure,
                );
                if let Some(d) = dep_map.get(i) {
                    p.insert("dialer-proxy".into(), Value::String(format!("node_{d}")));
                }
                proxies.push(Value::Object(p.into_iter().collect()));
            }
            let cfg = json!({
                "mixed-port": ports[0],
                "allow-lan": false,
                "mode": "rule",
                "log-level": "error",
                "unified-delay": true,
                "tcp-concurrent": true,
                "external-controller": format!("127.0.0.1:{api_port}"),
                "proxies": proxies,
                "proxy-groups": [{"name": "TEST", "type": "select", "proxies": valid_batch.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}],
                "rules": ["MATCH,TEST"]
            });
            let p = dir.join("run_delay.yaml");
            let _ = tokio::fs::write(&p, serde_yaml_ng::to_string(&cfg).unwrap_or_default()).await;
            vec![
                "-d".into(),
                dir.to_string_lossy().into(),
                "-f".into(),
                p.to_string_lossy().into(),
            ]
        } else {
            let sb_caps = singbox_caps(exe).await;
            let mut obs = Vec::new();
            let mut eps = Vec::new();
            for &i in valid_batch {
                if let Some((item, is_endpoint)) = singbox_node_item(
                    &all_nodes[i].proxy_dict,
                    &format!("node_{i}"),
                    default_insecure,
                    sb_caps.modern,
                    sb_caps.ver_112,
                    sb_caps.masque,
                ) {
                    if is_endpoint { eps.push(item); } else { obs.push(item); }
                }
            }
            obs.push(json!({"type": "selector", "tag": "TEST", "outbounds": valid_batch.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}));
            obs.push(json!({"type": "direct", "tag": "direct"}));
            let mut cfg = json!({
                "log": {"level": "error"},
                "outbounds": obs,
                "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{api_port}")}}
            });
            if !eps.is_empty() {
                cfg["endpoints"] = Value::Array(eps);
            }
            // 1.12+ 需补充默认域名解析器，避免带域名服务器的节点解析失败（与 Python 版一致）
            if sb_caps.ver_112 {
                cfg["dns"] = json!({"servers": [{"type": "local", "tag": "dns-local"}]});
                cfg["route"] = json!({"default_domain_resolver": "dns-local"});
            }
            let p = dir.join("run_sb_delay.json");
            let _ = tokio::fs::write(&p, cfg.to_string()).await;
            vec!["run".into(), "-c".into(), p.to_string_lossy().into()]
        };

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let Ok(mut child) = spawn_hidden_cmd(exe, &arg_refs) else {
            for &i in valid_batch {
                on_result(i, RESULT_ENV_FAILED, "内核启动失败".into());
            }
            return;
        };
        // 持续读走 stdout/stderr，避免内核日志写满管道后阻塞；Mihomo 错误日志常写在 stdout
        let (out_tail, _out_h) = take_drain(child.stdout.take());
        let (err_tail, _err_h) = take_drain(child.stderr.take());
        let client = tls_client_builder().no_proxy().build().unwrap_or_default();
        let api_base = format!("http://127.0.0.1:{api_port}");
        if !wait_http_api_ready(&client, &api_base, &mut child, token).await {
            kill_child(&mut child).await;
            if !token.is_cancelled() {
                let tail = format_core_output(&out_tail, &err_tail, 600);
                let msg = if tail.is_empty() {
                    "内核 API 启动超时".to_string()
                } else {
                    format!("内核 API 启动超时：\n{tail}")
                };
                for &i in valid_batch {
                    on_result(i, RESULT_ENV_FAILED, msg.clone());
                }
            }
            return;
        }
        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
        let mut tasks = FuturesUnordered::new();
        let expect_204 = delay_url.to_ascii_lowercase().contains("generate_204");
        for &idx in valid_batch {
            let c = client.clone();
            let s = sem.clone();
            let tk = token.clone();
            let base = api_base.clone();
            let url = delay_url.to_string();
            let ntype = all_nodes[idx].proto_type.clone();
            let is_mihomo = core_type == "mihomo";
            tasks.push(async move {
                let task_idx = idx;
                let res = tokio::spawn(async move {
                    let _p = s.acquire().await.ok();
                    if tk.is_cancelled() {
                        return (idx, RESULT_TIMEOUT, String::new());
                    }
                    let req_ms = if is_mihomo
                        && matches!(ntype.as_str(), "hysteria" | "hysteria2" | "tuic" | "anytls")
                    {
                        timeout_ms.max(5200)
                    } else {
                        timeout_ms
                    };
                    let mut query = vec![("timeout", req_ms.to_string()), ("url", url)];
                    if is_mihomo && expect_204 {
                        query.push(("expected", "204".into()));
                    }
                    let resp = tokio::select! {
                        _ = tk.cancelled() => return (idx, RESULT_TIMEOUT, String::new()),
                        r = c.get(format!("{base}/proxies/node_{idx}/delay"))
                            .query(&query)
                            .timeout(Duration::from_millis(req_ms + 2000))
                            .send() => r,
                    };
                    match resp {
                        Ok(r) if r.status().is_success() => {
                            let v: Value = r.json().await.unwrap_or(Value::Null);
                            let d = v.get("delay").and_then(Value::as_i64).unwrap_or(-1);
                            if d > 0 {
                                (idx, d, String::new())
                            } else {
                                (idx, RESULT_TIMEOUT, "内核返回无效延迟".into())
                            }
                        }
                        Ok(r) => (idx, RESULT_TIMEOUT, format!("HTTP {}", r.status())),
                        Err(e) => (idx, RESULT_TIMEOUT, e.to_string()),
                    }
                }).await;
                (task_idx, res)
            });
        }
        // 按完成顺序回收结果，已完成的节点立即刷新到界面，不被慢节点阻塞
        while let Some((idx, res)) = tasks.next().await {
            if !token.is_cancelled() {
                match res {
                    Ok((i, d, e)) => on_result(i, d, e),
                    Err(_) => on_result(idx, RESULT_ENV_FAILED, "测速子任务异常退出".into()),
                }
            }
        }
        kill_child(&mut child).await;
    }

    async fn start_bound_core(
        core_type: &str,
        exe: &str,
        dir: &Path,
        batch: &[usize],
        all_nodes: &[NodeRecord],
        port_map: &HashMap<usize, u16>,
        default_insecure: bool,
        token: &CancellationToken,
    ) -> Result<Child, String> {
        let args: Vec<String> = match core_type {
            "mihomo" => {
                let (valid, deps, dep_map, _) = resolve_chain_for_batch(batch, all_nodes);
                let mut proxies = Vec::new();
                for i in valid.iter().chain(deps.iter()) {
                    let mut p = sanitize_mihomo_proxy(
                        &all_nodes[*i].proxy_dict,
                        &format!("node_{i}"),
                        default_insecure,
                    );
                    if let Some(d) = dep_map.get(i) {
                        p.insert("dialer-proxy".into(), Value::String(format!("node_{d}")));
                    }
                    proxies.push(Value::Object(p.into_iter().collect()));
                }
                let listeners: Vec<Value> = batch
                    .iter()
                    .map(|i| json!({"name": format!("in_{i}"), "type": "mixed", "port": port_map[i], "proxy": format!("node_{i}")}))
                    .collect();
                let cfg = json!({
                    "allow-lan": false,
                    "mode": "rule",
                    "log-level": "error",
                    "proxies": proxies,
                    "listeners": listeners,
                    "rules": ["MATCH,DIRECT"]
                });
                let p = dir.join("run.yaml");
                tokio::fs::write(&p, serde_yaml_ng::to_string(&cfg).unwrap_or_default())
                    .await
                    .map_err(|e| e.to_string())?;
                vec![
                    "-d".into(),
                    dir.to_string_lossy().into(),
                    "-f".into(),
                    p.to_string_lossy().into(),
                ]
            }
            "singbox" => {
                let sb_caps = singbox_caps(exe).await;
                let (mut inbounds, mut outbounds, mut rules, mut endpoints) =
                    (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                for &i in batch {
                    let Some((item, is_endpoint)) = singbox_node_item(
                        &all_nodes[i].proxy_dict,
                        &format!("node_{i}"),
                        default_insecure,
                        sb_caps.modern,
                        sb_caps.ver_112,
                        sb_caps.masque,
                    ) else {
                        continue;
                    };
                    let in_tag = format!("in_{i}");
                    inbounds.push(json!({"type": "mixed", "tag": in_tag, "listen": "127.0.0.1", "listen_port": port_map[&i]}));
                    if is_endpoint { endpoints.push(item); } else { outbounds.push(item); }
                    rules.push(json!({"inbound": [in_tag], "action": "route", "outbound": format!("node_{i}")}));
                }
                outbounds.push(json!({"type": "direct", "tag": "direct"}));
                let mut cfg = json!({"log": {"level": "error"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}});
                if sb_caps.ver_112 {
                    cfg["dns"] = json!({"servers": [{"type": "local", "tag": "dns-local"}]});
                    cfg["route"]["default_domain_resolver"] = json!("dns-local");
                }
                if !endpoints.is_empty() {
                    cfg["endpoints"] = Value::Array(endpoints);
                }
                let p = dir.join("run_sb.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| e.to_string())?;
                vec!["run".into(), "-c".into(), p.to_string_lossy().into()]
            }
            _ => {
                let caps = probe_xray_caps(exe, dir, token).await;
                let (mut inbounds, mut outbounds, mut rules) = (Vec::new(), Vec::new(), Vec::new());
                for &i in batch {
                    let Some(ob) = xray_outbound_for_caps(
                        &all_nodes[i].proxy_dict,
                        &format!("out_{i}"),
                        default_insecure,
                        &caps,
                    ) else {
                        continue;
                    };
                    let in_tag = format!("in_{i}");
                    inbounds.push(json!({"listen": "127.0.0.1", "port": port_map[&i], "protocol": "http", "tag": in_tag}));
                    outbounds.push(ob);
                    rules.push(json!({"type": "field", "inboundTag": [in_tag], "outboundTag": format!("out_{i}")}));
                }
                let cfg = json!({"log": {"loglevel": "error"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"domainStrategy": "AsIs", "rules": rules}});
                let p = dir.join("run_xray.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| e.to_string())?;
                vec!["run".into(), "-c".into(), p.to_string_lossy().into()]
            }
        };
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut child = spawn_hidden_cmd(exe, &arg_refs).map_err(|e| e.to_string())?;
        let (out_tail, _out_h) = take_drain(child.stdout.take());
        let (err_tail, _err_h) = take_drain(child.stderr.take());
        let ports: Vec<u16> = port_map.values().copied().collect();
        if !wait_all_ports_ready(&ports, &mut child, token).await {
            kill_child(&mut child).await;
            let tail = format_core_output(&out_tail, &err_tail, 600);
            return Err(if tail.is_empty() {
                "内核启动或端口监听超时".into()
            } else {
                format!("内核启动或端口监听超时：\n{tail}")
            });
        }
        Ok(child)
    }

    async fn measure_download(
        port: u16,
        dl_url: &str,
        timeout_ms: u64,
        token: &CancellationToken,
    ) -> (f64, String) {
        let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
            return (-1.0, "代理构造失败".into());
        };
        let connect_t = Duration::from_secs_f64((timeout_ms as f64 / 1000.0).clamp(5.0, 12.0));
        // 除连接本地代理外，还要覆盖远程握手/响应头阶段，避免假死节点把协程永远挂住
        let req_timeout = connect_t + Duration::from_secs(6);
        let Ok(client) = tls_client_builder()
            .proxy(proxy)
            .connect_timeout(connect_t)
            .timeout(req_timeout)
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
            .build()
        else {
            return (-1.0, "测速客户端初始化失败".into());
        };
        let resp = tokio::select! {
            _ = token.cancelled() => return (-1.0, String::new()),
            r = client.get(dl_url).send() => match r {
                Ok(v) => v,
                Err(e) => return (-1.0, format!("测速连接异常: {e}")),
            },
        };
        let status = resp.status();
        if status.as_u16() >= 400 {
            return (-1.0, format!("测速 HTTP {status}"));
        }
        let expected_bytes: Option<u64> = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let has_content_encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                let s = s.trim().to_ascii_lowercase();
                !s.is_empty() && s != "identity"
            })
            .unwrap_or(false);
        let mut stream = resp.bytes_stream();
        let t0 = Instant::now();
        let mut t_first: Option<Instant> = None;
        let mut total_bytes: u64 = 0;
        let mut hit_time_limit = false;
        let mut stream_error = String::new();
        let dl_deadline = Instant::now() + Duration::from_millis(5500);
        loop {
            let rem = dl_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                hit_time_limit = true;
                break;
            }
            tokio::select! {
                _ = token.cancelled() => return (-1.0, String::new()),
                _ = tokio::time::sleep(rem) => { hit_time_limit = true; break; }
                chunk = stream.next() => match chunk {
                    Some(Ok(b)) => {
                        if !b.is_empty() {
                            if t_first.is_none() {
                                t_first = Some(Instant::now());
                            }
                            total_bytes += b.len() as u64;
                        }
                    }
                    Some(Err(e)) => {
                        stream_error = if e.is_timeout() {
                            format!("测速超时: {e}")
                        } else {
                            format!("测速连接异常: {e}")
                        };
                        break;
                    }
                    None => break,
                }
            }
        }
        if token.is_cancelled() {
            return (-1.0, String::new());
        }
        if !stream_error.is_empty() {
            return (-1.0, if total_bytes > 0 {
                format!("{stream_error}（已收 {total_bytes} 字节）")
            } else {
                stream_error
            });
        }
        // 半途断开且未到下载窗口时，按 Content-Length 识别截断，避免算出虚假速度
        if !hit_time_limit && !has_content_encoding {
            if let Some(expected) = expected_bytes {
                if expected > 0 && total_bytes < expected {
                    return (-1.0, format!("下载被截断 ({total_bytes}/{expected} 字节)"));
                }
            }
        }
        if let Some(tf) = t_first {
            if total_bytes > 0 {
                let dl_elapsed = tf.elapsed().as_secs_f64();
                let elapsed = if dl_elapsed >= 0.15 {
                    dl_elapsed
                } else {
                    t0.elapsed().as_secs_f64().max(0.05)
                };
                let mb_s = (total_bytes as f64 / elapsed) / (1024.0 * 1024.0);
                return ((mb_s * 10000.0).round() / 10000.0, String::new());
            }
        }
        (-1.0, "测速响应为空 (0 字节)".into())
    }

    async fn check_ai(port: u16, timeout_ms: u64, token: &CancellationToken) -> String {
        let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
            return "GPT✗(代理异常) Gemini✗(代理异常) (?)".into();
        };
        // 与 Python 版一致：单阶段预算 = max(timeout*2.5, 12s)，连接与读取分开计时
        let secs = timeout_ms as f64 / 1000.0;
        let stage_budget = Duration::from_secs_f64((secs * 2.5).max(12.0));
        // 关键：像 requests.Session 一样保存 Cookie。
        // Google 会先返回 302 + Set-Cookie: GOOGLE_ABUSE_EXEMPTION=...，再重定向；
        // 不保存 Cookie 就永远在重定向链里打转，被误判为连接失败。
        let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
        if let Ok(u) = url::Url::parse("https://gemini.google.com/") {
            jar.add_cookie_str(&format!("{AI_GOOGLE_CONSENT}; Path=/"), &u);
            jar.add_cookie_str(&format!("{AI_GOOGLE_SOCS}; Path=/"), &u);
        }
        let Ok(client) = tls_client_builder()
            .proxy(proxy)
            .cookie_provider(jar)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
        else {
            return "GPT✗(代理异常) Gemini✗(代理异常) (?)".into();
        };

        // 1. Cloudflare trace：获取出口地区，供 GPT 兜底判断
        let mut cf_loc = "?".to_string();
        if let Ok((st, _u, body, _complete)) = ai_get(
            &client,
            "https://chatgpt.com/cdn-cgi/trace",
            None,
            Duration::from_secs(6),
            Duration::from_secs(3),
            token,
        ).await {
            if st == 200 {
                for line in body.lines() {
                    if let Some(loc) = line.strip_prefix("loc=") {
                        let up = loc.trim().to_ascii_uppercase();
                        if up.len() == 2 && up.chars().all(|c| c.is_ascii_alphabetic()) {
                            cf_loc = up;
                        }
                        break;
                    }
                }
            }
        }
        if token.is_cancelled() {
            return "已取消".into();
        }

        // 2. GPT 网页判断
        let (mut gpt_state, mut gpt_reason) = match ai_get(
            &client, "https://chatgpt.com/", None, stage_budget, stage_budget, token,
        ).await {
            Err(e) => {
                if e == "已取消" { return e; }
                ("error", e)
            }
            Ok((st, fu, body, complete)) => {
                if !complete && body.trim().is_empty() {
                    ("error", "读取超时".to_string())
                } else {
                    classify_gpt(st, &fu, &body)
                }
            }
        };
        // 3. GPT 兜底：网页被 Cloudflare 拦截时改探移动端状态接口（Python 版同款）
        if gpt_state == "challenge" || (gpt_state == "error" && gpt_reason == "HTTP403") {
            if let Ok((st, _u, body, _complete)) = ai_get(
                &client,
                "https://ios.chat.openai.com/public-api/mobile/server_status/v1",
                None,
                stage_budget,
                Duration::from_secs(5),
                token,
            ).await {
                // 严格解析 JSON：HTML/WAF 200 页或降级状态不能误判为 API 可用（与 Python 版一致）
                let payload = if st == 200 {
                    serde_json::from_str::<Value>(&body).ok()
                } else {
                    None
                };
                if let Some(api) = payload.as_ref().and_then(Value::as_object) {
                    let err_type = api.get("error").and_then(Value::as_object)
                        .and_then(|e| e.get("error_type")).and_then(Value::as_str).unwrap_or("");
                    if err_type == "unsupported_country" {
                        gpt_state = "blocked";
                        gpt_reason = "地区限制".into();
                    } else if api.get("status").and_then(Value::as_str) == Some("normal") {
                        // 出口地区未知时不能直接判为可用：cf_loc=“?” 说明 trace 没拿到地区，
                        // 与 Python 版一致降级为“需确认”。
                        if cf_loc.len() != 2 || !cf_loc.chars().all(|c| c.is_ascii_alphabetic()) {
                            gpt_state = "unknown";
                            gpt_reason = "出口地区未确认".into();
                        } else if AI_BLOCKED_GPT_GEO.contains(&cf_loc.as_str()) {
                            gpt_state = "blocked";
                            gpt_reason = format!("地区限制:{cf_loc}");
                        } else {
                            gpt_state = "ok";
                            gpt_reason = "API状态正常".into();
                        }
                    }
                }
            }
            if token.is_cancelled() { return "已取消".into(); }
        }

        // 4. Gemini 网页判断
        let (gem_state, gem_reason) = match ai_get(
            &client,
            "https://gemini.google.com",
            None,
            stage_budget,
            stage_budget,
            token,
        ).await {
            Err(e) => {
                if e == "已取消" { return e; }
                ("error", e)
            }
            Ok((st, fu, body, complete)) => {
                let (state, reason) = classify_gemini(st, &fu, &body);
                // 正文没读完整且没有地区码：这是读取超时，不应伪装成“页面没有地区信息”
                if state == "unknown" && !complete {
                    ("error", "读取超时".to_string())
                } else {
                    (state, reason)
                }
            }
        };

        let gpt_label = match gpt_state {
            "ok" => format!("GPT✓({gpt_reason})"),
            "login" | "unknown" => format!("GPT?({gpt_reason})"),
            _ => format!("GPT✗({gpt_reason})"),
        };
        let gem_label = match gem_state {
            "ok" => format!("Gemini✓({gem_reason})"),
            "login" | "unknown" => format!("Gemini?({gem_reason})"),
            _ => format!("Gemini✗({gem_reason})"),
        };
        format!("{gpt_label} {gem_label} ({cf_loc})")
    }

    async fn run_delay_only(
        nodes: Vec<NodeRecord>,
        cfg: ProbeConfig,
        token: CancellationToken,
        events: Arc<Mutex<Vec<ProbeEvent>>>,
        ui_ctx: Option<Notify>,
    ) {
        let Ok(tmp) = TempDir::new() else {
            Self::emit(&events, &ui_ctx, ProbeEvent::Done { msg: "创建临时目录失败".into() });
            return;
        };
        let total = cfg.indices.len();
        let done = Arc::new(Mutex::new(0usize));
        let ok = Arc::new(Mutex::new(0usize));
        let batch_size = if cfg.delay_core == "xray" { 100 } else { 1000 };

        for chunk in cfg.indices.chunks(batch_size) {
            if token.is_cancelled() {
                break;
            }
            let valid = Self::filter_valid_nodes(
                &cfg.delay_core,
                &cfg.delay_exe,
                tmp.path(),
                chunk,
                &nodes,
                cfg.default_insecure,
                &token,
                &mut |bad_idx, code, tip| {
                    Self::emit(
                        &events,
                        &ui_ctx,
                        ProbeEvent::Delay {
                            idx: bad_idx,
                            delay: code,
                            err: tip,
                        },
                    );
                    let mut d = done.lock().unwrap();
                    *d += 1;
                    Self::emit(
                        &events,
                        &ui_ctx,
                        ProbeEvent::Step {
                            done: *d,
                            total,
                            ok: *ok.lock().unwrap(),
                        },
                    );
                },
            )
            .await;
            if token.is_cancelled() {
                break;
            }
            if valid.is_empty() {
                continue;
            }
            let ev_ref = &events;
            let ctx_ref = &ui_ctx;
            let done_ref = &done;
            let ok_ref = &ok;
            Self::run_delay_batch(
                &cfg.delay_core,
                &cfg.delay_exe,
                tmp.path(),
                &valid,
                &nodes,
                &cfg.delay_url,
                cfg.timeout_ms,
                cfg.delay_threads,
                cfg.default_insecure,
                &token,
                &|idx, d, err| {
                    Self::emit(ev_ref, ctx_ref, ProbeEvent::Delay { idx, delay: d, err });
                    let mut dg = done_ref.lock().unwrap();
                    *dg += 1;
                    let mut og = ok_ref.lock().unwrap();
                    if d > 0 {
                        *og += 1;
                    }
                    Self::emit(
                        ev_ref,
                        ctx_ref,
                        ProbeEvent::Step {
                            done: *dg,
                            total,
                            ok: *og,
                        },
                    );
                },
            )
            .await;
        }
        Self::emit(
            &events,
            &ui_ctx,
            ProbeEvent::Done {
                msg: if token.is_cancelled() {
                    "延迟测试已停止".into()
                } else {
                    "延迟测试完成！".into()
                },
            },
        );
    }

    async fn run_speed_or_ai(
        nodes: Vec<NodeRecord>,
        cfg: ProbeConfig,
        token: CancellationToken,
        events: Arc<Mutex<Vec<ProbeEvent>>>,
        ui_ctx: Option<Notify>,
    ) {
        let Ok(tmp) = TempDir::new() else {
            Self::emit(&events, &ui_ctx, ProbeEvent::Done { msg: "创建临时目录失败".into() });
            return;
        };
        let total = cfg.indices.len();
        let workers = if cfg.mode == "speed" { cfg.dl_threads.max(1) } else { 10 };
        // 对齐 Python：min(100, max(80, workers*2))，避免单批端口/配置过多拖慢内核启动
        let batch_size = (workers * 2).clamp(80, 100);
        let done = Arc::new(Mutex::new(0usize));
        let ok = Arc::new(Mutex::new(0usize));

        for chunk in cfg.indices.chunks(batch_size) {
            if token.is_cancelled() {
                break;
            }
            let valid = Self::filter_valid_nodes(
                &cfg.dl_core,
                &cfg.dl_exe,
                tmp.path(),
                chunk,
                &nodes,
                cfg.default_insecure,
                &token,
                &mut |bad_idx, code, tip| {
                    if cfg.mode == "speed" {
                        Self::emit(
                            &events,
                            &ui_ctx,
                            ProbeEvent::Speed {
                                idx: bad_idx,
                                speed: code as f64,
                                err: tip,
                            },
                        );
                    } else {
                        Self::emit(
                            &events,
                            &ui_ctx,
                            ProbeEvent::Ai {
                                idx: bad_idx,
                                ai: result_state_label(code).into(),
                                err: tip,
                            },
                        );
                    }
                    let mut d = done.lock().unwrap();
                    *d += 1;
                    Self::emit(
                        &events,
                        &ui_ctx,
                        ProbeEvent::Step {
                            done: *d,
                            total,
                            ok: *ok.lock().unwrap(),
                        },
                    );
                },
            )
            .await;
            if token.is_cancelled() {
                break;
            }
            if valid.is_empty() {
                continue;
            }
            let ports = get_free_ports(valid.len());
            if ports.len() < valid.len() {
                for &idx in &valid {
                    Self::emit_env_failed(&events, &ui_ctx, idx, &cfg.mode, "无法分配本地测试端口");
                    let mut d = done.lock().unwrap();
                    *d += 1;
                    let o = *ok.lock().unwrap();
                    Self::emit(&events, &ui_ctx, ProbeEvent::Step { done: *d, total, ok: o });
                }
                continue;
            }
            let port_map: HashMap<usize, u16> = valid.iter().copied().zip(ports).collect();
            let mut child = match Self::start_bound_core(
                &cfg.dl_core,
                &cfg.dl_exe,
                tmp.path(),
                &valid,
                &nodes,
                &port_map,
                cfg.default_insecure,
                &token,
            )
            .await
            {
                Ok(c) => c,
                Err(msg) => {
                    let tip = if msg.trim().is_empty() { "测试内核启动失败".to_string() } else { format!("测试内核启动失败：{msg}") };
                    for &idx in &valid {
                        Self::emit_env_failed(&events, &ui_ctx, idx, &cfg.mode, &tip);
                        let mut d = done.lock().unwrap();
                        *d += 1;
                        let o = *ok.lock().unwrap();
                        Self::emit(&events, &ui_ctx, ProbeEvent::Step { done: *d, total, ok: o });
                    }
                    continue;
                }
            };
            let sem = Arc::new(Semaphore::new(workers));
            let mut handles = Vec::new();
            for &idx in &valid {
                let s = sem.clone();
                let tk = token.clone();
                let port = port_map[&idx];
                let mode = cfg.mode.clone();
                let url = cfg.dl_url.clone();
                let tmo = cfg.timeout_ms;
                let ev = events.clone();
                let ctx_c = ui_ctx.clone();
                let dc = done.clone();
                let oc = ok.clone();
                handles.push(tokio::spawn(async move {
                    let _p = s.acquire().await.ok();
                    if tk.is_cancelled() {
                        return;
                    }
                    if mode == "speed" {
                        let (sp, err) = Self::measure_download(port, &url, tmo, &tk).await;
                        Self::emit(&ev, &ctx_c, ProbeEvent::Speed { idx, speed: sp, err });
                        let mut d = dc.lock().unwrap();
                        *d += 1;
                        let mut o = oc.lock().unwrap();
                        if sp > 0.0 {
                            *o += 1;
                        }
                        Self::emit(&ev, &ctx_c, ProbeEvent::Step { done: *d, total, ok: *o });
                    } else {
                        let ai = Self::check_ai(port, tmo, &tk).await;
                        let pass = ai.contains('✓');
                        Self::emit(
                            &ev,
                            &ctx_c,
                            ProbeEvent::Ai {
                                idx,
                                ai,
                                err: String::new(),
                            },
                        );
                        let mut d = dc.lock().unwrap();
                        *d += 1;
                        let mut o = oc.lock().unwrap();
                        if pass {
                            *o += 1;
                        }
                        Self::emit(&ev, &ctx_c, ProbeEvent::Step { done: *d, total, ok: *o });
                    }
                }));
            }
            // 取消时立即中止剩余任务，避免“停止测试”后长时间无响应
            let mut handles = handles.into_iter();
            while let Some(mut h) = handles.next() {
                tokio::select! {
                    _ = token.cancelled() => {
                        h.abort();
                        for rest in handles {
                            rest.abort();
                        }
                        break;
                    }
                    _ = &mut h => {}
                }
            }
            kill_child(&mut child).await;
        }
        let msg = if token.is_cancelled() {
            "任务已停止"
        } else if cfg.mode == "speed" {
            "下载速度测试完成！"
        } else {
            "AI 检测完成！"
        };
        Self::emit(&events, &ui_ctx, ProbeEvent::Done { msg: msg.into() });
    }

    async fn run_auto_pipeline(
        nodes: Vec<NodeRecord>,
        cfg: ProbeConfig,
        token: CancellationToken,
        events: Arc<Mutex<Vec<ProbeEvent>>>,
        ui_ctx: Option<Notify>,
    ) {
        let total = cfg.indices.len();
        let two_phase = total >= 1500;
        let (tx, mut rx) = mpsc::unbounded_channel::<usize>();

        #[derive(Default)]
        struct Stats {
            total: usize,
            d_done: usize,
            d_ok: usize,
            s_done: usize,
            s_ok: usize,
            a_done: usize,
            gpt_ok: usize,
            gem_ok: usize,
        }
        let stats = Arc::new(Mutex::new(Stats {
            total,
            ..Default::default()
        }));

        fn emit_auto(
            st: &Arc<Mutex<Stats>>,
            ev: &Arc<Mutex<Vec<ProbeEvent>>>,
            ctx: &Option<Notify>,
        ) {
            let s = st.lock().unwrap();
            ProbeEngine::emit(
                ev,
                ctx,
                ProbeEvent::AutoStep {
                    d_done: s.d_done,
                    total: s.total,
                    d_ok: s.d_ok,
                    s_done: s.s_done,
                    s_ok: s.s_ok,
                    a_done: s.a_done,
                    gpt_ok: s.gpt_ok,
                    gem_ok: s.gem_ok,
                },
            );
        }

        let nodes_arc = Arc::new(nodes);
        let prod = {
            let n_p = nodes_arc.clone();
            let c_p = cfg.clone();
            let tk_p = token.clone();
            let ev_p = events.clone();
            let st_p = stats.clone();
            let ctx_p = ui_ctx.clone();
            let tx_p = tx.clone();
            async move {
                let Ok(tmp) = TempDir::new() else { return };
                let batch_size = if c_p.delay_core == "xray" { 100 } else { 1000 };
                for chunk in c_p.indices.chunks(batch_size) {
                    if tk_p.is_cancelled() {
                        break;
                    }
                    let valid = Self::filter_valid_nodes(
                        &c_p.delay_core,
                        &c_p.delay_exe,
                        tmp.path(),
                        chunk,
                        &n_p,
                        c_p.default_insecure,
                        &tk_p,
                        &mut |bad_idx, code, tip| {
                            Self::emit(
                                &ev_p,
                                &ctx_p,
                                ProbeEvent::Delay {
                                    idx: bad_idx,
                                    delay: code,
                                    err: tip,
                                },
                            );
                            st_p.lock().unwrap().d_done += 1;
                            emit_auto(&st_p, &ev_p, &ctx_p);
                        },
                    )
                    .await;
                    if tk_p.is_cancelled() {
                        break;
                    }
                    if valid.is_empty() {
                        continue;
                    }
                    Self::run_delay_batch(
                        &c_p.delay_core,
                        &c_p.delay_exe,
                        tmp.path(),
                        &valid,
                        &n_p,
                        &c_p.delay_url,
                        c_p.timeout_ms,
                        c_p.delay_threads,
                        c_p.default_insecure,
                        &tk_p,
                        &|idx, d, err| {
                            Self::emit(&ev_p, &ctx_p, ProbeEvent::Delay { idx, delay: d, err });
                            {
                                let mut s = st_p.lock().unwrap();
                                s.d_done += 1;
                                if d > 0 {
                                    s.d_ok += 1;
                                }
                            }
                            if d > 0 && !tk_p.is_cancelled() {
                                let _ = tx_p.send(idx);
                            }
                            emit_auto(&st_p, &ev_p, &ctx_p);
                        },
                    )
                    .await;
                }
            }
        };

        let cons = {
            let n_c = nodes_arc.clone();
            let c_c = cfg.clone();
            let tk_c = token.clone();
            let ev_c = events.clone();
            let st_c = stats.clone();
            let ctx_c = ui_ctx.clone();
            async move {
                let Ok(tmp) = TempDir::new() else { return };
                // 对齐 Python：min(100, max(40, dl_threads*3))
                let max_batch = (c_c.dl_threads * 3).clamp(40, 100);
                let mut bid = 0usize;
                loop {
                    let Some(first) = rx.recv().await else { break };
                    if tk_c.is_cancelled() {
                        break;
                    }
                    let mut batch = vec![first];
                    let dl = Instant::now() + Duration::from_millis(300);
                    while batch.len() < max_batch && Instant::now() < dl {
                        match tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
                            Ok(Some(n)) => batch.push(n),
                            _ => break,
                        }
                    }
                    bid += 1;
                    let bdir = tmp.path().join(format!("b_{bid}"));
                    let _ = tokio::fs::create_dir_all(&bdir).await;
                    let valid = Self::filter_valid_nodes(
                        &c_c.dl_core,
                        &c_c.dl_exe,
                        &bdir,
                        &batch,
                        &n_c,
                        c_c.default_insecure,
                        &tk_c,
                        &mut |bad_idx, code, tip| {
                            Self::emit(
                                &ev_c,
                                &ctx_c,
                                ProbeEvent::Speed {
                                    idx: bad_idx,
                                    speed: code as f64,
                                    err: tip,
                                },
                            );
                            st_c.lock().unwrap().s_done += 1;
                            emit_auto(&st_c, &ev_c, &ctx_c);
                        },
                    )
                    .await;
                    if tk_c.is_cancelled() {
                        break;
                    }
                    if valid.is_empty() {
                        continue;
                    }
                    let ports = get_free_ports(valid.len());
                    if ports.len() < valid.len() {
                        for &idx in &valid {
                            Self::emit(
                                &ev_c,
                                &ctx_c,
                                ProbeEvent::Speed {
                                    idx,
                                    speed: RESULT_ENV_FAILED as f64,
                                    err: "无法分配本地测试端口".into(),
                                },
                            );
                            st_c.lock().unwrap().s_done += 1;
                        }
                        emit_auto(&st_c, &ev_c, &ctx_c);
                        continue;
                    }
                    let port_map: HashMap<usize, u16> = valid.iter().copied().zip(ports).collect();
                    let mut child = match Self::start_bound_core(
                        &c_c.dl_core,
                        &c_c.dl_exe,
                        &bdir,
                        &valid,
                        &n_c,
                        &port_map,
                        c_c.default_insecure,
                        &tk_c,
                    )
                    .await
                    {
                        Ok(c) => c,
                        Err(msg) => {
                            let tip = if msg.trim().is_empty() { "测试内核启动失败".to_string() } else { format!("测试内核启动失败：{msg}") };
                            for &idx in &valid {
                                Self::emit(
                                    &ev_c,
                                    &ctx_c,
                                    ProbeEvent::Speed {
                                        idx,
                                        speed: RESULT_ENV_FAILED as f64,
                                        err: tip.clone(),
                                    },
                                );
                                st_c.lock().unwrap().s_done += 1;
                            }
                            emit_auto(&st_c, &ev_c, &ctx_c);
                            continue;
                        }
                    };

                    let sp_sem = Arc::new(Semaphore::new(c_c.dl_threads.max(1)));
                    let ai_sem = Arc::new(Semaphore::new(10));
                    let mut sp_h = Vec::new();
                    let (atx, mut arx) = mpsc::unbounded_channel::<usize>();
                    for &idx in &valid {
                        let s = sp_sem.clone();
                        let tk = tk_c.clone();
                        let port = port_map[&idx];
                        let url = c_c.dl_url.clone();
                        let tmo = c_c.timeout_ms;
                        let ev = ev_c.clone();
                        let st = st_c.clone();
                        let ctx_x = ctx_c.clone();
                        let atx_c = atx.clone();
                        sp_h.push(tokio::spawn(async move {
                            let _p = s.acquire().await.ok();
                            if tk.is_cancelled() {
                                return;
                            }
                            let (sp, err) = Self::measure_download(port, &url, tmo, &tk).await;
                            Self::emit(&ev, &ctx_x, ProbeEvent::Speed { idx, speed: sp, err });
                            {
                                let mut g = st.lock().unwrap();
                                g.s_done += 1;
                                if sp > 0.0 {
                                    g.s_ok += 1;
                                }
                            }
                            emit_auto(&st, &ev, &ctx_x);
                            if sp > 0.0 && !tk.is_cancelled() {
                                let _ = atx_c.send(idx);
                            }
                        }));
                    }
                    drop(atx);
                    let mut ai_h = Vec::new();
                    while let Some(idx) = arx.recv().await {
                        if tk_c.is_cancelled() {
                            break;
                        }
                        let s = ai_sem.clone();
                        let tk = tk_c.clone();
                        let port = port_map[&idx];
                        let tmo = c_c.timeout_ms;
                        let ev = ev_c.clone();
                        let st = st_c.clone();
                        let ctx_x = ctx_c.clone();
                        ai_h.push(tokio::spawn(async move {
                            let _p = s.acquire().await.ok();
                            if tk.is_cancelled() {
                                return;
                            }
                            let ai = Self::check_ai(port, tmo, &tk).await;
                            Self::emit(
                                &ev,
                                &ctx_x,
                                ProbeEvent::Ai {
                                    idx,
                                    ai: ai.clone(),
                                    err: String::new(),
                                },
                            );
                            {
                                let mut g = st.lock().unwrap();
                                g.a_done += 1;
                                if ai.contains("GPT✓") {
                                    g.gpt_ok += 1;
                                }
                                if ai.contains("Gemini✓") {
                                    g.gem_ok += 1;
                                }
                            }
                            emit_auto(&st, &ev, &ctx_x);
                        }));
                    }
                    for h in sp_h {
                        let _ = h.await;
                    }
                    for h in ai_h {
                        let _ = h.await;
                    }
                    kill_child(&mut child).await;
                }
            }
        };

        if two_phase {
            prod.await;
            drop(tx);
            if !token.is_cancelled() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                cons.await;
            }
        } else {
            let p_wrap = async {
                prod.await;
                drop(tx);
            };
            tokio::join!(p_wrap, cons);
        }
        Self::emit(
            &events,
            &ui_ctx,
            ProbeEvent::Done {
                msg: if token.is_cancelled() {
                    "一键自动检测已停止".into()
                } else {
                    "一键自动检测完成！".into()
                },
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;

    fn node(proto: &str, network: Option<&str>) -> NodeRecord {
        let mut p = IndexMap::new();
        p.insert("type".into(), Value::String(proto.into()));
        p.insert("server".into(), Value::String("1.2.3.4".into()));
        p.insert("port".into(), Value::from(443));
        if let Some(n) = network {
            p.insert("network".into(), Value::String(n.into()));
        }
        NodeRecord {
            proto_type: proto.into(), name: proto.into(), server: "1.2.3.4".into(), port: 443,
            delay: None, speed: None, ai: String::new(), err_tip: String::new(),
            delay_err: String::new(), speed_err: String::new(), ai_err: String::new(),
            raw_link: String::new(), proxy_dict: Arc::new(p),
        }
    }

    #[test]
    fn singbox_version_parse() {
        assert_eq!(parse_singbox_version("sing-box version 1.15.0"), Some((1, 15)));
        assert_eq!(parse_singbox_version("sing-box version 1.12.9-beta.1"), Some((1, 12)));
        assert_eq!(parse_singbox_version("unknown"), None);
    }

    #[test]
    fn mihomo_static_rejects_unsupported_features() {
        // Naive 由内核能力决定：能力不足时给出内核不支持原因，v1.19.36+ 放行
        assert!(mihomo_static_unsupported_reason(&node("naive", None), Some("内核版本过低")).is_some());
        assert!(mihomo_static_unsupported_reason(&node("naive", None), None).is_none());
        assert!(mihomo_static_unsupported_reason(&node("vless", Some("quic")), None).is_some());
        assert!(mihomo_static_unsupported_reason(&node("vless", Some("kcp")), None).is_some());
        assert!(mihomo_static_unsupported_reason(&node("vmess", Some("kcp")), None).is_none());
        assert!(mihomo_static_unsupported_reason(&node("vless", Some("ws")), None).is_none());
    }

    #[test]
    fn mihomo_version_and_tags_parse() {
        let s = "Mihomo Meta v1.19.36 windows amd64 with go1.26.12\nUse tags: with_gvisor";
        assert_eq!(parse_mihomo_version(s), Some((1, 19, 36)));
        assert_eq!(parse_mihomo_no_naive(s), Some(false));
        let s2 = "Mihomo v1.19.20\nUse tags: with_gvisor, no_naive";
        assert_eq!(parse_mihomo_version(s2), Some((1, 19, 20)));
        assert_eq!(parse_mihomo_no_naive(s2), Some(true));
        assert_eq!(parse_mihomo_version("unknown"), None);
    }
}