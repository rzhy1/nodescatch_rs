use crate::converter::{
    proxy_dict_to_singbox_outbound, proxy_dict_to_xray_outbound, resolve_chain_for_batch,
    sanitize_mihomo_proxy,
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
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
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
    
    // 环境依赖缺失错误（不是配置问题，是运行环境问题）
    if lower.contains("cronet") && (lower.contains("cannot") || lower.contains("failed")) {
        return Some((RESULT_ENV_FAILED, "缺少 libcronet 依赖库（sing-box naive 需要）".into()));
    }
    
    // 未匹配任何已知模式，返回 None 保持原始 CONFIG_INVALID
    None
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
    Done { msg: String },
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

fn spawn_hidden_cmd(exe: &str, args: &[&str]) -> std::io::Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::null())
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
    cmd.spawn()
}

/// 后台持续读走子进程 stderr，只保留末尾一段。
/// 否则内核输出较多日志时会把管道缓冲写满，导致子进程阻塞、启动超时或端口迟迟不监听。
fn drain_stderr(mut pipe: tokio::process::ChildStderr) -> Arc<Mutex<String>> {
    let tail = Arc::new(Mutex::new(String::new()));
    let out = tail.clone();
    tokio::spawn(async move {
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
    tail
}

async fn kill_child(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            if let Ok(pid) = i32::try_from(pid) {
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_millis(400), child.wait()).await;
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
/// 用于 Mihomo 下 wireguard / masque / 带 dialer-proxy 的节点，避免冷启动握手被误判为超时。
async fn measure_via_local(
    port: u16,
    url: &str,
    timeout_ms: u64,
    token: &CancellationToken,
) -> (i64, String) {
    if token.is_cancelled() {
        return (RESULT_TIMEOUT, String::new());
    }
    let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
        return (RESULT_TIMEOUT, "代理构造失败".into());
    };
    let wait = Duration::from_millis(timeout_ms.max(5000) + 1000);
    let Ok(client) = Client::builder()
        .proxy(px)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(wait)
        .build() else {
        return (RESULT_TIMEOUT, "测延迟客户端初始化失败".into());
    };
    let expect_204 = url.to_ascii_lowercase().contains("generate_204");
    let ok_code = |code: u16| if expect_204 { code == 204 } else { (200..300).contains(&code) };
    // 1. 预热建连（不计入延迟）
    let warm = tokio::select! {
        _ = token.cancelled() => return (RESULT_TIMEOUT, String::new()),
        r = client.get(url).send() => r,
    };
    match warm {
        Ok(r) => {
            let code = r.status().as_u16();
            if !ok_code(code) {
                return (RESULT_TIMEOUT, format!("预热 HTTP {code}"));
            }
        }
        Err(e) => return (RESULT_TIMEOUT, format!("预热失败: {e}")),
    }
    // 2. 复用长连接测纯往返延迟
    let t0 = Instant::now();
    let resp = tokio::select! {
        _ = token.cancelled() => return (RESULT_TIMEOUT, String::new()),
        r = client.get(url).send() => r,
    };
    match resp {
        Ok(r) => {
            let ms = (t0.elapsed().as_millis().max(1)) as i64;
            let code = r.status().as_u16();
            if ok_code(code) { (ms, String::new()) } else { (RESULT_TIMEOUT, format!("HTTP {code}")) }
        }
        Err(e) => (RESULT_TIMEOUT, format!("测延迟请求失败: {e}")),
    }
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
    // 与 requests 的 read timeout 一致：只要两段数据之间不超过 idle_budget 就继续读。
    // 地区码在 Gemini 页面约 87% 处（~825KB），总上限必须足够大，否则慢节点会被截断成“地区信息未返回”。
    let hard_deadline = Instant::now() + Duration::from_secs(120);
    let mut buf: Vec<u8> = Vec::new();
    let mut complete = false;
    loop {
        if Instant::now() >= hard_deadline { break; }
        let step = tokio::select! {
            _ = token.cancelled() => break,
            r = tokio::time::timeout(idle_budget, stream.next()) => r,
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
    let resp = tokio::select! {
        _ = token.cancelled() => return Err("已取消".into()),
        r = tokio::time::timeout(send_budget, ai_request(client, url, cookie).send()) => match r {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(if e.is_timeout() { "检测超时".into() } else { "连接失败".into() }),
            Err(_) => return Err("检测超时".into()),
        },
    };
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string().to_ascii_lowercase();
    let (body, complete) = ai_read_body(resp, 6 * 1024 * 1024, read_budget, token).await;
    if token.is_cancelled() { return Err("已取消".into()); }
    Ok((status, final_url, body, complete))
}

fn classify_gpt(status: u16, final_url: &str, body: &str) -> (&'static str, String) {
    let low = body.to_ascii_lowercase();
    if ai_blocked_body(&low) { return ("blocked", "地区限制".into()); }
    if ai_challenge(final_url, &low) { return ("challenge", "验证拦截".into()); }
    if matches!(status, 401 | 403 | 429) { return ("error", format!("HTTP{status}")); }
    if !(200..400).contains(&status) { return ("error", format!("HTTP{status}")); }
    let host = ai_host(final_url);
    let allowed = host == "chatgpt.com" || host.ends_with(".chatgpt.com")
        || host == "auth.openai.com" || host.ends_with(".auth.openai.com");
    if !allowed { return ("error", "跳转异常".into()); }
    if host == "auth.openai.com" || final_url.contains("/auth/login") { return ("login", "需登录".into()); }
    // 与 Python 版一致：2xx 且落在允许域名即视为可访问，不因正文为空而降级
    ("ok", "网页可访问".into())
}

fn classify_gemini(status: u16, final_url: &str, body: &str) -> (&'static str, String) {
    let low = body.to_ascii_lowercase();
    if ai_blocked_body(&low) { return ("blocked", "地区限制".into()); }
    if ai_challenge(final_url, &low) { return ("challenge", "验证拦截".into()); }
    if matches!(status, 401 | 403 | 429) { return ("error", format!("HTTP{status}")); }
    if !(200..400).contains(&status) { return ("error", format!("HTTP{status}")); }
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

pub struct ProbeEngine {    rt: tokio::runtime::Runtime,
    events: Arc<Mutex<Vec<ProbeEvent>>>,
    token: Mutex<Option<CancellationToken>>,
}

impl ProbeEngine {
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio Runtime 启动失败");
        Self {
            rt,
            events: Arc::new(Mutex::new(Vec::new())),
            token: Mutex::new(None),
        }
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
    pub fn start_parse_import(&self, text: String, insecure: bool, ctx: egui::Context) {
        let events = self.events.clone();
        let ui_ctx = Some(ctx);
        self.rt.spawn_blocking(move || {
            let (nodes, providers, stats) = parse_content_to_nodes(&text, insecure);
            Self::emit(&events, &ui_ctx, ProbeEvent::Imported { nodes, providers, stats });
        });
    }

    fn emit(events: &Arc<Mutex<Vec<ProbeEvent>>>, ctx: &Option<egui::Context>, ev: ProbeEvent) {
        events.lock().unwrap().push(ev);
        if let Some(c) = ctx {
            c.request_repaint();
        }
    }

    // 整批节点因内核/端口启动失败时，统一回传环境失败，避免进度卡死
    fn emit_env_failed(
        events: &Arc<Mutex<Vec<ProbeEvent>>>,
        ctx: &Option<egui::Context>,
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
        ctx: egui::Context,
    ) {
        let events = self.events.clone();
        self.rt.spawn_blocking(move || {
            match crate::session::save_session_atomic(&session_path, &settings, &nodes) {
                Ok(cnt) => Self::emit(
                    &events,
                    &Some(ctx),
                    ProbeEvent::SaveDone {
                        ok: true,
                        count: cnt,
                        gen,
                        err: String::new(),
                    },
                ),
                Err(e) => Self::emit(
                    &events,
                    &Some(ctx),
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

    pub fn start_url_fetch(&self, url: String, proxy_url: String, ctx: egui::Context) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();
        self.rt.spawn(async move {
            let res = Self::fetch_text_limited(&url, &proxy_url, &tok).await;
            if tok.is_cancelled() {
                return;
            }
            match res {
                Ok(text) => Self::emit(&events, &Some(ctx), ProbeEvent::UrlFetched { text }),
                Err(err) => Self::emit(&events, &Some(ctx), ProbeEvent::UrlError { err }),
            }
        });
    }

    pub fn start_providers(
        &self,
        providers: Vec<ProviderItem>,
        default_insecure: bool,
        proxy_url: String,
        ctx: egui::Context,
    ) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();

        self.rt.spawn(async move {
            let sem = Arc::new(Semaphore::new(4));
            let total = providers.len();
            let mut handles = Vec::with_capacity(total);
            for prov in providers {
                let s = sem.clone();
                let tk = tok.clone();
                let px = proxy_url.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = s.acquire().await.ok();
                    let text = Self::fetch_text_limited(&prov.url, &px, &tk)
                        .await
                        .map_err(|e| (prov.name.clone(), e))?;
                    let (mut nodes, _, _) = parse_content_to_nodes(&text, default_insecure);
                    if !prov.exclude.is_empty() {
                        // rust regex 原生支持 (?i)，不要去掉内联标志
                        if let Ok(re) = regex::Regex::new(prov.exclude.trim()) {
                            nodes.retain(|n| !re.is_match(&n.name));
                        }
                    }
                    if !prov.prefix.is_empty() || !prov.suffix.is_empty() {
                        for n in &mut nodes {
                            n.name = format!("{}{}{}", prov.prefix, n.name, prov.suffix);
                            n.proxy_dict.insert("name".into(), Value::String(n.name.clone()));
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
                                n.proxy_dict.insert(
                                    "dialer-proxy".into(),
                                    Value::String(prov.dialer_proxy.clone()),
                                );
                                if !prov.parent_scope.is_empty() {
                                    n.proxy_dict.insert(
                                        "x-import-id".into(),
                                        Value::String(prov.parent_scope.clone()),
                                    );
                                }
                            }
                        }
                    }
                    Ok::<_, (String, String)>((prov.name, nodes))
                }));
            }

            let (mut all_nodes, mut ok_cnt, mut fail_cnt, mut done) =
                (Vec::new(), 0usize, 0usize, 0usize);
            let mut errors = Vec::new();
            for h in handles {
                done += 1;
                match h.await {
                    Ok(Ok((pname, nodes))) => {
                        ok_cnt += 1;
                        all_nodes.extend(nodes);
                        Self::emit(
                            &events,
                            &Some(ctx.clone()),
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
                            &Some(ctx.clone()),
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
                &Some(ctx),
                ProbeEvent::ProviderDone {
                    nodes: all_nodes,
                    ok_cnt,
                    fail_cnt,
                    errors,
                },
            );
        });
    }
    async fn fetch_text_limited(
        url: &str,
        proxy_url: &str,
        token: &CancellationToken,
    ) -> Result<String, String> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("clash-verge/v1.7.7");
        if !proxy_url.trim().is_empty() {
            let p = reqwest::Proxy::all(proxy_url.trim())
                .map_err(|e| format!("代理格式错误: {e}"))?;
            builder = builder.proxy(p);
        } else {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let resp = tokio::select! {
            _ = token.cancelled() => return Err("下载已取消".into()),
            r = client.get(url).send() => r.map_err(|e| e.to_string())?,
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
            let ch = chunk.map_err(|e| e.to_string())?;
            if buf.len() + ch.len() > MAX_SUB_BYTES {
                return Err("订阅文件超过 20MB 上限".into());
            }
            buf.extend_from_slice(&ch);
        }
        decode_subscription_bytes(&buf, &ct)
    }

    pub fn start_probe(&self, nodes: Vec<NodeRecord>, cfg: ProbeConfig, ctx: egui::Context) {
        self.cancel();
        let tok = CancellationToken::new();
        *self.token.lock().unwrap() = Some(tok.clone());
        let events = self.events.clone();
        let ui_ctx = Some(ctx);

        self.rt.spawn(async move {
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
                let mut obs = Vec::new();
                for &i in indices {
                    obs.push(
                        proxy_dict_to_singbox_outbound(
                            &all_nodes[i].proxy_dict,
                            &format!("node_{i}"),
                            default_insecure,
                        )
                        .ok_or_else(|| {
                            (
                                RESULT_UNSUPPORTED,
                                format!("sing-box 不支持 {}", all_nodes[i].proto_type),
                            )
                        })?,
                    );
                }
                let first = indices[0];
                obs.push(json!({"type": "selector", "tag": "TEST", "outbounds": indices.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}));
                obs.push(json!({"type": "direct", "tag": "direct"}));
                let cfg = json!({
                    "log": {"level": "error"},
                    "inbounds": [{"type": "mixed", "tag": format!("in_{first}"), "listen": "127.0.0.1", "listen_port": ports[0]}],
                    "outbounds": obs,
                    "route": {"rules": [{"inbound": [format!("in_{first}")], "action": "route", "outbound": format!("node_{first}")}]}
                });
                let p = dir.join("check_sb.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| (RESULT_ENV_FAILED, e.to_string()))?;
                vec!["check".into(), "-c".into(), p.to_string_lossy().into()]
            }
            _ => {
                let mut obs = Vec::new();
                for &i in indices {
                    obs.push(
                        proxy_dict_to_xray_outbound(
                            &all_nodes[i].proxy_dict,
                            &format!("node_{i}"),
                            default_insecure,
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
        let stderr_tail = child.stderr.take().map(drain_stderr);

        tokio::select! {
            _ = token.cancelled() => {
                kill_child(&mut child).await;
                Err((RESULT_ENV_FAILED, "已取消".into()))
            }
            out = tokio::time::timeout(Duration::from_secs(20), child.wait()) => match out {
                Ok(Ok(st)) if st.success() => Ok(()),
                Ok(Ok(_)) => {
                    // wait() 返回时管道里可能还有几行未读完，稍等后台读取任务收尾
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let msg = stderr_tail.as_ref().map(|b| b.lock().unwrap().clone()).unwrap_or_default();
                    let tail: String = msg.trim().chars().rev().take(600).collect::<String>().chars().rev().collect();
                    Err((RESULT_CONFIG_INVALID, tail))
                }
                Ok(Err(e)) => Err((RESULT_ENV_FAILED, e.to_string())),
                Err(_) => {
                    kill_child(&mut child).await;
                    Err((RESULT_ENV_FAILED, format!("{core_type} 配置校验超时")))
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
                for &i in indices {
                    // P2 修复：带 dialer-proxy 的节点无法用 Xray 单独测试，显式拒绝并提示
                    let dp = all_nodes[i].proxy_dict.get("dialer-proxy")
                        .and_then(Value::as_str).unwrap_or("").trim();
                    if !dp.is_empty() {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "Xray 模式暂未适配 dialer-proxy 链式代理，请用 Mihomo 内核测试".into()));
                        continue;
                    }
                    if proxy_dict_to_xray_outbound(
                        &all_nodes[i].proxy_dict,
                        "probe",
                        default_insecure,
                    )
                    .is_some()
                    {
                        buildable.push(i);
                    } else {
                        pre_invalid.push((
                            i,
                            RESULT_UNSUPPORTED,
                            match all_nodes[i].proto_type.to_ascii_lowercase().as_str() {
                                "hysteria" => "Xray 不支持 Hysteria v1 协议，请用 Mihomo 或 sing-box 内核测试".into(),
                                "tuic"     => "Xray 不支持 TUIC 协议，请用 Mihomo 或 sing-box 内核测试".into(),
                                "anytls"   => "Xray 不支持 AnyTLS 协议，请用 Mihomo 或 sing-box 内核测试".into(),
                                "naive"    => "Xray 不支持 Naive 协议，请用 sing-box(1.13+) 内核测试".into(),
                                "ssr"      => "Xray 不支持 SSR 协议，请用 Mihomo 内核测试".into(),
                                other      => format!("Xray 不支持 {} 协议", other.to_ascii_uppercase()),
                            },
                        ));
                    }
                }
            }
            "singbox" => {
                for &i in indices {
                    // P2 修复：带 dialer-proxy 的节点无法用 sing-box 单独测试，显式拒绝并提示
                    let dp = all_nodes[i].proxy_dict.get("dialer-proxy")
                        .and_then(Value::as_str).unwrap_or("").trim();
                    if !dp.is_empty() {
                        pre_invalid.push((i, RESULT_UNSUPPORTED,
                            "sing-box 模式暂未适配 dialer-proxy 链式代理，请用 Mihomo 内核测试".into()));
                        continue;
                    }
                    if proxy_dict_to_singbox_outbound(
                        &all_nodes[i].proxy_dict,
                        "probe",
                        default_insecure,
                    )
                    .is_some()
                    {
                        buildable.push(i);
                    } else {
                        pre_invalid.push((
                            i,
                            RESULT_UNSUPPORTED,
                            format!("sing-box 不支持 {}", all_nodes[i].proto_type),
                        ));
                    }
                }
            }
            _ => {
                let (chain_valid, _deps, _dep_map, chain_invalid) =
                    resolve_chain_for_batch(indices, all_nodes);
                buildable = chain_valid;
                pre_invalid.extend(chain_invalid);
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
            let Ok(mut child) = Self::start_bound_core(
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
            else {
                for &i in valid_batch {
                    on_result(i, RESULT_ENV_FAILED, "Xray 启动失败".into());
                }
                return;
            };
            let sem = Arc::new(Semaphore::new(concurrency.max(1)));
            let mut tasks = FuturesUnordered::new();
            for &idx in valid_batch {
                let s = sem.clone();
                let tk = token.clone();
                let port = port_map[&idx];
                let url = delay_url.to_string();
                tasks.push(tokio::spawn(async move {
                    let _p = s.acquire().await.ok();
                    if tk.is_cancelled() {
                        return (idx, RESULT_TIMEOUT, String::new());
                    }
                    let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
                        return (idx, RESULT_ENV_FAILED, "代理构造失败".into());
                    };
                    let secs = (timeout_ms as f64 / 1000.0).max(1.0);
                    let connect_t = Duration::from_secs_f64(secs.max(5.0));
                    let read_t = Duration::from_secs_f64(secs.max(6.0));
                    let Ok(c) = Client::builder()
                        .proxy(px)
                        .redirect(reqwest::redirect::Policy::none())
                        // 与 Python 版一致：连接、读取分别计时，而不是整请求一个总超时
                        .connect_timeout(connect_t)
                        .timeout(connect_t + read_t)
                        .build()
                    else {
                        return (idx, RESULT_ENV_FAILED, "测延迟客户端初始化失败".into());
                    };
                    let t0 = Instant::now();
                    match tokio::select! {
                        _ = tk.cancelled() => return (idx, RESULT_TIMEOUT, String::new()),
                        r = c.get(&url).send() => r
                    } {
                        // 只认 2xx：3xx 重定向到门户/错误页不能算节点可用
                        Ok(r) if r.status().is_success() => {
                            (idx, (t0.elapsed().as_millis().max(1)) as i64, String::new())
                        }
                        Ok(r) => (idx, RESULT_TIMEOUT, format!("HTTP {}", r.status())),
                        Err(e) => (idx, RESULT_TIMEOUT, e.to_string()),
                    }
                }));
            }
            // 按完成顺序回收结果，避免慢节点阻塞其它已完成节点的展示
            while let Some(res) = tasks.next().await {
                if let Ok((i, d, e)) = res {
                    if !token.is_cancelled() {
                        on_result(i, d, e);
                    }
                }
            }
            kill_child(&mut child).await;
            return;
        }

        // Mihomo：wireguard / masque / 链式代理节点改走本地监听 + 预热（与 Python 原版一致），
        // 其余节点继续走 Clash API。
        let mut effective: Vec<usize> = valid_batch.to_vec();
        if core_type == "mihomo" {
            let is_tunnel = |i: usize| {
                let n = &all_nodes[i];
                matches!(n.proto_type.to_ascii_lowercase().as_str(), "masque" | "wireguard")
                    || n.proxy_dict
                        .get("dialer-proxy")
                        .and_then(Value::as_str)
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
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
                    "mihomo", exe, dir, chunk, all_nodes, &port_map, default_insecure, token,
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
                            tasks.push(tokio::spawn(async move {
                                let _p = s.acquire().await.ok();
                                let (d, e) = measure_via_local(port, &url, ms, &tk).await;
                                (idx, d, e)
                            }));
                        }
                        while let Some(res) = tasks.next().await {
                            if let Ok((i, d, e)) = res {
                                if !token.is_cancelled() {
                                    on_result(i, d, e);
                                }
                            }
                        }
                        kill_child(&mut child).await;
                    }
                    Err(_) => {
                        if !token.is_cancelled() {
                            for &i in chunk {
                                on_result(
                                    i,
                                    RESULT_ENV_FAILED,
                                    "Mihomo 隧道节点监听端口启动超时".into(),
                                );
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
            let mut obs = Vec::new();
            for &i in valid_batch {
                if let Some(ob) = proxy_dict_to_singbox_outbound(
                    &all_nodes[i].proxy_dict,
                    &format!("node_{i}"),
                    default_insecure,
                ) {
                    obs.push(ob);
                }
            }
            obs.push(json!({"type": "selector", "tag": "TEST", "outbounds": valid_batch.iter().map(|i| format!("node_{i}")).collect::<Vec<_>>()}));
            obs.push(json!({"type": "direct", "tag": "direct"}));
            let cfg = json!({
                "log": {"level": "error"},
                "outbounds": obs,
                "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{api_port}")}}
            });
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
        // 持续读走 stderr，避免内核日志写满管道后阻塞
        drop(child.stderr.take().map(drain_stderr));
        let client = Client::builder().no_proxy().build().unwrap_or_default();
        let api_base = format!("http://127.0.0.1:{api_port}");
        if !wait_http_api_ready(&client, &api_base, &mut child, token).await {
            kill_child(&mut child).await;
            if !token.is_cancelled() {
                for &i in valid_batch {
                    on_result(i, RESULT_ENV_FAILED, "内核 API 启动超时".into());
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
            tasks.push(tokio::spawn(async move {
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
            }));
        }
        // 按完成顺序回收结果，已完成的节点立即刷新到界面，不被慢节点阻塞
        while let Some(res) = tasks.next().await {
            if let Ok((i, d, e)) = res {
                if !token.is_cancelled() {
                    on_result(i, d, e);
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
                let (mut inbounds, mut outbounds, mut rules) = (Vec::new(), Vec::new(), Vec::new());
                for &i in batch {
                    let Some(ob) = proxy_dict_to_singbox_outbound(
                        &all_nodes[i].proxy_dict,
                        &format!("node_{i}"),
                        default_insecure,
                    ) else {
                        continue;
                    };
                    let in_tag = format!("in_{i}");
                    inbounds.push(json!({"type": "mixed", "tag": in_tag, "listen": "127.0.0.1", "listen_port": port_map[&i]}));
                    outbounds.push(ob);
                    rules.push(json!({"inbound": [in_tag], "action": "route", "outbound": format!("node_{i}")}));
                }
                outbounds.push(json!({"type": "direct", "tag": "direct"}));
                let cfg = json!({"log": {"level": "error"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}});
                let p = dir.join("run_sb.json");
                tokio::fs::write(&p, cfg.to_string())
                    .await
                    .map_err(|e| e.to_string())?;
                vec!["run".into(), "-c".into(), p.to_string_lossy().into()]
            }
            _ => {
                let (mut inbounds, mut outbounds, mut rules) = (Vec::new(), Vec::new(), Vec::new());
                for &i in batch {
                    let Some(ob) = proxy_dict_to_xray_outbound(
                        &all_nodes[i].proxy_dict,
                        &format!("out_{i}"),
                        default_insecure,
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
        drop(child.stderr.take().map(drain_stderr));
        let ports: Vec<u16> = port_map.values().copied().collect();
        if !wait_all_ports_ready(&ports, &mut child, token).await {
            kill_child(&mut child).await;
            return Err("内核启动或端口监听超时".into());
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
        let Ok(client) = Client::builder()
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
        if !resp.status().is_success() {
            return (-1.0, format!("测速 HTTP {}", resp.status()));
        }
        let mut stream = resp.bytes_stream();
        let t0 = Instant::now();
        let mut t_first: Option<Instant> = None;
        let mut total_bytes: u64 = 0;
        let dl_deadline = Instant::now() + Duration::from_millis(5500);
        loop {
            let rem = dl_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            tokio::select! {
                _ = token.cancelled() => return (-1.0, String::new()),
                _ = tokio::time::sleep(rem) => { break; }
                chunk = stream.next() => match chunk {
                    Some(Ok(b)) => {
                        if !b.is_empty() {
                            if t_first.is_none() {
                                t_first = Some(Instant::now());
                            }
                            total_bytes += b.len() as u64;
                        }
                    }
                    Some(Err(e)) => return (-1.0, format!("测速异常: {e}")),
                    None => break,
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
        let Ok(client) = Client::builder()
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
                let low = body.to_ascii_lowercase();
                if low.contains("unsupported_country") {
                    gpt_state = "blocked";
                    gpt_reason = "地区限制".into();
                } else if st == 200 && !AI_BLOCKED_GPT_GEO.contains(&cf_loc.as_str()) {
                    gpt_state = "ok";
                    gpt_reason = "API可用".into();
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
            "login" => format!("GPT?({gpt_reason})"),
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
        ui_ctx: Option<egui::Context>,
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
        ui_ctx: Option<egui::Context>,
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
            let Ok(mut child) = Self::start_bound_core(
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
            else {
                for &idx in &valid {
                    Self::emit_env_failed(&events, &ui_ctx, idx, &cfg.mode, "测试内核启动失败");
                    let mut d = done.lock().unwrap();
                    *d += 1;
                    let o = *ok.lock().unwrap();
                    Self::emit(&events, &ui_ctx, ProbeEvent::Step { done: *d, total, ok: o });
                }
                continue;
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
        ui_ctx: Option<egui::Context>,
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
            ctx: &Option<egui::Context>,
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
                    let Ok(mut child) = Self::start_bound_core(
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
                    else {
                        for &idx in &valid {
                            Self::emit(
                                &ev_c,
                                &ctx_c,
                                ProbeEvent::Speed {
                                    idx,
                                    speed: RESULT_ENV_FAILED as f64,
                                    err: "测试内核启动失败".into(),
                                },
                            );
                            st_c.lock().unwrap().s_done += 1;
                        }
                        emit_auto(&st_c, &ev_c, &ctx_c);
                        continue;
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