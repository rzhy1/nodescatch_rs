use crate::converter::{
    proxy_dict_to_singbox_outbound, proxy_dict_to_xray_outbound, resolve_chain_for_batch,
    sanitize_mihomo_proxy,
};
use crate::model::{
    result_state_label, NodeRecord, ProviderItem, BLOCKED_REGION_CODES, MAX_SUB_BYTES,
    RESULT_CONFIG_INVALID, RESULT_ENV_FAILED, RESULT_TIMEOUT, RESULT_UNSUPPORTED,
};
use crate::parser::{decode_subscription_bytes, parse_content_to_nodes};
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

async fn kill_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGTERM);
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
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
        let mut next = Vec::new();
        for p in pending {
            if tokio::time::timeout(
                Duration::from_millis(50),
                tokio::net::TcpStream::connect(("127.0.0.1", p)),
            )
            .await
            .is_err()
            {
                next.push(p);
            }
        }
        pending = next;
        if !pending.is_empty() {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }
    pending.is_empty()
}

pub struct ProbeEngine {
    rt: tokio::runtime::Runtime,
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

    fn emit(events: &Arc<Mutex<Vec<ProbeEvent>>>, ctx: &Option<egui::Context>, ev: ProbeEvent) {
        events.lock().unwrap().push(ev);
        if let Some(c) = ctx {
            c.request_repaint();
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
            match crate::session::save_session_atomic(&session_path, settings, &nodes) {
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
                        if let Ok(re) = regex::Regex::new(prov.exclude.trim_start_matches("(?i)")) {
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
        while let Some(chunk) = stream.next().await {
            if token.is_cancelled() {
                return Err("下载已取消".into());
            }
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
        let mut stderr_pipe = child.stderr.take();

        tokio::select! {
            _ = token.cancelled() => {
                kill_child(&mut child).await;
                Err((RESULT_ENV_FAILED, "已取消".into()))
            }
            out = tokio::time::timeout(Duration::from_secs(20), child.wait()) => match out {
                Ok(Ok(st)) if st.success() => Ok(()),
                Ok(Ok(_)) => {
                    let mut err_buf = Vec::new();
                    if let Some(mut s) = stderr_pipe.take() {
                        let _ = s.read_to_end(&mut err_buf).await;
                    }
                    let msg = String::from_utf8_lossy(&err_buf);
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
        let mut stack = vec![indices.to_vec()];
        let mut valid = Vec::new();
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
                        for idx in chunk {
                            on_invalid(idx, code, msg.clone());
                        }
                    } else {
                        let mid = chunk.len() / 2;
                        stack.push(chunk[mid..].to_vec());
                        stack.push(chunk[..mid].to_vec());
                    }
                }
            }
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
            let mut tasks = Vec::new();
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
                    let c = Client::builder()
                        .proxy(px)
                        .timeout(Duration::from_millis(timeout_ms.max(3000)))
                        .build()
                        .unwrap_or_default();
                    let t0 = Instant::now();
                    match tokio::select! {
                        _ = tk.cancelled() => return (idx, RESULT_TIMEOUT, String::new()),
                        r = c.get(&url).send() => r
                    } {
                        Ok(r) if r.status().as_u16() < 400 => {
                            (idx, (t0.elapsed().as_millis().max(1)) as i64, String::new())
                        }
                        Ok(r) => (idx, RESULT_TIMEOUT, format!("HTTP {}", r.status())),
                        Err(e) => (idx, RESULT_TIMEOUT, e.to_string()),
                    }
                }));
            }
            for t in tasks {
                if let Ok((i, d, e)) = t.await {
                    if !token.is_cancelled() {
                        on_result(i, d, e);
                    }
                }
            }
            kill_child(&mut child).await;
            return;
        }

        let ports = get_free_ports(2);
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
        let mut tasks = Vec::with_capacity(valid_batch.len());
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
        for t in tasks {
            if let Ok((i, d, e)) = t.await {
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
        let client = Client::builder()
            .proxy(proxy)
            .connect_timeout(connect_t)
            .user_agent("Mozilla/5.0 Chrome/130.0")
            .build()
            .unwrap_or_default();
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
        let expected = resp.content_length();
        let mut stream = resp.bytes_stream();
        let t0 = Instant::now();
        let mut t_first: Option<Instant> = None;
        let mut total_bytes: u64 = 0;
        let dl_deadline = Instant::now() + Duration::from_millis(5500);
        let mut hit_time = false;
        loop {
            let rem = dl_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                hit_time = true;
                break;
            }
            tokio::select! {
                _ = token.cancelled() => return (-1.0, String::new()),
                _ = tokio::time::sleep(rem) => { hit_time = true; break; }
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
        if !hit_time {
            if let Some(exp) = expected {
                if exp > 0 && total_bytes < exp {
                    return (-1.0, format!("下载被截断 ({total_bytes}/{exp} 字节)"));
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
        let client = Client::builder()
            .proxy(proxy)
            .user_agent("Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36")
            .build()
            .unwrap_or_default();
        let stage_budget = Duration::from_secs_f64(((timeout_ms as f64 / 1000.0) * 2.5).clamp(10.0, 15.0));

        let mut cf_loc = "?".to_string();
        if let Ok(Ok(resp)) = tokio::time::timeout(
            Duration::from_secs(3),
            client.get("https://chatgpt.com/cdn-cgi/trace").send(),
        )
        .await
        {
            if let Ok(body) = resp.text().await {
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

        let gpt_label = match tokio::time::timeout(stage_budget, client.get("https://chatgpt.com/").send()).await {
            Ok(Ok(r)) => {
                let st = r.status().as_u16();
                let fu = r.url().to_string().to_ascii_lowercase();
                let body = r.text().await.unwrap_or_default();
                let low = body.to_ascii_lowercase();
                if low.contains("unsupported_country") || low.contains("not available in your country") {
                    "GPT✗(地区限制)".into()
                } else if low.contains("cf-chl-") || low.contains("just a moment...") {
                    "GPT✗(验证拦截)".into()
                } else if st == 200 {
                    if fu.contains("auth.openai.com") || fu.contains("/auth/login") {
                        "GPT?(需登录)".into()
                    } else if body.trim().is_empty() {
                        "GPT?(网页内容为空)".into()
                    } else {
                        "GPT✓(网页可访问)".into()
                    }
                } else {
                    format!("GPT✗(HTTP{st})")
                }
            }
            Ok(Err(_)) => "GPT✗(连接失败)".into(),
            Err(_) => "GPT✗(检测超时)".into(),
        };

        let gem_label = match tokio::time::timeout(
            stage_budget,
            client
                .get("https://gemini.google.com")
                .header(
                    "Cookie",
                    "CONSENT=YES+1; SOCS=CAISHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg",
                )
                .send(),
        )
        .await
        {
            Ok(Ok(r)) => {
                let st = r.status().as_u16();
                let fu = r.url().to_string().to_ascii_lowercase();
                let body = r.text().await.unwrap_or_default();
                if fu.contains("gemini.google.com/faq") {
                    "Gemini✗(地区/服务限制页)".into()
                } else if fu.contains("accounts.google.com") {
                    "Gemini?(需Google登录)".into()
                } else if st == 200 {
                    if let Some(pos) = body.find(",2,1,200,\"") {
                        let code: String = body[pos + 10..].chars().take(3).collect();
                        if code.len() == 3 && code.chars().all(|c| c.is_ascii_uppercase()) {
                            if BLOCKED_REGION_CODES.contains(&code.as_str()) {
                                format!("Gemini✗(地区限制:{code})")
                            } else {
                                format!("Gemini✓(地区:{code})")
                            }
                        } else {
                            "Gemini?(地区信息未返回)".into()
                        }
                    } else {
                        "Gemini?(地区信息未返回)".into()
                    }
                } else {
                    format!("Gemini✗(HTTP{st})")
                }
            }
            Ok(Err(_)) => "Gemini✗(连接失败)".into(),
            Err(_) => "Gemini✗(检测超时)".into(),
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
            if valid.is_empty() || token.is_cancelled() {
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
            if valid.is_empty() || token.is_cancelled() {
                continue;
            }
            let ports = get_free_ports(valid.len());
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
            for h in handles {
                let _ = h.await;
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
                    if valid.is_empty() || tk_p.is_cancelled() {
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
                let max_batch = (c_c.dl_threads * 2).clamp(10, 30);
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
                    if valid.is_empty() || tk_c.is_cancelled() {
                        continue;
                    }
                    let ports = get_free_ports(valid.len());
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