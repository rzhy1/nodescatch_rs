// #![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod converter;
mod dedup;
mod model;
mod parser;
mod probe;
mod session;

use crate::converter::{explain_share_link_skip, export_clash_yaml_text, get_node_share_link};
use crate::dedup::{count_dependent_nodes, deduplicate_nodes, remove_invalid_nodes};
use crate::model::{
    NodeRecord, ParseStats, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING, RESULT_ENV_FAILED,
    RESULT_UNSUPPORTED,
};
use crate::parser::{base64_encode, decode_subscription_bytes, parse_content_to_nodes};
use crate::probe::{ProbeConfig, ProbeEngine, ProbeEvent};
use crate::session::load_session_file;
use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

const CORES: &[&str] = &["Mihomo", "sing-box", "Xray"];
const STATUS_FILTERS: &[&str] = &[
    "全部状态", "延迟有效", "速度有效", "GPT✓", "Gemini✓", "GPT/Gem✓", "未测速", "失效/不支持",
];

fn load_system_cjk_font(ctx: &egui::Context) {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\msyhbd.ttc",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Light.ttc",
        ]
    } else {
        &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ]
    };

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "cjk".to_owned());
            fonts.families.entry(egui::FontFamily::Monospace).or_default().insert(0, "cjk".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }
}

fn core_key(idx: usize) -> &'static str {
    match idx {
        1 => "singbox",
        2 => "xray",
        _ => "mihomo",
    }
}

fn default_core_path(app_dir: &PathBuf, core: &str) -> String {
    let fname = match core {
        "singbox" => if cfg!(windows) { "sing-box.exe" } else { "sing-box" },
        "xray" => if cfg!(windows) { "xray.exe" } else { "xray" },
        _ => if cfg!(windows) { "mihomo.exe" } else { "mihomo" },
    };
    app_dir.join(fname).to_string_lossy().into_owned()
}

struct NodesCatchApp {
    app_dir: PathBuf,
    session_file: PathBuf,
    nodes: Vec<NodeRecord>,
    order: Vec<usize>,
    visible_indices: Vec<usize>,
    selected_nodes: HashSet<usize>,
    last_clicked_vis_row: Option<usize>,

    engine: ProbeEngine,
    running_mode: Option<String>,
    url_importing: bool,
    provider_running: bool,
    saving: bool,
    save_gen: u64,
    is_dirty: bool,
    progress_val: f32,
    status_text: String,
    last_stats: Option<ParseStats>,
    last_title_dirty: Option<bool>,

    delay_core_idx: usize,
    dl_core_idx: usize,
    delay_core_path: String,
    dl_core_path: String,
    custom_delay_paths: HashMap<String, String>,
    custom_dl_paths: HashMap<String, String>,
    skip_cert_verify: bool,
    timeout_str: String,
    delay_threads_str: String,
    dl_threads_str: String,
    delay_url: String,
    dl_url: String,
    use_import_proxy: bool,
    import_proxy_url: String,

    proto_options: Vec<String>,
    filter_proto: String,
    filter_name: String,
    filter_server: String,
    filter_port: String,
    filter_status: String,
    sort_col: Option<usize>,
    sort_desc: bool,

    show_url_dialog: bool,
    url_input: String,
    show_settings_dialog: bool,
    show_detail_dialog: Option<(String, String)>,
    show_editor_dialog: Option<(usize, String, String)>,
    confirm_exit_dialog: bool,
    allow_close_now: bool,
}

impl NodesCatchApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        eprintln!("[3.1] 准备加载字体");
        load_system_cjk_font(&cc.egui_ctx);
        eprintln!("[3.2] 字体加载完成，准备初始化 Tokio ProbeEngine");
        let app_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        let session_file = app_dir.join("session_data.json");

        let mut app = Self {
            delay_core_path: default_core_path(&app_dir, "mihomo"),
            dl_core_path: default_core_path(&app_dir, "mihomo"),
            app_dir,
            session_file,
            nodes: Vec::new(),
            order: Vec::new(),
            visible_indices: Vec::new(),
            selected_nodes: HashSet::new(),
            last_clicked_vis_row: None,
            engine: ProbeEngine::new(),
            running_mode: None,
            url_importing: false,
            provider_running: false,
            saving: false,
            save_gen: 0,
            is_dirty: false,
            progress_val: 0.0,
            status_text: "就绪 | 当前节点数: 0".into(),
            last_stats: None,
            last_title_dirty: None,
            delay_core_idx: 0,
            dl_core_idx: 0,
            custom_delay_paths: HashMap::new(),
            custom_dl_paths: HashMap::new(),
            skip_cert_verify: true,
            timeout_str: "3000".into(),
            delay_threads_str: "100".into(),
            dl_threads_str: "15".into(),
            delay_url: "https://www.gstatic.com/generate_204".into(),
            dl_url: "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb".into(),
            use_import_proxy: false,
            import_proxy_url: "http://127.0.0.1:7788".into(),
            proto_options: vec!["全部协议".into()],
            filter_proto: "全部协议".into(),
            filter_name: String::new(),
            filter_server: String::new(),
            filter_port: String::new(),
            filter_status: "全部状态".into(),
            sort_col: None,
            sort_desc: false,
            show_url_dialog: false,
            url_input: String::new(),
            show_settings_dialog: false,
            show_detail_dialog: None,
            show_editor_dialog: None,
            confirm_exit_dialog: false,
            allow_close_now: false,
        };
        eprintln!("[3.3] ProbeEngine 完成，准备 load_session: {:?}", app.session_file);
        app.load_session();
        eprintln!("[3.4] App::new 全部返回");
        app
    }

    fn task_running(&self) -> bool {
        self.running_mode.is_some() || self.url_importing || self.provider_running
    }

    fn mark_dirty(&mut self, dirty: bool) {
        if dirty { self.save_gen += 1; }
        self.is_dirty = dirty;
    }

    fn timeout_ms(&self) -> u64 {
        self.timeout_str.trim().parse::<u64>().unwrap_or(3000).clamp(500, 15000)
    }

    fn delay_threads(&self) -> usize {
        self.delay_threads_str.trim().parse::<usize>().unwrap_or(100).clamp(1, 200)
    }

    fn dl_threads(&self) -> usize {
        self.dl_threads_str.trim().parse::<usize>().unwrap_or(15).clamp(1, 200)
    }

    fn active_import_proxy(&self) -> String {
        if self.use_import_proxy { self.import_proxy_url.trim().to_string() } else { String::new() }
    }

    fn rebuild_order_and_filters(&mut self) {
        self.order = (0..self.nodes.len()).collect();
        self.sort_col = None;
        let mut protos: BTreeSet<String> = self.nodes.iter().map(|n| n.proto_type.to_ascii_uppercase()).collect();
        self.proto_options = vec!["全部协议".into()];
        self.proto_options.extend(protos.drain_filter_compat());
        if !self.proto_options.contains(&self.filter_proto) {
            self.filter_proto = "全部协议".into();
        }
        self.apply_filters();
    }

    fn apply_filters(&mut self) {
        let name_low = self.filter_name.trim().to_ascii_lowercase();
        let srv_low = self.filter_server.trim().to_ascii_lowercase();
        let port_set: HashSet<String> = self.filter_port.split([',', '，', ' '])
            .map(str::trim).filter(|s| !s.is_empty() && *s != "全部端口").map(ToString::to_string).collect();

        self.visible_indices = self.order.iter().copied().filter(|&idx| {
            let n = &self.nodes[idx];
            if self.filter_proto != "全部协议" && n.proto_type.to_ascii_uppercase() != self.filter_proto { return false; }
            if !name_low.is_empty() && !n.name.to_ascii_lowercase().contains(&name_low) { return false; }
            if !srv_low.is_empty() && !n.server.to_ascii_lowercase().contains(&srv_low) { return false; }
            if !port_set.is_empty() && !port_set.contains(&n.port.to_string()) { return false; }
            match self.filter_status.as_str() {
                "延迟有效" => n.delay.map(|d| d > 0).unwrap_or(false),
                "速度有效" => n.speed.map(|s| s > 0.0).unwrap_or(false),
                "GPT✓" => n.ai.contains("GPT✓"),
                "Gemini✓" => n.ai.contains("Gemini✓"),
                "GPT/Gem✓" => n.ai.contains("GPT✓") && n.ai.contains("Gemini✓"),
                "未测速" => n.delay.is_none() && n.speed.is_none() && n.ai.is_empty(),
                "失效/不支持" => n.delay.map(|d| d < 0).unwrap_or(false) || n.speed.map(|s| s < 0.0).unwrap_or(false),
                _ => true,
            }
        }).collect();
        if !self.task_running() {
            self.status_text = self.summary_text();
        }
    }

    fn summary_text(&self) -> String {
        let total = self.nodes.len();
        let vis = self.visible_indices.len();
        let (mut d_ok, mut s_ok, mut gpt, mut gem, mut env_e, mut unsup) = (0, 0, 0, 0, 0, 0);
        for &i in &self.visible_indices {
            let n = &self.nodes[i];
            if n.delay.map(|d| d > 0).unwrap_or(false) { d_ok += 1; }
            if n.speed.map(|s| s > 0.0).unwrap_or(false) { s_ok += 1; }
            if n.ai.contains("GPT✓") { gpt += 1; }
            if n.ai.contains("Gemini✓") { gem += 1; }
            if n.delay == Some(RESULT_ENV_FAILED) || n.speed == Some(RESULT_ENV_FAILED as f64) { env_e += 1; }
            if n.delay == Some(RESULT_UNSUPPORTED) || n.speed == Some(RESULT_UNSUPPORTED as f64) { unsup += 1; }
        }
        let head = if vis != total { format!("当前筛选:{vis}/{total}") } else { format!("总:{total}") };
        format!("{head} | 延迟有效:{d_ok} | 速度有效:{s_ok} | GPT:{gpt} | Gemini:{gem} | 环境失败:{env_e} | 内核不支持:{unsup}")
    }

    fn sort_by_col(&mut self, col: usize) {
        if self.task_running() { return; }
        if self.sort_col == Some(col) { self.sort_desc = !self.sort_desc; }
        else { self.sort_col = Some(col); self.sort_desc = false; }

        let desc = self.sort_desc;
        let nodes = &self.nodes;
        self.order.sort_by(|&a, &b| {
            let (na, nb) = (&nodes[a], &nodes[b]);
            let ord = match col {
                0 => na.proto_type.cmp(&nb.proto_type),
                1 => na.name.to_lowercase().cmp(&nb.name.to_lowercase()),
                2 => na.server.to_lowercase().cmp(&nb.server.to_lowercase()),
                3 => na.port.cmp(&nb.port),
                4 => delay_sort_key(na.delay).cmp(&delay_sort_key(nb.delay)),
                5 => speed_sort_key(na.speed).total_cmp(&speed_sort_key(nb.speed)),
                _ => na.ai.to_lowercase().cmp(&nb.ai.to_lowercase()),
            };
            if desc { ord.reverse() } else { ord }
        });
        self.apply_filters();
        self.mark_dirty(true);
    }

    fn import_text(&mut self, text: &str, ctx: &egui::Context) {
        if self.task_running() || text.trim().is_empty() { return; }
        let (parsed, providers, stats) = parse_content_to_nodes(text, self.skip_cert_verify);
        self.last_stats = Some(stats.clone());
        if !parsed.is_empty() {
            self.nodes.extend(parsed);
            self.rebuild_order_and_filters();
            self.mark_dirty(true);
            self.status_text = format!("识别 {}/{} | 总计: {}", stats.parsed, stats.raw_records, self.nodes.len());
        } else if providers.is_empty() {
            self.status_text = format!("未识别到有效节点 (失败 {}, 不支持 {})", stats.invalid, stats.unsupported);
        }
        if !providers.is_empty() {
            self.provider_running = true;
            self.progress_val = 0.0;
            self.status_text = format!("检测到 {} 个 proxy-providers，正在并发拉取...", providers.len());
            self.engine.start_providers(providers, self.skip_cert_verify, self.active_import_proxy(), ctx.clone());
        }
    }

    fn start_task(&mut self, mode: &str, selected_only: bool, ctx: &egui::Context) {
        if self.running_mode.is_some() {
            self.engine.cancel();
            self.status_text = "正在停止测试并清理内核进程...".into();
            return;
        }
        if self.task_running() || self.nodes.is_empty() { return; }

        let d_core = core_key(self.delay_core_idx).to_string();
        let dl_core = core_key(self.dl_core_idx).to_string();
        if matches!(mode, "delay" | "auto") && !std::path::Path::new(&self.delay_core_path).exists() {
            self.status_text = format!("缺少测延迟内核: {}", self.delay_core_path);
            return;
        }
        if matches!(mode, "speed" | "ai" | "auto") && !std::path::Path::new(&self.dl_core_path).exists() {
            self.status_text = format!("缺少测速/AI内核: {}", self.dl_core_path);
            return;
        }

        let indices: Vec<usize> = if selected_only {
            self.visible_indices.iter().copied().filter(|i| self.selected_nodes.contains(i)).collect()
        } else if matches!(mode, "speed" | "ai") {
            let ok_d: Vec<usize> = self.visible_indices.iter().copied()
                .filter(|&i| self.nodes[i].delay.map(|d| d > 0).unwrap_or(false)).collect();
            if ok_d.is_empty() { self.visible_indices.clone() } else { ok_d }
        } else {
            self.visible_indices.clone()
        };
        if indices.is_empty() { return; }

        for &i in &indices {
            if matches!(mode, "delay" | "auto") { self.nodes[i].delay = None; self.nodes[i].delay_err.clear(); self.nodes[i].err_tip.clear(); }
            if matches!(mode, "speed" | "auto") { self.nodes[i].speed = None; self.nodes[i].speed_err.clear(); }
            if matches!(mode, "ai" | "auto") { self.nodes[i].ai.clear(); self.nodes[i].ai_err.clear(); }
        }

        self.running_mode = Some(mode.to_string());
        self.progress_val = 0.0;
        self.engine.start_probe(
            self.nodes.clone(),
            ProbeConfig {
                mode: mode.to_string(),
                delay_core: d_core,
                delay_exe: self.delay_core_path.clone(),
                dl_core,
                dl_exe: self.dl_core_path.clone(),
                indices,
                delay_url: self.delay_url.clone(),
                dl_url: self.dl_url.clone(),
                timeout_ms: self.timeout_ms(),
                delay_threads: self.delay_threads(),
                dl_threads: self.dl_threads(),
                default_insecure: self.skip_cert_verify,
            },
            ctx.clone(),
        );
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        let events = self.engine.drain_events();
        if events.is_empty() { return; }
        for ev in events {
            match ev {
                ProbeEvent::Delay { idx, delay, err } => {
                    if let Some(n) = self.nodes.get_mut(idx) { n.delay = Some(delay); n.delay_err = err.clone(); n.err_tip = err; }
                }
                ProbeEvent::Speed { idx, speed, err } => {
                    if let Some(n) = self.nodes.get_mut(idx) { n.speed = Some(speed); n.speed_err = err; }
                }
                ProbeEvent::Ai { idx, ai, err } => {
                    if let Some(n) = self.nodes.get_mut(idx) { n.ai = ai; n.ai_err = err; }
                }
                ProbeEvent::Step { done, total, ok } => {
                    self.progress_val = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                    self.status_text = format!("正在测试: {done} / {total} | 有效: {ok} 个");
                }
                ProbeEvent::AutoStep { d_done, total, d_ok, s_done, s_ok, a_done, gpt_ok, gem_ok } => {
                    self.progress_val = if total > 0 { d_done as f32 / total as f32 } else { 0.0 };
                    self.status_text = format!("自动检测... 延迟:{d_done}/{total}(通{d_ok}) | 测速:{s_done}/{d_ok}(有效{s_ok}) | AI:{a_done}/{s_ok}(GPT:{gpt_ok} Gem:{gem_ok})");
                }
                ProbeEvent::UrlFetched { text } => {
                    self.url_importing = false;
                    self.import_text(&text, ctx);
                }
                ProbeEvent::UrlError { err } => {
                    self.url_importing = false;
                    self.status_text = format!("订阅下载失败: {err}");
                }
                ProbeEvent::ProviderStep { done, total, name } => {
                    self.progress_val = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                    self.status_text = format!("拉取订阅集 ({done}/{total}): {name}");
                }
                ProbeEvent::ProviderDone { nodes, ok_cnt, fail_cnt, errors } => {
                    self.provider_running = false;
                    let added = nodes.len();
                    if added > 0 {
                        self.nodes.extend(nodes);
                        self.rebuild_order_and_filters();
                        self.mark_dirty(true);
                    }
                    self.status_text = format!("订阅集完成（成功{ok_cnt}/失败{fail_cnt}），新增 {added} 节点 | 异常: {}", errors.len());
                }
                ProbeEvent::SaveDone { ok, count, gen, err } => {
                    self.saving = false;
                    if ok {
                        if self.save_gen == gen { self.mark_dirty(false); }
                        self.status_text = format!("已保存 {count} 个节点到 session_data.json");
                        if self.allow_close_now { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                    } else {
                        self.allow_close_now = false;
                        self.status_text = format!("保存失败: {err}");
                    }
                }
                ProbeEvent::Done { msg } => {
                    self.running_mode = None;
                    self.mark_dirty(true);
                    self.apply_filters();
                    self.status_text = format!("{msg} | {}", self.summary_text());
                }
            }
        }
    }

    fn collect_settings(&self) -> HashMap<String, Value> {
        let mut s = HashMap::new();
        s.insert("delay_core_idx".into(), Value::from(self.delay_core_idx));
        s.insert("delay_core_path".into(), Value::String(self.delay_core_path.clone()));
        s.insert("dl_core_idx".into(), Value::from(self.dl_core_idx));
        s.insert("dl_core_path".into(), Value::String(self.dl_core_path.clone()));
        s.insert("use_import_proxy".into(), Value::Bool(self.use_import_proxy));
        s.insert("import_proxy_url".into(), Value::String(self.import_proxy_url.clone()));
        s.insert("insecure".into(), Value::Bool(self.skip_cert_verify));
        s.insert("timeout".into(), Value::from(self.timeout_ms()));
        s.insert("threads".into(), Value::from(self.delay_threads()));
        s.insert("dl_threads".into(), Value::from(self.dl_threads()));
        s.insert("delay_url".into(), Value::String(self.delay_url.clone()));
        s.insert("dl_url".into(), Value::String(self.dl_url.clone()));
        s
    }

    fn save_session(&mut self, ctx: &egui::Context) {
        if self.saving { return; }
        self.saving = true;
        self.status_text = format!("正在后台保存 {} 个节点...", self.nodes.len());
        let ordered: Vec<NodeRecord> = self.order.iter().filter_map(|&i| self.nodes.get(i).cloned()).collect();
        self.engine.spawn_save_session(self.session_file.clone(), self.collect_settings(), ordered, self.save_gen, ctx.clone());
    }

    fn load_session(&mut self) {
        match load_session_file(&self.session_file) {
            Ok((s, nodes, bak, skipped, migrated)) => {
                if let Some(v) = s.get("delay_core_idx").and_then(Value::as_u64) { self.delay_core_idx = (v as usize).min(2); }
                if let Some(v) = s.get("delay_core_path").and_then(Value::as_str) { self.delay_core_path = v.into(); }
                if let Some(v) = s.get("dl_core_idx").and_then(Value::as_u64) { self.dl_core_idx = (v as usize).min(2); }
                if let Some(v) = s.get("dl_core_path").and_then(Value::as_str) { self.dl_core_path = v.into(); }
                if let Some(v) = s.get("use_import_proxy").and_then(Value::as_bool) { self.use_import_proxy = v; }
                if let Some(v) = s.get("import_proxy_url").and_then(Value::as_str) { self.import_proxy_url = v.into(); }
                if let Some(v) = s.get("insecure").and_then(Value::as_bool) { self.skip_cert_verify = v; }
                if let Some(v) = s.get("timeout").and_then(Value::as_u64) { self.timeout_str = v.to_string(); }
                if let Some(v) = s.get("threads").and_then(Value::as_u64) { self.delay_threads_str = v.to_string(); }
                if let Some(v) = s.get("dl_threads").and_then(Value::as_u64) { self.dl_threads_str = v.to_string(); }
                if let Some(v) = s.get("delay_url").and_then(Value::as_str) { self.delay_url = v.into(); }
                if let Some(v) = s.get("dl_url").and_then(Value::as_str) { self.dl_url = v.into(); }
                self.nodes = nodes;
                self.rebuild_order_and_filters();
                self.mark_dirty(false);
                if !self.nodes.is_empty() {
                    self.status_text = format!("已恢复 {} 个节点{}{}{}",
                        self.nodes.len(),
                        if bak { "（从 .bak 恢复）" } else { "" },
                        if skipped > 0 { format!("（跳过{skipped}条无效）") } else { String::new() },
                        if migrated > 0 { format!("（迁移{migrated}条）") } else { String::new() },
                    );
                }
            }
            Err(e) => { self.status_text = format!("加载会话失败: {e}"); }
        }
    }

    fn export_usable_clipboard(&mut self, ctx: &egui::Context) {
        let sp_ok: Vec<usize> = self.visible_indices.iter().copied().filter(|&i| self.nodes[i].speed.map(|s| s > 0.0).unwrap_or(false)).collect();
        let d_ok: Vec<usize> = self.visible_indices.iter().copied().filter(|&i| self.nodes[i].delay.map(|d| d > 0).unwrap_or(false)).collect();
        let has_tested = self.visible_indices.iter().any(|&i| self.nodes[i].delay.is_some() || self.nodes[i].speed.is_some());
        let target = if !sp_ok.is_empty() { sp_ok } else if !d_ok.is_empty() { d_ok } else if !has_tested { self.visible_indices.clone() } else { vec![] };
        let links: Vec<String> = target.iter().map(|&i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
        if links.is_empty() {
            self.status_text = "没有可复制的可用节点链接".into();
        } else {
            ctx.copy_text(links.join("\n"));
            self.status_text = format!("已复制 {} 条可用链接到剪贴板", links.len());
        }
    }

    fn export_selected_file(&mut self) {
        let sel: Vec<usize> = self.visible_indices.iter().copied().filter(|i| self.selected_nodes.contains(i)).collect();
        if sel.is_empty() {
            self.status_text = "请先在表格中选择要导出的节点".into();
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("clash_config.yaml")
            .add_filter("Clash 配置 (*.yaml *.yml)", &["yaml", "yml"])
            .add_filter("明文链接 (*.txt)", &["txt"])
            .add_filter("Base64 订阅 (*.b64.txt)", &["b64"])
            .save_file()
        else { return; };

        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        let (content, count) = if ext == "yaml" || ext == "yml" {
            let (txt, cnt, _) = export_clash_yaml_text(&sel, &self.nodes);
            (txt, cnt)
        } else {
            let links: Vec<String> = sel.iter().map(|&i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
            let cnt = links.len();
            let raw = links.join("\n");
            (if ext == "b64" { base64_encode(&raw) } else { raw }, cnt)
        };
        if count == 0 {
            self.status_text = "所选节点均无法导出".into();
            return;
        }
        match std::fs::write(&path, content) {
            Ok(()) => self.status_text = format!("已导出 {count} 个节点到 {}", path.display()),
            Err(e) => self.status_text = format!("导出失败: {e}"),
        }
    }

    fn delete_selected(&mut self) {
        if self.task_running() || self.selected_nodes.is_empty() { return; }
        let del_set = self.selected_nodes.clone();
        let _dep_warn = count_dependent_nodes(&self.nodes, &del_set);
        let mut new_nodes = Vec::with_capacity(self.nodes.len());
        for &orig_idx in &self.order {
            if !del_set.contains(&orig_idx) {
                new_nodes.push(self.nodes[orig_idx].clone());
            }
        }
        let removed = self.nodes.len() - new_nodes.len();
        self.nodes = new_nodes;
        self.selected_nodes.clear();
        self.rebuild_order_and_filters();
        self.mark_dirty(true);
        self.status_text = format!("已删除 {removed} 个节点");
    }
}

trait DrainCompat<T> {
    fn drain_filter_compat(&mut self) -> Vec<T>;
}
impl<T: Clone> DrainCompat<T> for BTreeSet<T> {
    fn drain_filter_compat(&mut self) -> Vec<T> {
        let v: Vec<T> = self.iter().cloned().collect();
        self.clear();
        v
    }
}

fn delay_sort_key(d: Option<i64>) -> i64 {
    match d {
        None => 999997,
        Some(RESULT_CONFIG_INVALID) => 999999,
        Some(RESULT_ENV_FAILED) => 999996,
        Some(RESULT_UNSUPPORTED) => 999995,
        Some(RESULT_DEP_MISSING) => 999994,
        Some(n) if n < 0 => 999998,
        Some(n) => n,
    }
}

fn speed_sort_key(s: Option<f64>) -> f64 {
    match s {
        None => -1.0,
        Some(n) if n as i64 == RESULT_CONFIG_INVALID => -3.0,
        Some(n) if n as i64 == RESULT_ENV_FAILED => -4.0,
        Some(n) if n as i64 == RESULT_UNSUPPORTED => -5.0,
        Some(n) if n as i64 == RESULT_DEP_MISSING => -6.0,
        Some(n) if n < 0.0 => -2.0,
        Some(n) => n,
    }
}

fn format_delay_cell(d: Option<i64>) -> (String, Option<Color32>) {
    match d {
        None => ("未测速".into(), None),
        Some(RESULT_CONFIG_INVALID) => ("配置无效".into(), Some(Color32::GRAY)),
        Some(RESULT_ENV_FAILED) => ("环境失败".into(), Some(Color32::from_rgb(170, 125, 0))),
        Some(RESULT_UNSUPPORTED) => ("内核不支持".into(), Some(Color32::from_rgb(0, 130, 140))),
        Some(RESULT_DEP_MISSING) => ("缺少前置".into(), Some(Color32::from_rgb(140, 0, 140))),
        Some(n) if n < 0 => ("超时".into(), Some(Color32::from_rgb(200, 40, 40))),
        Some(n) => (format!("{n} ms"), Some(Color32::from_rgb(0, 115, 0))),
    }
}

fn format_speed_cell(s: Option<f64>) -> (String, Option<Color32>) {
    match s {
        None => (String::new(), None),
        Some(n) if n as i64 == RESULT_CONFIG_INVALID => ("配置无效".into(), Some(Color32::GRAY)),
        Some(n) if n as i64 == RESULT_ENV_FAILED => ("环境失败".into(), Some(Color32::from_rgb(170, 125, 0))),
        Some(n) if n as i64 == RESULT_UNSUPPORTED => ("内核不支持".into(), Some(Color32::from_rgb(0, 130, 140))),
        Some(n) if n as i64 == RESULT_DEP_MISSING => ("缺少前置".into(), Some(Color32::from_rgb(140, 0, 140))),
        Some(n) if n < 0.0 => ("失败".into(), Some(Color32::from_rgb(200, 40, 40))),
        Some(n) if n < 1.0 => (format!("{:.1} KB/s", n * 1024.0), Some(Color32::from_rgb(0, 75, 175))),
        Some(n) => (format!("{n:.2} MB/s"), Some(Color32::from_rgb(0, 75, 175))),
    }
}

impl eframe::App for NodesCatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| eprintln!("[5] 进入第一帧 update()"));
        self.poll_events(ctx);

        if self.last_title_dirty != Some(self.is_dirty) {
            self.last_title_dirty = Some(self.is_dirty);
            let title = format!("NodesCatch Pro (Rust){}", if self.is_dirty { " *" } else { "" });
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        let wants_kb = ctx.wants_keyboard_input();
        let (close_req, pasted_text, do_delete, do_save, do_copy) = ctx.input(|i| {
            let close = i.viewport().close_requested();
            let mut paste = None;
            if !wants_kb {
                for ev in &i.events {
                    if let egui::Event::Paste(t) = ev {
                        paste = Some(t.clone());
                    }
                }
            }
            let del = !wants_kb && i.key_pressed(egui::Key::Delete);
            let save = !wants_kb && i.modifiers.ctrl && i.key_pressed(egui::Key::S);
            let copy = !wants_kb && i.modifiers.ctrl && i.key_pressed(egui::Key::C);
            (close, paste, del, save, copy)
        });

        if close_req && !self.allow_close_now && self.is_dirty {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_exit_dialog = true;
        }
        if let Some(t) = pasted_text { self.import_text(&t, ctx); }
        if do_delete { self.delete_selected(); }
        if do_save { self.save_session(ctx); }
        if do_copy && !self.selected_nodes.is_empty() {
            let links: Vec<String> = self.visible_indices.iter().copied()
                .filter(|i| self.selected_nodes.contains(i))
                .map(|i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
            if !links.is_empty() {
                ctx.copy_text(links.join("\n"));
                self.status_text = format!("已复制 {} 条选中节点链接", links.len());
            }
        }

        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            let running = self.task_running();
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!running, egui::Button::new("粘贴导入 (Ctrl+V)")).clicked() {
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        if let Ok(t) = cb.get_text() { self.import_text(&t, ctx); }
                    }
                }
                if ui.add_enabled(!running, egui::Button::new("订阅导入")).clicked() {
                    self.url_input.clear();
                    self.show_url_dialog = true;
                }
                if ui.add_enabled(!running, egui::Button::new("文件导入")).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("Text/YAML", &["txt", "yaml", "yml"]).pick_file() {
                        if let Ok(bytes) = std::fs::read(&path) {
                            match decode_subscription_bytes(&bytes, "") {
                                Ok(t) => self.import_text(&t, ctx),
                                Err(e) => self.status_text = e,
                            }
                        }
                    }
                }
                if ui.add_enabled(!running, egui::Button::new("去重")).clicked() {
                    let vis = self.visible_indices.clone();
                    let rm = deduplicate_nodes(&mut self.nodes, &vis);
                    if rm > 0 { self.selected_nodes.clear(); self.rebuild_order_and_filters(); self.mark_dirty(true); }
                    self.status_text = format!("去重完成（移除 {rm} 个重复节点）");
                }
                if ui.add_enabled(!running, egui::Button::new("删除失效")).clicked() {
                    let vis = self.visible_indices.clone();
                    let (t_rm, c_rm) = remove_invalid_nodes(&mut self.nodes, &vis);
                    let rm = t_rm + c_rm;
                    if rm > 0 { self.selected_nodes.clear(); self.rebuild_order_and_filters(); self.mark_dirty(true); }
                    self.status_text = format!("已移除 {rm} 个失效节点（超时 {t_rm}, 配置无效 {c_rm}）");
                }
                if ui.add_enabled(!running, egui::Button::new("清空")).clicked() {
                    let vis_set: HashSet<usize> = self.visible_indices.iter().copied().collect();
                    if vis_set.len() == self.nodes.len() {
                        self.nodes.clear();
                    } else {
                        let mut i = 0;
                        self.nodes.retain(|_| { let keep = !vis_set.contains(&i); i += 1; keep });
                    }
                    self.selected_nodes.clear();
                    self.rebuild_order_and_filters();
                    self.mark_dirty(true);
                }
                if ui.button("复制可用").clicked() { self.export_usable_clipboard(ctx); }
                if ui.button("导出文件").clicked() { self.export_selected_file(); }
                if ui.add_enabled(!self.saving, egui::Button::new(RichText::new(if self.saving { "保存中..." } else { "保存配置与内容" }).strong().color(Color32::from_rgb(11, 94, 215)))).clicked() {
                    self.save_session(ctx);
                }
                if ui.add_enabled(!running, egui::Button::new("参数设置")).clicked() { self.show_settings_dialog = true; }

                if ui.add_enabled(!running, egui::Checkbox::new(&mut self.skip_cert_verify, "跳过证书验证")).changed() {
                    self.mark_dirty(true);
                }

                ui.separator();
                for (m, label, col) in [
                    ("delay", "延迟测试", None),
                    ("speed", "下载速度测试", None),
                    ("ai", "检测GPT/Gemini", None),
                    ("auto", "一键自动检测", Some(Color32::from_rgb(25, 135, 84))),
                ] {
                    let is_this = self.running_mode.as_deref() == Some(m);
                    let enabled = !running || is_this;
                    let text = if is_this { "停止测试" } else { label };
                    let rt = match col {
                        Some(c) if !is_this => RichText::new(text).strong().color(c),
                        _ => RichText::new(text),
                    };
                    if ui.add_enabled(enabled, egui::Button::new(rt)).clicked() {
                        self.start_task(m, false, ctx);
                    }
                }
            });

            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!running, |ui| {
                    ui.label("延迟内核:");
                    let prev = self.delay_core_idx;
                    egui::ComboBox::from_id_salt("d_core").width(80.0).selected_text(CORES[self.delay_core_idx]).show_ui(ui, |ui| {
                        for (i, &c) in CORES.iter().enumerate() { ui.selectable_value(&mut self.delay_core_idx, i, c); }
                    });
                    if prev != self.delay_core_idx {
                        let k = core_key(self.delay_core_idx);
                        self.delay_core_path = self.custom_delay_paths.get(k).cloned().unwrap_or_else(|| default_core_path(&self.app_dir, k));
                        self.mark_dirty(true);
                    }

                    ui.label("测速内核:");
                    let prev_dl = self.dl_core_idx;
                    egui::ComboBox::from_id_salt("dl_core").width(80.0).selected_text(CORES[self.dl_core_idx]).show_ui(ui, |ui| {
                        for (i, &c) in CORES.iter().enumerate() { ui.selectable_value(&mut self.dl_core_idx, i, c); }
                    });
                    if prev_dl != self.dl_core_idx {
                        let k = core_key(self.dl_core_idx);
                        self.dl_core_path = self.custom_dl_paths.get(k).cloned().unwrap_or_else(|| default_core_path(&self.app_dir, k));
                        self.mark_dirty(true);
                    }
                });

                ui.label("超时(ms):");
                ui.add(egui::TextEdit::singleline(&mut self.timeout_str).desired_width(48.0));
                ui.label("延迟并发:");
                ui.add(egui::TextEdit::singleline(&mut self.delay_threads_str).desired_width(38.0));
                ui.label("下载并发:");
                ui.add(egui::TextEdit::singleline(&mut self.dl_threads_str).desired_width(38.0));

                ui.separator();
                let mut filter_changed = false;
                ui.label("协议:");
                let prev_p = self.filter_proto.clone();
                egui::ComboBox::from_id_salt("f_proto").width(85.0).selected_text(&self.filter_proto).show_ui(ui, |ui| {
                    for p in &self.proto_options { ui.selectable_value(&mut self.filter_proto, p.clone(), p); }
                });
                if prev_p != self.filter_proto { filter_changed = true; }

                ui.label("名称:");
                if ui.add(egui::TextEdit::singleline(&mut self.filter_name).desired_width(90.0).hint_text("名称...")).changed() { filter_changed = true; }
                ui.label("地址:");
                if ui.add(egui::TextEdit::singleline(&mut self.filter_server).desired_width(95.0).hint_text("地址...")).changed() { filter_changed = true; }
                ui.label("端口:");
                if ui.add(egui::TextEdit::singleline(&mut self.filter_port).desired_width(68.0).hint_text("端口...")).changed() { filter_changed = true; }

                ui.label("状态:");
                let prev_st = self.filter_status.clone();
                egui::ComboBox::from_id_salt("f_status").width(90.0).selected_text(&self.filter_status).show_ui(ui, |ui| {
                    for &st in STATUS_FILTERS { ui.selectable_value(&mut self.filter_status, st.to_string(), st); }
                });
                if prev_st != self.filter_status { filter_changed = true; }

                if ui.button("重置筛选").clicked() {
                    self.filter_proto = "全部协议".into();
                    self.filter_name.clear();
                    self.filter_server.clear();
                    self.filter_port.clear();
                    self.filter_status = "全部状态".into();
                    filter_changed = true;
                }
                if filter_changed { self.apply_filters(); }
                ui.label(format!("显示: {}/{}", self.visible_indices.len(), self.nodes.len()));
            });
            ui.add_space(3.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let lbl = ui.add(egui::Label::new(&self.status_text).sense(egui::Sense::click()));
                if lbl.double_clicked() {
                    if let Some(st) = &self.last_stats {
                        let txt = serde_json::to_string_pretty(st).unwrap_or_default();
                        self.show_detail_dialog = Some(("导入诊断报告".into(), txt));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(egui::ProgressBar::new(self.progress_val).desired_width(240.0).show_percentage());
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            let headers = ["#", "协议", "节点名称", "服务器地址", "端口", "延迟 (ms)", "下载速度", "AI 解锁 (GPT/Gemini)"];
            let mut click_sort: Option<usize> = None;
            let mut ctx_action: Option<(String, usize)> = None;
            let vis_len = self.visible_indices.len();
            let running = self.task_running();

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(50.0).at_least(36.0))
                .column(Column::initial(80.0))
                .column(Column::initial(220.0))
                .column(Column::initial(180.0))
                .column(Column::initial(65.0))
                .column(Column::initial(95.0))
                .column(Column::initial(100.0))
                .column(Column::remainder().at_least(180.0))
                .header(24.0, |mut header| {
                    for (col_i, h) in headers.iter().enumerate() {
                        header.col(|ui| {
                            if col_i == 0 {
                                ui.strong(*h);
                            } else {
                                let data_col = col_i - 1;
                                let arrow = if self.sort_col == Some(data_col) {
                                    if self.sort_desc { " ▼" } else { " ▲" }
                                } else { "" };
                                if ui.button(RichText::new(format!("{h}{arrow}")).strong()).clicked() {
                                    click_sort = Some(data_col);
                                }
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(24.0, vis_len, |mut row| {
                        let vis_row = row.index();
                        let node_idx = self.visible_indices[vis_row];
                        let n = &self.nodes[node_idx];
                        let selected = self.selected_nodes.contains(&node_idx);
                        row.set_selected(selected);

                        let dialer = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
                        let proto_s = if !dialer.is_empty() { format!("{}(链)", n.proto_type.to_ascii_uppercase()) }
                        else { n.proto_type.to_ascii_uppercase() };
                        let srv_s = if !dialer.is_empty() { format!("{} (经 {dialer})", n.server) } else { n.server.clone() };
                        let (d_txt, d_col) = format_delay_cell(n.delay);
                        let (s_txt, s_col) = format_speed_cell(n.speed);
                        let ai_col = if n.ai.contains("GPT✓") && n.ai.contains("Gemini✓") { Some(Color32::from_rgb(0, 115, 0)) }
                        else if n.ai.contains('✓') { Some(Color32::from_rgb(0, 75, 175)) }
                        else if !n.ai.is_empty() { Some(Color32::from_rgb(200, 40, 40)) }
                        else { None };

                        row.col(|ui| { ui.label((vis_row + 1).to_string()); });
                        row.col(|ui| { ui.label(proto_s); });
                        row.col(|ui| { ui.label(&n.name); });
                        row.col(|ui| { ui.label(srv_s); });
                        row.col(|ui| { ui.label(n.port.to_string()); });
                        row.col(|ui| {
                            let rt = d_col.map(|c| RichText::new(&d_txt).color(c)).unwrap_or_else(|| RichText::new(&d_txt));
                            let r = ui.label(rt);
                            if !n.delay_err.is_empty() { r.on_hover_text(&n.delay_err); }
                        });
                        row.col(|ui| {
                            let rt = s_col.map(|c| RichText::new(&s_txt).color(c)).unwrap_or_else(|| RichText::new(&s_txt));
                            let r = ui.label(rt);
                            if !n.speed_err.is_empty() { r.on_hover_text(&n.speed_err); }
                        });
                        row.col(|ui| {
                            let rt = ai_col.map(|c| RichText::new(&n.ai).color(c)).unwrap_or_else(|| RichText::new(&n.ai));
                            ui.label(rt);
                        });

                        let resp = row.response();
                        if resp.clicked() {
                            let mods = ctx.input(|i| i.modifiers);
                            if mods.shift {
                                if let Some(anchor) = self.last_clicked_vis_row {
                                    let (a, b) = (anchor.min(vis_row), anchor.max(vis_row));
                                    if !mods.ctrl { self.selected_nodes.clear(); }
                                    for r_i in a..=b { self.selected_nodes.insert(self.visible_indices[r_i]); }
                                }
                            } else if mods.ctrl {
                                if selected { self.selected_nodes.remove(&node_idx); }
                                else { self.selected_nodes.insert(node_idx); }
                                self.last_clicked_vis_row = Some(vis_row);
                            } else {
                                self.selected_nodes.clear();
                                self.selected_nodes.insert(node_idx);
                                self.last_clicked_vis_row = Some(vis_row);
                            }
                        }
                        if resp.secondary_clicked() && !selected {
                            self.selected_nodes.clear();
                            self.selected_nodes.insert(node_idx);
                            self.last_clicked_vis_row = Some(vis_row);
                        }
                        resp.context_menu(|ui| {
                            if ui.button("复制选中节点链接").clicked() { ctx_action = Some(("copy".into(), node_idx)); ui.close_menu(); }
                            if ui.add_enabled(!running, egui::Button::new("对选中节点测延迟")).clicked() { ctx_action = Some(("delay".into(), node_idx)); ui.close_menu(); }
                            if ui.add_enabled(!running, egui::Button::new("对选中节点测速")).clicked() { ctx_action = Some(("speed".into(), node_idx)); ui.close_menu(); }
                            if ui.add_enabled(!running, egui::Button::new("对选中节点检测GPT/Gemini")).clicked() { ctx_action = Some(("ai".into(), node_idx)); ui.close_menu(); }
                            if ui.add_enabled(!running, egui::Button::new("对选中节点一键自动检测")).clicked() { ctx_action = Some(("auto".into(), node_idx)); ui.close_menu(); }
                            ui.separator();
                            if ui.add_enabled(!running && self.selected_nodes.len() == 1, egui::Button::new("编辑节点信息")).clicked() { ctx_action = Some(("edit".into(), node_idx)); ui.close_menu(); }
                            if ui.button("查看节点详情 / 报错信息").clicked() { ctx_action = Some(("detail".into(), node_idx)); ui.close_menu(); }
                            ui.separator();
                            if ui.add_enabled(!running, egui::Button::new("删除选中节点 (Delete)")).clicked() { ctx_action = Some(("del".into(), node_idx)); ui.close_menu(); }
                        });
                    });
                });

            if let Some(col) = click_sort {
                self.sort_by_col(col);
            }
            if let Some((act, node_idx)) = ctx_action {
                match act.as_str() {
                    "copy" => {
                        let links: Vec<String> = self.visible_indices.iter().copied()
                            .filter(|i| self.selected_nodes.contains(i))
                            .map(|i| get_node_share_link(&self.nodes[i]))
                            .filter(|l| !l.is_empty())
                            .collect();
                        if links.is_empty() {
                            let hint = self.nodes.get(node_idx).map(explain_share_link_skip).unwrap_or_default();
                            self.status_text = format!("选中的节点无法生成分享链接：{hint}");
                        } else {
                            ctx.copy_text(links.join("\n"));
                            self.status_text = format!("已复制 {} 条选中节点链接", links.len());
                        }
                    }
                    "delay" | "speed" | "ai" | "auto" => self.start_task(&act, true, ctx),
                    "edit" => {
                        if let Some(n) = self.nodes.get(node_idx) {
                            let json_text = serde_json::to_string_pretty(n).unwrap_or_default();
                            self.show_editor_dialog = Some((node_idx, json_text, String::new()));
                        }
                    }
                    "detail" => {
                        if let Some(n) = self.nodes.get(node_idx) {
                            let mut info = format!("名称: {}\n协议: {}\n地址: {}:{}\n", n.name, n.proto_type, n.server, n.port);
                            let sl = get_node_share_link(n);
                            if !sl.is_empty() { info.push_str(&format!("分享链接: {sl}\n")); }
                            if !n.delay_err.is_empty() { info.push_str(&format!("\n【延迟报错】:\n{}\n", n.delay_err)); }
                            if !n.speed_err.is_empty() { info.push_str(&format!("\n【测速报错】:\n{}\n", n.speed_err)); }
                            if !n.ai_err.is_empty() { info.push_str(&format!("\n【AI检测报错】:\n{}\n", n.ai_err)); }
                            info.push_str(&format!("\n解析字典:\n{}", serde_json::to_string_pretty(&n.proxy_dict).unwrap_or_default()));
                            self.show_detail_dialog = Some((format!("节点详情 - {}", n.name), info));
                        }
                    }
                    "del" => self.delete_selected(),
                    _ => {}
                }
            }
        });

        if self.show_url_dialog {
            let mut open = true;
            egui::Window::new("订阅导入").open(&mut open).collapsible(false).resizable(false).show(ctx, |ui| {
                ui.label("请输入订阅链接 (http/https):");
                ui.add(egui::TextEdit::singleline(&mut self.url_input).desired_width(460.0));
                ui.horizontal(|ui| {
                    if ui.button("确定导入").clicked() {
                        let u = self.url_input.trim().to_string();
                        if !u.is_empty() {
                            self.url_importing = true;
                            self.status_text = "正在后台下载订阅...".into();
                            self.engine.start_url_fetch(u, self.active_import_proxy(), ctx.clone());
                            self.show_url_dialog = false;
                        }
                    }
                    if ui.button("取消").clicked() { self.show_url_dialog = false; }
                });
            });
            if !open { self.show_url_dialog = false; }
        }

        if self.show_settings_dialog {
            let mut open = true;
            egui::Window::new("参数与内核设置").open(&mut open).collapsible(false).min_width(580.0).show(ctx, |ui| {
                egui::Grid::new("settings_grid").num_columns(3).spacing([8.0, 8.0]).show(ui, |ui| {
                    ui.label("软件代理:");
                    ui.checkbox(&mut self.use_import_proxy, "拉取订阅时使用代理");
                    ui.add(egui::TextEdit::singleline(&mut self.import_proxy_url).desired_width(240.0));
                    ui.end_row();

                    ui.label("测延迟内核:");
                    ui.add(egui::TextEdit::singleline(&mut self.delay_core_path).desired_width(340.0));
                    if ui.button("浏览...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                            self.delay_core_path = p.to_string_lossy().into_owned();
                            self.custom_delay_paths.insert(core_key(self.delay_core_idx).into(), self.delay_core_path.clone());
                        }
                    }
                    ui.end_row();

                    ui.label("测下载/AI内核:");
                    ui.add(egui::TextEdit::singleline(&mut self.dl_core_path).desired_width(340.0));
                    if ui.button("浏览...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                            self.dl_core_path = p.to_string_lossy().into_owned();
                            self.custom_dl_paths.insert(core_key(self.dl_core_idx).into(), self.dl_core_path.clone());
                        }
                    }
                    ui.end_row();

                    ui.label("延迟测试 URL:");
                    ui.add(egui::TextEdit::singleline(&mut self.delay_url).desired_width(400.0));
                    ui.label("");
                    ui.end_row();

                    ui.label("下载测速 URL:");
                    ui.add(egui::TextEdit::singleline(&mut self.dl_url).desired_width(400.0));
                    ui.label("");
                    ui.end_row();
                });
                ui.add_space(6.0);
                if ui.button("完成").clicked() {
                    self.mark_dirty(true);
                    self.show_settings_dialog = false;
                }
            });
            if !open { self.show_settings_dialog = false; }
        }

        if let Some((title, content)) = self.show_detail_dialog.take() {
            let mut open = true;
            let mut keep_open = true;
            egui::Window::new(&title).open(&mut open).default_size([620.0, 460.0]).show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                    let mut view_txt = content.clone();
                    ui.add(egui::TextEdit::multiline(&mut view_txt).desired_width(f32::INFINITY).code_editor());
                });
                ui.horizontal(|ui| {
                    if ui.button("复制全部内容").clicked() { ctx.copy_text(content.clone()); }
                    if ui.button("关闭").clicked() { keep_open = false; }
                });
            });
            if open && keep_open {
                self.show_detail_dialog = Some((title, content));
            }
        }

        if let Some((node_idx, mut json_text, mut err_msg)) = self.show_editor_dialog.take() {
            let mut open = true;
            let mut keep_open = true;
            egui::Window::new("编辑节点全部信息 (JSON)").open(&mut open).default_size([700.0, 560.0]).show(ctx, |ui| {
                if !err_msg.is_empty() {
                    ui.label(RichText::new(&err_msg).color(Color32::from_rgb(200, 40, 40)));
                }
                egui::ScrollArea::vertical().max_height(460.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut json_text).desired_width(f32::INFINITY).code_editor());
                });
                ui.horizontal(|ui| {
                    if ui.button("保存").clicked() {
                        match serde_json::from_str::<NodeRecord>(&json_text) {
                            Ok(mut rec) => {
                                if rec.proto_type.trim().is_empty() || rec.server.trim().is_empty() || rec.port == 0 {
                                    err_msg = "协议、服务器或端口不能为空/0".into();
                                } else {
                                    rec.raw_link.clear();
                                    if let Some(slot) = self.nodes.get_mut(node_idx) {
                                        *slot = rec;
                                        self.rebuild_order_and_filters();
                                        self.mark_dirty(true);
                                    }
                                    keep_open = false;
                                }
                            }
                            Err(e) => err_msg = format!("JSON 格式错误: {e}"),
                        }
                    }
                    if ui.button("取消").clicked() { keep_open = false; }
                });
            });
            if open && keep_open {
                self.show_editor_dialog = Some((node_idx, json_text, err_msg));
            }
        }

        if self.confirm_exit_dialog {
            egui::Window::new("退出提示").collapsible(false).resizable(false).show(ctx, |ui| {
                ui.label("当前配置或节点内容尚未保存，是否保存后再退出？");
                ui.horizontal(|ui| {
                    if ui.button("保存并退出").clicked() {
                        self.confirm_exit_dialog = false;
                        self.allow_close_now = true;
                        self.save_session(ctx);
                    }
                    if ui.button("不保存直接退出").clicked() {
                        self.confirm_exit_dialog = false;
                        self.allow_close_now = true;
                        self.engine.cancel();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if ui.button("取消").clicked() {
                        self.confirm_exit_dialog = false;
                    }
                });
            });
        }

        static ONCE_END: std::sync::Once = std::sync::Once::new();
        ONCE_END.call_once(|| eprintln!("[5.9] 第一帧 update() 正常返回"));
    }

    fn on_exit(&mut self) {
        self.engine.cancel();
    }
}

fn main() -> eframe::Result<()> {
    eprintln!("[1] 进入 main");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1480.0, 760.0])
            .with_visible(true)
            .with_active(true),
        ..Default::default()
    };
    eprintln!("[2] 准备启动 eframe::run_native");
    let res = eframe::run_native(
        "NodesCatch Pro (Rust)",
        options,
        Box::new(|cc| {
            eprintln!("[3] 进入 App::new");
            Ok(Box::new(NodesCatchApp::new(cc)))
        }),
    );
    eprintln!("[4] eframe 退出: {:?}", res);
    res
}