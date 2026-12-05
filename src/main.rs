// 无论 debug/release 都隐藏 Windows 控制台窗口，避免双击启动时闪烁黑框
#![cfg_attr(windows, windows_subsystem = "windows")]

mod converter;
mod dedup;
mod model;
mod parser;
mod probe;
mod session;

use crate::converter::{explain_share_link_skip, export_clash_yaml_text, get_node_share_link};
use crate::dedup::{count_dependent_nodes, deduplicate_nodes};
use crate::model::{
    NodeRecord, ParseStats, ProviderItem, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING,
    RESULT_ENV_FAILED, RESULT_TIMEOUT, RESULT_UNSUPPORTED,
};
use crate::parser::{base64_encode, decode_subscription_bytes};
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
            // 优先用体积更小的等线/黑体，msyh.ttc 约 19MB，放到最后兜底
            r"C:\Windows\Fonts\Deng.ttf",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\msyhbd.ttc",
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
            "/usr/share/fonts/opentype/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
        ]
    };
    // 符号字体：补齐 ✓ ✗ 等中标/符号字符，避免显示成方框
    let symbol_candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\seguisym.ttf",
            r"C:\Windows\Fonts\seguiemj.ttf",
            r"C:\Windows\Fonts\arial.ttf",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/Apple Symbols.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    } else {
        &[
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    };

    let mut fonts = egui::FontDefinitions::default();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "cjk".to_owned());
            break;
        }
    }
    for path in symbol_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("symbols".to_owned(), egui::FontData::from_owned(bytes));
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                let list = fonts.families.entry(family).or_default();
                let pos = if list.first().map(|s| s == "cjk").unwrap_or(false) { 1 } else { 0 };
                list.insert(pos.min(list.len()), "symbols".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let mut v = egui::Visuals::light();
    v.panel_fill = Color32::from_rgb(244, 247, 251);
    v.window_fill = Color32::from_rgb(252, 253, 255);
    v.extreme_bg_color = Color32::WHITE;
    v.faint_bg_color = Color32::from_rgb(248, 250, 253);
    v.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0_f32, Color32::from_rgb(233, 238, 245));
    v.selection.bg_fill = Color32::from_rgb(179, 215, 255);
    v.selection.stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(45, 110, 185));
    v.hyperlink_color = Color32::from_rgb(11, 94, 215);
    v.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 16.0,
        spread: 0.0,
        color: Color32::from_black_alpha(36),
    };
    v.popup_shadow = v.window_shadow;
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = egui::Rounding::same(4.0);
    }
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(235, 240, 247);
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(188, 199, 213));
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(221, 234, 251);
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.2_f32, Color32::from_rgb(118, 159, 216));
    v.widgets.hovered.expansion = 1.0;
    v.widgets.active.weak_bg_fill = Color32::from_rgb(198, 218, 246);
    v.widgets.active.bg_stroke = egui::Stroke::new(1.2_f32, Color32::from_rgb(80, 124, 186));
    v.widgets.active.expansion = 0.5;
    v.striped = false;
    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 24.0;
    // 表格内不要把正文当成可选文本，避免鼠标变成文本光标、点击无法选中整行
    style.interaction.selectable_labels = false;
    style.text_styles = [
        (egui::TextStyle::Body, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Button, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Small, egui::FontId::proportional(12.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(13.0)),
        (egui::TextStyle::Heading, egui::FontId::proportional(16.0)),
    ]
    .into();
    ctx.set_style(style);
}

fn resolve_session_file(app_dir: &std::path::Path) -> PathBuf {
    let primary = app_dir.join("session_data.json");
    // 用一次真实写盘探测目录权限：安装到 Program Files 等只读目录时回退到用户数据目录
    let probe = app_dir.join(".nc_write_probe");
    let writable = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe)
        .map(|_| {
            let _ = std::fs::remove_file(&probe);
            true
        })
        .unwrap_or(false);
    if writable {
        return primary;
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    };
    match base {
        Some(base) => {
            let dir = base.join("NodesCatch");
            if std::fs::create_dir_all(&dir).is_ok() {
                dir.join("session_data.json")
            } else {
                primary
            }
        }
        None => primary,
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

/// 工具栏统一按钮样式：等宽、圆角、按语义着色；禁用时自动降为灰色。
fn toolbar_button(
    ui: &mut egui::Ui,
    enabled: bool,
    label: &str,
    w: f32,
    h: f32,
    fill: Color32,
    text_color: Color32,
) -> egui::Response {
    let (fill, text_color, stroke_color) = if enabled {
        let stroke = if fill.r() >= 245 && fill.g() >= 245 && fill.b() >= 245 {
            Color32::from_rgb(200, 208, 220)
        } else {
            fill.gamma_multiply(0.82)
        };
        (fill, text_color, stroke)
    } else {
        (
            Color32::from_rgb(240, 243, 248),
            Color32::from_rgb(160, 168, 180),
            Color32::from_rgb(214, 220, 230),
        )
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(13.0).color(text_color))
            .fill(fill)
            .stroke(egui::Stroke::new(1.0_f32, stroke_color))
            .rounding(egui::Rounding::same(6.0))
            .min_size(egui::vec2(w, h)),
    )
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
    parsing_import: bool,
    saving: bool,
    save_gen: u64,
    is_dirty: bool,
    progress_val: f32,
    status_text: String,
    status_until: Option<std::time::Instant>,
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
    /// 打开参数弹窗时的配置快照，用于“取消”回滚与脏状态判断
    settings_snapshot: Option<HashMap<String, Value>>,
    show_detail_dialog: Option<(String, String)>,
    show_editor_dialog: Option<(usize, String, String)>,
    detail_dialog_needs_focus: bool,
    editor_dialog_needs_focus: bool,
    confirm_exit_dialog: bool,
    confirm_delete_dialog: Option<ConfirmDeleteInfo>,  // P1 新增：删除确认对话框
    allow_close_now: bool,
    window_centered: bool,
}

/// P1 新增：删除确认对话框的信息结构
struct ConfirmDeleteInfo {
    action: String,       // "delete_selected" | "delete_invalid" | "clear"
    affected: usize,      // 将删除的节点数
    dependent: usize,     // 依赖这些节点的节点数
    indices: Vec<usize>,  // 弹窗打开时锁定的节点索引快照
}

impl NodesCatchApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        load_system_cjk_font(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);
        let app_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        let session_file = resolve_session_file(&app_dir);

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
            parsing_import: false,
            saving: false,
            save_gen: 0,
            is_dirty: false,
            progress_val: 0.0,
            status_text: "就绪 | 当前节点数: 0".into(),
            status_until: None,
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
            settings_snapshot: None,
            show_detail_dialog: None,
            show_editor_dialog: None,
            detail_dialog_needs_focus: false,
            editor_dialog_needs_focus: false,
            confirm_exit_dialog: false,
            confirm_delete_dialog: None,
            allow_close_now: false,
            window_centered: false,
        };
        app.load_session();
        app
    }

    fn task_running(&self) -> bool {
        self.running_mode.is_some() || self.url_importing || self.provider_running || self.parsing_import
    }

    /// 显示临时状态，若干秒后自动恢复为汇总信息（不打断运行中的进度显示）
    fn set_temp_status(&mut self, msg: impl Into<String>, secs: f32) {
        self.status_text = msg.into();
        self.status_until = Some(
            std::time::Instant::now() + std::time::Duration::from_secs_f32(secs.max(1.0)),
        );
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
        // 可见行集合变化后，旧的 Shift 连选锚点可能越界，必须重置
        self.last_clicked_vis_row = None;
        let name_low = self.filter_name.trim().to_ascii_lowercase();
        let srv_low = self.filter_server.trim().to_ascii_lowercase();
        let port_set: HashSet<String> = self.filter_port.split([',', '，', ' '])
            .map(str::trim).filter(|s| !s.is_empty() && *s != "全部端口").map(ToString::to_string).collect();

        self.visible_indices = self.order.iter().copied().filter(|&idx| {
            let n = &self.nodes[idx];
            if self.filter_proto != "全部协议" && n.proto_type.to_ascii_uppercase() != self.filter_proto { return false; }
            if !name_low.is_empty() && !contains_ignore_ascii_case(&n.name, &name_low) { return false; }
            if !srv_low.is_empty() && !contains_ignore_ascii_case(&n.server, &srv_low) { return false; }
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
        if matches!(col, 1 | 2 | 6) {
            // 文本列先算一次小写 key，避免比较器内 O(n log n) 次字符串分配
            let mut keyed: Vec<(String, usize)> = self.order.iter().map(|&i| {
                let n = &self.nodes[i];
                let k = match col {
                    1 => n.name.to_lowercase(),
                    2 => n.server.to_lowercase(),
                    _ => n.ai.to_lowercase(),
                };
                (k, i)
            }).collect();
            keyed.sort_by(|a, b| {
                let ord = a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1));
                if desc { ord.reverse() } else { ord }
            });
            self.order = keyed.into_iter().map(|(_, i)| i).collect();
        } else {
            let nodes = &self.nodes;
            self.order.sort_by(|&a, &b| {
                let (na, nb) = (&nodes[a], &nodes[b]);
                let ord = match col {
                    0 => na.proto_type.cmp(&nb.proto_type),
                    3 => na.port.cmp(&nb.port),
                    4 => delay_sort_key(na.delay).cmp(&delay_sort_key(nb.delay)),
                    _ => speed_sort_key(na.speed).total_cmp(&speed_sort_key(nb.speed)),
                };
                if desc { ord.reverse() } else { ord }
            });
        }
        self.apply_filters();
        self.mark_dirty(true);
    }

    fn import_text(&mut self, text: &str, ctx: &egui::Context) {
        if self.task_running() || text.trim().is_empty() { return; }
        // 解析放到后台线程，避免大订阅/大 YAML 冻结界面
        self.parsing_import = true;
        self.status_text = "正在解析导入内容...".into();
        self.engine.start_parse_import(text.to_string(), self.skip_cert_verify, ctx.clone());
    }

    fn apply_import(
        &mut self,
        parsed: Vec<NodeRecord>,
        providers: Vec<ProviderItem>,
        stats: ParseStats,
        ctx: &egui::Context,
    ) {
        self.parsing_import = false;
        self.last_stats = Some(stats.clone());
        if !parsed.is_empty() {
            self.nodes.extend(parsed);
            self.rebuild_order_and_filters();
            self.mark_dirty(true);
            self.set_temp_status(
                format!("识别 {}/{} | 总计: {}", stats.parsed, stats.raw_records, self.nodes.len()),
                6.0,
            );
        } else if providers.is_empty() {
            self.set_temp_status(
                format!("未识别到有效节点 (失败 {}, 不支持 {})", stats.invalid, stats.unsupported),
                6.0,
            );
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
            self.set_temp_status(format!("缺少测延迟内核: {}", self.delay_core_path), 8.0);
            return;
        }
        if matches!(mode, "speed" | "ai" | "auto") && !std::path::Path::new(&self.dl_core_path).exists() {
            self.set_temp_status(format!("缺少测速/AI内核: {}", self.dl_core_path), 8.0);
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
                    self.set_temp_status(format!("订阅下载失败: {err}"), 6.0);
                }
                ProbeEvent::Imported { nodes, providers, stats } => {
                    self.apply_import(nodes, providers, stats, ctx);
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
                    self.set_temp_status(
                        format!("订阅集完成（成功{ok_cnt}/失败{fail_cnt}），新增 {added} 节点 | 异常: {}", errors.len()),
                        6.0,
                    );
                }
                ProbeEvent::SaveDone { ok, count, gen, err } => {
                    self.saving = false;
                    if ok {
                        if self.save_gen == gen { self.mark_dirty(false); }
                        self.set_temp_status(format!("已保存 {count} 个节点到 session_data.json"), 5.0);
                        if self.allow_close_now { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                    } else {
                        self.allow_close_now = false;
                        self.set_temp_status(format!("保存失败: {err}"), 8.0);
                    }
                }
                ProbeEvent::Done { msg } => {
                    self.running_mode = None;
                    self.mark_dirty(true);
                    self.apply_filters();
                    self.status_until = None;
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

    /// 是否有弹窗打开：打开时屏蔽主界面全局快捷键，避免误删/误粘贴
    fn has_modal_open(&self) -> bool {
        self.show_settings_dialog
            || self.show_url_dialog
            || self.show_detail_dialog.is_some()
            || self.show_editor_dialog.is_some()
            || self.confirm_exit_dialog
            || self.confirm_delete_dialog.is_some()
    }

    /// 参数弹窗点“取消”时，把弹窗内可编辑的项恢复到打开前的快照。
    fn restore_settings(&mut self, s: &HashMap<String, Value>) {
        if let Some(v) = s.get("use_import_proxy").and_then(Value::as_bool) { self.use_import_proxy = v; }
        if let Some(v) = s.get("import_proxy_url").and_then(Value::as_str) { self.import_proxy_url = v.to_string(); }
        if let Some(v) = s.get("delay_core_path").and_then(Value::as_str) { self.delay_core_path = v.to_string(); }
        if let Some(v) = s.get("dl_core_path").and_then(Value::as_str) { self.dl_core_path = v.to_string(); }
        if let Some(v) = s.get("delay_url").and_then(Value::as_str) { self.delay_url = v.to_string(); }
        if let Some(v) = s.get("dl_url").and_then(Value::as_str) { self.dl_url = v.to_string(); }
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
                if let Some(v) = s.get("delay_core_path").and_then(Value::as_str) {
                    self.delay_core_path = v.into();
                    self.custom_delay_paths.insert(core_key(self.delay_core_idx).into(), self.delay_core_path.clone());
                }
                if let Some(v) = s.get("dl_core_idx").and_then(Value::as_u64) { self.dl_core_idx = (v as usize).min(2); }
                if let Some(v) = s.get("dl_core_path").and_then(Value::as_str) {
                    self.dl_core_path = v.into();
                    self.custom_dl_paths.insert(core_key(self.dl_core_idx).into(), self.dl_core_path.clone());
                }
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
                    self.set_temp_status(format!("已恢复 {} 个节点{}{}{}",
                        self.nodes.len(),
                        if bak { "（从 .bak 恢复）" } else { "" },
                        if skipped > 0 { format!("（跳过{skipped}条无效）") } else { String::new() },
                        if migrated > 0 { format!("（迁移{migrated}条）") } else { String::new() },
                    ), 6.0);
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
            self.set_temp_status("没有可复制的可用节点链接", 5.0);
        } else {
            ctx.copy_text(links.join("\n"));
            self.set_temp_status(format!("已复制 {} 条可用链接到剪贴板", links.len()), 5.0);
        }
    }

    fn export_selected_file(&mut self) {
        let sel: Vec<usize> = self.visible_indices.iter().copied().filter(|i| self.selected_nodes.contains(i)).collect();
        if sel.is_empty() {
            self.set_temp_status("请先在表格中选择要导出的节点", 5.0);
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
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        // 手动输入 sub.b64.txt 时 extension 是 txt，需按文件名判断加密方式
        let is_b64 = ext == "b64" || fname.ends_with(".b64.txt") || fname.ends_with(".b64");
        let (content, count) = if ext == "yaml" || ext == "yml" {
            let (txt, cnt, _) = export_clash_yaml_text(&sel, &self.nodes);
            (txt, cnt)
        } else {
            let links: Vec<String> = sel.iter().map(|&i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
            let cnt = links.len();
            let raw = links.join("\n");
            (if is_b64 { base64_encode(&raw) } else { raw }, cnt)
        };
        if count == 0 {
            self.set_temp_status("所选节点均无法导出", 5.0);
            return;
        }
        match std::fs::write(&path, content) {
            Ok(()) => self.set_temp_status(
                format!("已导出 {count} 个节点到 {}", path.display()),
                6.0,
            ),
            Err(e) => self.set_temp_status(format!("导出失败: {e}"), 8.0),
        }
    }

    fn delete_selected(&mut self) {
        // P1 修复：删除选中节点前弹出二次确认对话框（包含依赖节点计数）
        if self.task_running() || self.selected_nodes.is_empty() { return; }
        let del_set = self.selected_nodes.clone();
        let affected = del_set.len();
        let dep_cnt = count_dependent_nodes(&self.nodes, &del_set);
        self.confirm_delete_dialog = Some(ConfirmDeleteInfo {
            action: "delete_selected".into(),
            affected,
            dependent: dep_cnt,
            indices: del_set.iter().copied().collect(),
        });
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

/// ASCII 大小写不敏感包含判断，避免每个节点都分配一个小写字符串
fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() { return true; }
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if h.len() < n.len() { return false; }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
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

fn cell_label(ui: &mut egui::Ui, text: impl Into<egui::WidgetText>) -> egui::Response {
    // 表格单元格只做展示：不参与文本选择，点击事件交给整行处理
    let resp = ui.add(
        egui::Label::new(text)
            .selectable(false)
            .sense(egui::Sense::hover()),
    );
    // 行底横线：与列间竖线使用同一描边颜色，形成横向/纵向一致的淡化网格
    let rect = ui.max_rect();
    let y = rect.bottom() - 0.5;
    ui.painter().line_segment(
        [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
        ui.visuals().widgets.noninteractive.bg_stroke,
    );
    resp
}

impl eframe::App for NodesCatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.window_centered {
            if let Some(cmd) = egui::ViewportCommand::center_on_screen(ctx) {
                ctx.send_viewport_cmd(cmd);
                self.window_centered = true;
            } else {
                ctx.request_repaint();
            }
        }
        self.poll_events(ctx);
        if let Some(deadline) = self.status_until {
            if std::time::Instant::now() >= deadline {
                self.status_until = None;
                if !self.task_running() {
                    self.status_text = self.summary_text();
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            }
        }
        if self.task_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        if self.last_title_dirty != Some(self.is_dirty) {
            self.last_title_dirty = Some(self.is_dirty);
            let title = format!(
                "NodesCatch Pro (Mihomo / sing-box / Xray){}",
                if self.is_dirty { " *" } else { "" }
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        let wants_kb = ctx.wants_keyboard_input() || self.has_modal_open();
        let (close_req, pasted_text, do_delete, do_save, do_copy, do_select_all) = ctx.input(|i| {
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
            // Windows 下 Ctrl+C 会被 egui-winit 转成 Event::Copy，不再产生 Key::C
            let copy_event = !wants_kb && i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            let copy = !wants_kb
                && (copy_event || (i.modifiers.ctrl && i.key_pressed(egui::Key::C)));
            let select_all = !wants_kb && i.modifiers.ctrl && i.key_pressed(egui::Key::A);
            (close, paste, del, save, copy, select_all)
        });

        if close_req && !self.allow_close_now && self.is_dirty {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_exit_dialog = true;
        }
        if let Some(t) = pasted_text { self.import_text(&t, ctx); }
        if do_delete { self.delete_selected(); }
        if do_save { self.save_session(ctx); }
        if do_select_all && !self.visible_indices.is_empty() {
            self.selected_nodes = self.visible_indices.iter().copied().collect();
            self.last_clicked_vis_row = None;
            self.set_temp_status(format!("已全选 {} 个节点", self.selected_nodes.len()), 3.0);
        }
        if do_copy && !self.selected_nodes.is_empty() {
            let links: Vec<String> = self.visible_indices.iter().copied()
                .filter(|i| self.selected_nodes.contains(i))
                .map(|i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
            if !links.is_empty() {
                ctx.copy_text(links.join("\n"));
                self.set_temp_status(format!("已复制 {} 条选中节点链接", links.len()), 5.0);
            }
        }

        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            let running = self.task_running();
            ui.add_space(5.0);

            // 第一排：管理按钮 + 跳过证书验证复选框 + 测试按钮，等宽等距铺满整行
            let btn_h = 26.0;
            let spacing = 6.0;
            // 复选框按真实内容宽度占位（图标 + 间距 + 文字），这样两侧间距与按钮一致，不会偏左
            let cert_text = "跳过证书验证";
            let cert_text_w = ui.fonts(|f| {
                f.layout_no_wrap(
                    cert_text.to_owned(),
                    egui::FontId::proportional(14.0),
                    Color32::PLACEHOLDER,
                )
                .rect
                .width()
            });
            let checkbox_w = ui.spacing().icon_width + ui.spacing().icon_spacing + cert_text_w;
            let avail = ui.available_width();
            let neutral_fill = Color32::from_rgb(255, 255, 255);
            let neutral_text = Color32::from_rgb(52, 64, 84);
            let accent_text = Color32::from_rgb(11, 94, 215);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = spacing;
                ui.spacing_mut().button_padding = egui::vec2(4.0, 4.0);

                // 测试按钮至少保留“一键自动检测”的宽度，管理按钮吃掉剩余宽度，整排右边缘严格对齐
                let test_btn_w = (((avail - checkbox_w - spacing * 14.0) / 14.0).max(90.0)).min(140.0);
                let mgmt_btn_w = ((avail - checkbox_w - spacing * 14.0 - 4.0 * test_btn_w) / 10.0).max(60.0);
                let btn = |ui: &mut egui::Ui, label: &str| -> egui::Response {
                    toolbar_button(ui, !running, label, mgmt_btn_w, btn_h, neutral_fill, neutral_text)
                };

                if btn(ui, "粘贴导入")
                    .on_hover_text("从剪贴板导入 (Ctrl+V)")
                    .clicked()
                {
                    match arboard::Clipboard::new() {
                        Ok(mut cb) => match cb.get_text() {
                            Ok(t) => self.import_text(&t, ctx),
                            Err(e) => self.set_temp_status(format!("读取剪贴板失败: {e}"), 6.0),
                        },
                        Err(e) => self.set_temp_status(format!("打开剪贴板失败: {e}"), 6.0),
                    }
                }
                if btn(ui, "订阅导入").clicked() {
                    self.url_input.clear();
                    self.show_url_dialog = true;
                }
                if btn(ui, "文件导入").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Text/YAML", &["txt", "yaml", "yml"])
                        .pick_file()
                    {
                        match std::fs::read(&path) {
                            Ok(bytes) => match decode_subscription_bytes(&bytes, "") {
                                Ok(t) => self.import_text(&t, ctx),
                                Err(e) => self.set_temp_status(e, 8.0),
                            },
                            Err(e) => self.set_temp_status(format!("读取文件失败: {e}"), 8.0),
                        }
                    }
                }
                if btn(ui, "去重").clicked() {
                    let vis = self.visible_indices.clone();
                    let rm = deduplicate_nodes(&mut self.nodes, &vis);
                    if rm > 0 {
                        self.selected_nodes.clear();
                        self.rebuild_order_and_filters();
                        self.mark_dirty(true);
                    }
                    self.set_temp_status(
                        format!("去重完成（当前筛选范围内移除 {rm} 个重复节点）"),
                        5.0,
                    );
                }
                if btn(ui, "删除失效").clicked() {
                    // P1 修复：删除失效节点前先显示二次确认对话框
                    let invalid_set: HashSet<usize> = self.visible_indices.iter().copied()
                        .filter(|&i| {
                            let n = &self.nodes[i];
                            n.delay == Some(RESULT_TIMEOUT) || n.delay == Some(RESULT_CONFIG_INVALID)
                                || (n.delay.is_none() && n.speed == Some(RESULT_CONFIG_INVALID as f64))
                        })
                        .collect();
                    let affected = invalid_set.len();
                    if affected == 0 {
                        self.set_temp_status("没有失效节点需要删除", 5.0);
                    } else {
                        let dep_cnt = count_dependent_nodes(&self.nodes, &invalid_set);
                        self.confirm_delete_dialog = Some(ConfirmDeleteInfo {
                            action: "delete_invalid".into(),
                            affected,
                            dependent: dep_cnt,
                            indices: invalid_set.iter().copied().collect(),
                        });
                    }
                }
                if btn(ui, "清空").clicked() {
                    // P1 修复：清空节点前先弹出确认对话框（包含依赖节点计数）
                    let vis_set: HashSet<usize> = self.visible_indices.iter().copied().collect();
                    let affected = vis_set.len();
                    if affected > 0 {
                        let dep_cnt = count_dependent_nodes(&self.nodes, &vis_set);
                        self.confirm_delete_dialog = Some(ConfirmDeleteInfo {
                            action: "clear".into(),
                            affected,
                            dependent: dep_cnt,
                            indices: vis_set.iter().copied().collect(),
                        });
                    }
                }
                if btn(ui, "复制可用").clicked() {
                    self.export_usable_clipboard(ctx);
                }
                if btn(ui, "导出文件").clicked() {
                    self.export_selected_file();
                }
                let save_label = if self.saving { "保存中..." } else { "保存配置" };
                if toolbar_button(
                    ui,
                    !self.saving,
                    save_label,
                    mgmt_btn_w,
                    btn_h,
                    neutral_fill,
                    Color32::from_rgb(203, 45, 45),
                )
                .on_hover_text("保存配置与内容 (Ctrl+S)")
                .clicked()
                {
                    self.save_session(ctx);
                }
                if btn(ui, "参数设置").clicked() {
                    self.show_settings_dialog = true;
                }

                // 跳过证书验证：普通复选框，按真实内容宽度占位，与其它按钮间距一致
                ui.allocate_ui_with_layout(
                    egui::vec2(checkbox_w, btn_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        if ui
                            .add_enabled(
                                !running,
                                egui::Checkbox::new(&mut self.skip_cert_verify, cert_text),
                            )
                            .on_hover_text("开启后测试节点时不校验 TLS 证书")
                            .changed()
                        {
                            self.mark_dirty(true);
                        }
                    },
                );

                // 4 个测试按钮
                for (m, label) in [
                    ("delay", "延迟测试"),
                    ("speed", "下载测速"),
                    ("ai", "AI检测"),
                    ("auto", "一键自动检测"),
                ] {
                    let is_this = self.running_mode.as_deref() == Some(m);
                    let enabled = !running || is_this;
                    let text = if is_this { "停止测试" } else { label };
                    if toolbar_button(ui, enabled, text, test_btn_w, btn_h, neutral_fill, accent_text).clicked() {
                        self.start_task(m, false, ctx);
                    }
                }
            });

            ui.add_space(5.0);

            // 第二排：左侧控制区可横向滚动，右侧固定「重置筛选 + 显示计数」，缩放窗口不重叠
            ui.horizontal(|ui| {
                let right_w = 196.0;
                let spacing_x = ui.spacing().item_spacing.x;
                let left_w = (ui.available_width() - right_w - spacing_x).max(180.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, 28.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        egui::ScrollArea::horizontal()
                            .auto_shrink([false, true])
                            .drag_to_scroll(false)
                            .scroll_bar_visibility(
                                egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                            )
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.add_enabled_ui(!running, |ui| {
                    ui.label("延迟内核:");
                    let prev = self.delay_core_idx;
                    egui::ComboBox::from_id_salt("d_core")
                        .width(74.0)
                        .selected_text(CORES[self.delay_core_idx])
                        .show_ui(ui, |ui| {
                            for (i, &c) in CORES.iter().enumerate() {
                                ui.selectable_value(&mut self.delay_core_idx, i, c);
                            }
                        });
                    if prev != self.delay_core_idx {
                        let k = core_key(self.delay_core_idx);
                        self.delay_core_path = self
                            .custom_delay_paths
                            .get(k)
                            .cloned()
                            .unwrap_or_else(|| default_core_path(&self.app_dir, k));
                        self.mark_dirty(true);
                    }

                    ui.label("测速内核:");
                    let prev_dl = self.dl_core_idx;
                    egui::ComboBox::from_id_salt("dl_core")
                        .width(74.0)
                        .selected_text(CORES[self.dl_core_idx])
                        .show_ui(ui, |ui| {
                            for (i, &c) in CORES.iter().enumerate() {
                                ui.selectable_value(&mut self.dl_core_idx, i, c);
                            }
                        });
                    if prev_dl != self.dl_core_idx {
                        let k = core_key(self.dl_core_idx);
                        self.dl_core_path = self
                            .custom_dl_paths
                            .get(k)
                            .cloned()
                            .unwrap_or_else(|| default_core_path(&self.app_dir, k));
                        self.mark_dirty(true);
                    }
                    ui.label("超时:");
                    if ui.add(egui::TextEdit::singleline(&mut self.timeout_str).desired_width(46.0)).changed() {
                        self.mark_dirty(true);
                    }
                    ui.label("延迟并发:");
                    if ui.add(
                        egui::TextEdit::singleline(&mut self.delay_threads_str).desired_width(42.0),
                    ).changed() {
                        self.mark_dirty(true);
                    }
                    ui.label("下载并发:");
                    if ui.add(
                        egui::TextEdit::singleline(&mut self.dl_threads_str).desired_width(42.0),
                    ).changed() {
                        self.mark_dirty(true);
                    }
                });

                ui.separator();
                let mut filter_changed = false;
                ui.label("协议:");
                let prev_p = self.filter_proto.clone();
                egui::ComboBox::from_id_salt("f_proto")
                    .width(74.0)
                    .selected_text(&self.filter_proto)
                    .show_ui(ui, |ui| {
                        for p in &self.proto_options {
                            ui.selectable_value(&mut self.filter_proto, p.clone(), p);
                        }
                    });
                if prev_p != self.filter_proto {
                    filter_changed = true;
                }

                ui.label("名称:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_name)
                            .desired_width(112.0)
                            .hint_text("名称..."),
                    )
                    .changed()
                {
                    filter_changed = true;
                }
                ui.label("地址:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_server)
                            .desired_width(112.0)
                            .hint_text("地址..."),
                    )
                    .changed()
                {
                    filter_changed = true;
                }
                ui.label("端口:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_port)
                            .desired_width(48.0)
                            .hint_text("端口..."),
                    )
                    .changed()
                {
                    filter_changed = true;
                }

                ui.label("状态:");
                let prev_st = self.filter_status.clone();
                egui::ComboBox::from_id_salt("f_status")
                    .width(82.0)
                    .selected_text(&self.filter_status)
                    .show_ui(ui, |ui| {
                        for &st in STATUS_FILTERS {
                            ui.selectable_value(&mut self.filter_status, st.to_string(), st);
                        }
                    });
                if prev_st != self.filter_status {
                    filter_changed = true;
                }
                if filter_changed {
                    self.apply_filters();
                }
                                });
                            });
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(right_w, 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "显示: {}/{}",
                                self.visible_indices.len(),
                                self.nodes.len()
                            ))
                            .color(Color32::from_rgb(85, 85, 85)),
                        );
                        if ui.button("重置筛选").clicked() {
                            self.filter_proto = "全部协议".into();
                            self.filter_name.clear();
                            self.filter_server.clear();
                            self.filter_port.clear();
                            self.filter_status = "全部状态".into();
                            self.apply_filters();
                        }
                    },
                );
            });
            ui.add_space(5.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let lbl = ui.add(egui::Label::new(&self.status_text).sense(egui::Sense::click()));
                if lbl.double_clicked() {
                    if let Some(st) = &self.last_stats {
                        let txt = serde_json::to_string_pretty(st).unwrap_or_default();
                        self.show_detail_dialog = Some(("导入诊断报告".into(), txt));
                        self.detail_dialog_needs_focus = true;
                    }
                }
                if self.url_importing || self.provider_running {
                    if ui.button("取消下载").clicked() {
                        self.engine.cancel();
                        self.url_importing = false;
                        self.provider_running = false;
                        self.set_temp_status("已取消下载", 4.0);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 只显示百分比文字，不再绘制进度条
                    let pct = (self.progress_val * 100.0).clamp(0.0, 100.0);
                    ui.label(
                        RichText::new(format!("{pct:.0}%"))
                            .strong()
                            .monospace()
                            .color(Color32::from_rgb(11, 94, 215)),
                    );
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            let headers = ["#", "协议", "节点名称", "服务器地址", "端口", "延迟 (ms)", "下载速度", "AI 解锁 (GPT/Gemini)"];
            let mut click_sort: Option<usize> = None;
            let mut ctx_action: Option<(String, usize)> = None;
            let vis_len = self.visible_indices.len();
            let running = self.task_running();

            if vis_len == 0 {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.35).max(40.0));
                    ui.label(
                        RichText::new("暂无节点，请先导入文件 / 粘贴节点 / 订阅导入")
                            .size(15.0)
                            .color(Color32::from_rgb(150, 158, 170)),
                    );
                });
            } else {
            TableBuilder::new(ui)
                .striped(false)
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
                .header(26.0, |mut header| {
                    for (col_i, h) in headers.iter().enumerate() {
                        header.col(|ui| {
                            // 整格可点击，避免只有文字区域能触发排序
                            let rect = ui.max_rect();
                            let hit = rect.with_max_x((rect.max.x - 5.0).max(rect.min.x));
                            let resp = ui
                                .interact(
                                    hit,
                                    egui::Id::new(("sort_hdr", col_i)),
                                    egui::Sense::click(),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if resp.hovered() && col_i > 0 {
                                ui.painter().rect_filled(
                                    hit,
                                    egui::Rounding::same(3.0),
                                    ui.visuals().widgets.hovered.weak_bg_fill,
                                );
                            }
                            let label = if col_i == 0 {
                                h.to_string()
                            } else {
                                let arrow = if self.sort_col == Some(col_i - 1) {
                                    if self.sort_desc {
                                        " ▼"
                                    } else {
                                        " ▲"
                                    }
                                } else {
                                    ""
                                };
                                format!("{h}{arrow}")
                            };
                            ui.painter().text(
                                egui::pos2(hit.min.x + 6.0, hit.center().y),
                                egui::Align2::LEFT_CENTER,
                                label,
                                egui::FontId::proportional(14.0),
                                ui.visuals().strong_text_color(),
                            );
                            if col_i > 0 && resp.clicked() {
                                click_sort = Some(col_i - 1);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(26.0, vis_len, |mut row| {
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

                        row.col(|ui| { cell_label(ui, (vis_row + 1).to_string()); });
                        row.col(|ui| { cell_label(ui, proto_s); });
                        row.col(|ui| { cell_label(ui, n.name.as_str()); });
                        row.col(|ui| { cell_label(ui, srv_s); });
                        row.col(|ui| { cell_label(ui, n.port.to_string()); });
                        row.col(|ui| {
                            let rt = d_col.map(|c| RichText::new(&d_txt).color(c)).unwrap_or_else(|| RichText::new(&d_txt));
                            let r = cell_label(ui, rt);
                            if !n.delay_err.is_empty() { r.on_hover_text(&n.delay_err); }
                        });
                        row.col(|ui| {
                            let rt = s_col.map(|c| RichText::new(&s_txt).color(c)).unwrap_or_else(|| RichText::new(&s_txt));
                            let r = cell_label(ui, rt);
                            if !n.speed_err.is_empty() { r.on_hover_text(&n.speed_err); }
                        });
                        row.col(|ui| {
                            let rt = ai_col.map(|c| RichText::new(&n.ai).color(c)).unwrap_or_else(|| RichText::new(&n.ai));
                            let r = cell_label(ui, rt);
                            if !n.ai_err.is_empty() { r.on_hover_text(&n.ai_err); }
                        });

                        let resp = row.response();
                        if resp.contains_pointer() {
                            // 表格行使用普通箭头光标（避免文本光标/手型）
                            ctx.set_cursor_icon(egui::CursorIcon::Default);
                        }
                        if resp.clicked() {
                            let mods = ctx.input(|i| i.modifiers);
                            if mods.shift {
                                if let Some(anchor) = self.last_clicked_vis_row {
                                    let last = self.visible_indices.len().saturating_sub(1);
                                    let anchor = anchor.min(last);
                                    let cur = vis_row.min(last);
                                    let (a, b) = (anchor.min(cur), anchor.max(cur));
                                    if !mods.ctrl { self.selected_nodes.clear(); }
                                    for r_i in a..=b { self.selected_nodes.insert(self.visible_indices[r_i]); }
                                } else {
                                    // 没有锚点时（刚筛选/全选过）退化为单选并记录锚点
                                    self.selected_nodes.clear();
                                    self.selected_nodes.insert(node_idx);
                                    self.last_clicked_vis_row = Some(vis_row);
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
            }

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
                            self.set_temp_status(format!("选中的节点无法生成分享链接：{hint}"), 8.0);
                        } else {
                            ctx.copy_text(links.join("\n"));
                            self.set_temp_status(format!("已复制 {} 条选中节点链接", links.len()), 5.0);
                        }
                    }
                    "delay" | "speed" | "ai" | "auto" => self.start_task(&act, true, ctx),
                    "edit" => {
                        if let Some(n) = self.nodes.get(node_idx) {
                            let json_text = serde_json::to_string_pretty(n).unwrap_or_default();
                            self.show_editor_dialog = Some((node_idx, json_text, String::new()));
                            self.editor_dialog_needs_focus = true;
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
                            self.detail_dialog_needs_focus = true;
                        }
                    }
                    "del" => self.delete_selected(),
                    _ => {}
                }
            }
        });

        if self.show_url_dialog {
            let mut open = true;
            egui::Window::new("订阅导入")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .min_width(500.0)
                .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.label("请输入订阅链接 (http/https)：");
                ui.add_space(4.0);
                ui.add(egui::TextEdit::singleline(&mut self.url_input).desired_width(480.0).hint_text("https://..."));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(
                            RichText::new("确定导入").strong().color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(96.0, 28.0)))
                        .clicked()
                    {
                        let u = self.url_input.trim().to_string();
                        if !u.is_empty() {
                            self.url_importing = true;
                            self.status_text = "正在后台下载订阅...".into();
                            self.engine.start_url_fetch(u, self.active_import_proxy(), ctx.clone());
                            self.show_url_dialog = false;
                        }
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        self.show_url_dialog = false;
                    }
                });
                ui.add_space(4.0);
            });
            if !open { self.show_url_dialog = false; }
        }

        if self.show_settings_dialog {
            let mut open = true;
            // 只在打开弹窗的那一刻记录快照，之后每帧修改都能被正确识别为“已变更”
            if self.settings_snapshot.is_none() {
                self.settings_snapshot = Some(self.collect_settings());
            }
            let settings_before = self.settings_snapshot.clone().unwrap_or_default();
            let mut do_confirm = false;
            let mut do_cancel = false;
            egui::Window::new("参数与内核设置")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_size(egui::vec2(808.0, 174.0))
                .show(ctx, |ui| {
                    // 输入框边框加深，避免默认浅灰描边看不清
                    ui.visuals_mut().widgets.inactive.bg_stroke =
                        egui::Stroke::new(1.0_f32, Color32::from_rgb(125, 137, 155));
                    ui.visuals_mut().widgets.hovered.bg_stroke =
                        egui::Stroke::new(1.2_f32, Color32::from_rgb(70, 110, 170));
                    ui.visuals_mut().widgets.active.bg_stroke =
                        egui::Stroke::new(1.2_f32, Color32::from_rgb(50, 95, 160));

                    ui.add_space(1.0);
                    ui.set_min_width(788.0);
                    let label_w = 100.0;
                    let row_h = 20.0;
                    let browse_w = 64.0;
                    let browse_h = 24.0;
                    // 右侧预留一列宽度（浏览按钮/空白），保证 5 个输入框右边缘严格对齐
                    let gap = ui.spacing().item_spacing.x;
                    // 标签固定占 label_w - 8 宽（文字左对齐），加上默认间距后冒号落在每行
                    // 相同的 x 位置：左侧文字与右侧冒号都能对齐，且冒号紧贴文字列。
                    let label_cell = |ui: &mut egui::Ui, text: &str| {
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(label_w - 8.0, row_h), egui::Sense::hover());
                        ui.painter().text(
                            rect.left_center(),
                            egui::Align2::LEFT_CENTER,
                            text,
                            egui::FontId::proportional(14.0),
                            ui.visuals().text_color(),
                        );
                        ui.label(":");
                    };

                    ui.horizontal(|ui| {
                        label_cell(ui, "软件代理");
                        if ui.checkbox(&mut self.use_import_proxy, "启用").changed() {
                            self.mark_dirty(true);
                        }
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.import_proxy_url));
                    });
                    ui.add_space(1.0);

                    ui.horizontal(|ui| {
                        label_cell(ui, "测延迟内核");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.delay_core_path));
                        if ui.add_sized([browse_w, browse_h], egui::Button::new("浏览...")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                                self.delay_core_path = p.to_string_lossy().into_owned();
                                self.custom_delay_paths.insert(core_key(self.delay_core_idx).into(), self.delay_core_path.clone());
                            }
                        }
                    });
                    ui.add_space(1.0);

                    ui.horizontal(|ui| {
                        label_cell(ui, "测下载/AI内核");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.dl_core_path));
                        if ui.add_sized([browse_w, browse_h], egui::Button::new("浏览...")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                                self.dl_core_path = p.to_string_lossy().into_owned();
                                self.custom_dl_paths.insert(core_key(self.dl_core_idx).into(), self.dl_core_path.clone());
                            }
                        }
                    });
                    ui.add_space(1.0);

                    ui.horizontal(|ui| {
                        label_cell(ui, "延迟测试 URL");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.delay_url));
                    });
                    ui.add_space(1.0);

                    ui.horizontal(|ui| {
                        label_cell(ui, "下载测速 URL");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.dl_url));
                    });

                    ui.add_space(2.0);
                    ui.label(RichText::new("注：软件代理仅用于下载远程订阅；节点测速/AI 检测直连本地测试内核，互不干扰。")
                        .small().color(Color32::from_rgb(102, 102, 102)));
                    ui.add_space(4.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 28.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if ui.add(egui::Button::new(
                                    RichText::new("确定").strong().color(Color32::WHITE))
                                .fill(Color32::from_rgb(11, 94, 215))
                                .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(8, 76, 175)))
                                .rounding(egui::Rounding::same(6.0))
                                .min_size(egui::vec2(84.0, 28.0)))
                                .clicked()
                            {
                                do_confirm = true;
                            }
                            ui.add_space(8.0);
                            if ui.add(egui::Button::new("取消")
                                    .fill(Color32::WHITE)
                                    .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(190, 199, 212)))
                                    .rounding(egui::Rounding::same(6.0))
                                    .min_size(egui::vec2(84.0, 28.0)))
                                .clicked()
                            {
                                do_cancel = true;
                            }
                        },
                    );
                });
            if do_cancel {
                self.restore_settings(&settings_before);
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            } else if do_confirm {
                if settings_before != self.collect_settings() {
                    self.mark_dirty(true);
                }
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            } else if !open {
                if settings_before != self.collect_settings() {
                    self.mark_dirty(true);
                }
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            }
        }

        if let Some((title, mut content)) = self.show_detail_dialog.take() {
            let mut open = true;
            let mut keep_open = true;
            egui::Window::new(&title)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .default_size([680.0, 500.0])
                .min_width(400.0)
                .show(ctx, |ui| {
                ui.add_space(4.0);
                egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                    // 用 interactive(true) 的 TextEdit：完整支持 Ctrl+A 全选、Ctrl+C 复制、鼠标拖选。
                    // content 是从状态里 take() 出的临时值，用户若意外编辑也不会写回节点数据。
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut content)
                            .desired_width(f32::INFINITY)
                            .code_editor(),
                    );
                    // 弹窗刚打开的那一帧让文本框自动获得键盘焦点，
                    // 否则用户需要先手动点击一下才能让 Ctrl+A/Ctrl+C 生效。
                    if self.detail_dialog_needs_focus {
                        resp.request_focus();
                        self.detail_dialog_needs_focus = false;
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(
                            RichText::new("复制全部内容").color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(112.0, 28.0)))
                        .clicked()
                    {
                        ctx.copy_text(content.clone());
                        keep_open = true; // 保留对话框，让用户确认已复制
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new("关闭").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        keep_open = false;
                    }
                });
                ui.add_space(4.0);
            });
            if open && keep_open {
                self.show_detail_dialog = Some((title, content));
            }
        }

        if let Some((node_idx, mut json_text, mut err_msg)) = self.show_editor_dialog.take() {
            let mut open = true;
            let mut keep_open = true;
            egui::Window::new("编辑节点全部信息 (JSON)")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .default_size([720.0, 580.0])
                .min_width(500.0)
                .show(ctx, |ui| {
                ui.add_space(4.0);
                if !err_msg.is_empty() {
                    ui.add(egui::Label::new(
                        RichText::new(&err_msg).color(Color32::from_rgb(200, 40, 40))
                    ).selectable(true));
                    ui.add_space(4.0);
                }
                egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                    // code_editor() + selectable 默认行为：TextEdit 本身支持选中/复制
                    let resp = ui.add(egui::TextEdit::multiline(&mut json_text)
                        .desired_width(f32::INFINITY)
                        .code_editor());
                    // 弹窗刚打开的那一帧自动获得键盘焦点，让 Ctrl+A/Ctrl+C 立即可用。
                    if self.editor_dialog_needs_focus {
                        resp.request_focus();
                        self.editor_dialog_needs_focus = false;
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(
                            RichText::new("保存").strong().color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(80.0, 28.0)))
                        .clicked()
                    {
                        match serde_json::from_str::<NodeRecord>(&json_text) {
                            Ok(mut rec) => {
                                // 顶层字段与 proxy_dict 互相同步，避免表格显示/去重与内核测速不一致
                                let pd_type = rec.proxy_dict.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                                if !pd_type.is_empty() { rec.proto_type = pd_type; }
                                rec.proxy_dict.insert("type".into(), Value::String(rec.proto_type.to_ascii_lowercase()));
                                let pd_server = rec.proxy_dict.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
                                if !pd_server.is_empty() { rec.server = pd_server; }
                                rec.proxy_dict.insert("server".into(), Value::String(rec.server.clone()));
                                let pd_port = rec.proxy_dict.get("port").and_then(Value::as_u64).unwrap_or(0);
                                if pd_port > 0 && pd_port <= 65535 { rec.port = pd_port as u16; }
                                rec.proxy_dict.insert("port".into(), Value::from(rec.port));
                                rec.proxy_dict.insert("name".into(), Value::String(rec.name.clone()));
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
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        keep_open = false;
                    }
                });
                ui.add_space(4.0);
            });
            if open && keep_open {
                self.show_editor_dialog = Some((node_idx, json_text, err_msg));
            }
        }

        // P1 新增：删除确认对话框（显示依赖节点警告）
        if let Some(info) = self.confirm_delete_dialog.take() {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("删除确认")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(357.0)
                .show(ctx, |ui| {
                // 固定内容宽度（原 420 的 85%），避免窗口实际宽度与布局时可用宽度不一致导致按钮偏右
                const DLG_W: f32 = 357.0;
                ui.set_min_width(DLG_W);
                ui.add_space(8.0);
                let action_name = match info.action.as_str() {
                    "delete_selected" => "选中",
                    "delete_invalid"  => "失效",
                    "clear"           => "筛选范围内的全部",
                    _                 => "目标",
                };
                ui.label(format!("即将删除 {} 个{}节点。", info.affected, action_name));
                ui.add_space(4.0);
                if info.dependent > 0 {
                    egui::Frame::none()
                        .fill(Color32::from_rgb(255, 243, 205))
                        .rounding(egui::Rounding::same(4.0))
                        .inner_margin(egui::vec2(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(
                                RichText::new(format!(
                                    "⚠  有 {} 个节点依赖即将删除的节点作为前置代理（dialer-proxy）",
                                    info.dependent
                                )).color(Color32::from_rgb(133, 77, 14)).strong()
                            ).selectable(true));
                            ui.add_space(1.0);
                            ui.label(RichText::new("删除后这些依赖节点的链式代理将失效。")
                                .color(Color32::from_rgb(133, 77, 14)).small());
                        });
                    ui.add_space(6.0);
                }
                ui.add_space(4.0);
                // 两个按钮作为整体在固定内容宽度内水平居中
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let btn_w = 96.0;
                    let gap = 14.0;
                    let total = btn_w * 2.0 + gap;
                    ui.add_space(((DLG_W - total) * 0.5).max(0.0));
                    // 危险操作用红色按钮，给用户明确的视觉警示
                    if ui.add(egui::Button::new(
                            RichText::new("确认删除").strong().color(Color32::WHITE))
                        .fill(Color32::from_rgb(220, 53, 69))
                        .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(180, 38, 52)))
                        .rounding(egui::Rounding::same(6.0))
                        .min_size(egui::vec2(btn_w, 28.0)))
                        .clicked()
                    {
                        confirmed = true;
                    }
                    ui.add_space(gap);
                    if ui.add(egui::Button::new("取消")
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(200, 208, 220)))
                            .rounding(egui::Rounding::same(6.0))
                            .min_size(egui::vec2(btn_w, 28.0)))
                        .clicked()
                    {
                        cancelled = true;
                    }
                });
                ui.add_space(8.0);
            });

            if !cancelled && !confirmed {
                self.confirm_delete_dialog = Some(info);
            } else if confirmed {
                match info.action.as_str() {
                    "delete_selected" => {
                        let del_set: HashSet<usize> = info.indices.iter().copied().collect();
                        let before = self.nodes.len();
                        let old = std::mem::take(&mut self.nodes);
                        let mut new_nodes = Vec::with_capacity(before);
                        for (i, n) in old.into_iter().enumerate() {
                            if !del_set.contains(&i) { new_nodes.push(n); }
                        }
                        let removed = before - new_nodes.len();
                        self.nodes = new_nodes;
                        self.selected_nodes.clear();
                        self.rebuild_order_and_filters();
                        self.mark_dirty(true);
                        self.set_temp_status(format!("已删除 {removed} 个选中节点"), 5.0);
                    },
                    "delete_invalid" => {
                        let mut del_set: HashSet<usize> = HashSet::new();
                        let (mut t_rm, mut c_rm) = (0usize, 0usize);
                        for &i in &info.indices {
                            if let Some(n) = self.nodes.get(i) {
                                del_set.insert(i);
                                if n.delay == Some(RESULT_TIMEOUT) {
                                    t_rm += 1;
                                } else if n.delay == Some(RESULT_CONFIG_INVALID)
                                    || (n.delay.is_none() && n.speed == Some(RESULT_CONFIG_INVALID as f64))
                                {
                                    c_rm += 1;
                                }
                            }
                        }
                        let before = self.nodes.len();
                        let old = std::mem::take(&mut self.nodes);
                        let mut new_nodes = Vec::with_capacity(before);
                        for (i, n) in old.into_iter().enumerate() {
                            if !del_set.contains(&i) { new_nodes.push(n); }
                        }
                        let rm = before - new_nodes.len();
                        self.nodes = new_nodes;
                        if rm > 0 {
                            self.selected_nodes.clear();
                            self.rebuild_order_and_filters();
                            self.mark_dirty(true);
                        }
                        self.set_temp_status(format!("已移除 {rm} 个失效节点（超时 {t_rm}, 配置无效 {c_rm}）"), 5.0);
                    },
                    "clear" => {
                        let del_set: HashSet<usize> = info.indices.iter().copied().collect();
                        let before = self.nodes.len();
                        let old = std::mem::take(&mut self.nodes);
                        let mut new_nodes = Vec::with_capacity(before);
                        for (i, n) in old.into_iter().enumerate() {
                            if !del_set.contains(&i) { new_nodes.push(n); }
                        }
                        let removed = before - new_nodes.len();
                        self.nodes = new_nodes;
                        self.selected_nodes.clear();
                        self.rebuild_order_and_filters();
                        self.mark_dirty(true);
                        self.set_temp_status(format!("已清空 {removed} 个节点"), 5.0);
                    },
                    _ => {}
                }
            }
        }

        if self.confirm_exit_dialog {
            egui::Window::new("退出提示")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(360.0)
                .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.label("当前配置或节点内容尚未保存，是否保存后再退出？");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(
                            RichText::new("保存并退出").strong().color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(96.0, 28.0)))
                        .clicked()
                    {
                        self.confirm_exit_dialog = false;
                        self.allow_close_now = true;
                        self.save_session(ctx);
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new("不保存直接退出").min_size(egui::vec2(112.0, 28.0))).clicked() {
                        self.confirm_exit_dialog = false;
                        self.allow_close_now = true;
                        self.engine.cancel();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        self.confirm_exit_dialog = false;
                    }
                });
                ui.add_space(8.0);
            });
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.cancel();
    }
}

fn main() -> eframe::Result<()> {
    let icon = egui::IconData {
        rgba: include_bytes!("../assets/app_icon.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1500.0, 680.0])
            .with_icon(icon)
            .with_visible(true)
            .with_active(true),
        ..Default::default()
    };
    let res = eframe::run_native(
        "NodesCatch Pro (Mihomo / sing-box / Xray)",
        options,
        Box::new(|cc| Ok(Box::new(NodesCatchApp::new(cc)))),
    );
    res
}