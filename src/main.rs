// 无论 debug/release 都隐藏 Windows 控制台窗口，避免双击启动时闪烁黑框
#![cfg_attr(windows, windows_subsystem = "windows")]

use nodescatch_rs::converter::{coerce_proxy_fields, explain_share_link_skip, export_clash_yaml_text, get_node_share_link};
use nodescatch_rs::dedup::{count_dependent_nodes, deduplicate_nodes};
use nodescatch_rs::model::{
    NodeRecord, ParseStats, ProviderItem, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING,
    RESULT_ENV_FAILED, RESULT_TIMEOUT, RESULT_UNSUPPORTED,
};
use nodescatch_rs::parser::{base64_encode, decode_subscription_bytes};
use nodescatch_rs::probe::{ProbeConfig, ProbeEngine, ProbeEvent};
use nodescatch_rs::session::load_session_file;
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
			r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\Deng.ttf",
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
    /// 表格前 7 列的手动列宽（最后一列为 remainder 自适应，不持久化）
    col_widths: Vec<f32>,

    engine: ProbeEngine,
    running_mode: Option<String>,
    url_importing: bool,
    provider_running: bool,
    parsing_import: bool,
    saving: bool,
    save_gen: u64,
    is_dirty: bool,
    progress_val: f32,
    /// 本轮测试开始时刻；None 表示未在计时
    test_started: Option<std::time::Instant>,
    /// 本轮测试完成/手动停止时冻结的用时
    test_elapsed: Option<std::time::Duration>,
    /// 第二排筛选行的额外收缩量（按上一帧实际内容宽度反馈，保证窄屏不裁切）
    filter_row_shrink: f32,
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
    header_proto_opts: Vec<String>,
    header_transport_opts: Vec<String>,
    header_tls_opts: Vec<String>,
    filter_proto: String,
    filter_name: String,
    filter_name_needs_focus: bool,
    filter_server: String,
    filter_port: String,
    filter_transport: String,
    filter_tls: String,
    filter_status: String,
    sort_col: Option<usize>,
    sort_desc: bool,

    show_url_dialog: bool,
    url_input: String,
    show_settings_dialog: bool,
    /// 打开参数弹窗时的配置快照，用于“取消”回滚与脏状态判断
    settings_snapshot: Option<HashMap<String, Value>>,
    /// 参数弹窗打开前的脏状态与自定义内核路径，取消时一并回滚
    settings_dirty_before: bool,
    settings_delay_paths_before: HashMap<String, String>,
    settings_dl_paths_before: HashMap<String, String>,
    show_detail_dialog: Option<(String, String)>,
    show_editor_dialog: Option<(usize, String, String)>,
    detail_dialog_needs_focus: bool,
    editor_dialog_needs_focus: bool,
    confirm_exit_dialog: bool,
    confirm_delete_dialog: Option<ConfirmDeleteInfo>,  // P1 新增：删除确认对话框
    confirm_dead_test: Option<DeadTestConfirm>,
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

struct DeadTestConfirm {
    mode: String,
    indices: Vec<usize>,
}

const LOCAL_IMPORT_MAX_BYTES: u64 = 30 * 1024 * 1024;

const FILTER_SKIP_PROTO: u8 = 1;
const FILTER_SKIP_TRANSPORT: u8 = 2;
const FILTER_SKIP_TLS: u8 = 4;

/// 表格前 9 列的默认宽度；最后一列 AI 解锁是 remainder，不在此列。
const DEFAULT_COL_WIDTHS: [f32; 9] = [50.0, 80.0, 220.0, 180.0, 65.0, 95.0, 80.0, 95.0, 100.0];

impl NodesCatchApp {
    fn new(cc: &eframe::CreationContext<'_>, window_centered: bool) -> Self {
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
            col_widths: DEFAULT_COL_WIDTHS.to_vec(),
            engine: ProbeEngine::new(),
            running_mode: None,
            url_importing: false,
            provider_running: false,
            parsing_import: false,
            saving: false,
            save_gen: 0,
            is_dirty: false,
            progress_val: 0.0,
            test_started: None,
            test_elapsed: None,
            filter_row_shrink: 0.0,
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
            header_proto_opts: vec!["全部协议".into()],
            header_transport_opts: vec!["全部传输".into()],
            header_tls_opts: vec!["全部TLS".into()],
            filter_proto: "全部协议".into(),
            filter_name: String::new(),
            filter_name_needs_focus: false,
            filter_server: String::new(),
            filter_port: String::new(),
            filter_transport: "全部传输".into(),
            filter_tls: "全部TLS".into(),
            filter_status: "全部状态".into(),
            sort_col: None,
            sort_desc: false,
            show_url_dialog: false,
            url_input: String::new(),
            show_settings_dialog: false,
            settings_snapshot: None,
            settings_dirty_before: false,
            settings_delay_paths_before: HashMap::new(),
            settings_dl_paths_before: HashMap::new(),
            show_detail_dialog: None,
            show_editor_dialog: None,
            detail_dialog_needs_focus: false,
            editor_dialog_needs_focus: false,
            confirm_exit_dialog: false,
            confirm_delete_dialog: None,
            confirm_dead_test: None,
            allow_close_now: false,
            window_centered,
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
        if !self.use_import_proxy { return String::new(); }
        let u = self.import_proxy_url.trim().to_string();
        if !u.is_empty() && !u.contains("://") { format!("http://{u}") } else { u }
    }

    fn rebuild_order_and_filters(&mut self) {
        self.order = (0..self.nodes.len()).collect();
        // 保留当前排序，去重/删除/编辑后不丢失用户排序
        if let Some(col) = self.sort_col {
            let desc = self.sort_desc;
            self.apply_sort(col, desc);
        }
        let mut protos: BTreeSet<String> = self.nodes.iter().map(|n| n.proto_type.to_ascii_uppercase()).collect();
        self.proto_options = vec!["全部协议".into()];
        self.proto_options.extend(protos.drain_filter_compat());
        if !self.proto_options.contains(&self.filter_proto) {
            self.filter_proto = "全部协议".into();
        }
        let transports: HashSet<String> = self.nodes.iter().map(transport_display).collect();
        if self.filter_transport != "全部传输" && !transports.contains(&self.filter_transport) {
            self.filter_transport = "全部传输".into();
        }
        let tls_vals: HashSet<&'static str> = self.nodes.iter().map(tls_display).collect();
        if self.filter_tls != "全部TLS" && !tls_vals.contains(self.filter_tls.as_str()) {
            self.filter_tls = "全部TLS".into();
        }
        // 仅在节点集合变化（导入/删除/清空/去重）时清理失效筛选，避免打字途中静默重置
        self.reconcile_filter_values();
        self.apply_filters();
    }

    fn filter_match_ctx(&self) -> (String, String, HashSet<String>) {
        let name_low = self.filter_name.trim().to_ascii_lowercase();
        let srv_low = self.filter_server.trim().to_ascii_lowercase();
        let port_set: HashSet<String> = self.filter_port.split([',', '，', ' '])
            .map(str::trim).filter(|s| !s.is_empty() && *s != "全部端口").map(ToString::to_string).collect();
        (name_low, srv_low, port_set)
    }

    /// 判断单个节点是否命中当前筛选；skip 用于计算某列自己的候选项时排除该列筛选。
    fn node_matches_filters(&self, idx: usize, name_low: &str, srv_low: &str, port_set: &HashSet<String>, skip: u8) -> bool {
        let n = &self.nodes[idx];
        if skip & FILTER_SKIP_PROTO == 0
            && self.filter_proto != "全部协议"
            && n.proto_type.to_ascii_uppercase() != self.filter_proto
        {
            return false;
        }
        if skip & FILTER_SKIP_TRANSPORT == 0
            && self.filter_transport != "全部传输"
            && transport_display(n) != self.filter_transport
        {
            return false;
        }
        if skip & FILTER_SKIP_TLS == 0
            && self.filter_tls != "全部TLS"
            && tls_display(n) != self.filter_tls.as_str()
        {
            return false;
        }
        if !name_low.is_empty() && !contains_ignore_ascii_case(&n.name, name_low) { return false; }
        if !srv_low.is_empty() && !contains_ignore_ascii_case(&n.server, srv_low) { return false; }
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
    }

    /// 当前筛选值若在“其他筛选后的结果”中已不存在，则回退为全部，避免出现空视图且无法从下拉改回。
    fn reconcile_filter_values(&mut self) {
        for _ in 0..3 {
            let (name_low, srv_low, port_set) = self.filter_match_ctx();
            let mut proto_set: BTreeSet<String> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_PROTO) {
                    proto_set.insert(self.nodes[idx].proto_type.to_ascii_uppercase());
                }
            }
            if self.filter_proto != "全部协议" && !proto_set.contains(&self.filter_proto) {
                self.filter_proto = "全部协议".into();
                continue;
            }
            let mut trans_set: BTreeSet<String> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_TRANSPORT) {
                    trans_set.insert(transport_display(&self.nodes[idx]));
                }
            }
            if self.filter_transport != "全部传输" && !trans_set.contains(&self.filter_transport) {
                self.filter_transport = "全部传输".into();
                continue;
            }
            let mut tls_set: BTreeSet<&'static str> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_TLS) {
                    tls_set.insert(tls_display(&self.nodes[idx]));
                }
            }
            if self.filter_tls != "全部TLS" && !tls_set.contains(self.filter_tls.as_str()) {
                self.filter_tls = "全部TLS".into();
                continue;
            }
            break;
        }
    }

    /// 重算表头筛选候选；只列出当前其他筛选条件下仍存在的值，同时保留当前已选值以便取消。
    fn refresh_header_filter_options(&mut self) {
        let (name_low, srv_low, port_set) = self.filter_match_ctx();
        let mut proto_set: BTreeSet<String> = BTreeSet::new();
        let mut transport_set: BTreeSet<String> = BTreeSet::new();
        let mut tls_set: BTreeSet<String> = BTreeSet::new();
        for &idx in &self.order {
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_PROTO) {
                proto_set.insert(self.nodes[idx].proto_type.to_ascii_uppercase());
            }
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_TRANSPORT) {
                transport_set.insert(transport_display(&self.nodes[idx]));
            }
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, FILTER_SKIP_TLS) {
                tls_set.insert(tls_display(&self.nodes[idx]).to_string());
            }
        }
        if self.filter_proto != "全部协议" { proto_set.insert(self.filter_proto.clone()); }
        if self.filter_transport != "全部传输" { transport_set.insert(self.filter_transport.clone()); }
        if self.filter_tls != "全部TLS" { tls_set.insert(self.filter_tls.clone()); }
        self.header_proto_opts = vec!["全部协议".into()];
        self.header_proto_opts.extend(proto_set);
        self.header_transport_opts = vec!["全部传输".into()];
        self.header_transport_opts.extend(transport_set);
        self.header_tls_opts = vec!["全部TLS".into()];
        self.header_tls_opts.extend(tls_set);
    }

    fn apply_filters(&mut self) {
        // 可见行集合变化后，旧的 Shift 连选锚点可能越界，必须重置
        self.last_clicked_vis_row = None;
        let (name_low, srv_low, port_set) = self.filter_match_ctx();
        self.visible_indices = self.order.iter().copied()
            .filter(|&idx| self.node_matches_filters(idx, &name_low, &srv_low, &port_set, 0))
            .collect();
        self.refresh_header_filter_options();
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
        self.apply_sort(col, desc);
        self.apply_filters();
        self.mark_dirty(true);
    }

    /// 按指定列与方向重排 order（不改变 sort_col/sort_desc 状态，供恢复会话使用）
    fn apply_sort(&mut self, col: usize, desc: bool) {
        if matches!(col, 1 | 2 | 4 | 5 | 8) {
            // 文本列先算一次小写 key，避免比较器内 O(n log n) 次字符串分配
            let mut keyed: Vec<(String, usize)> = self.order.iter().map(|&i| {
                let n = &self.nodes[i];
                let k = match col {
                    1 => n.name.to_lowercase(),
                    2 => n.server.to_lowercase(),
                    4 => transport_display(n).to_ascii_lowercase(),
                    5 => tls_display(n).to_ascii_lowercase(),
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
                    6 => delay_sort_key(na.delay).cmp(&delay_sort_key(nb.delay)),
                    _ => speed_sort_key(na.speed).total_cmp(&speed_sort_key(nb.speed)),
                };
                if desc { ord.reverse() } else { ord }
            });
        }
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

    /// 用时格式：45s / 4min / 4min 5s / 1h 2min 5s，零值部分省略
    fn format_elapsed(d: std::time::Duration) -> String {
        let total = d.as_secs();
        let h = total / 3600;
        let m = (total % 3600) / 60;
        let s = total % 60;
        let mut parts: Vec<String> = Vec::new();
        if h > 0 { parts.push(format!("{h}h")); }
        if m > 0 { parts.push(format!("{m}min")); }
        if s > 0 || parts.is_empty() { parts.push(format!("{s}s")); }
        parts.join(" ")
    }

    fn start_task(&mut self, mode: &str, selected_only: bool, ctx: &egui::Context) {
        if self.running_mode.is_some() {
            // 手动停止：立刻截止计时，后续清理内核的时间不计入
            if let Some(t0) = self.test_started.take() {
                self.test_elapsed = Some(t0.elapsed());
            }
            self.engine.cancel();
            self.status_text = "正在停止测试并清理内核进程...".into();
            return;
        }
        if self.task_running() || self.nodes.is_empty() { return; }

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
            if !ok_d.is_empty() {
                ok_d
            } else if self.visible_indices.iter().any(|&i| self.nodes[i].delay.is_none()) {
                // 仍有未测延迟的节点时保持原行为：全部纳入测速/AI
                self.visible_indices.clone()
            } else {
                // 全部节点都已测过延迟且无一可用：先弹窗确认，避免误操作后长时间跑死节点
                self.confirm_dead_test = Some(DeadTestConfirm {
                    mode: mode.to_string(),
                    indices: self.visible_indices.clone(),
                });
                return;
            }
        } else {
            self.visible_indices.clone()
        };
        if indices.is_empty() { return; }
        self.launch_task(mode, indices, ctx);
    }

    fn launch_task(&mut self, mode: &str, indices: Vec<usize>, ctx: &egui::Context) {
        let d_core = core_key(self.delay_core_idx).to_string();
        let dl_core = core_key(self.dl_core_idx).to_string();
        for &i in &indices {
            if matches!(mode, "delay" | "auto") { self.nodes[i].delay = None; self.nodes[i].delay_err.clear(); self.nodes[i].err_tip.clear(); }
            if matches!(mode, "speed" | "auto") { self.nodes[i].speed = None; self.nodes[i].speed_err.clear(); }
            if matches!(mode, "ai" | "auto") { self.nodes[i].ai.clear(); self.nodes[i].ai_err.clear(); }
        }

        self.running_mode = Some(mode.to_string());
        self.progress_val = 0.0;
        // 新一轮测试归零并立即开始计时
        self.test_started = Some(std::time::Instant::now());
        self.test_elapsed = None;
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
                    // 两阶段模式下延迟阶段会先跑完，不能只看 d_done，否则进度会提前到 100%。
                    // 按延迟 40%、测速 30%、AI 30% 加权；某个阶段没有可测节点时直接视为完成。
                    let p_delay = if total > 0 { d_done as f32 / total as f32 } else { 0.0 };
                    let p_speed = if d_ok > 0 {
                        s_done as f32 / d_ok as f32
                    } else if d_done >= total { 1.0 } else { 0.0 };
                    let p_ai = if s_ok > 0 {
                        a_done as f32 / s_ok as f32
                    } else if d_ok > 0 && s_done >= d_ok { 1.0 } else { 0.0 };
                    let new_val = (p_delay * 0.4 + p_speed * 0.3 + p_ai * 0.3).clamp(0.0, 1.0);
                    // 流水线阶段计数动态增长，进度条只增不减，避免回跳
                    self.progress_val = self.progress_val.max(new_val);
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
                        if self.allow_close_now {
                            if self.is_dirty {
                                // 保存期间又有新改动：继续补存，不能直接关闭丢弃
                                self.save_session(ctx);
                            } else {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                    } else {
                        self.allow_close_now = false;
                        self.set_temp_status(format!("保存失败: {err}"), 8.0);
                    }
                }
                ProbeEvent::Done { msg } => {
                    // 自然完成时截止计时（手动停止已在点击时截止，不会覆盖）
                    if let Some(t0) = self.test_started.take() {
                        self.test_elapsed = Some(t0.elapsed());
                    }
                    if !msg.contains("已停止") {
                        self.progress_val = 1.0;
                    }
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
        s.insert(
            "col_widths".into(),
            Value::Array(self.col_widths.iter().map(|w| Value::from(*w as f64)).collect()),
        );
        // 列布局版本：2 表示“传输协议/TLS 在端口之后”的当前布局
        s.insert("col_layout".into(), Value::from(2));
        // 筛选与排序状态：重新打开会话时恢复当前视图（与 Python 版一致）
        s.insert("filter_proto".into(), Value::String(self.filter_proto.clone()));
        s.insert("filter_name".into(), Value::String(self.filter_name.clone()));
        s.insert("filter_server".into(), Value::String(self.filter_server.clone()));
        s.insert("filter_port".into(), Value::String(self.filter_port.clone()));
        s.insert("filter_transport".into(), Value::String(self.filter_transport.clone()));
        s.insert("filter_tls".into(), Value::String(self.filter_tls.clone()));
        s.insert("filter_status".into(), Value::String(self.filter_status.clone()));
        s.insert("sort_col".into(), self.sort_col.map(|c| Value::from(c as u64)).unwrap_or(Value::Null));
        s.insert("sort_desc".into(), Value::Bool(self.sort_desc));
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
            || self.confirm_dead_test.is_some()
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
                let col_layout_v2 = s.get("col_layout").and_then(Value::as_u64).unwrap_or(0) >= 2;
                let mut legacy_cols: Option<usize> = None;
                if let Some(arr) = s.get("col_widths").and_then(Value::as_array) {
                    let mut ws = DEFAULT_COL_WIDTHS.to_vec();
                    if col_layout_v2 {
                        for (i, v) in arr.iter().take(ws.len()).enumerate() {
                            if let Some(f) = v.as_f64() {
                                if f.is_finite() && f >= 24.0 { ws[i] = f as f32; }
                            }
                        }
                    } else if arr.len() == 9 {
                        // 兼容上一版 9 列布局（传输协议/TLS 在协议之后）
                        legacy_cols = Some(9);
                        for (old_i, new_i) in [0usize, 1, 5, 6, 2, 3, 4, 7, 8].into_iter().enumerate() {
                            if let Some(f) = arr.get(old_i).and_then(Value::as_f64) {
                                if f.is_finite() && f >= 24.0 { ws[new_i] = f as f32; }
                            }
                        }
                    } else if arr.len() == 7 {
                        // 兼容旧会话的 7 列布局（无传输协议/TLS）
                        legacy_cols = Some(7);
                        for (old_i, new_i) in [0usize, 1, 2, 3, 4, 7, 8].into_iter().enumerate() {
                            if let Some(f) = arr.get(old_i).and_then(Value::as_f64) {
                                if f.is_finite() && f >= 24.0 { ws[new_i] = f as f32; }
                            }
                        }
                    } else {
                        for (i, v) in arr.iter().take(ws.len()).enumerate() {
                            if let Some(f) = v.as_f64() {
                                // 过滤异常值，避免配置损坏导致列宽变成 NaN/0
                                if f.is_finite() && f >= 24.0 { ws[i] = f as f32; }
                            }
                        }
                    }
                    self.col_widths = ws;
                }
                self.nodes = nodes;
                self.rebuild_order_and_filters();
                // 恢复上次保存的筛选与排序，重新打开后保持当前视图
                if let Some(v) = s.get("filter_proto").and_then(Value::as_str) {
                    // 兼容协议列表变化：保存的协议已不存在时回退为“全部协议”
                    if self.proto_options.iter().any(|p| p == v) { self.filter_proto = v.to_string(); }
                }
                if let Some(v) = s.get("filter_name").and_then(Value::as_str) { self.filter_name = v.into(); }
                if let Some(v) = s.get("filter_server").and_then(Value::as_str) { self.filter_server = v.into(); }
                if let Some(v) = s.get("filter_port").and_then(Value::as_str) { self.filter_port = v.into(); }
                if let Some(v) = s.get("filter_transport").and_then(Value::as_str) { self.filter_transport = v.into(); }
                if let Some(v) = s.get("filter_tls").and_then(Value::as_str) { self.filter_tls = v.into(); }
                if let Some(v) = s.get("filter_status").and_then(Value::as_str) { self.filter_status = v.into(); }
                if let Some(col) = s.get("sort_col").and_then(Value::as_u64) {
                    let mut col = col as usize;
                    if !col_layout_v2 {
                        // 旧会话 sort_col 按旧列顺序迁移到当前“端口后传输协议/TLS”布局
                        let legacy = legacy_cols.unwrap_or(7);
                        col = match legacy {
                            9 => match col {
                                0 => 0,
                                1 => 4,
                                2 => 5,
                                3 => 1,
                                4 => 2,
                                5 => 3,
                                6 => 6,
                                7 => 7,
                                8 => 8,
                                _ => col,
                            },
                            _ => match col {
                                0 => 0,
                                1 => 1,
                                2 => 2,
                                3 => 3,
                                4 => 6,
                                5 => 7,
                                6 => 8,
                                _ => col,
                            },
                        };
                    }
                    if col < 9 {
                        let desc = s.get("sort_desc").and_then(Value::as_bool).unwrap_or(false);
                        self.sort_col = Some(col);
                        self.sort_desc = desc;
                        self.apply_sort(col, desc);
                    }
                }
                self.apply_filters();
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
        let mut skipped_note = String::new();
        let (content, count) = if ext == "yaml" || ext == "yml" {
            let (txt, cnt, skipped) = export_clash_yaml_text(&sel, &self.nodes);
            if !skipped.is_empty() {
                skipped_note = format!("；跳过 {} 个（{}）", skipped.len(), skipped[0].1);
            }
            (txt, cnt)
        } else {
            let links: Vec<String> = sel.iter().map(|&i| get_node_share_link(&self.nodes[i])).filter(|l| !l.is_empty()).collect();
            let cnt = links.len();
            if cnt < sel.len() {
                skipped_note = format!("；跳过 {} 个无法生成分享链接的节点", sel.len() - cnt);
            }
            let raw = links.join("\n");
            (if is_b64 { base64_encode(&raw) } else { raw }, cnt)
        };
        if count == 0 {
            self.set_temp_status(format!("所选节点均无法导出{skipped_note}"), 5.0);
            return;
        }
        match std::fs::write(&path, content) {
            Ok(()) => self.set_temp_status(
                format!("已导出 {count} 个节点到 {}{skipped_note}", path.display()),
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

/// 表格网格线：横线与竖线共用同一颜色/线宽，保证视觉上完全一致
const TABLE_LINE_COLOR: Color32 = Color32::from_rgb(232, 237, 244);
const TABLE_LINE_WIDTH: f32 = 1.0;

fn table_line_stroke() -> egui::Stroke {
    egui::Stroke::new(TABLE_LINE_WIDTH, TABLE_LINE_COLOR)
}

fn transport_display(n: &NodeRecord) -> String {
    let p = &n.proxy_dict;
    let proto = n.proto_type.to_ascii_lowercase();
    let raw = p.get("network").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    let net = if !raw.is_empty() {
        raw
    } else if proto == "hysteria" {
        // Hysteria v1 的 protocol 非 udp 时（wechat-video/faketcp）不能按 QUIC 展示
        let hp = p.get("protocol").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        match hp.as_str() {
            "" | "udp" => "quic".into(),
            "wechat-video" => "wechat".into(),
            "faketcp" => "faketcp".into(),
            other => other.into(),
        }
    } else if proto == "mieru" {
        // Mieru 可同时绑定 TCP 与 UDP 端口
        let mut has_tcp = false;
        let mut has_udp = false;
        if let Some(arr) = p.get("x-port-bindings").and_then(Value::as_array) {
            for b in arr {
                let t = b.get("protocol").or_else(|| b.get("transport"))
                    .and_then(Value::as_str).unwrap_or("tcp");
                if t.eq_ignore_ascii_case("udp") { has_udp = true; } else { has_tcp = true; }
            }
        }
        if has_tcp && has_udp {
            return "TCP/UDP".into();
        } else if has_udp {
            return "UDP".into();
        }
        p.get("transport").or_else(|| p.get("x-transport"))
            .and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase()
    } else {
        match proto.as_str() {
            "hysteria2" | "tuic" | "masque" => "quic".into(),
            "wireguard" => "udp".into(),
            "naive" => if p.get("quic").and_then(Value::as_bool).unwrap_or(false) {
                "quic".into()
            } else {
                "tcp".into()
            },
            _ => "tcp".into(),
        }
    };
    match net.as_str() {
        "" | "tcp" | "raw" => "TCP".into(),
        "ws" => {
            let upgrade = p.get("ws-opts").and_then(Value::as_object)
                .and_then(|o| o.get("v2ray-http-upgrade"))
                .and_then(Value::as_bool).unwrap_or(false);
            if upgrade { "HTTPUpgrade".into() } else { "WS".into() }
        }
        "grpc" => "gRPC".into(),
        "h2" => "H2".into(),
        "http" => "HTTP".into(),
        "httpupgrade" => "HTTPUpgrade".into(),
        "xhttp" | "splithttp" => "XHTTP".into(),
        "kcp" | "mkcp" => "mKCP".into(),
        "quic" => "QUIC".into(),
        "xdrive" => "XDRIVE".into(),
        "wechat" => "WeChat".into(),
        "faketcp" => "FakeTCP".into(),
        other => other.to_ascii_uppercase(),
    }
}

fn tls_display(n: &NodeRecord) -> &'static str {
    let p = &n.proxy_dict;
    let reality = match p.get("reality-opts") {
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    };
    if reality { return "REALITY"; }
    let proto = n.proto_type.to_ascii_lowercase();
    let forced = matches!(proto.as_str(), "trojan" | "https" | "hysteria" | "hysteria2" | "tuic" | "anytls" | "masque" | "naive");
    let plugin_tls = p.get("plugin-opts").and_then(Value::as_object)
        .and_then(|o| o.get("tls")).and_then(Value::as_bool).unwrap_or(false);
    if forced || plugin_tls || p.get("tls").and_then(Value::as_bool).unwrap_or(false) {
        "TLS"
    } else {
        "-"
    }
}

/// 表头排序箭头：与漏斗图标保持相同尺寸（9×9），避免字体大小不一致。
fn draw_sort_arrow(painter: &egui::Painter, center: egui::Pos2, desc: bool, color: Color32) {
    let pts = if desc {
        vec![
            egui::pos2(center.x, center.y + 4.5),
            egui::pos2(center.x + 4.5, center.y - 4.5),
            egui::pos2(center.x - 4.5, center.y - 4.5),
        ]
    } else {
        vec![
            egui::pos2(center.x, center.y - 4.5),
            egui::pos2(center.x + 4.5, center.y + 4.5),
            egui::pos2(center.x - 4.5, center.y + 4.5),
        ]
    };
    painter.add(egui::Shape::convex_polygon(pts, color, egui::Stroke::NONE));
}

/// 表头筛选红色漏斗图标（与排序箭头同高同宽）。
fn draw_funnel(painter: &egui::Painter, center: egui::Pos2, color: Color32) {
    let w = 4.5;
    let h = 4.5;
    let body = vec![
        egui::pos2(center.x - w, center.y - h),
        egui::pos2(center.x + w, center.y - h),
        egui::pos2(center.x + 1.4, center.y - 0.2),
        egui::pos2(center.x - 1.4, center.y - 0.2),
    ];
    painter.add(egui::Shape::convex_polygon(body, color, egui::Stroke::NONE));
    let stem = egui::Rect::from_min_max(
        egui::pos2(center.x - 1.4, center.y - 0.2),
        egui::pos2(center.x + 1.4, center.y + h),
    );
    painter.rect_filled(stem, 0.0, color);
}

fn cell_label(ui: &mut egui::Ui, text: impl Into<egui::WidgetText>) -> egui::Response {
    // 表格单元格只做展示：不参与文本选择，点击事件交给整行处理。
    // 行分隔线由整行统一绘制（见 TableRow::response），这里按格子画会出现断口。
    // 文本超宽时截断显示省略号，配合列 clip 保证长名称/长地址不会撑开列宽。
    ui.add(
        egui::Label::new(text)
            .selectable(false)
            .truncate()
            .sense(egui::Sense::hover()),
    )
}

impl eframe::App for NodesCatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.window_centered {
            // Windows 下创建窗口时已算好居中坐标并置位；
            // 其它平台或取不到屏幕尺寸时，退回首帧之后按 viewport 信息居中。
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
                "NodesCatch_rs (Mihomo / sing-box / Xray){}",
                if self.is_dirty { " *" } else { "" }
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        let modal_open = self.has_modal_open();
        let wants_kb = ctx.wants_keyboard_input() || modal_open;
        let (close_req, pasted_text, do_delete, do_save, do_copy, do_select_all, do_find) = ctx.input(|i| {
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
            let find = !modal_open && i.modifiers.ctrl && i.key_pressed(egui::Key::F);
            (close, paste, del, save, copy, select_all, find)
        });

        if close_req && !self.allow_close_now && self.is_dirty {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_exit_dialog = true;
        }
        if let Some(t) = pasted_text { self.import_text(&t, ctx); }
        if do_delete { self.delete_selected(); }
        if do_save { self.save_session(ctx); }
        if do_find { self.filter_name_needs_focus = true; }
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
            } else {
                self.set_temp_status(
                    "选中节点均无法生成分享链接（链式代理节点请改用 Clash YAML 导出）",
                    6.0,
                );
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
            // 必须用 Checkbox 实际使用的 Button 字体测量，否则与主题字号不一致会导致宽度估算偏大、整排变短
            let cert_font = ui
                .style()
                .text_styles
                .get(&egui::TextStyle::Button)
                .cloned()
                .unwrap_or_else(|| egui::FontId::proportional(14.0));
            let cert_text_w = ui.fonts(|f| {
                f.layout_no_wrap(cert_text.to_owned(), cert_font, Color32::PLACEHOLDER)
                    .rect
                    .width()
            });
            let checkbox_w = ui.spacing().icon_width + ui.spacing().icon_spacing + cert_text_w;
            let avail = ui.available_width();
            // 按真实文字宽度给出按钮下限，避免 egui 撑宽按钮导致整排右边缘溢出
            let auto_min = {
                let w = |s: &str| {
                    ui.fonts(|f| {
                        f.layout_no_wrap(s.to_owned(), egui::FontId::proportional(13.0), Color32::PLACEHOLDER)
                            .rect
                            .width()
                    })
                };
                w("一键自动检测") + 10.0
            };
            let mgmt_min = {
                let w = |s: &str| {
                    ui.fonts(|f| {
                        f.layout_no_wrap(s.to_owned(), egui::FontId::proportional(13.0), Color32::PLACEHOLDER)
                            .rect
                            .width()
                    })
                };
                [
                    "粘贴导入", "订阅导入", "文件导入", "去重", "删除失效",
                    "清空", "导出文件", "保存配置", "参数设置",
                ]
                .iter()
                .map(|s| w(s))
                .fold(0.0_f32, f32::max)
                    + 10.0
            };
            let neutral_fill = Color32::from_rgb(255, 255, 255);
            let neutral_text = Color32::from_rgb(52, 64, 84);
            let accent_text = Color32::from_rgb(11, 94, 215);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = spacing;
                ui.spacing_mut().button_padding = egui::vec2(4.0, 4.0);

                // 测试按钮至少保留“一键自动检测”的宽度，管理按钮吃掉剩余宽度，整排右边缘严格对齐
                let share = (avail - checkbox_w - spacing * 13.0) / 13.0;
                let test_btn_w = share.max(auto_min).min(140.0);
                let mgmt_btn_w = ((avail - checkbox_w - spacing * 13.0 - 4.0 * test_btn_w) / 9.0)
                    .max(mgmt_min)
                    .max(60.0);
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
                        .add_filter("Text/YAML/JSON", &["txt", "yaml", "yml", "json"])
                        .pick_file()
                    {
                        let too_large = std::fs::metadata(&path)
                            .map(|m| m.len() > LOCAL_IMPORT_MAX_BYTES)
                            .unwrap_or(false);
                        if too_large {
                            self.set_temp_status("文件超过 30MB 上限，无法导入", 8.0);
                        } else {
                            match std::fs::read(&path) {
                                Ok(bytes) if bytes.len() as u64 > LOCAL_IMPORT_MAX_BYTES => {
                                    self.set_temp_status("文件超过 30MB 上限，无法导入", 8.0);
                                }
                                Ok(bytes) => match decode_subscription_bytes(&bytes, "") {
                                    Ok(t) => self.import_text(&t, ctx),
                                    Err(e) => self.set_temp_status(e, 8.0),
                                },
                                Err(e) => self.set_temp_status(format!("读取文件失败: {e}"), 8.0),
                            }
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
                        let cb_resp = ui.add_enabled(
                            !running,
                            egui::Checkbox::new(&mut self.skip_cert_verify, cert_text),
                        );
                        if cb_resp.on_hover_text("开启后测试节点时不校验 TLS 证书").changed() {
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
                // 名称/地址输入框按剩余宽度自适应：宽屏保持 112，1366 等窄屏自动收缩，避免挤掉「状态」
                let body_font = egui::TextStyle::Body.resolve(ui.style());
                let measure = |s: &str| {
                    ui.fonts(|f| {
                        f.layout_no_wrap(s.to_owned(), body_font.clone(), egui::Color32::BLACK)
                            .size()
                            .x
                    })
                };
                let labels_w: f32 = [
                    "延迟内核:", "测速内核:", "超时:", "延迟并发:", "下载并发:",
                    "名称:", "地址:", "端口:", "状态:",
                ]
                .iter()
                .map(|s| measure(s))
                .sum();
                // 状态下拉适当加宽，吃掉它和「重置筛选」之间的空隙
                let status_combo_w = 96.0;
                // 固定宽度控件：2 个 74 下拉 + 超时 46 + 并发 42×2 + 端口 48 + 状态
                let fixed_w = 74.0 * 2.0 + 46.0 + 42.0 * 2.0 + 48.0 + status_combo_w
                    + labels_w + 5.0 * 18.0 + 8.0;
                let base_input_w = ((left_w - fixed_w) / 2.0).clamp(40.0, 112.0);
                let input_w = (base_input_w - self.filter_row_shrink).clamp(40.0, 112.0);
                let mut row_content_w = 0.0f32;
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
                                let row_resp = ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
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

                ui.label("名称:");
                let name_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.filter_name)
                        .desired_width(input_w)
                        .hint_text("名称..."),
                );
                if self.filter_name_needs_focus {
                    name_resp.request_focus();
                    self.filter_name_needs_focus = false;
                }
                if name_resp.changed() {
                    filter_changed = true;
                }
                ui.label("地址:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_server)
                            .desired_width(input_w)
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
                    .width(status_combo_w)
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
                    // 筛选状态也会写入会话，变更后需提示保存（标题 * 与退出询问）
                    self.mark_dirty(true);
                }
                                });
                                row_content_w = row_resp.response.rect.width();
                            });
                    },
                );
                // 用上一帧实际内容宽度反馈收缩量：溢出就把两个输入框再收窄，余量则恢复，
                // 保证 1366 等窄屏下「状态」下拉的右边框不会被裁掉
                let overflow = row_content_w - left_w;
                if overflow.abs() > 1.0 {
                    let max_shrink = (base_input_w - 40.0).max(0.0);
                    let new_shrink =
                        (self.filter_row_shrink + overflow / 2.0).clamp(0.0, max_shrink);
                    // 只有收缩量真正变化时才请求重绘，否则宽屏下 overflow 恒为负值，
                    // 每帧都会走到这里，导致空闲时也持续满帧重绘。
                    if (new_shrink - self.filter_row_shrink).abs() > 0.5 {
                        self.filter_row_shrink = new_shrink;
                        ctx.request_repaint();
                    }
                }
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
                            self.filter_transport = "全部传输".into();
                            self.filter_tls = "全部TLS".into();
                            self.filter_status = "全部状态".into();
                            self.apply_filters();
                            self.mark_dirty(true);
                        }
                    },
                );
            });
            ui.add_space(5.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                // 给右侧「本次测试用时 + 百分比」预留固定空间，状态文本保持左对齐、过长时截断
                let status_w = (ui.available_width() - 210.0).max(80.0);
                let lbl = ui
                    .allocate_ui_with_layout(
                        egui::vec2(status_w, 20.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.add(
                                egui::Label::new(&self.status_text)
                                    .sense(egui::Sense::click())
                                    .truncate(),
                            )
                        },
                    )
                    .inner;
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
                // 本次测试用时：运行中实时走秒，停止/完成后保留最终值
                let elapsed = self
                    .test_started
                    .map(|t| t.elapsed())
                    .or(self.test_elapsed)
                    .unwrap_or_default();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 只显示百分比文字，不再绘制进度条
                    let pct = (self.progress_val * 100.0).clamp(0.0, 100.0);
                    ui.label(
                        RichText::new(format!("{pct:.0}%"))
                            .strong()
                            .monospace()
                            .color(Color32::from_rgb(11, 94, 215)),
                    );
                    // 独立标签，位于状态文本与进度百分比之间
                    ui.label(RichText::new(format!("本次测试用时 {}", Self::format_elapsed(elapsed))));
                });
                if self.test_started.is_some() {
                    // 每 200ms 刷新一次计时显示
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            let headers = ["#", "协议", "节点名称", "服务器地址", "端口", "传输协议", "TLS", "延迟 (ms)", "下载速度", "AI 解锁 (GPT/Gemini)"];
            let mut click_sort: Option<usize> = None;
            let mut header_filter_changed = false;
            let mut ctx_action: Option<(String, usize)> = None;
            // 表头筛选候选使用缓存，仅在筛选/节点集合变化时重算，避免每帧全量扫描节点
            let proto_opts = self.header_proto_opts.clone();
            let transport_opts = self.header_transport_opts.clone();
            let tls_opts = self.header_tls_opts.clone();
            let vis_len = self.visible_indices.len();
            let running = self.task_running();

            if self.nodes.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.35).max(40.0));
                    ui.label(
                        RichText::new("暂无节点，请先导入文件 / 粘贴节点 / 订阅导入")
                            .size(15.0)
                            .color(Color32::from_rgb(150, 158, 170)),
                    );
                });
            } else {
            // 表格区域铺一层更接近白色的底，避免整体偏灰
            let table_rect = ui.available_rect_before_wrap();
            ui.painter().rect_filled(table_rect, 0.0, Color32::from_rgb(251, 252, 254));
            // 行分隔线用图层画笔绘制，图层剪辑是整窗；这里限制在表格区域内，
            // 避免最后一行（或半行）的线画到底部信息栏上。
            let table_clip = ui.clip_rect().intersect(table_rect);
            // 列分隔竖线由 egui_extras 按 noninteractive.bg_stroke 绘制，
            // 这里临时改成与横线相同的描边，画完再还原，避免影响其它控件。
            let saved_stroke = ui.visuals().widgets.noninteractive.bg_stroke;
            ui.visuals_mut().widgets.noninteractive.bg_stroke = table_line_stroke();
            let mut hdr_painter: Option<egui::Painter> = None;
            let mut hdr_rect: Option<egui::Rect> = None;
            // 用上次保存/拖拽后的列宽作为初始值，避免重启后回到默认宽度
            let cw: Vec<f32> = (0..DEFAULT_COL_WIDTHS.len())
                .map(|i| self.col_widths.get(i).copied().unwrap_or(DEFAULT_COL_WIDTHS[i]))
                .collect();
            let mut measured = [0.0f32; 10];
            TableBuilder::new(ui)
                .striped(false)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                // 所有列都开启 clip：列宽只由初始值/手动拖拽决定，
                // 不会被长名称、长地址的内容宽度撑开，也允许拖窄。
                .column(Column::initial(cw[0]).at_least(36.0).clip(true))
                .column(Column::initial(cw[1]).clip(true))
                .column(Column::initial(cw[2]).clip(true))
                .column(Column::initial(cw[3]).clip(true))
                .column(Column::initial(cw[4]).clip(true))
                .column(Column::initial(cw[5]).clip(true))
                .column(Column::initial(cw[6]).clip(true))
                .column(Column::initial(cw[7]).clip(true))
                .column(Column::initial(cw[8]).clip(true))
                .column(Column::remainder().at_least(180.0).clip(true))
                .header(26.0, |mut header| {
                    for (col_i, h) in headers.iter().enumerate() {
                        header.col(|ui| {
                            // 协议 / 传输协议 / TLS 表头右侧带筛选下拉箭头，其余区域点击排序
                            let filter_kind: Option<u8> = match col_i {
                                1 => Some(0),
                                5 => Some(1),
                                6 => Some(2),
                                _ => None,
                            };
                            let arrow_w = if filter_kind.is_some() { 18.0 } else { 0.0 };
                            let rect = ui.max_rect();
                            let hit = rect.with_max_x((rect.max.x - 5.0 - arrow_w).max(rect.min.x));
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
                            let text_color = ui.visuals().strong_text_color();
                            let hit_painter = ui.painter().with_clip_rect(hit);
                            let text_rect = hit_painter.text(
                                egui::pos2(hit.min.x + 6.0, hit.center().y),
                                egui::Align2::LEFT_CENTER,
                                *h,
                                egui::FontId::proportional(14.0),
                                text_color,
                            );
                            if col_i > 0 && self.sort_col == Some(col_i - 1) {
                                draw_sort_arrow(
                                    &hit_painter,
                                    egui::pos2(text_rect.right() + 7.0, hit.center().y),
                                    self.sort_desc,
                                    text_color,
                                );
                            }
                            if col_i > 0 && resp.clicked() {
                                click_sort = Some(col_i - 1);
                            }
                            if let Some(kind) = filter_kind {
                                let btn_rect = egui::Rect::from_min_max(
                                    egui::pos2(rect.max.x - arrow_w, rect.min.y + 1.0),
                                    egui::pos2(rect.max.x - 2.0, rect.max.y - 1.0),
                                );
                                let btn_resp = ui
                                    .interact(
                                        btn_rect,
                                        egui::Id::new(("filter_hdr", col_i)),
                                        egui::Sense::click(),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("点击筛选");
                                let active = match kind {
                                    0 => self.filter_proto != "全部协议",
                                    1 => self.filter_transport != "全部传输",
                                    _ => self.filter_tls != "全部TLS",
                                };
                                if active {
                                    ui.painter().rect_filled(
                                        btn_rect,
                                        egui::Rounding::same(3.0),
                                        Color32::from_rgba_unmultiplied(220, 38, 38, 20),
                                    );
                                }
                                if btn_resp.hovered() {
                                    ui.painter().rect_filled(
                                        btn_rect,
                                        egui::Rounding::same(3.0),
                                        ui.visuals().widgets.hovered.weak_bg_fill,
                                    );
                                }
                                draw_funnel(
                                    &ui.painter().with_clip_rect(btn_rect),
                                    btn_rect.center(),
                                    Color32::from_rgb(220, 38, 38),
                                );
                                let popup_id = ui.make_persistent_id(("filter_hdr_popup", col_i));
                                if btn_resp.clicked() {
                                    ui.memory_mut(|m| m.toggle_popup(popup_id));
                                }
                                egui::popup::popup_below_widget(
                                    ui,
                                    popup_id,
                                    &btn_resp,
                                    egui::PopupCloseBehavior::CloseOnClick,
                                    |ui| {
                                        ui.set_min_width(110.0);
                                        match kind {
                                            0 => {
                                                for opt in &proto_opts {
                                                    if ui.selectable_label(self.filter_proto == *opt, opt).clicked() {
                                                        self.filter_proto = opt.clone();
                                                        header_filter_changed = true;
                                                    }
                                                }
                                            }
                                            1 => {
                                                for opt in &transport_opts {
                                                    if ui.selectable_label(self.filter_transport == *opt, opt).clicked() {
                                                        self.filter_transport = opt.clone();
                                                        header_filter_changed = true;
                                                    }
                                                }
                                            }
                                            _ => {
                                                for opt in &tls_opts {
                                                    if ui.selectable_label(self.filter_tls == *opt, opt).clicked() {
                                                        self.filter_tls = opt.clone();
                                                        header_filter_changed = true;
                                                    }
                                                }
                                            }
                                        }
                                    },
                                );
                            }
                            let cell_rect = ui.max_rect();
                            measured[col_i] = cell_rect.width();
                            hdr_rect = Some(match hdr_rect {
                                Some(r) => r.union(cell_rect),
                                None => cell_rect,
                            });
                            if hdr_painter.is_none() {
                                hdr_painter = Some(ui.painter().clone());
                            }
                        });
                    }
                    // 表头下方补一条与数据行一致的整行横线
                    if let (Some(painter), Some(rect)) = (hdr_painter, hdr_rect) {
                        let y = rect.bottom() - 0.5;
                        painter.with_clip_rect(rect.expand(2.0)).line_segment(
                            [
                                egui::pos2(rect.left(), y),
                                egui::pos2(rect.right(), y),
                            ],
                            table_line_stroke(),
                        );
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

                        let transport_s = transport_display(n);
                        let tls_s = tls_display(n);
                        row.col(|ui| { cell_label(ui, (vis_row + 1).to_string()); });
                        row.col(|ui| { cell_label(ui, proto_s); });
                        row.col(|ui| { cell_label(ui, n.name.as_str()); });
                        row.col(|ui| { cell_label(ui, srv_s); });
                        row.col(|ui| { cell_label(ui, n.port.to_string()); });
                        row.col(|ui| { cell_label(ui, transport_s); });
                        row.col(|ui| { cell_label(ui, tls_s); });
                        row.col(|ui| {
                            let rt = d_col.map(|c| RichText::new(&d_txt).color(c)).unwrap_or_else(|| RichText::new(&d_txt));
                            let r = cell_label(ui, rt);
                            let d_err = if !n.delay_err.is_empty() { &n.delay_err } else { &n.err_tip };
                            if !d_err.is_empty() { r.on_hover_text(d_err); }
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
                        // 整行一条连续的分隔线（跨过列间距），颜色保持浅灰蓝
                        let line_y = resp.rect.bottom() - 0.5;
                        resp.ctx.layer_painter(resp.layer_id).with_clip_rect(table_clip).line_segment(
                            [
                                egui::pos2(resp.rect.left(), line_y),
                                egui::pos2(resp.rect.right(), line_y),
                            ],
                            table_line_stroke(),
                        );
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
                        if resp.double_clicked() {
                            ctx_action = Some(("detail".into(), node_idx));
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
                // 记录本帧实际列宽（用户拖拽后的结果），保存会话时写入配置
                for i in 0..DEFAULT_COL_WIDTHS.len() {
                    if measured[i] > 1.0 && (measured[i] - self.col_widths[i]).abs() > 0.5 {
                        self.col_widths[i] = measured[i];
                    }
                }
                ui.visuals_mut().widgets.noninteractive.bg_stroke = saved_stroke;
                if vis_len == 0 {
                    ui.painter().text(
                        table_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "当前筛选条件下无匹配节点，可点击表头漏斗调整或右上角「重置筛选」",
                        egui::FontId::proportional(15.0),
                        Color32::from_rgb(150, 158, 170),
                    );
                }
            }

            if header_filter_changed {
                self.apply_filters();
                self.mark_dirty(true);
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
                            let d_err = if !n.delay_err.is_empty() { &n.delay_err } else { &n.err_tip };
                            if !d_err.is_empty() { info.push_str(&format!("\n【延迟报错】:\n{d_err}\n")); }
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
                self.settings_dirty_before = self.is_dirty;
                self.settings_delay_paths_before = self.custom_delay_paths.clone();
                self.settings_dl_paths_before = self.custom_dl_paths.clone();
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
                    // 五个标题两端对齐到同一宽度：取「固定列宽」与「最长标题自然宽度」的较大者，
                    // 保证既能左右对齐，又不会让长标题溢出压到冒号。
                    let justify_font = egui::FontId::proportional(14.0);
                    let justify_w = [
                        "软件代理",
                        "测延迟内核",
                        "测下载/AI内核",
                        "延迟测试 URL",
                        "下载测速 URL",
                    ]
                    .iter()
                    .map(|t| {
                        t.chars()
                            .map(|c| ui.fonts(|f| f.glyph_width(&justify_font, c)))
                            .sum::<f32>()
                    })
                    .fold(label_w - 8.0, f32::max);
                    let label_cell = |ui: &mut egui::Ui, text: &str| {
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(justify_w, row_h), egui::Sense::hover());
                        // 两端对齐：逐字排布并均分剩余空隙，首字贴左、末字贴右，
                        // 五个标题的左右边缘因此分别对齐，冒号位置保持不变。
                        let font = egui::FontId::proportional(14.0);
                        let color = ui.visuals().text_color();
                        let widths: Vec<f32> = text
                            .chars()
                            .map(|c| ui.fonts(|f| f.glyph_width(&font, c)))
                            .collect();
                        let total: f32 = widths.iter().sum();
                        let gap = if widths.len() > 1 {
                            ((rect.width() - total) / (widths.len() - 1) as f32).max(0.0)
                        } else {
                            0.0
                        };
                        let mut x = rect.left();
                        for (c, w) in text.chars().zip(widths.iter().copied()) {
                            ui.painter().text(
                                egui::pos2(x, rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                c,
                                font.clone(),
                                color,
                            );
                            x += w + gap;
                        }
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
                // 弹窗内的勾选/浏览按钮会即时修改脏状态和自定义路径表，取消时必须一并回滚
                self.is_dirty = self.settings_dirty_before;
                self.custom_delay_paths = self.settings_delay_paths_before.clone();
                self.custom_dl_paths = self.settings_dl_paths_before.clone();
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            } else if do_confirm {
                if settings_before != self.collect_settings() {
                    self.mark_dirty(true);
                }
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            } else if !open {
                // 点右上角 X 关闭等同于“取消”，回滚弹窗内的即时修改
                self.restore_settings(&settings_before);
                self.is_dirty = self.settings_dirty_before;
                self.custom_delay_paths = self.settings_delay_paths_before.clone();
                self.custom_dl_paths = self.settings_dl_paths_before.clone();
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
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                    if ui.add(egui::Button::new("关闭").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        keep_open = false;
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new(
                            RichText::new("复制全部内容").color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(112.0, 28.0)))
                        .clicked()
                    {
                        ctx.copy_text(content.clone());
                        keep_open = true; // 保留对话框，让用户确认已复制
                    }
                    },
                );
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
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                    if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                        keep_open = false;
                    }
                    ui.add_space(4.0);
                    if ui.add(egui::Button::new(
                            RichText::new("保存").strong().color(Color32::WHITE))
                        .fill(Color32::from_rgb(11, 94, 215))
                        .min_size(egui::vec2(80.0, 28.0)))
                        .clicked()
                    {
                        match serde_json::from_str::<NodeRecord>(&json_text) {
                            Ok(mut rec) => {
                                let mut save_err: Option<String> = None;
                                if save_err.is_none() {
                                    let orig = self.nodes.get(node_idx).cloned();
                                    let orig_type = orig.as_ref().map(|o| o.proto_type.trim().to_ascii_lowercase()).unwrap_or_default();
                                    let orig_server = orig.as_ref().map(|o| o.server.trim().to_string()).unwrap_or_default();
                                    let orig_port = orig.as_ref().map(|o| o.port as u64).unwrap_or(0);
                                    let orig_top_name = orig.as_ref().map(|o| o.name.trim().to_string()).unwrap_or_default();
                                    let orig_pd_type = orig.as_ref().and_then(|o| o.proxy_dict.get("type")).and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                                    let orig_pd_server = orig.as_ref().and_then(|o| o.proxy_dict.get("server")).and_then(Value::as_str).unwrap_or("").trim().to_string();
                                    let orig_pd_port = orig.as_ref().and_then(|o| o.proxy_dict.get("port")).and_then(Value::as_u64).unwrap_or(0);
                                    let orig_pd_name = orig.as_ref().and_then(|o| o.proxy_dict.get("name")).and_then(Value::as_str).unwrap_or("").trim().to_string();
                                    let pd_type = rec.proxy_dict.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                                    let pd_server = rec.proxy_dict.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
                                    let pd_port = rec.proxy_dict.get("port").and_then(Value::as_u64).unwrap_or(0);
                                    let pd_name = rec.proxy_dict.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
                                    // 顶层字段被改且 proxy_dict 对应字段未改时采用顶层，否则采用 proxy_dict
                                    if !(rec.proto_type.trim().to_ascii_lowercase() != orig_type && pd_type == orig_pd_type) && !pd_type.is_empty() {
                                        rec.proto_type = pd_type;
                                    }
                                    rec.proto_type = rec.proto_type.trim().to_ascii_lowercase();
                                    if !(rec.server.trim() != orig_server && pd_server == orig_pd_server) && !pd_server.is_empty() {
                                        rec.server = pd_server;
                                    }
                                    rec.server = rec.server.trim().to_string();
                                    if !(rec.port as u64 != orig_port && pd_port == orig_pd_port) && pd_port > 0 && pd_port <= 65535 {
                                        rec.port = pd_port as u16;
                                    }
                                    if !(rec.name.trim() != orig_top_name && pd_name == orig_pd_name) && !pd_name.is_empty() {
                                        rec.name = pd_name;
                                    }
                                    rec.name = rec.name.trim().to_string();
                                    rec.proxy_dict.insert("type".into(), Value::String(rec.proto_type.clone()));
                                    rec.proxy_dict.insert("server".into(), Value::String(rec.server.clone()));
                                    rec.proxy_dict.insert("port".into(), Value::from(rec.port));
                                    rec.proxy_dict.insert("name".into(), Value::String(rec.name.clone()));
                                    if let Err(e) = coerce_proxy_fields(&mut rec.proxy_dict) {
                                        save_err = Some(e);
                                    } else {
                                        if let Some(t) = rec.proxy_dict.get("type").and_then(Value::as_str) {
                                            rec.proto_type = t.trim().to_ascii_lowercase();
                                        }
                                        if let Some(s) = rec.proxy_dict.get("server").and_then(Value::as_str) {
                                            rec.server = s.trim().to_string();
                                        }
                                        if let Some(p) = rec.proxy_dict.get("port").and_then(Value::as_u64) {
                                            if p > 0 && p <= 65535 { rec.port = p as u16; }
                                        }
                                    }
                                    if save_err.is_none() && (rec.proto_type.trim().is_empty() || rec.server.trim().is_empty() || rec.port == 0) {
                                        save_err = Some("协议、服务器或端口不能为空/0".into());
                                    } else if save_err.is_none() {
                                        // 协议参数变更后旧测试结果不再可信，需清空重测
                                        let cfg_changed = match &orig {
                                            Some(o) => {
                                                let mut a = rec.proxy_dict.clone(); a.shift_remove("name");
                                                let mut b = o.proxy_dict.clone(); b.shift_remove("name");
                                                a != b || rec.proto_type != o.proto_type.trim().to_ascii_lowercase()
                                                    || rec.server != o.server.trim() || rec.port != o.port
                                            }
                                            None => false,
                                        };
                                        if cfg_changed {
                                            rec.delay = None;
                                            rec.speed = None;
                                            rec.ai.clear();
                                            rec.err_tip.clear();
                                            rec.delay_err.clear();
                                            rec.speed_err.clear();
                                            rec.ai_err.clear();
                                        }
                                        // 改名后级联更新同作用域的 dialer-proxy 引用
                                        if let Some(o) = &orig {
                                            let old_name = o.name.trim().to_string();
                                            if !old_name.is_empty() && old_name != rec.name {
                                                let scope = o.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("").to_string();
                                                let new_name = rec.name.clone();
                                                for (j, other) in self.nodes.iter_mut().enumerate() {
                                                    if j == node_idx { continue; }
                                                    let oscope = other.proxy_dict.get("x-import-id").and_then(Value::as_str).unwrap_or("");
                                                    if oscope != scope.as_str() { continue; }
                                                    let dp = other.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
                                                    if dp == old_name {
                                                        other.proxy_dict.insert("dialer-proxy".into(), Value::String(new_name.clone()));
                                                    }
                                                }
                                            }
                                        }
                                        rec.raw_link.clear();
                                        if let Some(slot) = self.nodes.get_mut(node_idx) {
                                            *slot = rec;
                                        }
                                        self.rebuild_order_and_filters();
                                        self.mark_dirty(true);
                                        keep_open = false;
                                    }
                                }
                                if let Some(e) = save_err { err_msg = e; }
                            }
                            Err(e) => err_msg = format!("JSON 格式错误: {e}"),
                        }
                    }
                    },
                );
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

        // 全部节点已测延迟且全死时，执行测速/AI 前二次确认
        if let Some(info) = self.confirm_dead_test.take() {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("无可测节点")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(420.0)
                .show(ctx, |ui| {
                    ui.add_space(8.0);
                    let mode_name = if info.mode == "ai" { "AI 检测" } else { "测速" };
                    ui.label(format!(
                        "当前 {} 个节点均已完成延迟测试，但没有可用节点（全部超时或配置无效）。\n\n仍要强制对这些失效节点执行{mode_name}吗？",
                        info.indices.len()
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(
                                RichText::new("仍要测试").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(11, 94, 215))
                            .min_size(egui::vec2(96.0, 28.0)))
                            .clicked()
                        {
                            confirmed = true;
                        }
                        ui.add_space(6.0);
                        if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                            cancelled = true;
                        }
                    });
                    ui.add_space(8.0);
                });
            if confirmed {
                self.launch_task(&info.mode, info.indices, ctx);
            } else if !cancelled {
                self.confirm_dead_test = Some(info);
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

const WINDOW_W: f32 = 1500.0;
const WINDOW_H: f32 = 680.0;

/// 主屏的逻辑尺寸（物理分辨率 / 系统缩放），与 egui `with_position` 的单位一致。
/// 首帧 `update()` 里拿不到 viewport 的 outer_rect，`center_on_screen` 必然失败，
/// 而 eframe 会在首帧绘制后强制显示窗口，所以必须在创建窗口时就把位置算好。
#[cfg(windows)]
fn primary_screen_logical_size() -> Option<(f32, f32)> {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(index: i32) -> i32;
        fn GetDpiForSystem() -> u32;
    }
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    if w <= 0 || h <= 0 {
        return None;
    }
    let dpi = unsafe { GetDpiForSystem() };
    let scale = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
    Some((w as f32 / scale, h as f32 / scale))
}

#[cfg(not(windows))]
fn primary_screen_logical_size() -> Option<(f32, f32)> {
    None
}

fn main() -> eframe::Result<()> {
    let icon = egui::IconData {
        rgba: include_bytes!("../assets/app_icon.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let mut viewport = egui::ViewportBuilder::default()
        .with_icon(icon)
        // 先隐藏，等首帧绘制完成由 eframe 显示；此时窗口已在创建时定位到屏幕中央
        .with_visible(false)
        .with_active(true);
    let mut positioned = false;
    if let Some((sw, sh)) = primary_screen_logical_size() {
        // 低分辨率（如 1366×768）下按屏幕留边收缩窗口，避免超出可视区域被裁掉
        let w = WINDOW_W.min((sw - 32.0).max(960.0));
        let h = WINDOW_H.min((sh - 80.0).max(520.0));
        let x = ((sw - w) / 2.0).max(0.0);
        let y = ((sh - h) / 2.0).max(0.0);
        viewport = viewport.with_inner_size([w, h]).with_position([x, y]);
        positioned = true;
    } else {
        viewport = viewport.with_inner_size([WINDOW_W, WINDOW_H]);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let res = eframe::run_native(
        "NodesCatch_rs (Mihomo / sing-box / Xray)",
        options,
        Box::new(move |cc| Ok(Box::new(NodesCatchApp::new(cc, positioned)))),
    );
    res
}