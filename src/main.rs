// 无论 debug/release 都隐藏 Windows 控制台窗口，避免双击启动时闪烁黑框
#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use nodescatch_rs::converter::{
    coerce_proxy_fields, explain_share_link_skip, export_clash_yaml_text, get_node_share_link,
};
use nodescatch_rs::dedup::{count_dependent_nodes, deduplicate_nodes};
use nodescatch_rs::model::{
    NodeRecord, ParseStats, ProviderItem, RESULT_CONFIG_INVALID, RESULT_DEP_MISSING,
    RESULT_ENV_FAILED, RESULT_TIMEOUT, RESULT_UNSUPPORTED,
};
use nodescatch_rs::parser::base64_encode;
use nodescatch_rs::probe::{ProbeConfig, ProbeEngine, ProbeEvent};
use nodescatch_rs::session::load_session_file;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

const CORES: &[&str] = &["Mihomo", "sing-box", "Xray"];
const STATUS_FILTERS: &[&str] = &[
    "全部状态", "延迟有效", "速度有效", "GPT✓", "Gemini✓", "GPT/Gem✓", "未测速", "失效/不支持",
];

/// 表格每行的派生字段，避免筛选/排序时反复分配临时字符串
struct RowDerived {
    proto_upper: String,
    transport: String,
    transport_lower: String,
    tls: &'static str,
    tls_lower: &'static str,
    name_ascii: String,
    server_ascii: String,
    name_lower: String,
    server_lower: String,
}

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
    let tweak = egui::FontTweak {
        hinting: Some(true),
        ..Default::default()
    };
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "cjk".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes).tweak(tweak.clone())),
            );
            fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "cjk".to_owned());
            fonts.families.entry(egui::FontFamily::Monospace).or_default().insert(0, "cjk".to_owned());
            break;
        }
    }
    for path in symbol_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "symbols".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes).tweak(tweak)),
            );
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
    let mut style = (*ctx.style_of(egui::Theme::Light)).clone();
    let mut v = egui::Visuals::light();

    // 开启 0.38 全局字体 Hinting，中英文笔画更锐利
    v.text_options.font_hinting = true;

    // 经典桌面三层明度（微灰工具栏 + 纯白内容区 + 明确的中灰边框）
    v.panel_fill = Color32::from_rgb(246, 248, 250);
    v.window_fill = Color32::WHITE;
    v.extreme_bg_color = Color32::WHITE;
    v.faint_bg_color = Color32::from_rgb(246, 248, 250);
    let ink = Color32::from_rgb(10, 12, 14);
    v.override_text_color = Some(ink);

    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222));
    v.widgets.inactive.weak_bg_fill = Color32::WHITE;
    v.widgets.inactive.bg_fill = Color32::WHITE;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222));
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(243, 244, 246);
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(110, 119, 129));
    v.widgets.hovered.expansion = 0.0;
    v.widgets.active.weak_bg_fill = Color32::from_rgb(235, 238, 242);
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(9, 105, 218));
    v.widgets.active.expansion = 0.0;

    // 不透明实色选中高亮，避免 Gamma 空间透明混合发浊
    v.selection.bg_fill = Color32::from_rgb(221, 244, 255);
    v.selection.stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(9, 105, 218));
    v.hyperlink_color = Color32::from_rgb(9, 105, 218);

    v.window_shadow = egui::epaint::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(28),
    };
    v.popup_shadow = egui::epaint::Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: Color32::from_black_alpha(22),
    };
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = egui::CornerRadius::same(5);
        w.fg_stroke.color = ink;
    }
    v.grid.striped = true;
    v.table.striped = true;
    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 26.0;
    style.interaction.selectable_labels = false;
    style.text_styles = [
        (egui::TextStyle::Body, egui::FontId::proportional(13.5)),
        (egui::TextStyle::Button, egui::FontId::proportional(13.5)),
        (egui::TextStyle::Small, egui::FontId::proportional(12.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(13.0)),
        (egui::TextStyle::Heading, egui::FontId::proportional(15.5)),
    ]
    .into();
    ctx.set_theme(egui::Theme::Light);
    ctx.set_style_of(egui::Theme::Light, style);
}

fn resolve_session_file(app_dir: &std::path::Path) -> PathBuf {
    let primary = app_dir.join("session_data.json");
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

/// 把 egui 上下文包装成引擎的重绘回调，核心层不再依赖 egui
fn repaint_notify(ctx: &egui::Context) -> nodescatch_rs::probe::Notify {
    let c = ctx.clone();
    Arc::new(move || c.request_repaint())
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

/// 探测 Mihomo 版本与构建标签（`mihomo -v`）；失败时对应字段为 None。
fn mihomo_build_info(exe: &str) -> (Option<(u32, u32, u32)>, Option<bool>) {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("-v");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let Ok(out) = cmd.output() else { return (None, None) };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let version = regex::Regex::new(r"(?i)Mihomo(?:\s+Meta)?\s+v(\d+)\.(\d+)\.(\d+)").ok()
        .and_then(|re| re.captures(&text))
        .and_then(|c| Some((
            c.get(1)?.as_str().parse().ok()?,
            c.get(2)?.as_str().parse().ok()?,
            c.get(3)?.as_str().parse().ok()?,
        )));
    let no_naive = regex::Regex::new(r"(?i)Use tags:\s*([^\r\n]+)").ok()
        .and_then(|re| re.captures(&text))
        .map(|c| c.get(1).map(|m| m.as_str().split(',').any(|t| t.trim().eq_ignore_ascii_case("no_naive"))).unwrap_or(false));
    (version, no_naive)
}

/// 导出含 Naive 节点的 Clash 配置前确认内核能力。
/// 返回 (是否阻断, 提示文案)：版本明确过低/启用 no_naive 时阻断；版本未知只提示不阻断。
fn naive_export_block_reason(nodes: &[NodeRecord], sel: &[usize], exe: &str) -> Option<(bool, String)> {
    let (valid, dep, _, _) = nodescatch_rs::converter::resolve_chain_for_batch(sel, nodes);
    let uses_naive = valid.iter().chain(dep.iter()).any(|&i| {
        nodes.get(i).map(|n| {
            n.proxy_dict.get("type").and_then(Value::as_str)
                .map(|s| s.trim().eq_ignore_ascii_case("naive")).unwrap_or(false)
        }).unwrap_or(false)
    });
    if !uses_naive { return None; }
    let (version, no_naive) = mihomo_build_info(exe);
    if no_naive == Some(true) {
        return Some((true, format!(
            "内置 Mihomo 内核编译时启用了 no_naive 标签，不支持 Naive 协议。\n\n\
             请更换为 v1.19.36 或更高版本、且未启用 no_naive 的内核。\n\n当前内核：{exe}"
        )));
    }
    match version {
        Some(v) if v < (1, 19, 36) => Some((true, format!(
            "所选节点包含 Naive 协议，但内置 Mihomo 内核为 v{}.{}.{}，低于支持 Naive 的 v1.19.36。\n\n\
             请升级内置 Mihomo 内核到 v1.19.36 或更高版本。\n\n当前内核：{exe}",
            v.0, v.1, v.2
        ))),
        Some(_) => None,
        None => Some((false, format!(
            "无法确认 Mihomo 内核版本（{exe}），Naive 协议需 v1.19.36 或更高版本，请自行确认"
        ))),
    }
}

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
        let stroke = if fill == Color32::WHITE {
            Color32::from_rgb(208, 215, 222)
        } else if fill == Color32::from_rgb(255, 235, 233) {
            Color32::from_rgb(245, 180, 176)
        } else {
            fill.gamma_multiply(0.88)
        };
        (fill, text_color, stroke)
    } else {
        (
            Color32::from_rgb(243, 244, 246),
            Color32::from_rgb(156, 163, 175),
            Color32::from_rgb(220, 224, 230),
        )
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(13.0).color(text_color))
            .fill(fill)
            .stroke(egui::Stroke::new(1.0_f32, stroke_color))
            .corner_radius(egui::CornerRadius::same(5))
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
    col_widths: Vec<f32>,
    /// 表格派生字段缓存（协议大写/传输/TLS/名称与地址小写），供筛选与排序零分配复用
    derived: Vec<RowDerived>,
    /// 测速子集下标 -> 原节点下标；全量快照时为恒等映射
    probe_idx_map: Vec<usize>,
    dedup_running: bool,
    export_running: bool,

    engine: ProbeEngine,
    running_mode: Option<String>,
    url_importing: bool,
    provider_running: bool,
    parsing_import: bool,
    saving: bool,
    save_gen: u64,
    is_dirty: bool,
    progress_val: f32,
    test_started: Option<std::time::Instant>,
    test_elapsed: Option<std::time::Duration>,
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
    settings_snapshot: Option<HashMap<String, Value>>,
    settings_dirty_before: bool,
    settings_delay_paths_before: HashMap<String, String>,
    settings_dl_paths_before: HashMap<String, String>,
    show_detail_dialog: Option<(String, String)>,
    show_editor_dialog: Option<(usize, String, String)>,
    detail_dialog_needs_focus: bool,
    editor_dialog_needs_focus: bool,
    confirm_exit_dialog: bool,
    confirm_delete_dialog: Option<ConfirmDeleteInfo>,
    confirm_dead_test: Option<DeadTestConfirm>,
    pending_providers: Option<Vec<ProviderItem>>,
    /// 通用提示窗口（导出结果等），标题/正文/是否错误
    notice_dialog: Option<(String, String, bool)>,
    allow_close_now: bool,
    window_centered: bool,
    center_tries: u8,
}

struct ConfirmDeleteInfo {
    action: String,
    affected: usize,
    dependent: usize,
    indices: Vec<usize>,
}

struct DeadTestConfirm {
    mode: String,
    indices: Vec<usize>,
}

const LOCAL_IMPORT_MAX_BYTES: u64 = 100 * 1024 * 1024;
const FILTER_SKIP_PROTO: u8 = 1;
const FILTER_SKIP_TRANSPORT: u8 = 2;
const FILTER_SKIP_TLS: u8 = 4;
const DEFAULT_COL_WIDTHS: [f32; 9] = [50.0, 86.0, 224.0, 184.0, 66.0, 96.0, 84.0, 98.0, 102.0];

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
            pending_providers: None,
            notice_dialog: None,
            allow_close_now: false,
            derived: Vec::new(),
            probe_idx_map: Vec::new(),
            dedup_running: false,
            export_running: false,
            window_centered,
            center_tries: 0,
        };
        app.load_session();
        app
    }

    fn task_running(&self) -> bool {
        self.running_mode.is_some() || self.url_importing || self.provider_running || self.parsing_import || self.dedup_running
    }

    /// 节点表结构或名称/协议等派生字段变化后重建缓存
    fn rebuild_derived(&mut self) {
        self.derived = self.nodes.iter().map(|n| {
            let transport = transport_display(n);
            RowDerived {
                proto_upper: n.proto_type.to_ascii_uppercase(),
                transport_lower: transport.to_ascii_lowercase(),
                transport,
                tls: tls_display(n),
                tls_lower: tls_lower(n),
                name_ascii: n.name.to_ascii_lowercase(),
                server_ascii: n.server.to_ascii_lowercase(),
                name_lower: n.name.to_lowercase(),
                server_lower: n.server.to_lowercase(),
            }
        }).collect();
    }

    fn ensure_derived(&mut self) {
        if self.derived.len() != self.nodes.len() { self.rebuild_derived(); }
    }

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
        self.rebuild_derived();
        self.order = (0..self.nodes.len()).collect();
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
        self.reconcile_filter_values();
        self.apply_filters();
    }

    fn filter_match_ctx(&self) -> (String, String, HashSet<u16>, bool) {
        let name_low = self.filter_name.trim().to_ascii_lowercase();
        let srv_low = self.filter_server.trim().to_ascii_lowercase();
        // 端口按数值比较，避免逐行 to_string 分配；非法输入视为“无匹配”而不是忽略
        let mut port_set: HashSet<u16> = HashSet::new();
        let mut has_port_input = false;
        for s in self.filter_port.split([',', '，', ' ']).map(str::trim) {
            if s.is_empty() || s == "全部端口" { continue; }
            has_port_input = true;
            if let Ok(p) = s.parse::<u16>() { port_set.insert(p); }
        }
        (name_low, srv_low, port_set, has_port_input)
    }

    fn node_matches_filters(&self, idx: usize, name_low: &str, srv_low: &str, port_set: &HashSet<u16>, has_port_input: bool, skip: u8) -> bool {
        let n = &self.nodes[idx];
        let d = &self.derived[idx];
        if skip & FILTER_SKIP_PROTO == 0 && self.filter_proto != "全部协议" && d.proto_upper != self.filter_proto {
            return false;
        }
        if skip & FILTER_SKIP_TRANSPORT == 0 && self.filter_transport != "全部传输" && d.transport != self.filter_transport {
            return false;
        }
        if skip & FILTER_SKIP_TLS == 0 && self.filter_tls != "全部TLS" && d.tls != self.filter_tls.as_str() {
            return false;
        }
        if !name_low.is_empty() && !d.name_ascii.contains(name_low) { return false; }
        if !srv_low.is_empty() && !d.server_ascii.contains(srv_low) { return false; }
        if has_port_input && !port_set.contains(&n.port) { return false; }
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

    fn reconcile_filter_values(&mut self) {
        self.ensure_derived();
        for _ in 0..3 {
            let (name_low, srv_low, port_set, has_port_input) = self.filter_match_ctx();
            let mut proto_set: BTreeSet<String> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_PROTO) {
                    proto_set.insert(self.derived[idx].proto_upper.clone());
                }
            }
            if self.filter_proto != "全部协议" && !proto_set.contains(&self.filter_proto) {
                self.filter_proto = "全部协议".into();
                continue;
            }
            let mut trans_set: BTreeSet<String> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_TRANSPORT) {
                    trans_set.insert(self.derived[idx].transport.clone());
                }
            }
            if self.filter_transport != "全部传输" && !trans_set.contains(&self.filter_transport) {
                self.filter_transport = "全部传输".into();
                continue;
            }
            let mut tls_set: BTreeSet<&'static str> = BTreeSet::new();
            for &idx in &self.order {
                if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_TLS) {
                    tls_set.insert(self.derived[idx].tls);
                }
            }
            if self.filter_tls != "全部TLS" && !tls_set.contains(self.filter_tls.as_str()) {
                self.filter_tls = "全部TLS".into();
                continue;
            }
            break;
        }
    }

    fn refresh_header_filter_options(&mut self) {
        self.ensure_derived();
        let (name_low, srv_low, port_set, has_port_input) = self.filter_match_ctx();
        let mut proto_set: BTreeSet<String> = BTreeSet::new();
        let mut transport_set: BTreeSet<String> = BTreeSet::new();
        let mut tls_set: BTreeSet<String> = BTreeSet::new();
        for &idx in &self.order {
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_PROTO) {
                proto_set.insert(self.derived[idx].proto_upper.clone());
            }
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_TRANSPORT) {
                transport_set.insert(self.derived[idx].transport.clone());
            }
            if self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, FILTER_SKIP_TLS) {
                tls_set.insert(self.derived[idx].tls.to_string());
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
        self.ensure_derived();
        self.last_clicked_vis_row = None;
        let (name_low, srv_low, port_set, has_port_input) = self.filter_match_ctx();
        self.visible_indices = self.order.iter().copied()
            .filter(|&idx| self.node_matches_filters(idx, &name_low, &srv_low, &port_set, has_port_input, 0))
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
        format!("{head}  ·  延迟有效:{d_ok}  ·  速度有效:{s_ok}  ·  GPT:{gpt}  ·  Gemini:{gem}  ·  环境失败:{env_e}  ·  内核不支持:{unsup}")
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

    fn apply_sort(&mut self, col: usize, desc: bool) {
        self.ensure_derived();
        if matches!(col, 1 | 2 | 4 | 5) {
            let d = &self.derived;
            self.order.sort_by(|&a, &b| {
                let (ka, kb) = match col {
                    1 => (d[a].name_lower.as_str(), d[b].name_lower.as_str()),
                    2 => (d[a].server_lower.as_str(), d[b].server_lower.as_str()),
                    4 => (d[a].transport_lower.as_str(), d[b].transport_lower.as_str()),
                    _ => (d[a].tls_lower, d[b].tls_lower),
                };
                let ord = ka.cmp(kb).then_with(|| a.cmp(&b));
                if desc { ord.reverse() } else { ord }
            });
        } else if col == 8 {
            let mut keyed: Vec<(String, usize)> = self.order.iter().map(|&i| {
                (self.nodes[i].ai.to_lowercase(), i)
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
        self.parsing_import = true;
        self.status_text = "正在解析导入内容...".into();
        self.engine.start_parse_import(text.to_string(), self.skip_cert_verify, repaint_notify(ctx));
    }

    fn apply_import(
        &mut self,
        parsed: Vec<NodeRecord>,
        providers: Vec<ProviderItem>,
        stats: ParseStats,
        _ctx: &egui::Context,
    ) {
        self.parsing_import = false;
        self.last_stats = Some(stats.clone());
        if !parsed.is_empty() {
            self.nodes.extend(parsed);
            self.rebuild_order_and_filters();
            self.mark_dirty(true);
            let file_errs = stats.failed_protocols.get("file").copied().unwrap_or(0);
            let err_suffix = if file_errs > 0 {
                format!(" | 文件失败: {file_errs}（双击状态栏查看）")
            } else { String::new() };
            self.set_temp_status(
                format!("识别 {}/{} | 总计: {}{}", stats.parsed, stats.raw_records, self.nodes.len(), err_suffix),
                6.0,
            );
        } else if providers.is_empty() {
            let file_errors: Vec<String> = stats.failed_samples.iter()
                .filter(|s| s.protocol == "file")
                .map(|s| s.reason.clone())
                .collect();
            let msg = if !file_errors.is_empty() {
                format!("文件导入失败：\n{}", file_errors.join("\n"))
            } else {
                format!("未识别到有效节点（失败 {}，不支持 {}）", stats.invalid, stats.unsupported)
            };
            self.set_temp_status(msg.replace('\n', " | "), 8.0);
            self.show_detail_dialog = Some(("导入失败".into(), msg));
        }
        if !providers.is_empty() {
            self.status_text = format!("检测到 {} 个 proxy-providers，等待确认是否下载", providers.len());
            self.pending_providers = Some(providers);
        }
    }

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
                self.visible_indices.clone()
            } else {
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
        self.test_started = Some(std::time::Instant::now());
        self.test_elapsed = None;
        // 无链式依赖时只带本次要测的节点，避免每次测速都深拷贝全表
        let (probe_nodes, probe_indices, idx_map) =
            match nodescatch_rs::probe::build_probe_subset(&self.nodes, &indices) {
                Some((subset, map)) => {
                    let local: Vec<usize> = (0..subset.len()).collect();
                    (subset, local, map)
                }
                None => (self.nodes.clone(), indices, (0..self.nodes.len()).collect()),
            };
        self.probe_idx_map = idx_map;
        self.engine.start_probe(
            probe_nodes,
            ProbeConfig {
                mode: mode.to_string(),
                delay_core: d_core,
                delay_exe: self.delay_core_path.clone(),
                dl_core,
                dl_exe: self.dl_core_path.clone(),
                indices: probe_indices,
                delay_url: self.delay_url.clone(),
                dl_url: self.dl_url.clone(),
                timeout_ms: self.timeout_ms(),
                delay_threads: self.delay_threads(),
                dl_threads: self.dl_threads(),
                default_insecure: self.skip_cert_verify,
            },
            repaint_notify(ctx),
        );
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        let events = self.engine.drain_events();
        if events.is_empty() { return; }
        for ev in events {
            match ev {
                ProbeEvent::Delay { idx, delay, err } => {
                    let idx = self.probe_idx_map.get(idx).copied().unwrap_or(idx);
                    if let Some(n) = self.nodes.get_mut(idx) { n.delay = Some(delay); n.delay_err = err.clone(); n.err_tip = err; }
                }
                ProbeEvent::Speed { idx, speed, err } => {
                    let idx = self.probe_idx_map.get(idx).copied().unwrap_or(idx);
                    if let Some(n) = self.nodes.get_mut(idx) { n.speed = Some(speed); n.speed_err = err; }
                }
                ProbeEvent::Ai { idx, ai, err } => {
                    let idx = self.probe_idx_map.get(idx).copied().unwrap_or(idx);
                    if let Some(n) = self.nodes.get_mut(idx) { n.ai = ai; n.ai_err = err; }
                }
                ProbeEvent::Step { done, total, ok } => {
                    self.progress_val = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                    self.status_text = format!("正在测试: {done} / {total} | 有效: {ok} 个");
                }
                ProbeEvent::AutoStep { d_done, total, d_ok, s_done, s_ok, a_done, gpt_ok, gem_ok } => {
                    let p_delay = if total > 0 { d_done as f32 / total as f32 } else { 0.0 };
                    let p_speed = if d_ok > 0 { s_done as f32 / d_ok as f32 } else if d_done >= total { 1.0 } else { 0.0 };
                    let p_ai = if s_ok > 0 { a_done as f32 / s_ok as f32 } else if d_ok > 0 && s_done >= d_ok { 1.0 } else { 0.0 };
                    let new_val = (p_delay * 0.4 + p_speed * 0.3 + p_ai * 0.3).clamp(0.0, 1.0);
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
                ProbeEvent::DedupDone { nodes, removed } => {
                    self.dedup_running = false;
                    self.nodes = nodes;
                    if removed > 0 {
                        self.selected_nodes.clear();
                    }
                    self.rebuild_order_and_filters();
                    if removed > 0 { self.mark_dirty(true); }
                    self.set_temp_status(format!("去重完成（当前筛选范围内移除 {removed} 个重复节点）"), 5.0);
                }
                ProbeEvent::JobDone { ok, msg } => {
                    self.export_running = false;
                    let title = if ok { "导出成功" } else { "导出失败" };
                    self.notice_dialog = Some((title.into(), msg, !ok));
                }
                ProbeEvent::SaveDone { ok, count, gen, err } => {
                    self.saving = false;
                    if ok {
                        if self.save_gen == gen { self.mark_dirty(false); }
                        self.set_temp_status(format!("已保存 {count} 个节点到 session_data.json"), 5.0);
                        if self.allow_close_now {
                            if self.is_dirty {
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
        s.insert("col_layout".into(), Value::from(2));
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

    fn has_modal_open(&self) -> bool {
        self.show_settings_dialog
            || self.show_url_dialog
            || self.show_detail_dialog.is_some()
            || self.show_editor_dialog.is_some()
            || self.confirm_exit_dialog
            || self.confirm_delete_dialog.is_some()
            || self.confirm_dead_test.is_some()
            || self.pending_providers.is_some()
            || self.notice_dialog.is_some()
    }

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
        self.engine.spawn_save_session(self.session_file.clone(), self.collect_settings(), ordered, self.save_gen, repaint_notify(ctx));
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
                        legacy_cols = Some(9);
                        for (old_i, new_i) in [0usize, 1, 5, 6, 2, 3, 4, 7, 8].into_iter().enumerate() {
                            if let Some(f) = arr.get(old_i).and_then(Value::as_f64) {
                                if f.is_finite() && f >= 24.0 { ws[new_i] = f as f32; }
                            }
                        }
                    } else if arr.len() == 7 {
                        legacy_cols = Some(7);
                        for (old_i, new_i) in [0usize, 1, 2, 3, 4, 7, 8].into_iter().enumerate() {
                            if let Some(f) = arr.get(old_i).and_then(Value::as_f64) {
                                if f.is_finite() && f >= 24.0 { ws[new_i] = f as f32; }
                            }
                        }
                    } else {
                        for (i, v) in arr.iter().take(ws.len()).enumerate() {
                            if let Some(f) = v.as_f64() {
                                if f.is_finite() && f >= 24.0 { ws[i] = f as f32; }
                            }
                        }
                    }
                    self.col_widths = ws;
                }
                self.nodes = nodes;
                self.rebuild_order_and_filters();
                if let Some(v) = s.get("filter_proto").and_then(Value::as_str) {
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
                        let legacy = legacy_cols.unwrap_or(7);
                        col = match legacy {
                            9 => match col {
                                0 => 0, 1 => 4, 2 => 5, 3 => 1, 4 => 2, 5 => 3, 6 => 6, 7 => 7, 8 => 8, _ => col,
                            },
                            _ => match col {
                                0 => 0, 1 => 1, 2 => 2, 3 => 3, 4 => 6, 5 => 7, 6 => 8, _ => col,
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
                    self.set_temp_status(format!(
                        "已恢复 {} 个节点{}{}{}",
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

    fn mihomo_exe_path(&self) -> String {
        let mut cands: Vec<String> = Vec::new();
        if core_key(self.delay_core_idx) == "mihomo" { cands.push(self.delay_core_path.clone()); }
        if core_key(self.dl_core_idx) == "mihomo" { cands.push(self.dl_core_path.clone()); }
        cands.push(default_core_path(&self.app_dir, "mihomo"));
        cands.iter().find(|c| std::path::Path::new(c).is_file()).cloned()
            .unwrap_or_else(|| cands.into_iter().next().unwrap_or_default())
    }

    fn export_selected_file(&mut self, ctx: &egui::Context) {
        if self.export_running {
            self.set_temp_status("正在导出，请稍候", 3.0);
            return;
        }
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
        let is_b64 = ext == "b64" || fname.ends_with(".b64.txt") || fname.ends_with(".b64");
        let snapshot = self.nodes.clone();
        let mihomo_exe = self.mihomo_exe_path();
        self.export_running = true;
        self.set_temp_status("正在后台导出...", 5.0);
        // 生成与写盘都放到后台，避免大节点表阻塞界面；内核能力探测也放后台，避免卡 UI
        self.engine.spawn_job(repaint_notify(ctx), move || {
            let mut skipped_note = String::new();
            let is_yaml = ext == "yaml" || ext == "yml";
            if is_yaml {
                // Naive 需要 Mihomo v1.19.36+：版本过低直接中止，版本未知仅提示不阻断
                match naive_export_block_reason(&snapshot, &sel, &mihomo_exe) {
                    Some((true, msg)) => return ProbeEvent::JobDone { ok: false, msg },
                    Some((false, msg)) => skipped_note = format!("；注意：{msg}"),
                    None => {}
                }
            }
            let (content, count) = if is_yaml {
                let (txt, cnt, skipped) = export_clash_yaml_text(&sel, &snapshot);
                if !skipped.is_empty() {
                    skipped_note = format!("；跳过 {} 个（{}）", skipped.len(), skipped[0].1);
                }
                (txt, cnt)
            } else {
                let links: Vec<String> = sel.iter().map(|&i| get_node_share_link(&snapshot[i])).filter(|l| !l.is_empty()).collect();
                let cnt = links.len();
                if cnt < sel.len() {
                    skipped_note = format!("；跳过 {} 个无法生成分享链接的节点", sel.len() - cnt);
                }
                let raw = links.join("\n");
                (if is_b64 { base64_encode(&raw) } else { raw }, cnt)
            };
            if count == 0 {
                return ProbeEvent::JobDone { ok: false, msg: format!("所选节点均无法导出{skipped_note}") };
            }
            match std::fs::write(&path, content) {
                Ok(()) => ProbeEvent::JobDone {
                    ok: true,
                    msg: format!("已导出 {count} 个节点到 {}{skipped_note}", path.display()),
                },
                Err(e) => ProbeEvent::JobDone { ok: false, msg: format!("导出失败: {e}") },
            }
        });
    }

    fn delete_selected(&mut self) {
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

const TABLE_LINE_COLOR: Color32 = Color32::from_rgb(234, 238, 242);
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
        let hp = p.get("protocol").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
        match hp.as_str() {
            "" | "udp" => "quic".into(),
            "wechat-video" => "wechat".into(),
            "faketcp" => "faketcp".into(),
            other => other.into(),
        }
    } else if proto == "mieru" {
        let mut has_tcp = false;
        let mut has_udp = false;
        if let Some(arr) = p.get("x-port-bindings").and_then(Value::as_array) {
            for b in arr {
                let t = b.get("protocol").or_else(|| b.get("transport")).and_then(Value::as_str).unwrap_or("tcp");
                if t.eq_ignore_ascii_case("udp") { has_udp = true; } else { has_tcp = true; }
            }
        }
        if has_tcp && has_udp {
            return "TCP/UDP".into();
        } else if has_udp {
            return "UDP".into();
        }
        p.get("transport").or_else(|| p.get("x-transport")).and_then(Value::as_str).unwrap_or("tcp").trim().to_ascii_lowercase()
    } else {
        match proto.as_str() {
            "hysteria2" | "tuic" | "masque" => "quic".into(),
            "wireguard" => "udp".into(),
            "naive" => {
                // Mihomo 配置用 protocol 表示传输模式，分享链接导入用 quic 布尔
                let quic = match p.get("protocol").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
                    Some(proto) => proto == "quic",
                    None => p.get("quic").and_then(Value::as_bool).unwrap_or(false),
                };
                if quic { "quic".into() } else { "tcp".into() }
            }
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
    // Naive 的明文 HTTP 模式没有 TLS；其余模式固定走 TLS
    let naive_plain = proto == "naive"
        && p.get("protocol").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("http")).unwrap_or(false);
    let forced = !naive_plain
        && matches!(proto.as_str(), "trojan" | "https" | "hysteria" | "hysteria2" | "tuic" | "anytls" | "masque" | "naive");
    let plugin_tls = p.get("plugin-opts").and_then(Value::as_object)
        .and_then(|o| o.get("tls")).and_then(Value::as_bool).unwrap_or(false);
    if forced || plugin_tls || p.get("tls").and_then(Value::as_bool).unwrap_or(false) { "TLS" } else { "-" }
}

/// TLS 列的小写排序键，与 tls_display 一一对应
fn tls_lower(n: &NodeRecord) -> &'static str {
    match tls_display(n) {
        "REALITY" => "reality",
        "TLS" => "tls",
        other => other,
    }
}

fn draw_sort_arrow(painter: &egui::Painter, center: egui::Pos2, desc: bool, color: Color32) {
    let pts = if desc {
        vec![
            egui::pos2(center.x, center.y + 4.0),
            egui::pos2(center.x + 4.0, center.y - 4.0),
            egui::pos2(center.x - 4.0, center.y - 4.0),
        ]
    } else {
        vec![
            egui::pos2(center.x, center.y - 4.0),
            egui::pos2(center.x + 4.0, center.y + 4.0),
            egui::pos2(center.x - 4.0, center.y + 4.0),
        ]
    };
    painter.add(egui::Shape::convex_polygon(pts, color, egui::Stroke::NONE));
}

fn draw_funnel(painter: &egui::Painter, center: egui::Pos2, color: Color32) {
    let w = 4.2;
    let h = 4.2;
    let body = vec![
        egui::pos2(center.x - w, center.y - h),
        egui::pos2(center.x + w, center.y - h),
        egui::pos2(center.x + 1.3, center.y - 0.2),
        egui::pos2(center.x - 1.3, center.y - 0.2),
    ];
    painter.add(egui::Shape::convex_polygon(body, color, egui::Stroke::NONE));
    let stem = egui::Rect::from_min_max(
        egui::pos2(center.x - 1.3, center.y - 0.2),
        egui::pos2(center.x + 1.3, center.y + h),
    );
    painter.rect_filled(stem, 0.0, color);
}

fn cell_label(ui: &mut egui::Ui, text: impl Into<egui::WidgetText>) -> egui::Response {
    ui.add(
        egui::Label::new(text)
            .selectable(false)
            .truncate()
            .sense(egui::Sense::hover()),
    )
}

/// 不透明实色圆角胶囊徽章：在 egui Gamma 混合下色彩纯净、不发浊。
fn badge_cell(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    let font = egui::FontId::proportional(12.0);
    let galley = ui.ctx().fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font, fg));
    let pad = egui::vec2(7.0, 2.5);
    let size = galley.size() + pad * 2.0;
    // 窄列放不下胶囊时回退为普通截断文本，避免徽章越界或被裁成半截
    if ui.available_width() > 0.0 && size.x > ui.available_width() {
        return cell_label(ui, RichText::new(text).size(12.0).color(fg));
    }
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(255), bg);
        let text_pos = egui::pos2(
            rect.left() + pad.x,
            rect.center().y - galley.size().y * 0.5,
        );
        ui.painter().galley(text_pos, galley, fg);
    }
    resp
}

impl eframe::App for NodesCatchApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        if !self.window_centered {
            if let Some(cmd) = egui::ViewportCommand::center_on_screen(&ctx) {
                ctx.send_viewport_cmd(cmd);
                self.window_centered = true;
            } else if self.center_tries < 30 {
                self.center_tries += 1;
                ctx.request_repaint();
            } else {
                self.window_centered = true;
            }
        }
        self.poll_events(&ctx);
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
        let wants_kb = ctx.egui_wants_keyboard_input() || modal_open;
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
            let copy_event = !wants_kb && i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            let copy = !wants_kb && (copy_event || (i.modifiers.ctrl && i.key_pressed(egui::Key::C)));
            let select_all = !wants_kb && i.modifiers.ctrl && i.key_pressed(egui::Key::A);
            let find = !modal_open && i.modifiers.ctrl && i.key_pressed(egui::Key::F);
            (close, paste, del, save, copy, select_all, find)
        });

        if close_req && !self.allow_close_now && self.is_dirty {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_exit_dialog = true;
        }
        if let Some(t) = pasted_text { self.import_text(&t, &ctx); }
        if do_delete { self.delete_selected(); }
        if do_save { self.save_session(&ctx); }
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

        let toolbar_frame = egui::Frame::NONE
            .fill(Color32::from_rgb(246, 248, 250))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(216, 222, 228)));
        egui::Panel::top("toolbar").frame(toolbar_frame).show(ui, |ui| {
            let running = self.task_running();

            let btn_h = 28.0;
            let spacing = 6.0;
            let cert_text = "跳过证书验证";
            let cert_font = ui
                .style()
                .text_styles
                .get(&egui::TextStyle::Button)
                .cloned()
                .unwrap_or_else(|| egui::FontId::proportional(13.5));
            let cert_text_w = ui.ctx().fonts_mut(|f| {
                f.layout_no_wrap(cert_text.to_owned(), cert_font, Color32::PLACEHOLDER).rect.width()
            });
            let checkbox_w = ui.spacing().icon_width + ui.spacing().icon_spacing + cert_text_w;
            let avail = ui.available_width();
            let auto_min = ui.ctx().fonts_mut(|f| {
                f.layout_no_wrap("一键自动检测".to_owned(), egui::FontId::proportional(13.0), Color32::PLACEHOLDER).rect.width()
            }) + 14.0;
            let mgmt_min = [
                "粘贴导入", "订阅导入", "文件导入", "去重", "删除失效",
                "清空", "导出文件", "保存配置", "参数设置",
            ]
            .iter()
            .map(|s| ui.ctx().fonts_mut(|f| {
                f.layout_no_wrap((*s).to_owned(), egui::FontId::proportional(13.0), Color32::PLACEHOLDER).rect.width()
            }))
            .fold(0.0_f32, f32::max) + 12.0;
            let neutral_fill = Color32::WHITE;
            let neutral_text = Color32::from_rgb(10, 12, 14);
            let accent_text = Color32::from_rgb(4, 72, 158);

            egui::ScrollArea::horizontal()
                .auto_shrink([false, true])
                .scroll_source(egui::scroll_area::ScrollSource {
                    drag: egui::scroll_area::DragScroll::Never,
                    ..Default::default()
                })
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                .show(ui, |ui| {
                    ui.set_min_width(avail);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = spacing;
                        ui.spacing_mut().button_padding = egui::vec2(6.0, 4.0);

                        let share = (avail - checkbox_w - spacing * 13.0) / 13.0;
                        let test_btn_w = share.max(auto_min).min(140.0);
                        let mgmt_btn_w = ((avail - checkbox_w - spacing * 13.0 - 4.0 * test_btn_w) / 9.0)
                            .max(mgmt_min)
                            .max(60.0);
                        let btn = |ui: &mut egui::Ui, label: &str| -> egui::Response {
                            toolbar_button(ui, !running, label, mgmt_btn_w, btn_h, neutral_fill, neutral_text)
                        };

                        if btn(ui, "粘贴导入").on_hover_text("从剪贴板导入 (Ctrl+V)").clicked() {
                            match arboard::Clipboard::new() {
                                Ok(mut cb) => match cb.get_text() {
                                    Ok(t) => self.import_text(&t, &ctx),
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
                            if let Some(paths) = rfd::FileDialog::new()
                                .add_filter("Text/YAML/JSON", &["txt", "yaml", "yml", "json"])
                                .pick_files()
                            {
                                if !paths.is_empty() && !self.task_running() {
                                    self.parsing_import = true;
                                    self.status_text = format!("正在解析导入 {} 个文件...", paths.len());
                                    self.engine.start_parse_import_files(
                                        paths,
                                        LOCAL_IMPORT_MAX_BYTES,
                                        self.skip_cert_verify,
                                        repaint_notify(&ctx),
                                    );
                                }
                            }
                        }
                        if btn(ui, "去重").clicked() && !self.task_running() {
                            let vis = self.visible_indices.clone();
                            let snapshot = self.nodes.clone();
                            self.dedup_running = true;
                            self.set_temp_status("正在后台去重...", 5.0);
                            self.engine.spawn_job(repaint_notify(&ctx), move || {
                                let mut v = snapshot;
                                let removed = deduplicate_nodes(&mut v, &vis);
                                ProbeEvent::DedupDone { nodes: v, removed }
                            });
                        }
                        if btn(ui, "删除失效").clicked() {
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
                            self.export_selected_file(&ctx);
                        }
                        let save_label = if self.saving { "保存中..." } else { "保存配置" };
                        let (save_fill, save_text) = if self.is_dirty {
                            (Color32::from_rgb(255, 235, 233), Color32::from_rgb(164, 14, 38))
                        } else {
                            (neutral_fill, neutral_text)
                        };
                        if toolbar_button(ui, !self.saving, save_label, mgmt_btn_w, btn_h, save_fill, save_text)
                            .on_hover_text("保存配置与内容 (Ctrl+S)")
                            .clicked()
                        {
                            self.save_session(&ctx);
                        }
                        if btn(ui, "参数设置").clicked() {
                            self.show_settings_dialog = true;
                        }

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

                        for (m, label) in [
                            ("delay", "延迟测试"),
                            ("speed", "下载测速"),
                            ("ai", "AI检测"),
                            ("auto", "一键自动检测"),
                        ] {
                            let is_this = self.running_mode.as_deref() == Some(m);
                            let enabled = !running || is_this;
                            let text = if is_this { "停止测试" } else { label };
                            let (b_fill, b_text) = if is_this {
                                (Color32::from_rgb(207, 34, 46), Color32::WHITE)
                            } else if m == "auto" {
                                (Color32::from_rgb(9, 105, 218), Color32::WHITE)
                            } else {
                                (neutral_fill, accent_text)
                            };
                            if toolbar_button(ui, enabled, text, test_btn_w, btn_h, b_fill, b_text).clicked() {
                                self.start_task(m, false, &ctx);
                            }
                        }
                    });
                });

            ui.add_space(7.0);

            ui.horizontal(|ui| {
                let right_w = 196.0;
                let spacing_x = ui.spacing().item_spacing.x;
                let left_w = (ui.available_width() - right_w - spacing_x).max(180.0);
                let body_font = egui::TextStyle::Body.resolve(ui.style());
                let measure = |s: &str| {
                    ui.ctx().fonts_mut(|f| f.layout_no_wrap(s.to_owned(), body_font.clone(), egui::Color32::BLACK).size().x)
                };
                let labels_w: f32 = [
                    "延迟内核:", "测速内核:", "超时:", "延迟并发:", "下载并发:",
                    "名称:", "地址:", "端口:", "状态:",
                ].iter().map(|s| measure(s)).sum();
                let status_combo_w = 96.0;
                let fixed_w = 74.0 * 2.0 + 58.0 + 54.0 * 2.0 + 48.0 + status_combo_w
                    + labels_w + 5.0 * 18.0 + 8.0;
                let base_input_w = ((left_w - fixed_w) / 2.0).clamp(40.0, 112.0);
                let input_w = (base_input_w - self.filter_row_shrink).clamp(40.0, 112.0);
                let mut row_content_w = 0.0f32;
                let muted = Color32::from_rgb(15, 18, 22);
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, 28.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        egui::ScrollArea::horizontal()
                            .auto_shrink([false, true])
                            .scroll_source(egui::scroll_area::ScrollSource {
                                drag: egui::scroll_area::DragScroll::Never,
                                ..Default::default()
                            })
                            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                            .show(ui, |ui| {
                                let row_resp = ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    ui.add_enabled_ui(!running, |ui| {
                                        ui.label(RichText::new("延迟内核:").color(muted));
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
                                            self.delay_core_path = self.custom_delay_paths.get(k).cloned()
                                                .unwrap_or_else(|| default_core_path(&self.app_dir, k));
                                            self.mark_dirty(true);
                                        }

                                        ui.label(RichText::new("测速内核:").color(muted));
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
                                            self.dl_core_path = self.custom_dl_paths.get(k).cloned()
                                                .unwrap_or_else(|| default_core_path(&self.app_dir, k));
                                            self.mark_dirty(true);
                                        }
                                        ui.label(RichText::new("超时:").color(muted));
                                        if ui.add(egui::TextEdit::singleline(&mut self.timeout_str).desired_width(58.0)).changed() {
                                            self.mark_dirty(true);
                                        }
                                        ui.label(RichText::new("延迟并发:").color(muted));
                                        if ui.add(egui::TextEdit::singleline(&mut self.delay_threads_str).desired_width(54.0)).changed() {
                                            self.mark_dirty(true);
                                        }
                                        ui.label(RichText::new("下载并发:").color(muted));
                                        if ui.add(egui::TextEdit::singleline(&mut self.dl_threads_str).desired_width(54.0)).changed() {
                                            self.mark_dirty(true);
                                        }
                                    });

                                    ui.separator();
                                    let mut filter_changed = false;

                                    ui.label(RichText::new("名称:").color(muted));
                                    let name_resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.filter_name)
                                            .desired_width(input_w),
                                    );
                                    if self.filter_name_needs_focus {
                                        name_resp.request_focus();
                                        self.filter_name_needs_focus = false;
                                    }
                                    if name_resp.changed() { filter_changed = true; }
                                    ui.label(RichText::new("地址:").color(muted));
                                    if ui.add(
                                        egui::TextEdit::singleline(&mut self.filter_server)
                                            .desired_width(input_w),
                                    ).changed() { filter_changed = true; }
                                    ui.label(RichText::new("端口:").color(muted));
                                    if ui.add(
                                        egui::TextEdit::singleline(&mut self.filter_port)
                                            .desired_width(48.0),
                                    ).changed() { filter_changed = true; }

                                    ui.label(RichText::new("状态:").color(muted));
                                    let prev_st = self.filter_status.clone();
                                    egui::ComboBox::from_id_salt("f_status")
                                        .width(status_combo_w)
                                        .selected_text(&self.filter_status)
                                        .show_ui(ui, |ui| {
                                            for &st in STATUS_FILTERS {
                                                ui.selectable_value(&mut self.filter_status, st.to_string(), st);
                                            }
                                        });
                                    if prev_st != self.filter_status { filter_changed = true; }
                                    if filter_changed {
                                        self.apply_filters();
                                        self.mark_dirty(true);
                                    }
                                });
                                row_content_w = row_resp.response.rect.width();
                            });
                    },
                );
                let overflow = row_content_w - left_w;
                if overflow.abs() > 1.0 {
                    let max_shrink = (base_input_w - 40.0).max(0.0);
                    let new_shrink = (self.filter_row_shrink + overflow / 2.0).clamp(0.0, max_shrink);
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
                            RichText::new(format!("显示: {}/{}", self.visible_indices.len(), self.nodes.len()))
                                .size(12.0)
                                .color(muted),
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
        });

        let status_frame = egui::Frame::NONE
            .fill(Color32::from_rgb(246, 248, 250))
            .inner_margin(egui::Margin::symmetric(12, 5))
            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(216, 222, 228)));
        egui::Panel::bottom("status_bar").frame(status_frame).show(ui, |ui| {
            let normal = Color32::from_rgb(20, 24, 28);
            ui.horizontal(|ui| {
                let cancel_w = if self.url_importing || self.provider_running { 84.0 } else { 0.0 };
                let status_w = (ui.available_width() - 300.0 - cancel_w).max(80.0);
                let mut lbl = ui
                    .allocate_ui_with_layout(
                        egui::vec2(status_w, 20.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&self.status_text).size(12.0).color(normal))
                                    .sense(egui::Sense::click())
                                    .truncate(),
                            )
                        },
                    )
                    .inner;
                if self.last_stats.is_some() {
                    lbl = lbl
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("双击查看导入诊断报告");
                }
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
                let elapsed = self.test_started.map(|t| t.elapsed()).or(self.test_elapsed).unwrap_or_default();
                let pct = (self.progress_val * 100.0).clamp(0.0, 100.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{pct:.0}%"))
                            .size(12.0)
                            .strong()
                            .monospace()
                            .color(Color32::from_rgb(9, 105, 218)),
                    );
                    let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(84.0, 5.0), egui::Sense::hover());
                    ui.painter().rect_filled(bar_rect, egui::CornerRadius::same(255), Color32::from_rgb(208, 215, 222));
                    if pct > 0.0 {
                        let fill_w = (bar_rect.width() * (pct / 100.0)).max(4.0);
                        let fill_rect = egui::Rect::from_min_size(bar_rect.min, egui::vec2(fill_w, bar_rect.height()));
                        ui.painter().rect_filled(fill_rect, egui::CornerRadius::same(255), Color32::from_rgb(9, 105, 218));
                    }
                    ui.label(
                        RichText::new(format!("本次用时 {}", Self::format_elapsed(elapsed)))
                            .size(12.0)
                            .color(normal),
                    );
                });
                if self.test_started.is_some() {
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                }
            });
        });

        let center_frame = egui::Frame::NONE.fill(Color32::WHITE);
        egui::CentralPanel::default().frame(center_frame).show(ui, |ui| {
            let headers = ["#", "协议", "节点名称", "服务器地址", "端口", "传输协议", "TLS", "延迟 (ms)", "下载速度", "AI 解锁 (GPT/Gemini)"];
            let mut click_sort: Option<usize> = None;
            let mut header_filter_changed = false;
            let mut ctx_action: Option<(String, usize)> = None;
            let proto_opts = self.header_proto_opts.clone();
            let transport_opts = self.header_transport_opts.clone();
            let tls_opts = self.header_tls_opts.clone();
            let vis_len = self.visible_indices.len();
            let running = self.task_running();

            if self.nodes.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.36).max(40.0));
                    ui.label(
                        RichText::new("暂无节点，请点击上方「粘贴导入」「订阅导入」或「文件导入」")
                            .size(14.0)
                            .color(Color32::from_rgb(110, 119, 129)),
                    );
                });
            } else {
                let table_rect = ui.available_rect_before_wrap();
                let hdr_band = egui::Rect::from_min_max(
                    table_rect.min,
                    egui::pos2(table_rect.max.x, (table_rect.min.y + 32.0).min(table_rect.max.y)),
                );
                ui.painter().rect_filled(table_rect, 0, Color32::WHITE);
                ui.painter().rect_filled(hdr_band, 0, Color32::from_rgb(246, 248, 250));

                let table_clip = ui.clip_rect().intersect(table_rect);
                let mut hdr_painter: Option<egui::Painter> = None;
                let mut hdr_rect: Option<egui::Rect> = None;
                let mut hdr_rects: [Option<egui::Rect>; 10] = [None; 10];
                let mut body_bottom: f32 = 0.0;
                let cw: Vec<f32> = (0..DEFAULT_COL_WIDTHS.len())
                    .map(|i| {
                        let min_w = if i == 0 { 36.0 } else { 40.0 };
                        self.col_widths.get(i).copied().unwrap_or(DEFAULT_COL_WIDTHS[i]).max(min_w)
                    })
                    .collect();

                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(false)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::exact(cw[0]).clip(true))
                    .column(Column::exact(cw[1]).clip(true))
                    .column(Column::exact(cw[2]).clip(true))
                    .column(Column::exact(cw[3]).clip(true))
                    .column(Column::exact(cw[4]).clip(true))
                    .column(Column::exact(cw[5]).clip(true))
                    .column(Column::exact(cw[6]).clip(true))
                    .column(Column::exact(cw[7]).clip(true))
                    .column(Column::exact(cw[8]).clip(true))
                    .column(Column::remainder().at_least(180.0).clip(true))
                    .header(32.0, |mut header| {
                        for (col_i, h) in headers.iter().enumerate() {
                            header.col(|ui| {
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
                                    .interact(hit, egui::Id::unique(("sort_hdr", col_i)), egui::Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if resp.hovered() && col_i > 0 {
                                    ui.painter().rect_filled(hit, egui::CornerRadius::same(4), Color32::from_rgb(235, 238, 242));
                                }
                                let text_color = Color32::from_rgb(20, 24, 28);
                                let hit_painter = ui.painter().with_clip_rect(hit);
                                let text_rect = hit_painter.text(
                                    egui::pos2(hit.min.x + 8.0, hit.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    *h,
                                    egui::FontId::proportional(13.0),
                                    text_color,
                                );
                                if col_i > 0 && self.sort_col == Some(col_i - 1) {
                                    draw_sort_arrow(
                                        &hit_painter,
                                        egui::pos2(text_rect.right() + 7.0, hit.center().y),
                                        self.sort_desc,
                                        Color32::from_rgb(9, 105, 218),
                                    );
                                }
                                if col_i > 0 && resp.clicked() {
                                    click_sort = Some(col_i - 1);
                                }
                                if let Some(kind) = filter_kind {
                                    let btn_rect = egui::Rect::from_min_max(
                                        egui::pos2(rect.max.x - arrow_w, rect.min.y + 4.0),
                                        egui::pos2(rect.max.x - 2.0, rect.max.y - 4.0),
                                    );
                                    let btn_resp = ui
                                        .interact(btn_rect, egui::Id::unique(("filter_hdr", col_i)), egui::Sense::click())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text("点击筛选");
                                    let active = match kind {
                                        0 => self.filter_proto != "全部协议",
                                        1 => self.filter_transport != "全部传输",
                                        _ => self.filter_tls != "全部TLS",
                                    };
                                    if active || btn_resp.hovered() {
                                        ui.painter().rect_filled(
                                            btn_rect,
                                            egui::CornerRadius::same(4),
                                            if active {
                                                if btn_resp.hovered() {
                                                    Color32::from_rgb(255, 215, 213)
                                                } else {
                                                    Color32::from_rgb(255, 235, 233)
                                                }
                                            } else {
                                                Color32::from_rgb(243, 244, 246)
                                            },
                                        );
                                    }
                                    draw_funnel(
                                        &ui.painter().with_clip_rect(btn_rect),
                                        btn_rect.center(),
                                        Color32::from_rgb(207, 34, 46),
                                    );
                                    let opts: &[String] = match kind {
                                        0 => &proto_opts,
                                        1 => &transport_opts,
                                        _ => &tls_opts,
                                    };
                                    let popup_w = opts
                                        .iter()
                                        .map(|s| {
                                            ui.ctx().fonts_mut(|f| {
                                                f.layout_no_wrap(s.clone(), egui::FontId::proportional(13.5), Color32::PLACEHOLDER)
                                                    .rect.width()
                                            })
                                        })
                                        .fold(0.0_f32, f32::max)
                                        .max(120.0)
                                        + 32.0;
                                    egui::Popup::from_toggle_button_response(&btn_resp)
                                        .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
                                        .width(popup_w)
                                        .show(|ui| {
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
                                        });
                                }
                                let cell_rect = ui.max_rect();
                                hdr_rects[col_i] = Some(cell_rect);
                                hdr_rect = Some(match hdr_rect {
                                    Some(r) => r.union(cell_rect),
                                    None => cell_rect,
                                });
                                if hdr_painter.is_none() {
                                    hdr_painter = Some(ui.painter().clone());
                                }
                            });
                        }
                        if let (Some(painter), Some(rect)) = (hdr_painter, hdr_rect) {
                            let y = rect.bottom() - 0.5;
                            painter.with_clip_rect(rect.expand(2.0)).line_segment(
                                [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                                egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222)),
                            );
                        }
                    })
                    .body(|body| {
                        body.rows(30.0, vis_len, |mut row| {
                            let vis_row = row.index();
                            let node_idx = self.visible_indices[vis_row];
                            let n = &self.nodes[node_idx];
                            let selected = self.selected_nodes.contains(&node_idx);
                            row.set_selected(selected);

                            let dialer = n.proxy_dict.get("dialer-proxy").and_then(Value::as_str).unwrap_or("").trim();
                            let proto_s = if !dialer.is_empty() { format!("{}(链)", n.proto_type.to_ascii_uppercase()) }
                            else { n.proto_type.to_ascii_uppercase() };
                            let srv_s = if !dialer.is_empty() { format!("{} (经 {dialer})", n.server) } else { n.server.clone() };
                            let ai_col = if n.ai.contains("GPT✓") && n.ai.contains("Gemini✓") { Some(Color32::from_rgb(26, 127, 55)) }
                            else if n.ai.contains('✓') { Some(Color32::from_rgb(9, 105, 218)) }
                            else if !n.ai.is_empty() { Some(Color32::from_rgb(207, 34, 46)) }
                            else { None };
                            let transport_s = transport_display(n);
                            let tls_s = tls_display(n);

                            row.col(|ui| {
                                ui.add_space(4.0);
                                cell_label(ui, RichText::new((vis_row + 1).to_string()).size(12.5).color(Color32::from_rgb(110, 119, 129)));
                            });
                            row.col(|ui| {
                                let fg = if !dialer.is_empty() {
                                    Color32::from_rgb(130, 80, 223)
                                } else {
                                    Color32::from_rgb(9, 105, 218)
                                };
                                cell_label(ui, RichText::new(&proto_s).color(fg));
                            });
                            row.col(|ui| {
                                cell_label(ui, RichText::new(n.name.as_str()).color(Color32::from_rgb(20, 24, 28)));
                            });
                            row.col(|ui| {
                                cell_label(ui, RichText::new(srv_s).color(Color32::from_rgb(52, 61, 72)));
                            });
                            row.col(|ui| {
                                cell_label(ui, RichText::new(n.port.to_string()).color(Color32::from_rgb(52, 61, 72)));
                            });
                            row.col(|ui| {
                                cell_label(ui, RichText::new(transport_s).size(12.5).color(Color32::from_rgb(20, 24, 28)));
                            });
                            row.col(|ui| match tls_s {
                                "REALITY" => {
                                    cell_label(ui, RichText::new("REALITY").color(Color32::from_rgb(130, 80, 223)));
                                }
                                "TLS" => {
                                    cell_label(ui, RichText::new("TLS").color(Color32::from_rgb(26, 127, 55)));
                                }
                                _ => {
                                    cell_label(ui, RichText::new("—").color(Color32::from_rgb(110, 119, 129)));
                                }
                            });
                            row.col(|ui| {
                                let r = match n.delay {
                                    None => cell_label(ui, RichText::new("未测速").size(12.5).color(Color32::from_rgb(110, 119, 129))),
                                    Some(RESULT_CONFIG_INVALID) => cell_label(ui, RichText::new("配置无效").color(Color32::from_rgb(52, 61, 72))),
                                    Some(RESULT_ENV_FAILED) => cell_label(ui, RichText::new("环境失败").color(Color32::from_rgb(154, 103, 0))),
                                    Some(RESULT_UNSUPPORTED) => cell_label(ui, RichText::new("内核不支持").color(Color32::from_rgb(14, 116, 144))),
                                    Some(RESULT_DEP_MISSING) => cell_label(ui, RichText::new("缺少前置").color(Color32::from_rgb(130, 80, 223))),
                                    Some(ms) if ms < 0 => cell_label(ui, RichText::new("超时").color(Color32::from_rgb(207, 34, 46))),
                                    Some(ms) if ms < 150 => cell_label(ui, RichText::new(format!("{ms} ms")).color(Color32::from_rgb(26, 127, 55))),
                                    Some(ms) if ms < 400 => cell_label(ui, RichText::new(format!("{ms} ms")).color(Color32::from_rgb(154, 103, 0))),
                                    Some(ms) => cell_label(ui, RichText::new(format!("{ms} ms")).color(Color32::from_rgb(207, 34, 46))),
                                };
                                let d_err = if !n.delay_err.is_empty() { &n.delay_err } else { &n.err_tip };
                                if !d_err.is_empty() { r.on_hover_text(d_err); }
                            });
                            row.col(|ui| {
                                let r = match n.speed {
                                    None => cell_label(ui, ""),
                                    Some(s) if s as i64 == RESULT_CONFIG_INVALID => badge_cell(ui, "配置无效", Color32::from_rgb(52, 61, 72), Color32::from_rgb(234, 238, 242)),
                                    Some(s) if s as i64 == RESULT_ENV_FAILED => badge_cell(ui, "环境失败", Color32::from_rgb(154, 103, 0), Color32::from_rgb(255, 248, 197)),
                                    Some(s) if s as i64 == RESULT_UNSUPPORTED => badge_cell(ui, "内核不支持", Color32::from_rgb(14, 116, 144), Color32::from_rgb(224, 242, 254)),
                                    Some(s) if s as i64 == RESULT_DEP_MISSING => badge_cell(ui, "缺少前置", Color32::from_rgb(130, 80, 223), Color32::from_rgb(245, 240, 255)),
                                    Some(s) if s < 0.0 => badge_cell(ui, "失败", Color32::from_rgb(207, 34, 46), Color32::from_rgb(255, 235, 233)),
                                    Some(s) if s < 1.0 => cell_label(ui, RichText::new(format!("{:.1} KB/s", s * 1024.0)).color(Color32::from_rgb(9, 105, 218))),
                                    Some(s) => cell_label(ui, RichText::new(format!("{s:.2} MB/s")).color(Color32::from_rgb(9, 105, 218))),
                                };
                                if !n.speed_err.is_empty() { r.on_hover_text(&n.speed_err); }
                            });
                            row.col(|ui| {
                                let rt = ai_col
                                    .map(|c| RichText::new(&n.ai).size(12.5).color(c))
                                    .unwrap_or_else(|| RichText::new(&n.ai).size(12.5));
                                let r = cell_label(ui, rt);
                                if !n.ai_err.is_empty() { r.on_hover_text(&n.ai_err); }
                            });

                            let resp = row.response();
                            body_bottom = body_bottom.max(resp.rect.bottom());
                            let line_y = resp.rect.bottom() - 0.5;
                            resp.ctx.layer_painter(resp.layer_id).with_clip_rect(table_clip).line_segment(
                                [egui::pos2(resp.rect.left(), line_y), egui::pos2(resp.rect.right(), line_y)],
                                table_line_stroke(),
                            );
                            if resp.contains_pointer() {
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
                                if ui.button("复制选中节点链接").clicked() { ctx_action = Some(("copy".into(), node_idx)); ui.close(); }
                                if ui.add_enabled(!running, egui::Button::new("对选中节点测延迟")).clicked() { ctx_action = Some(("delay".into(), node_idx)); ui.close(); }
                                if ui.add_enabled(!running, egui::Button::new("对选中节点测速")).clicked() { ctx_action = Some(("speed".into(), node_idx)); ui.close(); }
                                if ui.add_enabled(!running, egui::Button::new("对选中节点检测GPT/Gemini")).clicked() { ctx_action = Some(("ai".into(), node_idx)); ui.close(); }
                                if ui.add_enabled(!running, egui::Button::new("对选中节点一键自动检测")).clicked() { ctx_action = Some(("auto".into(), node_idx)); ui.close(); }
                                ui.separator();
                                if ui.add_enabled(!running && self.selected_nodes.len() == 1, egui::Button::new("编辑节点信息")).clicked() { ctx_action = Some(("edit".into(), node_idx)); ui.close(); }
                                if ui.button("查看节点详情 / 报错信息").clicked() { ctx_action = Some(("detail".into(), node_idx)); ui.close(); }
                                ui.separator();
                                if ui.add_enabled(!running, egui::Button::new("删除选中节点 (Delete)")).clicked() { ctx_action = Some(("del".into(), node_idx)); ui.close(); }
                            });
                        });
                    });

                if let Some(hr) = hdr_rect {
                    let table_painter = ui.painter().with_clip_rect(table_clip);
                    let line_bottom = body_bottom.max(hr.bottom()).min(table_rect.bottom());
                    for i in 0..DEFAULT_COL_WIDTHS.len() {
                        let (Some(left_r), Some(right_r)) = (hdr_rects[i], hdr_rects[i + 1]) else {
                            continue;
                        };
                        let x = (left_r.right() + right_r.left()) * 0.5;
                        let handle_rect = egui::Rect::from_min_max(
                            egui::pos2(x - 4.0, hr.top()),
                            egui::pos2(x + 4.0, hr.bottom()),
                        );
                        let r_resp = ui.interact(handle_rect, egui::Id::unique(("col_resize", i)), egui::Sense::drag());
                        let is_dragged = r_resp.dragged();
                        let is_pressed_on = r_resp.is_pointer_button_down_on();
                        let dragging_other = ui.input(|inp| inp.pointer.any_down() || inp.pointer.any_pressed()) && !is_pressed_on;
                        let is_hovered = r_resp.hovered() && !dragging_other;
                        if is_dragged || is_hovered || is_pressed_on {
                            ctx.set_cursor_icon(egui::CursorIcon::ResizeColumn);
                        }
                        if is_dragged {
                            let dx = r_resp.drag_delta().x;
                            if dx != 0.0 {
                                let min_w = if i == 0 { 36.0 } else { 40.0 };
                                let rem_w = hdr_rects[9].map(|r| r.width()).unwrap_or(180.0);
                                let max_w = (cw[i] + (rem_w - 180.0).max(0.0)).max(cw[i]);
                                let new_w = (cw[i] + dx).clamp(min_w, max_w);
                                if let Some(slot) = self.col_widths.get_mut(i) {
                                    if (new_w - *slot).abs() > 0.01 {
                                        *slot = new_w;
                                        ctx.request_repaint();
                                    }
                                }
                            }
                        }
                        if is_dragged || is_hovered {
                            let stroke = if is_dragged {
                                egui::Stroke::new(2.0_f32, Color32::from_rgb(9, 105, 218))
                            } else {
                                egui::Stroke::new(1.5_f32, Color32::from_rgb(120, 175, 240))
                            };
                            table_painter.line_segment([egui::pos2(x, hr.top()), egui::pos2(x, line_bottom)], stroke);
                        }
                    }
                }
                if vis_len == 0 {
                    ui.painter().text(
                        table_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "当前筛选条件下无匹配节点，可点击表头漏斗调整或右上角「重置筛选」",
                        egui::FontId::proportional(14.0),
                        Color32::from_rgb(110, 119, 129),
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
                    "delay" | "speed" | "ai" | "auto" => self.start_task(&act, true, &ctx),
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
                .show(&ctx, |ui| {
                    ui.add_space(6.0);
                    ui.label("请输入订阅链接 (http/https)：");
                    ui.add_space(4.0);
                    ui.add(egui::TextEdit::singleline(&mut self.url_input).desired_width(480.0).hint_text("https://..."));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("确定导入").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(9, 105, 218))
                            .min_size(egui::vec2(96.0, 28.0)))
                            .clicked()
                        {
                            let u = self.url_input.trim().to_string();
                            if !u.is_empty() {
                                self.url_importing = true;
                                self.status_text = "正在后台下载订阅...".into();
                                self.engine.start_url_fetch(u, self.active_import_proxy(), repaint_notify(&ctx));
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
                .show(&ctx, |ui| {
                    ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(175, 184, 193));
                    ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::new(1.2_f32, Color32::from_rgb(90, 145, 220));
                    ui.visuals_mut().widgets.active.bg_stroke = egui::Stroke::new(1.2_f32, Color32::from_rgb(9, 105, 218));

                    ui.add_space(2.0);
                    ui.set_min_width(788.0);
                    let label_w = 100.0;
                    let row_h = 22.0;
                    let browse_w = 64.0;
                    let browse_h = 24.0;
                    let gap = ui.spacing().item_spacing.x;
                    let justify_font = egui::FontId::proportional(13.5);
                    let justify_w = ["软件代理", "测延迟内核", "测下载/AI内核", "延迟测试 URL", "下载测速 URL"]
                        .iter()
                        .map(|t| t.chars().map(|c| ui.ctx().fonts_mut(|f| f.glyph_width(&justify_font, c))).sum::<f32>())
                        .fold(label_w - 8.0, f32::max);
                    let label_cell = |ui: &mut egui::Ui, text: &str| {
                        let (rect, _) = ui.allocate_exact_size(egui::vec2(justify_w, row_h), egui::Sense::hover());
                        let font = egui::FontId::proportional(13.5);
                        let color = ui.visuals().text_color();
                        let widths: Vec<f32> = text.chars().map(|c| ui.ctx().fonts_mut(|f| f.glyph_width(&font, c))).collect();
                        let total: f32 = widths.iter().sum();
                        let step_gap = if widths.len() > 1 { ((rect.width() - total) / (widths.len() - 1) as f32).max(0.0) } else { 0.0 };
                        let mut x = rect.left();
                        for (c, w) in text.chars().zip(widths.iter().copied()) {
                            ui.painter().text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_CENTER, c, font.clone(), color);
                            x += w + step_gap;
                        }
                        ui.label(":");
                    };

                    ui.horizontal(|ui| {
                        label_cell(ui, "软件代理");
                        if ui.checkbox(&mut self.use_import_proxy, "启用").changed() { self.mark_dirty(true); }
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.import_proxy_url));
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        label_cell(ui, "测延迟内核");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        if ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.delay_core_path)).changed() {
                            self.custom_delay_paths.insert(core_key(self.delay_core_idx).into(), self.delay_core_path.clone());
                        }
                        if ui.add_sized([browse_w, browse_h], egui::Button::new("浏览...")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                                self.delay_core_path = p.to_string_lossy().into_owned();
                                self.custom_delay_paths.insert(core_key(self.delay_core_idx).into(), self.delay_core_path.clone());
                            }
                        }
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        label_cell(ui, "测下载/AI内核");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        if ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.dl_core_path)).changed() {
                            self.custom_dl_paths.insert(core_key(self.dl_core_idx).into(), self.dl_core_path.clone());
                        }
                        if ui.add_sized([browse_w, browse_h], egui::Button::new("浏览...")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_directory(&self.app_dir).pick_file() {
                                self.dl_core_path = p.to_string_lossy().into_owned();
                                self.custom_dl_paths.insert(core_key(self.dl_core_idx).into(), self.dl_core_path.clone());
                            }
                        }
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        label_cell(ui, "延迟测试 URL");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.delay_url));
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        label_cell(ui, "下载测速 URL");
                        let w = (ui.available_width() - browse_w - gap).max(180.0);
                        ui.add_sized([w, row_h], egui::TextEdit::singleline(&mut self.dl_url));
                    });

                    ui.add_space(4.0);
                    ui.label(RichText::new("注：软件代理仅用于下载远程订阅；节点测速/AI 检测直连本地测试内核，互不干扰。")
                        .small().color(Color32::from_rgb(52, 61, 72)));
                    ui.add_space(6.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 28.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if ui.add(egui::Button::new(RichText::new("确定").strong().color(Color32::WHITE))
                                .fill(Color32::from_rgb(9, 105, 218))
                                .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(7, 87, 181)))
                                .corner_radius(egui::CornerRadius::same(5))
                                .min_size(egui::vec2(84.0, 28.0)))
                                .clicked()
                            { do_confirm = true; }
                            ui.add_space(8.0);
                            if ui.add(egui::Button::new("取消")
                                .fill(Color32::WHITE)
                                .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222)))
                                .corner_radius(egui::CornerRadius::same(5))
                                .min_size(egui::vec2(84.0, 28.0)))
                                .clicked()
                            { do_cancel = true; }
                        },
                    );
                });
            if do_cancel || !open {
                self.restore_settings(&settings_before);
                self.is_dirty = self.settings_dirty_before;
                self.custom_delay_paths = self.settings_delay_paths_before.clone();
                self.custom_dl_paths = self.settings_dl_paths_before.clone();
                self.settings_snapshot = None;
                self.show_settings_dialog = false;
            } else if do_confirm {
                if settings_before != self.collect_settings() { self.mark_dirty(true); }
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
                .show(&ctx, |ui| {
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                        let resp = ui.add(egui::TextEdit::multiline(&mut content).desired_width(f32::INFINITY).code_editor());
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
                            if ui.add(egui::Button::new(RichText::new("复制全部内容").color(Color32::WHITE))
                                .fill(Color32::from_rgb(9, 105, 218))
                                .min_size(egui::vec2(112.0, 28.0)))
                                .clicked()
                            {
                                ctx.copy_text(content.clone());
                                keep_open = true;
                            }
                        },
                    );
                    ui.add_space(4.0);
                });
            if open && keep_open { self.show_detail_dialog = Some((title, content)); }
        }

        if let Some((node_idx, mut json_text, mut err_msg)) = self.show_editor_dialog.take() {
            let mut open = true;
            let mut keep_open = true;
            egui::Window::new("编辑节点全部信息 (JSON)")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .default_size([720.0, 580.0])
                .min_width(500.0)
                .show(&ctx, |ui| {
                    ui.add_space(4.0);
                    if !err_msg.is_empty() {
                        ui.add(egui::Label::new(RichText::new(&err_msg).color(Color32::from_rgb(207, 34, 46))).selectable(true));
                        ui.add_space(4.0);
                    }
                    egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                        let resp = ui.add(egui::TextEdit::multiline(&mut json_text).desired_width(f32::INFINITY).code_editor());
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
                            if ui.add(egui::Button::new(RichText::new("保存").strong().color(Color32::WHITE))
                                .fill(Color32::from_rgb(9, 105, 218))
                                .min_size(egui::vec2(80.0, 28.0)))
                                .clicked()
                            {
                                match serde_json::from_str::<NodeRecord>(&json_text) {
                                    Ok(mut rec) => {
                                        let mut save_err: Option<String> = None;
                                        let orig = self.nodes.get(node_idx).cloned();
                                        let orig_type = orig.as_ref().map(|o| o.proto_type.trim().to_ascii_lowercase()).unwrap_or_default();
                                        let orig_server = orig.as_ref().map(|o| o.server.trim().to_string()).unwrap_or_default();
                                        let orig_port = orig.as_ref().map(|o| o.port as u64).unwrap_or(0);
                                        let orig_top_name = orig.as_ref().map(|o| o.name.trim().to_string()).unwrap_or_default();
                                        let orig_pd_type = orig.as_ref().and_then(|o| o.proxy_dict.get("type")).and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                                        let orig_pd_server = orig.as_ref().and_then(|o| o.proxy_dict.get("server")).and_then(Value::as_str).unwrap_or("").trim().to_string();
                                        let orig_pd_port_val = orig.as_ref().and_then(|o| o.proxy_dict.get("port")).cloned();
                                        let orig_pd_name = orig.as_ref().and_then(|o| o.proxy_dict.get("name")).and_then(Value::as_str).unwrap_or("").trim().to_string();
                                        let pd_type = rec.proxy_dict.get("type").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                                        let pd_server = rec.proxy_dict.get("server").and_then(Value::as_str).unwrap_or("").trim().to_string();
                                        let pd_port_val = rec.proxy_dict.get("port").cloned();
                                        let pd_port_changed = pd_port_val != orig_pd_port_val;
                                        let pd_port = pd_port_val.as_ref().and_then(Value::as_u64).unwrap_or(0);
                                        let pd_name = rec.proxy_dict.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
                                        if !(rec.proto_type.trim().to_ascii_lowercase() != orig_type && pd_type == orig_pd_type) && !pd_type.is_empty() { rec.proto_type = pd_type; }
                                        rec.proto_type = rec.proto_type.trim().to_ascii_lowercase();
                                        if !(rec.server.trim() != orig_server && pd_server == orig_pd_server) && !pd_server.is_empty() { rec.server = pd_server; }
                                        rec.server = rec.server.trim().to_string();
                                        if !(rec.port as u64 != orig_port && !pd_port_changed) && pd_port > 0 && pd_port <= 65535 { rec.port = pd_port as u16; }
                                        if !(rec.name.trim() != orig_top_name && pd_name == orig_pd_name) && !pd_name.is_empty() { rec.name = pd_name; }
                                        rec.name = rec.name.trim().to_string();
                                        let pd_map = Arc::make_mut(&mut rec.proxy_dict);
                                        pd_map.insert("type".into(), Value::String(rec.proto_type.clone()));
                                        pd_map.insert("server".into(), Value::String(rec.server.clone()));
                                        if !pd_port_changed { pd_map.insert("port".into(), Value::from(rec.port)); }
                                        pd_map.insert("name".into(), Value::String(rec.name.clone()));
                                        if let Err(e) = coerce_proxy_fields(Arc::make_mut(&mut rec.proxy_dict)) {
                                            save_err = Some(e);
                                        } else {
                                            if let Some(t) = rec.proxy_dict.get("type").and_then(Value::as_str) { rec.proto_type = t.trim().to_ascii_lowercase(); }
                                            if let Some(s) = rec.proxy_dict.get("server").and_then(Value::as_str) { rec.server = s.trim().to_string(); }
                                            if let Some(p) = rec.proxy_dict.get("port").and_then(Value::as_u64) { if p > 0 && p <= 65535 { rec.port = p as u16; } }
                                        }
                                        if save_err.is_none() && (rec.proto_type.trim().is_empty() || rec.server.trim().is_empty() || rec.port == 0) {
                                            save_err = Some("协议、服务器或端口不能为空/0".into());
                                        } else if save_err.is_none() {
                                            let cfg_changed = match &orig {
                                                Some(o) => {
                                                    let mut a = (*rec.proxy_dict).clone(); a.shift_remove("name");
                                                    let mut b = (*o.proxy_dict).clone(); b.shift_remove("name");
                                                    a != b || rec.proto_type != o.proto_type.trim().to_ascii_lowercase()
                                                        || rec.server != o.server.trim() || rec.port != o.port
                                                }
                                                None => false,
                                            };
                                            if cfg_changed {
                                                rec.delay = None; rec.speed = None; rec.ai.clear();
                                                rec.err_tip.clear(); rec.delay_err.clear(); rec.speed_err.clear(); rec.ai_err.clear();
                                            }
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
                                                            Arc::make_mut(&mut other.proxy_dict).insert("dialer-proxy".into(), Value::String(new_name.clone()));
                                                        }
                                                    }
                                                }
                                            }
                                            rec.raw_link.clear();
                                            if let Some(slot) = self.nodes.get_mut(node_idx) { *slot = rec; }
                                            self.rebuild_order_and_filters();
                                            self.mark_dirty(true);
                                            keep_open = false;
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
            if open && keep_open { self.show_editor_dialog = Some((node_idx, json_text, err_msg)); }
        }

        if let Some(info) = self.confirm_delete_dialog.take() {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("删除确认")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(357.0)
                .show(&ctx, |ui| {
                    const DLG_W: f32 = 357.0;
                    ui.set_min_width(DLG_W);
                    ui.add_space(8.0);
                    let action_name = match info.action.as_str() {
                        "delete_selected" => "选中",
                        "delete_invalid" => "失效",
                        "clear" => "筛选范围内的全部",
                        _ => "目标",
                    };
                    ui.label(format!("即将删除 {} 个{}节点。", info.affected, action_name));
                    ui.add_space(4.0);
                    if info.dependent > 0 {
                        egui::Frame::NONE
                            .fill(Color32::from_rgb(255, 248, 197))
                            .corner_radius(egui::CornerRadius::same(5))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(
                                    RichText::new(format!("⚠  有 {} 个节点依赖即将删除的节点作为前置代理（dialer-proxy）", info.dependent))
                                        .color(Color32::from_rgb(154, 103, 0)).strong()
                                ).selectable(true));
                                ui.add_space(1.0);
                                ui.label(RichText::new("删除后这些依赖节点的链式代理将失效。")
                                    .color(Color32::from_rgb(154, 103, 0)).small());
                            });
                        ui.add_space(6.0);
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let btn_w = 96.0;
                        let gap = 14.0;
                        ui.add_space(((DLG_W - (btn_w * 2.0 + gap)) * 0.5).max(0.0));
                        if ui.add(egui::Button::new(RichText::new("确认删除").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(207, 34, 46))
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(164, 14, 38)))
                            .corner_radius(egui::CornerRadius::same(5))
                            .min_size(egui::vec2(btn_w, 28.0)))
                            .clicked()
                        { confirmed = true; }
                        ui.add_space(gap);
                        if ui.add(egui::Button::new("取消")
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222)))
                            .corner_radius(egui::CornerRadius::same(5))
                            .min_size(egui::vec2(btn_w, 28.0)))
                            .clicked()
                        { cancelled = true; }
                    });
                    ui.add_space(8.0);
                });

            if !cancelled && !confirmed {
                self.confirm_delete_dialog = Some(info);
            } else if confirmed {
                let del_set: HashSet<usize> = info.indices.iter().copied().collect();
                let (mut t_rm, mut c_rm) = (0usize, 0usize);
                if info.action == "delete_invalid" {
                    for &i in &info.indices {
                        if let Some(n) = self.nodes.get(i) {
                            if n.delay == Some(RESULT_TIMEOUT) { t_rm += 1; }
                            else if n.delay == Some(RESULT_CONFIG_INVALID) || (n.delay.is_none() && n.speed == Some(RESULT_CONFIG_INVALID as f64)) { c_rm += 1; }
                        }
                    }
                }
                let before = self.nodes.len();
                let old = std::mem::take(&mut self.nodes);
                self.nodes = old.into_iter().enumerate().filter_map(|(i, n)| if del_set.contains(&i) { None } else { Some(n) }).collect();
                let rm = before - self.nodes.len();
                if rm > 0 {
                    self.selected_nodes.clear();
                    self.rebuild_order_and_filters();
                    self.mark_dirty(true);
                }
                let msg = match info.action.as_str() {
                    "delete_invalid" => format!("已移除 {rm} 个失效节点（超时 {t_rm}, 配置无效 {c_rm}）"),
                    "clear" => format!("已清空 {rm} 个节点"),
                    _ => format!("已删除 {rm} 个选中节点"),
                };
                self.set_temp_status(msg, 5.0);
            }
        }

        if let Some(providers) = self.pending_providers.take() {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("确认下载远程 Provider")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(480.0)
                .show(&ctx, |ui| {
                    ui.add_space(8.0);
                    ui.label(format!("导入内容包含 {} 个 proxy-providers，将联网下载以下地址：", providers.len()));
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                        for p in &providers {
                            ui.add(egui::Label::new(format!("{}: {}", p.name, p.url)).selectable(true));
                        }
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("确认下载").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(9, 105, 218))
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(4, 72, 158)))
                            .corner_radius(egui::CornerRadius::same(5))
                            .min_size(egui::vec2(96.0, 28.0)))
                            .clicked()
                        { confirmed = true; }
                        ui.add_space(8.0);
                        if ui.add(egui::Button::new("取消")
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(208, 215, 222)))
                            .corner_radius(egui::CornerRadius::same(5))
                            .min_size(egui::vec2(96.0, 28.0)))
                            .clicked()
                        { cancelled = true; }
                    });
                    ui.add_space(8.0);
                });
            if confirmed {
                self.provider_running = true;
                self.progress_val = 0.0;
                self.status_text = format!("检测到 {} 个 proxy-providers，正在并发拉取...", providers.len());
                self.engine.start_providers(providers, self.skip_cert_verify, self.active_import_proxy(), repaint_notify(&ctx));
            } else if cancelled {
                self.set_temp_status("已取消下载远程 Provider", 5.0);
            } else {
                self.pending_providers = Some(providers);
            }
        }

        if let Some(info) = self.confirm_dead_test.take() {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("无可测节点")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(420.0)
                .show(&ctx, |ui| {
                    ui.add_space(8.0);
                    let mode_name = if info.mode == "ai" { "AI 检测" } else { "测速" };
                    ui.label(format!(
                        "当前 {} 个节点均已完成延迟测试，但没有可用节点（全部超时或配置无效）。\n\n仍要强制对这些失效节点执行{mode_name}吗？",
                        info.indices.len()
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("仍要测试").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(9, 105, 218))
                            .min_size(egui::vec2(96.0, 28.0)))
                            .clicked()
                        { confirmed = true; }
                        ui.add_space(6.0);
                        if ui.add(egui::Button::new("取消").min_size(egui::vec2(72.0, 28.0))).clicked() {
                            cancelled = true;
                        }
                    });
                    ui.add_space(8.0);
                });
            if confirmed { self.launch_task(&info.mode, info.indices, &ctx); }
            else if !cancelled { self.confirm_dead_test = Some(info); }
        }

        if let Some((title, body, is_error)) = self.notice_dialog.clone() {
            let mut close = false;
            egui::Window::new(title)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(460.0)
                .max_width(460.0)
                .show(&ctx, |ui| {
                    ui.add_space(12.0);
                    let color = if is_error { Color32::from_rgb(164, 14, 38) } else { Color32::from_rgb(10, 12, 14) };
                    ui.add(egui::Label::new(RichText::new(body).color(color).size(13.5)).wrap());
                    ui.add_space(14.0);
                    let bw = 108.0;
                    let pad = ((ui.available_width() - bw) * 0.5).max(0.0);
                    ui.horizontal(|ui| {
                        ui.add_space(pad);
                        let (fill, text) = if is_error {
                            (Color32::from_rgb(207, 34, 46), Color32::WHITE)
                        } else {
                            (Color32::from_rgb(9, 105, 218), Color32::WHITE)
                        };
                        if ui.add(
                            egui::Button::new(RichText::new("确定").strong().color(text))
                                .fill(fill)
                                .stroke(egui::Stroke::new(1.0_f32, fill.gamma_multiply(0.85)))
                                .corner_radius(egui::CornerRadius::same(5))
                                .min_size(egui::vec2(bw, 28.0)),
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
                    ui.add_space(5.0);
                });
            if close || ctx.input(|i| i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Escape)) {
                self.notice_dialog = None;
            }
        }

        if self.confirm_exit_dialog {
            egui::Window::new("退出提示")
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .min_width(360.0)
                .show(&ctx, |ui| {
                    ui.add_space(8.0);
                    ui.label("当前配置或节点内容尚未保存，是否保存后再退出？");
                    ui.add_space(10.0);
                    // 固定像素宽：左右等宽，中间更窄；整组按可用宽度居中
                    let (side_w, mid_w, gap) = (106.0_f32, 116.0_f32, 18.0_f32);
                    let avail = ui.available_width();
                    let want = side_w * 2.0 + mid_w + gap * 2.0;
                    // 窗口过窄或 UI 缩放较大时等比收窄，避免溢出被裁切
                    let scale = if want > avail { (avail / want).max(0.6) } else { 1.0 };
                    let (side_w, mid_w, gap) = (side_w * scale, mid_w * scale, gap * scale);
                    let total_w = side_w * 2.0 + mid_w + gap * 2.0;
                    let pad = ((ui.available_width() - total_w) * 0.5).max(0.0);
                    ui.horizontal(|ui| {
                        ui.add_space(pad);
                        ui.spacing_mut().item_spacing.x = gap;
                        if ui.add(egui::Button::new(RichText::new("保存并退出").strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(9, 105, 218))
                            .min_size(egui::vec2(side_w, 28.0)))
                            .clicked()
                        {
                            self.confirm_exit_dialog = false;
                            self.allow_close_now = true;
                            self.save_session(&ctx);
                        }
                        if ui.add(egui::Button::new("不保存直接退出").min_size(egui::vec2(mid_w, 28.0))).clicked() {
                            self.confirm_exit_dialog = false;
                            self.allow_close_now = true;
                            self.engine.cancel();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if ui.add(egui::Button::new("取消").min_size(egui::vec2(side_w, 28.0))).clicked() {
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
    if w <= 0 || h <= 0 { return None; }
    let dpi = unsafe { GetDpiForSystem() };
    let scale = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
    Some((w as f32 / scale, h as f32 / scale))
}

#[cfg(not(windows))]
fn primary_screen_logical_size() -> Option<(f32, f32)> {
    None
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() { (*s).to_string() }
        else if let Some(s) = info.payload().downcast_ref::<String>() { s.clone() }
        else { "未知错误".to_string() };
        let loc = info.location().map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column())).unwrap_or_else(|| "unknown".into());
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let msg = format!("[{ts}] panic at {loc}: {payload}\n");
        let log_path = std::env::current_exe().ok()
            .and_then(|p| p.parent().map(|d| d.join("crash.log")))
            .unwrap_or_else(|| std::path::PathBuf::from("crash.log"));
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            use std::io::Write;
            let _ = f.write_all(msg.as_bytes());
        }
        eprintln!("{msg}");
        default_hook(info);
        let _ = rfd::MessageDialog::new()
            .set_title("NodesCatch 发生内部错误")
            .set_description(format!("程序发生内部错误：\n{payload}\n位置：{loc}\n日志已写入：{}", log_path.display()))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }));
}

fn main() -> eframe::Result<()> {
    install_panic_hook();
    let icon = egui::IconData {
        rgba: include_bytes!("../assets/app_icon.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let mut viewport = egui::ViewportBuilder::default()
        .with_icon(icon)
        .with_visible(false)
        .with_active(true);
    let mut positioned = false;
    if let Some((sw, sh)) = primary_screen_logical_size() {
        let w = WINDOW_W.min((sw - 32.0).max(960.0));
        let h = WINDOW_H.min((sh - 80.0).max(520.0));
        let x = ((sw - w) / 2.0).max(0.0);
        let y = ((sh - h) / 2.0).max(0.0);
        viewport = viewport.with_inner_size([w, h]).with_position([x, y]);
        positioned = true;
    } else {
        viewport = viewport.with_inner_size([WINDOW_W, WINDOW_H]);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "NodesCatch_rs (Mihomo / sing-box / Xray)",
        options,
        Box::new(move |cc| Ok(Box::new(NodesCatchApp::new(cc, positioned)))),
    )
}
