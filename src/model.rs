use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
#[allow(dead_code)]
pub const RESULT_OK: i64 = 0;
pub const RESULT_TIMEOUT: i64 = -1;
pub const RESULT_CONFIG_INVALID: i64 = -2;
pub const RESULT_ENV_FAILED: i64 = -3;
pub const RESULT_UNSUPPORTED: i64 = -4;
pub const RESULT_DEP_MISSING: i64 = -5;

pub const SESSION_VERSION: i64 = 4;
pub const MAX_SUB_BYTES: usize = 20 * 1024 * 1024;

/// Gemini 网页版（gemini.google.com）不可用地区。
/// 注意网页版与 API/AI Studio 名单不同：香港、澳门自 2026 年起已支持网页版，
/// 但 API 仍不支持；这里只用于网页版检测，不能照搬 API 名单。
pub const BLOCKED_REGION_CODES: &[&str] = &[
    "CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR", "AFG",
];

pub fn result_state_label(state: i64) -> &'static str {
    match state {
        RESULT_TIMEOUT => "超时",
        RESULT_CONFIG_INVALID => "配置无效",
        RESULT_ENV_FAILED => "环境失败",
        RESULT_UNSUPPORTED => "内核不支持",
        RESULT_DEP_MISSING => "缺少前置",
        _ => "未测速",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    #[serde(rename = "type")]
    pub proto_type: String,
    pub name: String,
    pub server: String,
    pub port: u16,

    #[serde(default)]
    pub delay: Option<i64>,
    #[serde(default)]
    pub speed: Option<f64>,
    #[serde(default)]
    pub ai: String,

    #[serde(default)]
    pub err_tip: String,
    #[serde(default)]
    pub delay_err: String,
    #[serde(default)]
    pub speed_err: String,
    #[serde(default)]
    pub ai_err: String,

    #[serde(default)]
    pub raw_link: String,

    /// 只读共享：拷贝节点（测速快照/保存/导出）时只增加引用计数，写入走 COW
    pub proxy_dict: Arc<IndexMap<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProviderItem {
    pub name: String,
    pub url: String,
    pub prefix: String,
    pub suffix: String,
    pub dialer_proxy: String,
    pub exclude: String,
    pub parent_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParseSample {
    pub protocol: String,
    pub reason: String,
    pub link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParseStats {
    pub format: String,
    pub input_lines: usize,
    pub raw_records: usize,
    pub parsed: usize,
    pub unrecognized_lines: usize,
    pub invalid: usize,
    pub unsupported: usize,
    pub providers: usize,
    pub protocols: BTreeMap<String, usize>,
    pub failed_protocols: BTreeMap<String, usize>,
    pub unsupported_protocols: BTreeMap<String, usize>,
    pub failed_samples: Vec<ParseSample>,
    pub warning_protocols: BTreeMap<String, usize>,
    pub warning_samples: Vec<ParseSample>,
    pub yaml_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFile {
    pub version: i64,
    #[serde(default)]
    pub settings: HashMap<String, Value>,
    #[serde(default)]
    pub nodes: Vec<Value>,
}