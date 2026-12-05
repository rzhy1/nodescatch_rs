use crate::model::{NodeRecord, SessionFile, RESULT_CONFIG_INVALID, RESULT_ENV_FAILED, SESSION_VERSION};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;

// 保存时直接借用节点切片流式写出，避免再构造一份 Vec<Value> 全量树
#[derive(Serialize)]
struct SessionOut<'a> {
    version: i64,
    settings: &'a HashMap<String, Value>,
    nodes: &'a [NodeRecord],
}

pub fn save_session_atomic(
    session_path: &Path,
    settings: &HashMap<String, Value>,
    nodes: &[NodeRecord],
) -> Result<usize, String> {
    let tmp_path = session_path.with_extension("json.tmp");
    let bak_path = session_path.with_extension("json.bak");
    {
        let file = File::create(&tmp_path).map_err(|e| format!("创建临时会话文件失败: {e}"))?;
        let mut writer = BufWriter::new(file);
        let payload = SessionOut { version: SESSION_VERSION, settings, nodes };
        serde_json::to_writer(&mut writer, &payload).map_err(|e| format!("序列化失败: {e}"))?;
        writer.flush().map_err(|e| format!("刷新失败: {e}"))?;
        writer.get_ref().sync_all().map_err(|e| format!("fsync 失败: {e}"))?;
    }

    if session_path.exists() {
        if let Ok(f) = File::open(session_path) {
            if serde_json::from_reader::<_, Value>(BufReader::new(f)).map(|v| v.is_object()).unwrap_or(false) {
                let _ = fs::copy(session_path, &bak_path);
            }
        }
    }
    fs::rename(&tmp_path, session_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("替换会话文件失败: {e}")
    })?;
    Ok(nodes.len())
}

pub fn load_session_file(
    session_path: &Path,
) -> Result<(HashMap<String, Value>, Vec<NodeRecord>, bool, usize, usize), String> {
    let bak_path = session_path.with_extension("json.bak");
    if !session_path.exists() && !bak_path.exists() {
        return Ok((HashMap::new(), vec![], false, 0, 0));
    }

    let mut recovered_from_bak = false;
    let parsed: SessionFile = match File::open(session_path).ok()
        .and_then(|f| serde_json::from_reader::<_, SessionFile>(BufReader::new(f)).ok())
    {
        Some(sf) => sf,
        None if bak_path.exists() => {
            let f = File::open(&bak_path).map_err(|e| format!("读取 .bak 失败: {e}"))?;
            recovered_from_bak = true;
            serde_json::from_reader(BufReader::new(f)).map_err(|e| format!("解析 .bak 失败: {e}"))?
        }
        None => return Err("读取 session_data.json 失败且无可用 .bak".into()),
    };

    let legacy = parsed.version < SESSION_VERSION;
    let mut nodes = Vec::with_capacity(parsed.nodes.len());
    let (mut skipped, mut migrated) = (0usize, 0usize);

    for val in parsed.nodes {
        let Ok(mut rec) = serde_json::from_value::<NodeRecord>(val) else { skipped += 1; continue; };
        if rec.proto_type.is_empty() || rec.server.is_empty() || rec.port == 0 { skipped += 1; continue; }
        if legacy && rec.delay == Some(RESULT_CONFIG_INVALID) {
            rec.delay = Some(RESULT_ENV_FAILED);
            rec.err_tip = format!("旧版本结果，建议重测：{}", rec.err_tip);
            migrated += 1;
        }
        if legacy && rec.speed == Some(RESULT_CONFIG_INVALID as f64) {
            rec.speed = Some(RESULT_ENV_FAILED as f64);
            migrated += 1;
        }
        nodes.push(rec);
    }
    Ok((parsed.settings, nodes, recovered_from_bak, skipped, migrated))
}