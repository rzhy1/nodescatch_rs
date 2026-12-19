use crate::model::{NodeRecord, RESULT_CONFIG_INVALID, RESULT_ENV_FAILED, SESSION_VERSION};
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
        // 会话文件通常有几 MB，加大缓冲显著减少写系统调用
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        let payload = SessionOut { version: SESSION_VERSION, settings, nodes };
        serde_json::to_writer(&mut writer, &payload).map_err(|e| format!("序列化失败: {e}"))?;
        writer.flush().map_err(|e| format!("刷新失败: {e}"))?;
        writer.get_ref().sync_all().map_err(|e| format!("fsync 失败: {e}"))?;
    }

    if session_path.exists() {
        if let Ok(f) = File::open(session_path) {
            // 只校验“顶层是合法 JSON 对象”：用 IgnoredAny 跳过各字段内容，
            // 避免为了备份前的一次校验把整棵节点树完整解析一遍。
            if serde_json::from_reader::<_, HashMap<String, serde::de::IgnoredAny>>(BufReader::new(f)).is_ok() {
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
    // 整体读入后逐节点直接从原始 JSON 片段反序列化：
    // 节点先用 RawValue 借位，避免先构建一遍 Value 树再转换。
    let primary_bytes = fs::read(session_path).ok();
    let (settings, nodes, skipped, migrated) =
        match primary_bytes.as_deref().map(parse_session_bytes) {
            Some(Ok(parsed)) => parsed,
            _ if bak_path.exists() => {
                let bytes = fs::read(&bak_path).map_err(|e| format!("读取 .bak 失败: {e}"))?;
                recovered_from_bak = true;
                parse_session_bytes(&bytes).map_err(|e| format!("解析 .bak 失败: {e}"))?
            }
            _ => return Err("读取 session_data.json 失败且无可用 .bak".into()),
        };
    Ok((settings, nodes, recovered_from_bak, skipped, migrated))
}

/// 会话文件里的节点只做借用（RawValue），真正解析在迁移/校验阶段逐条进行。
#[derive(serde::Deserialize)]
struct SessionFileRef<'a> {
    version: i64,
    #[serde(default)]
    settings: HashMap<String, Value>,
    #[serde(default, borrow)]
    nodes: Vec<&'a serde_json::value::RawValue>,
}

fn parse_session_bytes(
    bytes: &[u8],
) -> Result<(HashMap<String, Value>, Vec<NodeRecord>, usize, usize), String> {
    let parsed: SessionFileRef<'_> = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let legacy = parsed.version < SESSION_VERSION;
    let mut nodes = Vec::with_capacity(parsed.nodes.len());
    let (mut skipped, mut migrated) = (0usize, 0usize);

    for raw in parsed.nodes {
        let Ok(mut rec) = serde_json::from_str::<NodeRecord>(raw.get()) else { skipped += 1; continue; };
        if rec.proto_type.is_empty() || rec.server.is_empty() || rec.port == 0 { skipped += 1; continue; }
        if legacy && rec.delay == Some(RESULT_CONFIG_INVALID) {
            rec.delay = Some(RESULT_ENV_FAILED);
            rec.err_tip = format!("旧版本结果，建议重测：{}", rec.err_tip);
            // Tooltip 优先显示 delay_err，旧会话迁移时需同步，避免悬停仍为空
            if rec.delay_err.is_empty() {
                rec.delay_err = rec.err_tip.clone();
            } else {
                rec.delay_err = format!("旧版本结果，建议重测：{}", rec.delay_err);
            }
            migrated += 1;
        }
        if legacy && rec.speed == Some(RESULT_CONFIG_INVALID as f64) {
            rec.speed = Some(RESULT_ENV_FAILED as f64);
            migrated += 1;
        }
        nodes.push(rec);
    }
    Ok((parsed.settings, nodes, skipped, migrated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_share_link_to_mihomo;

    #[test]
    fn save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nc_session_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("session_data.json");
        let (n, _) = parse_share_link_to_mihomo("trojan://pw@1.2.3.4:443#A", false).unwrap();
        let nodes = vec![n];
        let saved = save_session_atomic(&path, &HashMap::new(), &nodes).unwrap();
        assert_eq!(saved, 1);

        let (_settings, loaded, recovered, _skipped, _migrated) = load_session_file(&path).unwrap();
        assert!(!recovered);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "A");
        assert_eq!(loaded[0].server, "1.2.3.4");
        assert_eq!(loaded[0].port, 443);

        let _ = fs::remove_dir_all(&dir);
    }
}
