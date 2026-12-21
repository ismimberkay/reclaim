use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::{RollbackOperation, RollbackSession};
use crate::path_safety::{
    atomic_write_bytes, is_symlink_or_junction_path, read_bounded_string,
    validate_safe_restore_target, verify_target_ancestors_safe, windows_long_path,
    MAX_METADATA_ARTIFACT_BYTES,
};
use crate::rollback::{normalize_rollback_attr_key, RollbackJournal};

pub const DEFAULT_OBS_ASSET_MAX_BYTES: u64 = 500 * 1024 * 1024;

const ASSET_KEYS: &[&str] = &["file", "local_file", "path", "image_file", "image_path"];
const ASSET_LIST_KEYS: &[&str] = &["files", "playlist"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObsAssetEntry {
    pub scene_file: String,
    pub original_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObsAssetScan {
    pub assets: Vec<ObsAssetEntry>,
    pub skipped_over_cap: Vec<ObsAssetEntry>,
    pub missing_references: Vec<String>,
    pub total_bytes: u64,
    pub max_total_bytes: u64,
}

fn resolve_obs_scenes_dir(obs_dir: &Path) -> Option<PathBuf> {
    let nested = obs_dir.join("basic").join("scenes");
    if windows_long_path(&nested).is_dir() {
        return Some(nested);
    }
    let direct = obs_dir.join("scenes");
    if windows_long_path(&direct).is_dir() {
        return Some(direct);
    }
    if windows_long_path(obs_dir).is_dir()
        && obs_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("scenes"))
    {
        return Some(obs_dir.to_path_buf());
    }
    None
}

pub fn scan_obs_scene_assets(
    obs_dir: &Path,
    max_total_bytes: u64,
) -> Result<ObsAssetScan, io::Error> {
    let mut scan = ObsAssetScan {
        assets: Vec::new(),
        skipped_over_cap: Vec::new(),
        missing_references: Vec::new(),
        total_bytes: 0,
        max_total_bytes,
    };

    let Some(scenes_dir) = resolve_obs_scenes_dir(obs_dir) else {
        return Ok(scan);
    };

    let long_scenes_dir = windows_long_path(&scenes_dir);
    if let Ok(meta) = fs::symlink_metadata(&long_scenes_dir) {
        if is_symlink_or_junction_path(&scenes_dir, &meta) {
            return Ok(scan);
        }
    }

    let mut scene_files = Vec::new();
    for entry in fs::read_dir(&long_scenes_dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let long_path = windows_long_path(&path);
        let Ok(meta) = fs::symlink_metadata(&long_path) else {
            continue;
        };
        if is_symlink_or_junction_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            scene_files.push(path);
        }
    }
    scene_files.sort();

    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut seen_missing: HashSet<String> = HashSet::new();

    for scene_path in scene_files {
        let Ok(raw) = read_bounded_string(&scene_path, MAX_METADATA_ARTIFACT_BYTES) else {
            continue;
        };
        let json_str = strip_utf8_bom(&raw);
        let Ok(value) = serde_json::from_str::<Value>(json_str) else {
            continue;
        };

        let scene_name = scene_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        let mut refs = Vec::new();
        collect_asset_references(&value, &mut refs);

        for raw_ref in refs {
            let trimmed = raw_ref.trim();
            if trimmed.is_empty() || !is_absolute_local_asset_path(trimmed) {
                continue;
            }
            let dedup_key = normalize_match_key(trimmed);
            if !seen_paths.insert(dedup_key.clone()) {
                continue;
            }

            let asset_path = Path::new(trimmed);
            let long_asset = windows_long_path(asset_path);
            match fs::symlink_metadata(&long_asset) {
                Ok(meta) => {
                    if is_symlink_or_junction_path(asset_path, &meta) || meta.is_dir() {
                        // Directory sources (e.g. image_slide_show folder) or reparse points:
                        // skip single-file staging without false missing-file warning.
                        continue;
                    }
                    if meta.is_file() {
                        let size_bytes = meta.len();
                        let entry = ObsAssetEntry {
                            scene_file: scene_name.clone(),
                            original_path: trimmed.to_string(),
                            size_bytes,
                        };
                        if scan.total_bytes.saturating_add(size_bytes) <= max_total_bytes {
                            scan.total_bytes = scan.total_bytes.saturating_add(size_bytes);
                            scan.assets.push(entry);
                        } else {
                            scan.skipped_over_cap.push(entry);
                        }
                    }
                }
                Err(_) => {
                    if seen_missing.insert(dedup_key) {
                        scan.missing_references.push(trimmed.to_string());
                    }
                }
            }
        }
    }

    Ok(scan)
}

fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

pub fn rewrite_obs_scene_paths(
    scene_json: &str,
    path_map: &BTreeMap<String, String>,
) -> Result<String, serde_json::Error> {
    let mut value: Value = serde_json::from_str(strip_utf8_bom(scene_json))?;

    let mut rules: Vec<(Vec<String>, String)> = path_map
        .iter()
        .map(|(from, to)| (split_normalized_segments(from), to.clone()))
        .filter(|(segs, _)| !segs.is_empty())
        .collect();
    rules.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut changed = false;
    rewrite_value(&mut value, &rules, &mut changed);
    serde_json::to_string_pretty(&value)
}

pub fn rewrite_obs_scene_file_safely(
    scene_file: &Path,
    remaps: &BTreeMap<String, String>,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<bool, String> {
    validate_safe_restore_target(scene_file)?;
    verify_target_ancestors_safe(scene_file)?;

    let long_scene = windows_long_path(scene_file);
    let meta = fs::symlink_metadata(&long_scene).map_err(|e| {
        format!(
            "failed to inspect OBS scene file '{}': {e}",
            scene_file.display()
        )
    })?;
    if is_symlink_or_junction_path(scene_file, &meta) || !meta.is_file() {
        return Err(format!(
            "OBS scene target is not a regular file: {}",
            scene_file.display()
        ));
    }

    if remaps.is_empty() {
        return Ok(false);
    }

    let raw = read_bounded_string(scene_file, MAX_METADATA_ARTIFACT_BYTES).map_err(|e| {
        format!(
            "failed to read OBS scene file '{}': {e}",
            scene_file.display()
        )
    })?;
    let mut value: Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| format!("invalid OBS scene JSON '{}': {e}", scene_file.display()))?;

    let mut rules: Vec<(Vec<String>, String)> = remaps
        .iter()
        .map(|(from, to)| (split_normalized_segments(from), to.clone()))
        .filter(|(segs, _)| !segs.is_empty())
        .collect();
    if rules.is_empty() {
        return Ok(false);
    }
    rules.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut changed = false;
    rewrite_value(&mut value, &rules, &mut changed);
    if !changed {
        return Ok(false);
    }

    let rewritten = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("failed to serialize OBS scene JSON: {e}"))?;

    let mut rollback_copy: Option<PathBuf> = None;
    let mut rollback_pair = rollback;
    if let Some((journal, session)) = rollback_pair.as_mut() {
        let copy_path = journal
            .backup_before_overwrite(session, "obs-studio", "OBS Studio", 3, false, scene_file)
            .map_err(|e| format!("failed to record OBS scene rollback backup: {e}"))?;
        if let Err(save_err) = journal.save_session(session) {
            let _ = fs::remove_file(windows_long_path(&copy_path));
            remove_obs_rollback_op(session, &copy_path);
            return Err(format!(
                "failed to persist OBS scene rollback session: {save_err}"
            ));
        }
        rollback_copy = Some(copy_path);
    }

    if let Err(write_err) = atomic_write_bytes(scene_file, rewritten.as_bytes()) {
        if let (Some(copy_path), Some((journal, session))) = (rollback_copy, rollback_pair.as_mut())
        {
            let _ = fs::remove_file(windows_long_path(&copy_path));
            remove_obs_rollback_op(session, &copy_path);
            let _ = journal.save_session(session);
        }
        return Err(format!(
            "failed to atomically rewrite OBS scene '{}': {write_err}",
            scene_file.display()
        ));
    }

    Ok(true)
}

fn remove_obs_rollback_op(session: &mut RollbackSession, copy_path: &Path) {
    let copy_str = copy_path.to_string_lossy();
    session
        .original_file_attributes
        .remove(&normalize_rollback_attr_key(copy_path));
    if let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == "obs-studio")
    {
        if let Some(pos) = module.operations.iter().rposition(|op| {
            matches!(
                op,
                RollbackOperation::RestoreOverwrittenFile {
                    backup_copy_path,
                    ..
                } if backup_copy_path == copy_str.as_ref()
            )
        }) {
            module.operations.remove(pos);
        }
        if module.operations.is_empty() {
            session.modules.retain(|m| m.module_id != "obs-studio");
        }
    }
}

fn collect_asset_references(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if is_asset_key(k) {
                    if let Value::String(s) = v {
                        out.push(s.clone());
                    }
                } else if is_asset_list_key(k) {
                    if let Value::Array(items) = v {
                        for item in items {
                            if let Some(Value::String(s)) = item.get("value") {
                                out.push(s.clone());
                            }
                        }
                    }
                }
                collect_asset_references(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_asset_references(item, out);
            }
        }
        _ => {}
    }
}

fn rewrite_value(value: &mut Value, rules: &[(Vec<String>, String)], changed: &mut bool) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_asset_key(k) {
                    if let Value::String(s) = v {
                        if let Some(rewritten) = apply_rewrite_rules(s, rules) {
                            if &rewritten != s {
                                *changed = true;
                            }
                            *s = rewritten;
                        }
                    }
                } else if is_asset_list_key(k) {
                    if let Value::Array(items) = v {
                        for item in items.iter_mut() {
                            if let Some(Value::String(s)) = item.get_mut("value") {
                                if let Some(rewritten) = apply_rewrite_rules(s, rules) {
                                    if &rewritten != s {
                                        *changed = true;
                                    }
                                    *s = rewritten;
                                }
                            }
                        }
                    }
                }
                rewrite_value(v, rules, changed);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                rewrite_value(item, rules, changed);
            }
        }
        _ => {}
    }
}

fn apply_rewrite_rules(original: &str, rules: &[(Vec<String>, String)]) -> Option<String> {
    let trimmed_original = original.trim();
    let forward_original = trimmed_original.replace('\\', "/");
    let orig_segs: Vec<&str> = forward_original
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if orig_segs.is_empty() {
        return None;
    }
    let orig_norm: Vec<String> = orig_segs.iter().map(|s| fold_path_segment(s)).collect();

    for (from_segs, to_target) in rules {
        if orig_norm == *from_segs {
            return Some(to_target.clone());
        }

        if orig_norm.len() > from_segs.len() && orig_norm[..from_segs.len()] == from_segs[..] {
            let uses_backslash = to_target.contains('\\') || !to_target.contains('/');
            let sep = if uses_backslash { "\\" } else { "/" };
            let trimmed_to = to_target.trim_end_matches(['\\', '/']);
            let suffix = orig_segs[from_segs.len()..].join(sep);
            return Some(format!("{trimmed_to}{sep}{suffix}"));
        }
    }

    None
}

fn is_asset_key(key: &str) -> bool {
    ASSET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn is_asset_list_key(key: &str) -> bool {
    ASSET_LIST_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn is_absolute_local_asset_path(raw: &str) -> bool {
    let lower = raw.to_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return false;
    }
    Path::new(raw).is_absolute()
}

fn fold_path_segment(segment: &str) -> String {
    segment.to_lowercase().replace('\u{0307}', "")
}

fn split_normalized_segments(path: &str) -> Vec<String> {
    path.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty())
        .map(fold_path_segment)
        .collect()
}

fn normalize_match_key(path: &str) -> String {
    split_normalized_segments(path).join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn scans_obs_scene_external_assets_with_cap_and_missing_tracking() {
        let dir = tempdir().expect("tempdir");
        let obs_dir = dir.path().join("obs-studio");
        let scenes_dir = obs_dir.join("basic").join("scenes");
        let media_dir = dir.path().join("media");
        fs::create_dir_all(&scenes_dir).expect("mkdir scenes");
        fs::create_dir_all(&media_dir).expect("mkdir media");

        let overlay = media_dir.join("overlay.png");
        let intro = media_dir.join("intro.mp4");
        let huge = media_dir.join("huge.mov");
        let missing = media_dir.join("missing.png");

        fs::write(&overlay, vec![1u8; 100]).expect("write overlay");
        fs::write(&intro, vec![2u8; 150]).expect("write intro");
        fs::write(&huge, vec![3u8; 500]).expect("write huge");

        let scene = serde_json::json!({
            "name": "Main",
            "sources": [
                {
                    "id": "image_source",
                    "settings": { "file": overlay.to_string_lossy() }
                },
                {
                    "id": "ffmpeg_source",
                    "settings": { "local_file": intro.to_string_lossy() }
                },
                {
                    "id": "image_source_dup",
                    "settings": { "image_file": overlay.to_string_lossy() }
                },
                {
                    "id": "big_clip",
                    "settings": { "path": huge.to_string_lossy() }
                },
                {
                    "id": "broken",
                    "settings": { "file": missing.to_string_lossy() }
                }
            ]
        });

        fs::write(
            scenes_dir.join("Main.json"),
            serde_json::to_string_pretty(&scene).unwrap(),
        )
        .expect("write scene");

        let report = scan_obs_scene_assets(&obs_dir, 300).expect("scan obs");
        assert_eq!(report.total_bytes, 250);
        assert_eq!(report.assets.len(), 2);
        assert_eq!(report.skipped_over_cap.len(), 1);
        assert_eq!(
            report.skipped_over_cap[0].original_path,
            huge.to_string_lossy()
        );
        assert_eq!(report.missing_references.len(), 1);
        assert_eq!(report.missing_references[0], missing.to_string_lossy());
    }

    #[test]
    fn rewrites_obs_scene_exact_and_prefix_paths_across_drives() {
        let scene = serde_json::json!({
            "sources": [
                { "settings": { "file": "D:\\OBSAssets\\overlays\\cam.png" } },
                { "settings": { "local_file": "D:/OBSAssets/videos/intro.mp4" } },
                { "settings": { "image_file": "C:\\Users\\old\\Pictures\\banner.png" } },
                { "settings": { "path": "E:\\Untouched\\sound.wav" } }
            ]
        });

        let mut map = BTreeMap::new();
        map.insert("D:\\OBSAssets".to_string(), "F:\\StreamMedia".to_string());
        map.insert(
            "C:\\Users\\old\\Pictures\\banner.png".to_string(),
            "C:\\Users\\new\\Pictures\\banner.png".to_string(),
        );

        let rewritten = rewrite_obs_scene_paths(&serde_json::to_string(&scene).unwrap(), &map)
            .expect("rewrite");
        let parsed: Value = serde_json::from_str(&rewritten).expect("parse rewritten");
        let sources = parsed["sources"].as_array().unwrap();

        assert_eq!(
            sources[0]["settings"]["file"].as_str(),
            Some("F:\\StreamMedia\\overlays\\cam.png")
        );
        assert_eq!(
            sources[1]["settings"]["local_file"].as_str(),
            Some("F:\\StreamMedia\\videos\\intro.mp4")
        );
        assert_eq!(
            sources[2]["settings"]["image_file"].as_str(),
            Some("C:\\Users\\new\\Pictures\\banner.png")
        );
        assert_eq!(
            sources[3]["settings"]["path"].as_str(),
            Some("E:\\Untouched\\sound.wav")
        );
    }

    #[test]
    fn rewrites_obs_scene_paths_with_leading_and_unicode_whitespace() {
        let scene = serde_json::json!({
            "sources": [
                { "settings": { "file": "   \tD:\\OBSAssets\\overlays\\cam.png  " } },
                { "settings": { "local_file": "\u{00A0}D:/OBSAssets/videos/clip_şğü.mp4" } }
            ]
        });

        let mut map = BTreeMap::new();
        map.insert("D:\\OBSAssets".to_string(), "F:\\StreamMedia".to_string());

        let rewritten = rewrite_obs_scene_paths(&serde_json::to_string(&scene).unwrap(), &map)
            .expect("rewrite");
        let parsed: Value = serde_json::from_str(&rewritten).expect("parse rewritten");
        let sources = parsed["sources"].as_array().unwrap();

        assert_eq!(
            sources[0]["settings"]["file"].as_str(),
            Some("F:\\StreamMedia\\overlays\\cam.png")
        );
        assert_eq!(
            sources[1]["settings"]["local_file"].as_str(),
            Some("F:\\StreamMedia\\videos\\clip_şğü.mp4")
        );
    }

    #[test]
    fn scan_skips_non_utf8_json_and_ignores_relative_paths_and_urls() {
        let dir = tempdir().expect("tempdir");
        let obs_dir = dir.path().join("obs-studio");
        let scenes_dir = obs_dir.join("basic").join("scenes");
        let media_dir = dir.path().join("media");
        fs::create_dir_all(&scenes_dir).expect("mkdir scenes");
        fs::create_dir_all(&media_dir).expect("mkdir media");

        let real_asset = media_dir.join("overlay.png");
        fs::write(&real_asset, b"png-bytes").expect("write asset");

        fs::write(
            scenes_dir.join("01_bad_utf8.json"),
            [0xFF, 0xFE, 0x80, 0x99],
        )
        .expect("write non-utf8");

        let scene = serde_json::json!({
            "sources": [
                { "settings": { "file": real_asset.to_string_lossy() } },
                { "settings": { "file": "relative/overlay.png" } },
                { "settings": { "local_file": "./local.mp4" } },
                { "settings": { "path": "https://example.com/stream/overlay.png" } },
                { "settings": { "image_file": "HTTP://localhost:8080/widget" } }
            ]
        });
        fs::write(
            scenes_dir.join("02_valid.json"),
            serde_json::to_string_pretty(&scene).unwrap(),
        )
        .expect("write valid scene");

        let report = scan_obs_scene_assets(&obs_dir, DEFAULT_OBS_ASSET_MAX_BYTES)
            .expect("scan should succeed despite non-utf8 json");
        assert_eq!(report.assets.len(), 1);
        assert!(report.missing_references.is_empty());
    }

    #[test]
    fn rewrites_obs_scene_paths_with_turkish_unicode_case_differences() {
        let scene = serde_json::json!({
            "sources": [
                { "settings": { "file": "D:\\MASAÜSTÜ\\Örnekler\\cam_şğü.png" } },
                { "settings": { "local_file": "D:\\İSTANBUL\\Klipler\\intro.mp4" } }
            ]
        });

        let mut map = BTreeMap::new();
        map.insert(
            "D:\\Masaüstü\\örnekler".to_string(),
            "E:\\Yayın".to_string(),
        );
        map.insert("D:\\İstanbul".to_string(), "F:\\Medya".to_string());

        let rewritten = rewrite_obs_scene_paths(&serde_json::to_string(&scene).unwrap(), &map)
            .expect("rewrite unicode");
        let parsed: Value = serde_json::from_str(&rewritten).expect("parse rewritten");
        let sources = parsed["sources"].as_array().unwrap();

        assert_eq!(
            sources[0]["settings"]["file"].as_str(),
            Some("E:\\Yayın\\cam_şğü.png")
        );
        assert_eq!(
            sources[1]["settings"]["local_file"].as_str(),
            Some("F:\\Medya\\Klipler\\intro.mp4")
        );
    }

    #[test]
    fn scans_obs_scene_assets_from_basic_and_scenes_dirs_and_handles_array_sources() {
        let dir = tempdir().expect("tempdir");
        let obs_dir = dir.path().join("obs-studio");
        let basic_dir = obs_dir.join("basic");
        let scenes_dir = basic_dir.join("scenes");
        let media_dir = dir.path().join("media");
        fs::create_dir_all(&scenes_dir).expect("mkdir scenes");
        fs::create_dir_all(&media_dir).expect("mkdir media");
        fs::create_dir_all(obs_dir.join("plugin_config")).expect("mkdir plugin_config");

        let lut = media_dir.join("lut.png");
        let slide = media_dir.join("slide1.png");
        let clip = media_dir.join("clip1.mp4");
        fs::write(&lut, vec![1u8; 32]).expect("write lut");
        fs::write(&slide, vec![2u8; 48]).expect("write slide");
        fs::write(&clip, vec![3u8; 64]).expect("write clip");

        fs::create_dir_all(scenes_dir.join("00_unreadable_dir.json")).expect("mkdir fake json");
        fs::write(scenes_dir.join("01_corrupt.json"), b"{not-json").expect("write corrupt");

        let scene = serde_json::json!({
            "sources": [
                {
                    "id": "clut_filter",
                    "settings": { "image_path": lut.to_string_lossy() }
                },
                {
                    "id": "image_slide_show",
                    "settings": { "files": [{ "value": slide.to_string_lossy() }] }
                },
                {
                    "id": "vlc_source",
                    "settings": { "playlist": [{ "value": clip.to_string_lossy() }] }
                }
            ]
        });
        fs::write(
            scenes_dir.join("02_main.json"),
            serde_json::to_string_pretty(&scene).unwrap(),
        )
        .expect("write scene");

        for root in [&obs_dir, &basic_dir, &scenes_dir] {
            let report = scan_obs_scene_assets(root, DEFAULT_OBS_ASSET_MAX_BYTES)
                .expect("scan should succeed");
            assert_eq!(report.assets.len(), 3, "failed for root {}", root.display());
            assert_eq!(report.total_bytes, 144);
        }

        let empty =
            scan_obs_scene_assets(&obs_dir.join("plugin_config"), DEFAULT_OBS_ASSET_MAX_BYTES)
                .expect("scan non-scene dir");
        assert!(empty.assets.is_empty());
    }

    #[test]
    fn rewrites_obs_turkish_dotted_i_duplicate_slashes_and_array_items() {
        let scene = serde_json::json!({
            "sources": [
                { "settings": { "local_file": "D:\\İSTANBUL\\Klipler\\intro.mp4" } },
                { "settings": { "file": "D://OBSAssets///overlays//cam.png" } },
                { "settings": { "image_path": "D:\\OBSAssets\\luts\\warm.png" } },
                { "settings": { "files": [{ "value": "D:\\OBSAssets\\slides\\s1.png" }] } },
                { "settings": { "playlist": [{ "value": "D://istanbul//vids//a.mp4" }] } }
            ]
        });

        let mut map = BTreeMap::new();
        map.insert("D:\\istanbul".to_string(), "F:\\Medya".to_string());
        map.insert("D:\\OBSAssets".to_string(), "E:\\Assets".to_string());

        let rewritten =
            rewrite_obs_scene_paths(&serde_json::to_string(&scene).unwrap(), &map).expect("rw");
        let parsed: Value = serde_json::from_str(&rewritten).expect("parse");
        let sources = parsed["sources"].as_array().unwrap();

        assert_eq!(
            sources[0]["settings"]["local_file"].as_str(),
            Some("F:\\Medya\\Klipler\\intro.mp4")
        );
        assert_eq!(
            sources[1]["settings"]["file"].as_str(),
            Some("E:\\Assets\\overlays\\cam.png")
        );
        assert_eq!(
            sources[2]["settings"]["image_path"].as_str(),
            Some("E:\\Assets\\luts\\warm.png")
        );
        assert_eq!(
            sources[3]["settings"]["files"][0]["value"].as_str(),
            Some("E:\\Assets\\slides\\s1.png")
        );
        assert_eq!(
            sources[4]["settings"]["playlist"][0]["value"].as_str(),
            Some("F:\\Medya\\vids\\a.mp4")
        );
    }

    #[test]
    fn obs_handles_utf8_bom_directory_sources_and_safe_single_file_rollback_rewrite() {
        let dir = tempdir().expect("tempdir");
        let obs_dir = dir.path().join("obs-studio");
        let scenes_dir = obs_dir.join("basic").join("scenes");
        let slides_dir = dir.path().join("SlidesFolder");
        let media_dir = dir.path().join("media");
        fs::create_dir_all(&scenes_dir).expect("mkdir scenes");
        fs::create_dir_all(&slides_dir).expect("mkdir slides_dir");
        fs::create_dir_all(&media_dir).expect("mkdir media_dir");

        let img_file = media_dir.join("banner.png");
        fs::write(&img_file, b"png-data").expect("write banner");

        let scene_obj = serde_json::json!({
            "name": "StreamScene",
            "sources": [
                {
                    "id": "image_source",
                    "settings": { "file": img_file.to_string_lossy() }
                },
                {
                    "id": "image_slide_show",
                    "settings": { "files": [{ "value": slides_dir.to_string_lossy() }] }
                }
            ]
        });
        let bom_json = format!(
            "\u{feff}{}",
            serde_json::to_string_pretty(&scene_obj).unwrap()
        );
        let scene_path = scenes_dir.join("StreamScene.json");
        let sibling_scene = scenes_dir.join("Untouched.json");
        fs::write(&scene_path, bom_json.as_bytes()).expect("write bom scene");
        fs::write(&sibling_scene, b"{\"sources\":[]}").expect("write sibling");

        let scan =
            scan_obs_scene_assets(&obs_dir, DEFAULT_OBS_ASSET_MAX_BYTES).expect("scan BOM scene");
        assert_eq!(
            scan.assets.len(),
            1,
            "BOM scene single file asset must be scanned"
        );
        assert!(
            scan.missing_references.is_empty(),
            "existing directory asset must NOT be reported in missing_references: {:?}",
            scan.missing_references
        );

        let mut remaps = BTreeMap::new();
        remaps.insert(
            media_dir.to_string_lossy().into_owned(),
            r"E:\RestoredMedia".to_string(),
        );
        let rewritten_str = rewrite_obs_scene_paths(&bom_json, &remaps).expect("rewrite BOM str");
        assert!(rewritten_str.contains(r"E:\\RestoredMedia\\banner.png"));

        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let mut session = journal
            .create_session("bkp-obs", dir.path())
            .expect("create session");

        let modified =
            rewrite_obs_scene_file_safely(&scene_path, &remaps, Some((&journal, &mut session)))
                .expect("safe rewrite scene");
        assert!(modified);
        let updated_on_disk = fs::read_to_string(&scene_path).expect("read rewritten scene");
        assert!(!updated_on_disk.starts_with('\u{feff}'));
        assert!(updated_on_disk.contains(r"E:\\RestoredMedia\\banner.png"));
        assert_eq!(
            fs::read_to_string(&sibling_scene).expect("read sibling"),
            "{\"sources\":[]}"
        );

        // Second call with same remaps should be a no-op returning Ok(false)
        let modified_again =
            rewrite_obs_scene_file_safely(&scene_path, &remaps, None).expect("noop rewrite");
        assert!(!modified_again);

        // Rollback must restore original BOM scene file!
        let undo = journal
            .undo_module(&session.session_id, "obs-studio")
            .expect("undo obs rewrite");
        assert!(undo.errors.is_empty());
        assert_eq!(
            fs::read_to_string(&scene_path).expect("read restored"),
            bom_json
        );

        #[cfg(windows)]
        {
            let outside = dir.path().join("outside");
            fs::create_dir_all(&outside).expect("mkdir outside");
            let outside_scene = outside.join("victim.json");
            fs::write(&outside_scene, bom_json.as_bytes()).expect("write outside");
            let junc = dir.path().join("junc_scenes");
            let ok = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            assert!(ok, "mklink junction");
            assert!(
                rewrite_obs_scene_file_safely(&junc.join("victim.json"), &remaps, None).is_err(),
                "junction ancestor must be rejected by rewrite_obs_scene_file_safely"
            );
        }
    }
}
