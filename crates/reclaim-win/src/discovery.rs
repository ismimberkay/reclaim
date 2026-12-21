use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};

use reclaim_core::exclusions::{ExclusionRules, DEFAULT_STEAM_SCREENSHOT_CAP_MB};
use reclaim_core::models::{
    DiscoveredItem, DriveInfo, ItemCategory, OsCompat, OsInfo, Recipe, Sensitivity,
    SourceTargetMapping,
};
use reclaim_core::path_safety::{validate_absolute_target_path, validate_safe_restore_target};
use reclaim_core::recipes::{load_builtin_recipes, load_recipes_with_overrides};
use reclaim_core::restore::PathTokenResolver;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use windows_sys::core::GUID;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music, FOLDERID_Pictures,
    FOLDERID_PublicDocuments, FOLDERID_SavedGames, FOLDERID_Videos, SHGetKnownFolderPath,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

#[link(name = "ole32")]
extern "system" {
    fn CoTaskMemFree(pv: *const c_void);
}

use crate::apps::{discover_packages, PackageInventory};
use crate::disks::list_physical_drives;
use crate::network_hw::{
    capture_hardware_and_drivers, capture_network_profiles_for_scan, HardwareReport,
};
use crate::os_info::detect_os_info;
use crate::processes::is_cloud_only_file;
use crate::settings::capture_windows_settings;
use crate::winutil::{expand_windows_env_vars, is_symlink_or_junction_dir};

const CS2_APP_ID: &str = "730";
const WALLPAPER_ENGINE_APP_ID: &str = "431960";
const PORTABLE_SERVICE_DIR_MAX_BYTES: u64 = 250 * 1024 * 1024;
const PORTABLE_SERVICE_DIR_MAX_FILES: u64 = 2_000;

const CS2_DEFAULT_CFG_NAMES: &[&str] = &[
    "config_default.cfg",
    "default.cfg",
    "gamemode_casual.cfg",
    "gamemode_competitive.cfg",
    "gamemode_deathmatch.cfg",
    "gamemode_wingman.cfg",
    "gamemode_armsrace.cfg",
    "gamemode_training.cfg",
    "machine_convars.vcfg",
    "valve.rc",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default)]
    pub extra_env_roots: Vec<PathBuf>,
    #[serde(default)]
    pub custom_folders: Vec<PathBuf>,
    #[serde(default = "default_screenshot_cap")]
    pub steam_screenshot_cap_mb: u64,
    #[serde(default)]
    pub extra_recipes_dir: Option<PathBuf>,
}

fn default_screenshot_cap() -> u64 {
    DEFAULT_STEAM_SCREENSHOT_CAP_MB
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            extra_env_roots: Vec::new(),
            custom_folders: Vec::new(),
            steam_screenshot_cap_mb: DEFAULT_STEAM_SCREENSHOT_CAP_MB,
            extra_recipes_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    pub os: OsInfo,
    pub drives: Vec<DriveInfo>,
    pub items: Vec<DiscoveredItem>,
    pub packages: PackageInventory,
    pub hardware: HardwareReport,
    pub wsl_distros: Vec<String>,
    pub excluded_estimate_bytes: u64,
    #[serde(default)]
    pub comfyui_custom_nodes: Vec<String>,
    #[serde(default)]
    pub item_exclude_patterns: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteamLibraryInfo {
    pub path: PathBuf,
    pub app_ids: Vec<String>,
}

pub fn default_ai_exclude_patterns(item_id: &str) -> Vec<String> {
    match item_id {
        "ai_gemini" => vec![
            "antigravity/scratch/**".to_string(),
            "antigravity/brain/**".to_string(),
            "antigravity/conversations/**".to_string(),
            "antigravity/browser_recordings/**".to_string(),
            "antigravity-ide/**".to_string(),
            "antigravity-backup/**".to_string(),
            "scratch/**".to_string(),
            "brain/**".to_string(),
            "conversations/**".to_string(),
            "browser_recordings/**".to_string(),
            "models/**".to_string(),
            "tmp/**".to_string(),
        ],
        "ai_lmstudio" => vec![
            "extensions/**".to_string(),
            ".internal/**".to_string(),
            "bin/**".to_string(),
            "models/**".to_string(),
            "hub/**".to_string(),
            "brain/**".to_string(),
            "tmp/**".to_string(),
        ],
        id if id.starts_with("ai_") => vec![
            "models/**".to_string(),
            "brain/**".to_string(),
            "tmp/**".to_string(),
        ],
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VdfToken {
    OpenBrace,
    CloseBrace,
    Str(String),
}

fn tokenize_vdf(content: &str) -> Vec<VdfToken> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = content.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '{' {
            tokens.push(VdfToken::OpenBrace);
            i += 1;
            continue;
        }
        if ch == '}' {
            tokens.push(VdfToken::CloseBrace);
            i += 1;
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut buf = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    match next {
                        '\\' => buf.push('\\'),
                        '"' => buf.push('"'),
                        'n' => buf.push('\n'),
                        't' => buf.push('\t'),
                        other => {
                            buf.push('\\');
                            buf.push(other);
                        }
                    }
                    i += 2;
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            tokens.push(VdfToken::Str(buf));
            continue;
        }

        let mut buf = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && chars[i] != '{'
            && chars[i] != '}'
            && chars[i] != '"'
        {
            buf.push(chars[i]);
            i += 1;
        }
        if !buf.is_empty() {
            tokens.push(VdfToken::Str(buf));
        }
    }

    tokens
}

pub fn parse_steam_library_folders_vdf(content: &str) -> Vec<SteamLibraryInfo> {
    let tokens = tokenize_vdf(content);
    let mut libraries = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        if let VdfToken::Str(tok) = &tokens[i] {
            if tok.eq_ignore_ascii_case("libraryfolders")
                && matches!(tokens.get(i + 1), Some(VdfToken::OpenBrace))
            {
                i += 2;
                while i < tokens.len() && !matches!(tokens[i], VdfToken::CloseBrace) {
                    let key = match &tokens[i] {
                        VdfToken::Str(s) => s.as_str(),
                        _ => {
                            i += 1;
                            continue;
                        }
                    };
                    let is_numeric_slot =
                        !key.is_empty() && key.chars().all(|c| c.is_ascii_digit());
                    if matches!(tokens.get(i + 1), Some(VdfToken::OpenBrace)) {
                        i += 2;
                        let mut lib_path: Option<PathBuf> = None;
                        let mut app_ids = Vec::new();
                        let mut depth = 1usize;

                        while i < tokens.len() && depth > 0 {
                            if matches!(tokens[i], VdfToken::CloseBrace) {
                                depth -= 1;
                                i += 1;
                                continue;
                            }
                            if depth == 1 {
                                if let (VdfToken::Str(k), Some(VdfToken::Str(v))) =
                                    (&tokens[i], tokens.get(i + 1))
                                {
                                    if k.eq_ignore_ascii_case("path") {
                                        lib_path = Some(PathBuf::from(v));
                                        i += 2;
                                        continue;
                                    }
                                }
                                if let (VdfToken::Str(k), Some(VdfToken::OpenBrace)) =
                                    (&tokens[i], tokens.get(i + 1))
                                {
                                    if k.eq_ignore_ascii_case("apps") {
                                        i += 2;
                                        while i < tokens.len()
                                            && !matches!(tokens[i], VdfToken::CloseBrace)
                                        {
                                            if let (VdfToken::Str(app_id), Some(VdfToken::Str(_))) =
                                                (&tokens[i], tokens.get(i + 1))
                                            {
                                                if !app_id.is_empty()
                                                    && app_id.chars().all(|c| c.is_ascii_digit())
                                                {
                                                    app_ids.push(app_id.clone());
                                                }
                                                i += 2;
                                            } else {
                                                i += 1;
                                            }
                                        }
                                        if matches!(tokens.get(i), Some(VdfToken::CloseBrace)) {
                                            i += 1;
                                        }
                                        continue;
                                    }
                                }
                            }
                            if matches!(tokens.get(i + 1), Some(VdfToken::OpenBrace)) {
                                depth += 1;
                                i += 2;
                            } else if matches!(tokens.get(i + 1), Some(VdfToken::Str(_))) {
                                i += 2;
                            } else {
                                i += 1;
                            }
                        }

                        if let Some(path) = lib_path {
                            libraries.push(SteamLibraryInfo { path, app_ids });
                        }
                    } else if let Some(VdfToken::Str(val)) = tokens.get(i + 1) {
                        if is_numeric_slot {
                            libraries.push(SteamLibraryInfo {
                                path: PathBuf::from(val),
                                app_ids: Vec::new(),
                            });
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                break;
            }
        }
        i += 1;
    }

    libraries
}

fn parse_acf_installdir(acf_content: &str) -> Option<String> {
    let tokens = tokenize_vdf(acf_content);
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if let (VdfToken::Str(k), VdfToken::Str(v)) = (&tokens[i], &tokens[i + 1]) {
            if k.eq_ignore_ascii_case("installdir") {
                return Some(v.clone());
            }
        }
        i += 1;
    }
    None
}

fn detect_steam_install_root() -> Option<PathBuf> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags("SOFTWARE\\Valve\\Steam", KEY_READ) {
        if let Ok(path) = key.get_value::<String, _>("SteamPath") {
            let p = PathBuf::from(path.replace('/', "\\"));
            if p.is_dir() {
                return Some(p);
            }
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for subkey in [
        "SOFTWARE\\WOW6432Node\\Valve\\Steam",
        "SOFTWARE\\Valve\\Steam",
    ] {
        if let Ok(key) = hklm.open_subkey_with_flags(subkey, KEY_READ) {
            if let Ok(path) = key.get_value::<String, _>("InstallPath") {
                let p = PathBuf::from(path);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
    }

    if let Some(pf86) = std::env::var_os("ProgramFiles(x86)") {
        let candidate = PathBuf::from(pf86).join("Steam");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }

    None
}

fn load_steam_libraries(steam_root: &Path) -> Vec<SteamLibraryInfo> {
    let vdf_path = steam_root.join("steamapps").join("libraryfolders.vdf");
    let mut libs = if let Ok(content) = fs::read_to_string(&vdf_path) {
        parse_steam_library_folders_vdf(&content)
    } else {
        Vec::new()
    };

    let root_present = libs.iter().any(|l| {
        l.path
            .to_string_lossy()
            .eq_ignore_ascii_case(&steam_root.to_string_lossy())
    });
    if !root_present && steam_root.is_dir() {
        libs.insert(
            0,
            SteamLibraryInfo {
                path: steam_root.to_path_buf(),
                app_ids: Vec::new(),
            },
        );
    }
    libs
}

fn expand_shell_folder_path(raw: &str, user_profile: &Path) -> PathBuf {
    let expanded = expand_windows_env_vars(raw);
    let replaced = expanded.replace("%USERPROFILE%", &user_profile.to_string_lossy());
    PathBuf::from(replaced)
}

fn read_user_shell_folder(value_names: &[&str], user_profile: &Path) -> Option<PathBuf> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
            KEY_READ,
        )
        .ok()?;
    for name in value_names {
        if let Ok(raw) = key.get_value::<String, _>(name) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let path = expand_shell_folder_path(trimmed, user_profile);
            if path.is_dir() {
                return Some(path);
            }
        }
    }
    None
}

fn query_known_folder_path_api(folder_id: &GUID) -> Option<PathBuf> {
    let mut raw_ptr: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw_ptr) };
    if hr != 0 || raw_ptr.is_null() {
        if !raw_ptr.is_null() {
            unsafe {
                CoTaskMemFree(raw_ptr as *const c_void);
            }
        }
        return None;
    }
    let path = unsafe {
        let mut len = 0usize;
        while *raw_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw_ptr, len);
        let s = String::from_utf16_lossy(slice);
        CoTaskMemFree(raw_ptr as *const c_void);
        PathBuf::from(s)
    };
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

fn detect_known_folder_with_onedrive_candidates(
    folder_id: Option<&GUID>,
    shell_value_names: &[&str],
    user_profile: &Path,
    default_subdir: &str,
    onedrive_subdirs: &[&str],
) -> PathBuf {
    if let Some(api_dir) = folder_id.and_then(query_known_folder_path_api) {
        if api_dir.is_dir() {
            return api_dir;
        }
    }
    if let Some(shell_dir) = read_user_shell_folder(shell_value_names, user_profile) {
        return shell_dir;
    }
    if !onedrive_subdirs.is_empty() {
        for env_key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Some(od) = std::env::var_os(env_key) {
                let od_root = PathBuf::from(od);
                for subdir in onedrive_subdirs {
                    let cand = od_root.join(subdir);
                    if cand.is_dir() {
                        return cand;
                    }
                }
            }
        }
    }
    user_profile.join(default_subdir)
}

#[derive(Debug, Clone)]
pub struct WindowsPathResolver {
    base_tokens: BTreeMap<String, PathBuf>,
    remaps: BTreeMap<String, PathBuf>,
    steam_userdata: Option<PathBuf>,
    steam_libraries: Vec<SteamLibraryInfo>,
}

impl WindowsPathResolver {
    pub fn detect() -> Self {
        let mut base_tokens = BTreeMap::new();

        let user_profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Users\\Default"));
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
        let locallow = user_profile.join("AppData").join("LocalLow");
        let documents = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Documents),
            &["{F42EE2D3-1113-4283-897F-6DC96B61909B}", "Personal"],
            &user_profile,
            "Documents",
            &["Documents", "Belgeler"],
        );
        let desktop = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Desktop),
            &["{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}", "Desktop"],
            &user_profile,
            "Desktop",
            &["Desktop", "Masaüstü"],
        );
        let pictures = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Pictures),
            &["{0DDD015D-B06C-45D5-8C4C-F59713854639}", "My Pictures"],
            &user_profile,
            "Pictures",
            &["Pictures", "Resimler"],
        );
        let downloads = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Downloads),
            &[
                "{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}",
                "{374DE290-123F-4565-9164-39C4925E467B}",
            ],
            &user_profile,
            "Downloads",
            &["Downloads", "İndirilenler"],
        );
        let videos = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Videos),
            &["{35286A68-3C57-41A1-BBB1-0EAE73D76C95}", "My Video"],
            &user_profile,
            "Videos",
            &[],
        );
        let music = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_Music),
            &["{A0C69A99-21C8-4671-8703-7934162FCF1D}", "My Music"],
            &user_profile,
            "Music",
            &[],
        );
        let saved_games = detect_known_folder_with_onedrive_candidates(
            Some(&FOLDERID_SavedGames),
            &["{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}"],
            &user_profile,
            "Saved Games",
            &[],
        );
        let public_docs = query_known_folder_path_api(&FOLDERID_PublicDocuments)
            .filter(|p| p.is_dir())
            .or_else(|| std::env::var_os("PUBLIC").map(|p| PathBuf::from(p).join("Documents")))
            .unwrap_or_else(|| PathBuf::from("C:\\Users\\Public\\Documents"));
        let program_data = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Program Files"));
        let program_files_x86 = std::env::var_os("ProgramFiles(x86)")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Program Files (x86)"));

        base_tokens.insert("USERPROFILE".to_string(), user_profile);
        base_tokens.insert("APPDATA".to_string(), appdata);
        base_tokens.insert("LOCALAPPDATA".to_string(), local_appdata);
        base_tokens.insert("LOCALLOW".to_string(), locallow);
        base_tokens.insert("DOCUMENTS".to_string(), documents);
        base_tokens.insert("DESKTOP".to_string(), desktop);
        base_tokens.insert("PICTURES".to_string(), pictures);
        base_tokens.insert("DOWNLOADS".to_string(), downloads);
        base_tokens.insert("VIDEOS".to_string(), videos);
        base_tokens.insert("MUSIC".to_string(), music);
        base_tokens.insert("PUBLIC_DOCUMENTS".to_string(), public_docs);
        base_tokens.insert("SAVED_GAMES".to_string(), saved_games);
        base_tokens.insert("PROGRAMDATA".to_string(), program_data);
        base_tokens.insert("PROGRAMFILES".to_string(), program_files);
        base_tokens.insert("PROGRAMFILES_X86".to_string(), program_files_x86);

        let steam_root = detect_steam_install_root();
        let steam_userdata = steam_root.as_ref().map(|r| r.join("userdata"));
        let steam_libraries = steam_root
            .as_ref()
            .map(|r| load_steam_libraries(r))
            .unwrap_or_default();

        Self {
            base_tokens,
            remaps: BTreeMap::new(),
            steam_userdata,
            steam_libraries,
        }
    }

    pub fn from_parts(
        base_tokens: BTreeMap<String, PathBuf>,
        steam_userdata: Option<PathBuf>,
        steam_libraries: Vec<SteamLibraryInfo>,
    ) -> Self {
        let normalized = base_tokens
            .into_iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v))
            .collect();
        Self {
            base_tokens: normalized,
            remaps: BTreeMap::new(),
            steam_userdata,
            steam_libraries,
        }
    }

    pub fn with_remap(mut self, token: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        let raw = token.into();
        let key = normalize_resolver_key(&raw);
        self.remaps.insert(key, path.into());
        self
    }

    pub fn steam_libraries(&self) -> &[SteamLibraryInfo] {
        &self.steam_libraries
    }

    pub fn steam_userdata(&self) -> Option<&Path> {
        self.steam_userdata.as_deref().filter(|p| p.is_dir())
    }

    pub fn resolve_steam_app_dir(&self, app_id: &str) -> Option<PathBuf> {
        if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        for lib in &self.steam_libraries {
            let acf = lib
                .path
                .join("steamapps")
                .join(format!("appmanifest_{app_id}.acf"));
            if acf.is_file() {
                if let Ok(content) = fs::read_to_string(&acf) {
                    if let Some(install_dir) = parse_acf_installdir(&content) {
                        if install_dir.is_empty()
                            || install_dir.contains("..")
                            || install_dir.contains('/')
                            || install_dir.contains('\\')
                            || install_dir.contains(':')
                        {
                            continue;
                        }
                        let full = lib.path.join("steamapps").join("common").join(install_dir);
                        if full.is_dir() {
                            return Some(full);
                        }
                    }
                }
            }
        }
        None
    }
}

fn normalize_existing_dir_arg(arg: &str) -> String {
    let replaced = arg.trim().replace('/', "\\");
    let without_trailing = replaced.trim_end_matches('\\');
    let bytes = without_trailing.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && replaced.len() > 2
    {
        format!("{}\\", without_trailing.to_ascii_lowercase())
    } else {
        without_trailing.to_lowercase().replace('\u{0307}', "")
    }
}

fn normalize_resolver_key(token: &str) -> String {
    let trimmed = token.trim().trim_start_matches('{').trim_end_matches('}');
    match trimmed.split_once(':') {
        Some((prefix, arg)) => {
            let upper_prefix = prefix.trim().to_ascii_uppercase();
            if upper_prefix == "EXISTING_DIR" {
                format!("{upper_prefix}:{}", normalize_existing_dir_arg(arg))
            } else {
                format!("{upper_prefix}:{arg}")
            }
        }
        None => trimmed.to_ascii_uppercase(),
    }
}

impl PathTokenResolver for WindowsPathResolver {
    fn resolve_token(&self, token: &str) -> Option<PathBuf> {
        let key = normalize_resolver_key(token);
        if let Some(remapped) = self.remaps.get(&key) {
            return Some(remapped.clone());
        }

        if key == "STEAM_USERDATA" {
            return self.steam_userdata.clone().filter(|p| p.is_dir());
        }

        if let Some(app_id) = key.strip_prefix("STEAM_LIBRARY:") {
            return self.resolve_steam_app_dir(app_id);
        }

        if key.starts_with("EXISTING_DIR:") {
            let trimmed = token.trim().trim_start_matches('{').trim_end_matches('}');
            let (_, existing_dir) = trimmed.split_once(':')?;
            let validated = validate_absolute_target_path(existing_dir.trim()).ok()?;
            if is_symlink_or_junction_dir(&validated) {
                return None;
            }
            if validate_safe_restore_target(&validated).is_err() {
                return None;
            }
            return if validated.is_dir() {
                Some(validated)
            } else {
                None
            };
        }

        self.base_tokens.get(&key).cloned()
    }
}

#[derive(Default)]
struct DirScanStats {
    size_bytes: u64,
    file_count: u64,
    excluded_bytes: u64,
    skipped_cloud_only: u64,
}

fn relative_path_for_exclusion<'a>(root: &Path, path: &'a Path) -> &'a Path {
    if let Ok(rel) = path.strip_prefix(root) {
        if !rel.as_os_str().is_empty() {
            return rel;
        }
    }
    path.file_name().map(Path::new).unwrap_or(path)
}

fn paths_equal_ignore_case(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .replace('/', "\\")
            .eq_ignore_ascii_case(&b.to_string_lossy().replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn scan_dir_stats(
    root: &Path,
    rules: &ExclusionRules,
    extra_excludes: &[String],
    skip_cloud_placeholders: bool,
    category: ItemCategory,
) -> DirScanStats {
    let mut stats = DirScanStats::default();
    if root.is_file() {
        if skip_cloud_placeholders && is_cloud_only_file(root) {
            stats.skipped_cloud_only += 1;
            return stats;
        }
        let size = fs::symlink_metadata(root).map(|m| m.len()).unwrap_or(0);
        if rules.should_exclude_in_context(root, root, false, size, extra_excludes, category) {
            stats.excluded_bytes = stats.excluded_bytes.saturating_add(size);
        } else {
            stats.size_bytes = stats.size_bytes.saturating_add(size);
            stats.file_count += 1;
        }
        return stats;
    }

    if !root.is_dir() {
        return stats;
    }

    let mut it = WalkDir::new(root).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if path != root {
                if is_symlink_or_junction_dir(path) {
                    it.skip_current_dir();
                    continue;
                }
                if rules.should_exclude_in_context(root, path, true, 0, extra_excludes, category) {
                    it.skip_current_dir();
                }
            }
            continue;
        }
        if skip_cloud_placeholders && is_cloud_only_file(path) {
            stats.skipped_cloud_only += 1;
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if rules.should_exclude_in_context(root, path, false, size, extra_excludes, category) {
            stats.excluded_bytes = stats.excluded_bytes.saturating_add(size);
            continue;
        }
        stats.size_bytes = stats.size_bytes.saturating_add(size);
        stats.file_count += 1;
    }

    stats
}

fn scan_steam_userdata_stats(userdata_dir: &Path, rules: &ExclusionRules) -> (DirScanStats, usize) {
    let mut total = DirScanStats::default();
    let mut capped_screenshot_dirs = 0usize;

    let mut it = WalkDir::new(userdata_dir).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let ft = entry.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if path != userdata_dir {
                if is_symlink_or_junction_dir(path) {
                    it.skip_current_dir();
                    continue;
                }
                let rel = relative_path_for_exclusion(userdata_dir, path);
                if rules.should_exclude(rel, true, 0) {
                    it.skip_current_dir();
                    continue;
                }
            }
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("screenshots"))
            {
                let mut dir_size = 0u64;
                let mut ss_it = WalkDir::new(path).follow_links(false).into_iter();
                while let Some(ss_res) = ss_it.next() {
                    let Ok(ss_entry) = ss_res else {
                        continue;
                    };
                    let ss_path = ss_entry.path();
                    if ss_entry.file_type().is_dir() {
                        if ss_path != path && is_symlink_or_junction_dir(ss_path) {
                            ss_it.skip_current_dir();
                        }
                        continue;
                    }
                    if ss_entry.file_type().is_file() {
                        dir_size = dir_size
                            .saturating_add(ss_entry.metadata().map(|m| m.len()).unwrap_or(0));
                    }
                }
                if rules.exceeds_steam_screenshot_cap(dir_size) {
                    total.excluded_bytes = total.excluded_bytes.saturating_add(dir_size);
                    capped_screenshot_dirs += 1;
                    it.skip_current_dir();
                    continue;
                }
            }
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let rel = relative_path_for_exclusion(userdata_dir, path);
        if rules.should_exclude(rel, false, size) {
            total.excluded_bytes = total.excluded_bytes.saturating_add(size);
            continue;
        }
        total.size_bytes = total.size_bytes.saturating_add(size);
        total.file_count += 1;
    }

    (total, capped_screenshot_dirs)
}

fn discover_wsl_distros() -> Vec<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(lxss) = hkcu.open_subkey_with_flags(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Lxss",
        KEY_READ,
    ) else {
        return Vec::new();
    };
    let mut distros = Vec::new();
    for guid in lxss.enum_keys().flatten() {
        if let Ok(sub) = lxss.open_subkey_with_flags(&guid, KEY_READ) {
            if let Ok(name) = sub.get_value::<String, _>("DistributionName") {
                if !name.trim().is_empty() {
                    distros.push(name);
                }
            }
        }
    }
    distros.sort();
    distros
}

fn scan_chromium_extension_summary(profile_dir: &Path) -> (usize, Vec<String>) {
    let mut ext_ids = BTreeSet::new();
    let mut unpacked_paths = Vec::new();

    let ext_dir = profile_dir.join("Extensions");
    if let Ok(entries) = fs::read_dir(&ext_dir) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(id) = entry.file_name().to_str() {
                    if !id.eq_ignore_ascii_case("Temp") {
                        ext_ids.insert(id.to_string());
                    }
                }
            }
        }
    }

    let prefs_path = profile_dir.join("Preferences");
    if let Ok(raw) = fs::read_to_string(&prefs_path) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(settings) = json
                .get("extensions")
                .and_then(|e| e.get("settings"))
                .and_then(|s| s.as_object())
            {
                for (id, val) in settings {
                    ext_ids.insert(id.clone());
                    let location = val.get("location").and_then(|l| l.as_u64());
                    if location == Some(4) {
                        if let Some(p) = val.get("path").and_then(|v| v.as_str()) {
                            unpacked_paths.push(p.to_string());
                        }
                    }
                }
            }
        }
    }

    (ext_ids.len(), unpacked_paths)
}

fn discover_browsers(
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
    items: &mut Vec<DiscoveredItem>,
    excluded_total: &mut u64,
) {
    let chromium_specs = [
        (
            "browser_brave",
            "Brave Browser",
            "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data",
            "brave.exe",
        ),
        (
            "browser_chrome",
            "Google Chrome",
            "{LOCALAPPDATA}\\Google\\Chrome\\User Data",
            "chrome.exe",
        ),
        (
            "browser_edge",
            "Microsoft Edge",
            "{LOCALAPPDATA}\\Microsoft\\Edge\\User Data",
            "msedge.exe",
        ),
        (
            "browser_opera",
            "Opera",
            "{APPDATA}\\Opera Software\\Opera Stable",
            "opera.exe",
        ),
        (
            "browser_opera_gx",
            "Opera GX",
            "{APPDATA}\\Opera Software\\Opera GX Stable",
            "opera.exe",
        ),
        (
            "browser_vivaldi",
            "Vivaldi",
            "{LOCALAPPDATA}\\Vivaldi\\User Data",
            "vivaldi.exe",
        ),
    ];

    let chromium_targets = [
        "Bookmarks",
        "Preferences",
        "Local Extension Settings",
        "Sync Extension Settings",
        "Managed Extension Settings",
        "Extension State",
        "IndexedDB",
        "Local Storage\\leveldb",
    ];

    for (id, name, template, proc_name) in chromium_specs {
        let Ok(Some(root)) = resolver.resolve_target(template) else {
            continue;
        };
        if !root.is_dir() {
            continue;
        }

        let mut profile_dirs = Vec::new();
        if root.join("Bookmarks").is_file() || root.join("Preferences").is_file() {
            profile_dirs.push(root.clone());
        } else if let Ok(rd) = fs::read_dir(&root) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() || is_symlink_or_junction_dir(&p) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname == "Default" || fname.starts_with("Profile ") {
                    profile_dirs.push(p);
                }
            }
        }
        profile_dirs.sort();

        if profile_dirs.is_empty() {
            continue;
        }

        let mut source_paths = Vec::new();
        let mut source_mappings = Vec::new();
        let mut total_size = 0u64;
        let mut total_files = 0u64;
        let mut total_exts = 0usize;
        let mut unpacked_count = 0usize;

        for prof in &profile_dirs {
            let (exts, unpacked) = scan_chromium_extension_summary(prof);
            total_exts += exts;
            unpacked_count += unpacked.len();

            let prof_rel = prof
                .strip_prefix(&root)
                .ok()
                .filter(|r| !r.as_os_str().is_empty())
                .map(|r| r.to_string_lossy().replace('/', "\\"));

            for sub in chromium_targets {
                let candidate = prof.join(sub);
                if candidate.exists() {
                    let st = scan_dir_stats(&candidate, rules, &[], false, ItemCategory::Browsers);
                    total_size = total_size.saturating_add(st.size_bytes);
                    total_files = total_files.saturating_add(st.file_count);
                    *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
                    let src_str = candidate.to_string_lossy().into_owned();
                    let target = match &prof_rel {
                        Some(rel) => format!("{template}\\{rel}\\{sub}"),
                        None => format!("{template}\\{sub}"),
                    };
                    source_paths.push(src_str.clone());
                    source_mappings.push(SourceTargetMapping {
                        source_path: src_str,
                        restore_target: target,
                    });
                }
            }
        }

        if source_paths.is_empty() {
            continue;
        }

        items.push(DiscoveredItem {
            id: id.to_string(),
            name: name.to_string(),
            category: ItemCategory::Browsers,
            source_paths,
            restore_target: template.to_string(),
            source_mappings,
            size_bytes: total_size,
            file_count: total_files,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::DpapiWarning,
            requires_admin: false,
            selected_by_default: true,
            process_names: vec![proc_name.to_string()],
            registry_keys: Vec::new(),
            notes: Some(format!(
                "{} profile(s), {} extension(s) ({} unpacked). Windows DPAPI prevents transferring Chromium passwords/cookies.",
                profile_dirs.len(),
                total_exts,
                unpacked_count
            )),
            restore_phase: 5,
        });
    }

    let gecko_specs = [
        (
            "browser_firefox",
            "Mozilla Firefox",
            "{APPDATA}\\Mozilla\\Firefox",
            "firefox.exe",
        ),
        (
            "browser_floorp",
            "Floorp",
            "{APPDATA}\\Floorp",
            "floorp.exe",
        ),
        ("browser_zen", "Zen Browser", "{APPDATA}\\zen", "zen.exe"),
    ];

    for (id, name, base_template, proc_name) in gecko_specs {
        let Ok(Some(base_root)) = resolver.resolve_target(base_template) else {
            continue;
        };
        let profiles_dir = base_root.join("Profiles");
        if !profiles_dir.is_dir() {
            continue;
        }
        let st = scan_dir_stats(&profiles_dir, rules, &[], false, ItemCategory::Browsers);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count == 0 {
            continue;
        }
        let profiles_str = profiles_dir.to_string_lossy().into_owned();
        let profiles_target = format!("{base_template}\\Profiles");
        let mut source_paths = vec![profiles_str.clone()];
        let mut source_mappings = vec![SourceTargetMapping {
            source_path: profiles_str,
            restore_target: profiles_target,
        }];
        let mut total_size = st.size_bytes;
        let mut total_files = st.file_count;

        for ini_name in ["profiles.ini", "installs.ini"] {
            let ini_path = base_root.join(ini_name);
            if let Ok(meta) = fs::symlink_metadata(&ini_path) {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    let ini_str = ini_path.to_string_lossy().into_owned();
                    total_size = total_size.saturating_add(meta.len());
                    total_files = total_files.saturating_add(1);
                    source_paths.push(ini_str.clone());
                    source_mappings.push(SourceTargetMapping {
                        source_path: ini_str,
                        restore_target: format!("{base_template}\\{ini_name}"),
                    });
                }
            }
        }

        items.push(DiscoveredItem {
            id: id.to_string(),
            name: name.to_string(),
            category: ItemCategory::Browsers,
            source_paths,
            restore_target: base_template.to_string(),
            source_mappings,
            size_bytes: total_size,
            file_count: total_files,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Sensitive,
            requires_admin: false,
            selected_by_default: true,
            process_names: vec![proc_name.to_string()],
            registry_keys: Vec::new(),
            notes: Some(
                "Full Gecko profile including profiles.ini/installs.ini (excludes caches). Contains cookies and login databases."
                    .to_string(),
            ),
            restore_phase: 5,
        });
    }
}

fn stable_unreal_item_id(app_name: &str) -> String {
    let mut slug = String::with_capacity(app_name.len());
    let mut needs_hash = false;
    for ch in app_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else {
            if !ch.is_ascii() {
                needs_hash = true;
            }
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() || needs_hash {
        let digest = Sha256::digest(app_name.as_bytes());
        let short_hex = hex::encode(&digest[..4]);
        if trimmed.is_empty() {
            format!("unreal_{short_hex}")
        } else {
            format!("unreal_{trimmed}_{short_hex}")
        }
    } else {
        format!("unreal_{trimmed}")
    }
}

fn discover_game_saves(
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
    items: &mut Vec<DiscoveredItem>,
    excluded_total: &mut u64,
) {
    if let Some(userdata) = resolver.steam_userdata() {
        let (st, capped_dirs) = scan_steam_userdata_stats(userdata, rules);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count > 0 {
            let note = if capped_dirs > 0 {
                format!(
                    "Steam userdata across {} library root(s). Skipped {} screenshot folder(s) exceeding {} MB cap.",
                    resolver.steam_libraries().len(),
                    capped_dirs,
                    rules.steam_screenshot_cap_mb
                )
            } else {
                format!(
                    "Steam userdata across {} library root(s).",
                    resolver.steam_libraries().len()
                )
            };
            items.push(DiscoveredItem {
                id: "steam_userdata".to_string(),
                name: "Steam Userdata".to_string(),
                category: ItemCategory::GameSaves,
                source_paths: vec![userdata.to_string_lossy().into_owned()],
                restore_target: "{STEAM_USERDATA}".to_string(),
                source_mappings: Vec::new(),
                size_bytes: st.size_bytes,
                file_count: st.file_count,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: vec!["steam.exe".to_string()],
                registry_keys: Vec::new(),
                notes: Some(note),
                restore_phase: 4,
            });
        }
    }

    if let Some(cs2_dir) = resolver.resolve_steam_app_dir(CS2_APP_ID) {
        let cfg_dir = cs2_dir.join("game").join("csgo").join("cfg");
        if cfg_dir.is_dir() {
            let mut custom_cfgs = Vec::new();
            let mut mappings = Vec::new();
            let mut total_size = 0u64;
            if let Ok(rd) = fs::read_dir(&cfg_dir) {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let lower = name.to_ascii_lowercase();
                    if !(lower.ends_with(".cfg") || lower.ends_with(".vcfg")) {
                        continue;
                    }
                    if CS2_DEFAULT_CFG_NAMES.contains(&lower.as_str()) {
                        continue;
                    }
                    total_size =
                        total_size.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
                    let src_str = path.to_string_lossy().into_owned();
                    mappings.push(SourceTargetMapping {
                        source_path: src_str.clone(),
                        restore_target: format!(
                            "{{STEAM_LIBRARY:{CS2_APP_ID}}}\\game\\csgo\\cfg\\{name}"
                        ),
                    });
                    custom_cfgs.push(src_str);
                }
            }
            if !custom_cfgs.is_empty() {
                items.push(DiscoveredItem {
                    id: "cs2_custom_cfg".to_string(),
                    name: "Counter-Strike 2 Custom Configs".to_string(),
                    category: ItemCategory::GameSaves,
                    file_count: custom_cfgs.len() as u64,
                    source_paths: custom_cfgs,
                    restore_target: format!("{{STEAM_LIBRARY:{CS2_APP_ID}}}\\game\\csgo\\cfg"),
                    source_mappings: mappings,
                    size_bytes: total_size,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: vec!["cs2.exe".to_string()],
                    registry_keys: Vec::new(),
                    notes: Some("Non-default CS2 .cfg and .vcfg files.".to_string()),
                    restore_phase: 4,
                });
            }
        }
    }

    if let Some(we_dir) = resolver.resolve_steam_app_dir(WALLPAPER_ENGINE_APP_ID) {
        let cfg = we_dir.join("config.json");
        if cfg.is_file() {
            let size = fs::symlink_metadata(&cfg).map(|m| m.len()).unwrap_or(0);
            items.push(DiscoveredItem {
                id: "wallpaper_engine_config".to_string(),
                name: "Wallpaper Engine Config".to_string(),
                category: ItemCategory::GameSaves,
                source_paths: vec![cfg.to_string_lossy().into_owned()],
                restore_target: format!("{{STEAM_LIBRARY:{WALLPAPER_ENGINE_APP_ID}}}\\config.json"),
                source_mappings: Vec::new(),
                size_bytes: size,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: vec!["wallpaper32.exe".to_string(), "wallpaper64.exe".to_string()],
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 4,
            });
        }
    }

    let static_save_specs = [
        (
            "saves_my_games",
            "Documents\\My Games",
            "{DOCUMENTS}\\My Games",
            false,
        ),
        (
            "saves_rockstar",
            "Rockstar Games Saves",
            "{DOCUMENTS}\\Rockstar Games",
            false,
        ),
        (
            "saves_ets2",
            "Euro Truck Simulator 2",
            "{DOCUMENTS}\\Euro Truck Simulator 2",
            false,
        ),
        (
            "saves_ats",
            "American Truck Simulator",
            "{DOCUMENTS}\\American Truck Simulator",
            false,
        ),
        (
            "saves_saved_games",
            "Windows Saved Games",
            "{SAVED_GAMES}",
            false,
        ),
        (
            "saves_public_docs",
            "Public Documents Saves",
            "{PUBLIC_DOCUMENTS}",
            false,
        ),
        (
            "saves_programdata_steam",
            "ProgramData\\Steam",
            "{PROGRAMDATA}\\Steam",
            true,
        ),
        (
            "saves_locallow",
            "AppData\\LocalLow Game Saves",
            "{LOCALLOW}",
            false,
        ),
    ];

    for (id, name, template, requires_admin) in static_save_specs {
        let Ok(Some(path)) = resolver.resolve_target(template) else {
            continue;
        };
        if !path.is_dir() {
            continue;
        }
        let st = scan_dir_stats(&path, rules, &[], true, ItemCategory::GameSaves);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count == 0 {
            continue;
        }
        items.push(DiscoveredItem {
            id: id.to_string(),
            name: name.to_string(),
            category: ItemCategory::GameSaves,
            source_paths: vec![path.to_string_lossy().into_owned()],
            restore_target: template.to_string(),
            source_mappings: Vec::new(),
            size_bytes: st.size_bytes,
            file_count: st.file_count,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin,
            selected_by_default: id != "saves_public_docs" && id != "saves_locallow",
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 4,
        });
    }

    if let Ok(Some(local_app)) = resolver.resolve_target("{LOCALAPPDATA}") {
        if let Ok(rd) = fs::read_dir(&local_app) {
            for entry in rd.flatten() {
                let app_dir = entry.path();
                if !app_dir.is_dir() || is_symlink_or_junction_dir(&app_dir) {
                    continue;
                }
                let Some(app_name) = app_dir.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let saved_dir = app_dir.join("Saved");
                if !saved_dir.is_dir() || is_symlink_or_junction_dir(&saved_dir) {
                    continue;
                }
                let cfg_dir = saved_dir.join("Config");
                let save_games_dir = saved_dir.join("SaveGames");
                let mut sources = Vec::new();
                let mut mappings = Vec::new();
                let mut size = 0u64;
                let mut files = 0u64;

                for (sub_label, sub) in [("Config", &cfg_dir), ("SaveGames", &save_games_dir)] {
                    if sub.is_dir() && !is_symlink_or_junction_dir(sub) {
                        let st = scan_dir_stats(sub, rules, &[], false, ItemCategory::GameSaves);
                        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
                        if st.file_count > 0 {
                            size = size.saturating_add(st.size_bytes);
                            files = files.saturating_add(st.file_count);
                            let src_str = sub.to_string_lossy().into_owned();
                            mappings.push(SourceTargetMapping {
                                source_path: src_str.clone(),
                                restore_target: format!(
                                    "{{LOCALAPPDATA}}\\{app_name}\\Saved\\{sub_label}"
                                ),
                            });
                            sources.push(src_str);
                        }
                    }
                }

                if !sources.is_empty() {
                    items.push(DiscoveredItem {
                        id: stable_unreal_item_id(app_name),
                        name: format!("Unreal Engine: {app_name}"),
                        category: ItemCategory::GameSaves,
                        source_paths: sources,
                        restore_target: format!("{{LOCALAPPDATA}}\\{app_name}\\Saved"),
                        source_mappings: mappings,
                        size_bytes: size,
                        file_count: files,
                        os_compat: OsCompat::Common,
                        sensitivity: Sensitivity::Normal,
                        requires_admin: false,
                        selected_by_default: true,
                        process_names: Vec::new(),
                        registry_keys: Vec::new(),
                        notes: Some("Unreal Engine Saved\\Config & Saved\\SaveGames.".to_string()),
                        restore_phase: 4,
                    });
                }
            }
        }
    }
}

fn glob_segment_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn glob_components_match(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    if pat_segs.is_empty() {
        return path_segs.is_empty();
    }
    if pat_segs[0] == "**" {
        if glob_components_match(&pat_segs[1..], path_segs) {
            return true;
        }
        return !path_segs.is_empty() && glob_components_match(pat_segs, &path_segs[1..]);
    }
    if path_segs.is_empty() {
        return false;
    }
    glob_segment_match(pat_segs[0], path_segs[0])
        && glob_components_match(&pat_segs[1..], &path_segs[1..])
}

pub fn matches_recipe_include_globs(rel_path: &Path, include_patterns: &[String]) -> bool {
    if include_patterns.is_empty() {
        return true;
    }
    let rel_norm = rel_path.to_string_lossy().replace('\\', "/").to_lowercase();
    let rel_trimmed = rel_norm.trim_matches('/');
    if rel_trimmed.is_empty() {
        return false;
    }
    let path_segs: Vec<&str> = rel_trimmed.split('/').collect();

    for raw_pat in include_patterns {
        let pat_norm = raw_pat.trim().replace('\\', "/").to_lowercase();
        let pat_trimmed = pat_norm.trim_matches('/');
        if pat_trimmed.is_empty() {
            continue;
        }
        if pat_trimmed == "**" {
            return true;
        }
        let pat_segs: Vec<&str> = pat_trimmed.split('/').collect();
        if glob_components_match(&pat_segs, &path_segs) {
            return true;
        }
    }
    false
}

fn recipe_include_is_catch_all(include: &[String]) -> bool {
    include.is_empty()
        || include
            .iter()
            .any(|p| p.trim().replace('\\', "/").trim_matches('/') == "**")
}

fn literal_dir_glob_prefix(pattern: &str) -> Option<String> {
    let norm = pattern.trim().replace('\\', "/");
    let prefix = norm.strip_suffix("/**")?;
    if prefix.is_empty() || prefix.contains('*') || prefix.contains('?') {
        return None;
    }
    Some(prefix.trim_matches('/').to_string())
}

fn evaluate_recipes(
    recipes: &[Recipe],
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
    items: &mut Vec<DiscoveredItem>,
    excluded_total: &mut u64,
) {
    for recipe in recipes {
        let mut found_paths = Vec::new();
        let mut mappings = Vec::new();
        let mut first_target_template = None;
        let mut total_size = 0u64;
        let mut total_files = 0u64;

        let catch_all = recipe_include_is_catch_all(&recipe.include);

        for detect in &recipe.detect_paths {
            let Ok(Some(resolved)) = resolver.resolve_target(detect) else {
                continue;
            };
            if !resolved.exists() {
                continue;
            }
            if first_target_template.is_none() {
                first_target_template = Some(detect.clone());
            }

            if resolved.is_file() {
                let rel = relative_path_for_exclusion(&resolved, &resolved);
                if !catch_all && !matches_recipe_include_globs(rel, &recipe.include) {
                    continue;
                }
                let st = scan_dir_stats(&resolved, rules, &recipe.exclude, false, recipe.category);
                *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
                if st.file_count == 0 {
                    continue;
                }
                total_size = total_size.saturating_add(st.size_bytes);
                total_files = total_files.saturating_add(st.file_count);
                let src_str = resolved.to_string_lossy().into_owned();
                found_paths.push(src_str.clone());
                mappings.push(SourceTargetMapping {
                    source_path: src_str,
                    restore_target: detect.clone(),
                });
                continue;
            }

            if !resolved.is_dir() || is_symlink_or_junction_dir(&resolved) {
                continue;
            }

            if catch_all {
                let st = scan_dir_stats(&resolved, rules, &recipe.exclude, false, recipe.category);
                *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
                if st.file_count == 0 {
                    continue;
                }
                total_size = total_size.saturating_add(st.size_bytes);
                total_files = total_files.saturating_add(st.file_count);
                let src_str = resolved.to_string_lossy().into_owned();
                found_paths.push(src_str.clone());
                mappings.push(SourceTargetMapping {
                    source_path: src_str,
                    restore_target: detect.clone(),
                });
                continue;
            }

            let mut covered_dirs: Vec<PathBuf> = Vec::new();
            let mut remaining_patterns: Vec<String> = Vec::new();

            for pat in &recipe.include {
                if let Some(dir_prefix) = literal_dir_glob_prefix(pat) {
                    let prefix_lower = dir_prefix.to_lowercase();
                    let exclude_references_prefix = recipe.exclude.iter().any(|ex| {
                        let norm = ex.trim().replace('\\', "/").to_lowercase();
                        norm.contains('/') || norm == prefix_lower
                    });
                    let sub_dir = resolved.join(dir_prefix.replace('/', "\\"));
                    if !exclude_references_prefix
                        && sub_dir.is_dir()
                        && !is_symlink_or_junction_dir(&sub_dir)
                    {
                        let st = scan_dir_stats(
                            &sub_dir,
                            rules,
                            &recipe.exclude,
                            false,
                            recipe.category,
                        );
                        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
                        if st.file_count > 0 {
                            total_size = total_size.saturating_add(st.size_bytes);
                            total_files = total_files.saturating_add(st.file_count);
                            let src_str = sub_dir.to_string_lossy().into_owned();
                            let win_rel = dir_prefix.replace('/', "\\");
                            let target = format!("{}\\{}", detect.trim_end_matches('\\'), win_rel);
                            found_paths.push(src_str.clone());
                            mappings.push(SourceTargetMapping {
                                source_path: src_str,
                                restore_target: target,
                            });
                            covered_dirs.push(sub_dir);
                        }
                        continue;
                    }
                }
                remaining_patterns.push(pat.clone());
            }

            if remaining_patterns.is_empty() {
                continue;
            }

            let mut it = WalkDir::new(&resolved).follow_links(false).into_iter();
            while let Some(entry_res) = it.next() {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                let ft = entry.file_type();
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if path != resolved {
                        if is_symlink_or_junction_dir(path)
                            || covered_dirs
                                .iter()
                                .any(|d| paths_equal_ignore_case(path, d))
                        {
                            it.skip_current_dir();
                            continue;
                        }
                        if rules.should_exclude_in_context(
                            &resolved,
                            path,
                            true,
                            0,
                            &recipe.exclude,
                            recipe.category,
                        ) {
                            it.skip_current_dir();
                        }
                    }
                    continue;
                }
                let Ok(rel) = path.strip_prefix(&resolved) else {
                    continue;
                };
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if rules.should_exclude_in_context(
                    &resolved,
                    path,
                    false,
                    size,
                    &recipe.exclude,
                    recipe.category,
                ) {
                    *excluded_total = excluded_total.saturating_add(size);
                    continue;
                }
                if !matches_recipe_include_globs(rel, &remaining_patterns) {
                    continue;
                }
                total_size = total_size.saturating_add(size);
                total_files += 1;
                let src_str = path.to_string_lossy().into_owned();
                let rel_win = rel.to_string_lossy().replace('/', "\\");
                let target = format!("{}\\{}", detect.trim_end_matches('\\'), rel_win);
                found_paths.push(src_str.clone());
                mappings.push(SourceTargetMapping {
                    source_path: src_str,
                    restore_target: target,
                });
            }
        }

        if found_paths.is_empty() {
            continue;
        }

        let dynamic_requires_admin = recipe.requires_admin
            || found_paths
                .iter()
                .any(|p| crate::path_guard::is_admin_protected_path(p));

        items.push(DiscoveredItem {
            id: recipe.id.clone(),
            name: recipe.name.clone(),
            category: recipe.category,
            source_paths: found_paths,
            restore_target: first_target_template.unwrap_or_default(),
            source_mappings: mappings,
            size_bytes: total_size,
            file_count: total_files,
            os_compat: recipe.os_compat,
            sensitivity: recipe.sensitivity,
            requires_admin: dynamic_requires_admin,
            selected_by_default: true,
            process_names: recipe.process_names.clone(),
            registry_keys: recipe.registry_keys.clone(),
            notes: recipe.restore_notes.clone(),
            restore_phase: 3,
        });
    }
}

pub fn scan_comfyui_custom_nodes(comfy_dir: &Path) -> Vec<String> {
    let custom_nodes = comfy_dir.join("custom_nodes");
    let Ok(rd) = fs::read_dir(&custom_nodes) else {
        return Vec::new();
    };
    let mut remotes = BTreeSet::new();
    for entry in rd.flatten() {
        let node_dir = entry.path();
        if !node_dir.is_dir() || is_symlink_or_junction_dir(&node_dir) {
            continue;
        }
        let git_config = node_dir.join(".git").join("config");
        let Ok(content) = fs::read_to_string(&git_config) else {
            continue;
        };
        let mut in_origin = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_origin = trimmed.eq_ignore_ascii_case("[remote \"origin\"]");
                continue;
            }
            if in_origin {
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("url") {
                        let url = v.trim();
                        if !url.is_empty() {
                            remotes.insert(url.to_string());
                            break;
                        }
                    }
                }
            }
        }
    }
    remotes.into_iter().collect()
}

pub fn format_comfyui_custom_nodes_txt(remotes: &[String]) -> String {
    let mut out =
        String::from("# ComfyUI custom_nodes git remotes (clone into ComfyUI/custom_nodes/)\n");
    for url in remotes {
        out.push_str(url);
        out.push('\n');
    }
    out
}

fn discover_dev_and_ai(
    config: &ScanConfig,
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
    items: &mut Vec<DiscoveredItem>,
    excluded_total: &mut u64,
    item_exclude_patterns: &mut BTreeMap<String, Vec<String>>,
    comfyui_custom_nodes: &mut Vec<String>,
) {
    let dev_specs = [
        (
            "dev_ssh",
            "SSH Keys & Config (.ssh)",
            "{USERPROFILE}\\.ssh",
            Sensitivity::Sensitive,
        ),
        (
            "dev_gitconfig",
            "Git Config (.gitconfig)",
            "{USERPROFILE}\\.gitconfig",
            Sensitivity::Normal,
        ),
        (
            "dev_dotconfig",
            "XDG Config (.config)",
            "{USERPROFILE}\\.config",
            Sensitivity::Sensitive,
        ),
        (
            "dev_ps_profile_7",
            "PowerShell 7 Profile",
            "{DOCUMENTS}\\PowerShell",
            Sensitivity::Normal,
        ),
        (
            "dev_ps_profile_5",
            "Windows PowerShell Profile",
            "{DOCUMENTS}\\WindowsPowerShell",
            Sensitivity::Normal,
        ),
        (
            "dev_npmrc",
            "npm Config (.npmrc)",
            "{USERPROFILE}\\.npmrc",
            Sensitivity::Sensitive,
        ),
        (
            "dev_cargo_config",
            "Cargo Config (.cargo\\config.toml)",
            "{USERPROFILE}\\.cargo\\config.toml",
            Sensitivity::Normal,
        ),
        (
            "dev_wslconfig",
            "WSL Config (.wslconfig)",
            "{USERPROFILE}\\.wslconfig",
            Sensitivity::Normal,
        ),
        (
            "dev_gnupg",
            "GnuPG Keys (.gnupg)",
            "{APPDATA}\\gnupg",
            Sensitivity::Sensitive,
        ),
        (
            "ai_gemini",
            "Gemini / Antigravity Config (.gemini)",
            "{USERPROFILE}\\.gemini",
            Sensitivity::Sensitive,
        ),
        (
            "ai_claude",
            "Claude Config (.claude)",
            "{USERPROFILE}\\.claude",
            Sensitivity::Sensitive,
        ),
        (
            "ai_codex",
            "Codex Config (.codex)",
            "{USERPROFILE}\\.codex",
            Sensitivity::Sensitive,
        ),
        (
            "ai_cline",
            "Cline Config (.cline)",
            "{USERPROFILE}\\.cline",
            Sensitivity::Sensitive,
        ),
        (
            "ai_copilot",
            "GitHub Copilot Config (.copilot)",
            "{USERPROFILE}\\.copilot",
            Sensitivity::Sensitive,
        ),
        (
            "ai_lmstudio",
            "LM Studio Settings & Presets",
            "{USERPROFILE}\\.lmstudio",
            Sensitivity::Normal,
        ),
    ];

    for (id, name, template, sensitivity) in dev_specs {
        let Ok(Some(path)) = resolver.resolve_target(template) else {
            continue;
        };
        if !path.exists() {
            continue;
        }
        let extra = default_ai_exclude_patterns(id);
        let st = scan_dir_stats(&path, rules, &extra, false, ItemCategory::DevAi);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count == 0 {
            continue;
        }
        if !extra.is_empty() {
            item_exclude_patterns.insert(id.to_string(), extra);
        }
        items.push(DiscoveredItem {
            id: id.to_string(),
            name: name.to_string(),
            category: ItemCategory::DevAi,
            source_paths: vec![path.to_string_lossy().into_owned()],
            restore_target: template.to_string(),
            source_mappings: Vec::new(),
            size_bytes: st.size_bytes,
            file_count: st.file_count,
            os_compat: OsCompat::Common,
            sensitivity,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        });
    }

    for env_root in &config.extra_env_roots {
        if !env_root.is_dir() || is_symlink_or_junction_dir(env_root) {
            continue;
        }
        let mut it = WalkDir::new(env_root)
            .max_depth(6)
            .follow_links(false)
            .into_iter();
        while let Some(entry_res) = it.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if entry.file_type().is_dir() {
                if path != env_root {
                    if is_symlink_or_junction_dir(path) {
                        it.skip_current_dir();
                        continue;
                    }
                    let dname = entry.file_name().to_string_lossy();
                    if dname == ".git"
                        || rules.should_exclude_in_context(
                            env_root,
                            path,
                            true,
                            0,
                            &[],
                            ItemCategory::DevAi,
                        )
                    {
                        it.skip_current_dir();
                    }
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            let is_env_file = fname == ".env"
                || (fname.starts_with(".env.")
                    && !fname.ends_with(".example")
                    && !fname.ends_with(".sample")
                    && !fname.ends_with(".template"));
            if !is_env_file {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let parent = path.parent().unwrap_or(env_root);
            let target_token = format!("{{EXISTING_DIR:{}}}\\{fname}", parent.to_string_lossy());
            let slug = format!(
                "dotenv_{}",
                path.to_string_lossy().bytes().fold(0u64, |acc, b| acc
                    .wrapping_mul(31)
                    .wrapping_add(u64::from(b)))
            );
            items.push(DiscoveredItem {
                id: slug,
                name: format!("Env File: {}", path.to_string_lossy()),
                category: ItemCategory::DevAi,
                source_paths: vec![path.to_string_lossy().into_owned()],
                restore_target: target_token,
                source_mappings: Vec::new(),
                size_bytes: size,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Sensitive,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: Some(
                    "Enqueued into Pending Restores if target repository directory is not cloned yet."
                        .to_string(),
                ),
                restore_phase: 3,
            });
        }
    }

    let mut seen_comfy = BTreeSet::new();
    let comfy_candidates: Vec<PathBuf> = config
        .extra_env_roots
        .iter()
        .map(|r| r.join("ComfyUI"))
        .chain(std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("ComfyUI")))
        .filter(|p| p.is_dir() && !is_symlink_or_junction_dir(p))
        .filter(|p| {
            let key = fs::canonicalize(p)
                .unwrap_or_else(|_| p.clone())
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            seen_comfy.insert(key)
        })
        .collect();

    for (idx, comfy_dir) in comfy_candidates.into_iter().enumerate() {
        let mut sources = Vec::new();
        let mut mappings = Vec::new();
        let mut size = 0u64;
        let mut files = 0u64;
        let comfy_str = comfy_dir.to_string_lossy().into_owned();

        let extra_yaml = comfy_dir.join("extra_model_paths.yaml");
        if extra_yaml.is_file() {
            size = size.saturating_add(
                fs::symlink_metadata(&extra_yaml)
                    .map(|m| m.len())
                    .unwrap_or(0),
            );
            files += 1;
            let src = extra_yaml.to_string_lossy().into_owned();
            mappings.push(SourceTargetMapping {
                source_path: src.clone(),
                restore_target: format!("{{EXISTING_DIR:{comfy_str}}}\\extra_model_paths.yaml"),
            });
            sources.push(src);
        }

        let workflows = comfy_dir.join("user").join("default").join("workflows");
        if workflows.is_dir() && !is_symlink_or_junction_dir(&workflows) {
            let st = scan_dir_stats(&workflows, rules, &[], false, ItemCategory::DevAi);
            *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
            size = size.saturating_add(st.size_bytes);
            files = files.saturating_add(st.file_count);
            if st.file_count > 0 {
                let src = workflows.to_string_lossy().into_owned();
                mappings.push(SourceTargetMapping {
                    source_path: src.clone(),
                    restore_target: format!(
                        "{{EXISTING_DIR:{comfy_str}}}\\user\\default\\workflows"
                    ),
                });
                sources.push(src);
            }
        }

        let remotes = scan_comfyui_custom_nodes(&comfy_dir);
        let remote_count = remotes.len();
        for r in remotes {
            if !comfyui_custom_nodes.contains(&r) {
                comfyui_custom_nodes.push(r);
            }
        }

        let custom_nodes = comfy_dir.join("custom_nodes");
        let node_count = fs::read_dir(&custom_nodes)
            .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
            .unwrap_or(0);

        if !sources.is_empty() || node_count > 0 {
            let item_id = if idx == 0 {
                "ai_comfyui".to_string()
            } else {
                format!("ai_comfyui_{idx}")
            };
            items.push(DiscoveredItem {
                id: item_id,
                name: "ComfyUI Workflows & Config".to_string(),
                category: ItemCategory::DevAi,
                source_paths: sources,
                restore_target: format!("{{EXISTING_DIR:{comfy_str}}}"),
                source_mappings: mappings,
                size_bytes: size,
                file_count: files,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: Some(format!(
                    "{node_count} custom_nodes folder(s) detected ({remote_count} git remote URL(s) captured for comfyui_custom_nodes.txt). AI model weights are strictly excluded."
                )),
                restore_phase: 3,
            });
        }
    }
}

fn discover_personal_and_cloud(
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
    items: &mut Vec<DiscoveredItem>,
    excluded_total: &mut u64,
) {
    let local_specs = [
        ("personal_downloads", "Downloads", "{DOWNLOADS}"),
        ("personal_videos", "Videos", "{VIDEOS}"),
        ("personal_music", "Music", "{MUSIC}"),
    ];

    for (id, name, template) in local_specs {
        let Ok(Some(path)) = resolver.resolve_target(template) else {
            continue;
        };
        if !path.is_dir() {
            continue;
        }
        let st = scan_dir_stats(&path, rules, &[], true, ItemCategory::PersonalCloud);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count == 0 && st.skipped_cloud_only == 0 {
            continue;
        }
        let note = if st.skipped_cloud_only > 0 {
            Some(format!(
                "Skipped {} cloud-only placeholder file(s) without triggering downloads.",
                st.skipped_cloud_only
            ))
        } else {
            None
        };
        items.push(DiscoveredItem {
            id: id.to_string(),
            name: name.to_string(),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![path.to_string_lossy().into_owned()],
            restore_target: template.to_string(),
            source_mappings: Vec::new(),
            size_bytes: st.size_bytes,
            file_count: st.file_count,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: false,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: note,
            restore_phase: 6,
        });
    }

    let cloud_specs = [
        ("cloud_desktop", "Desktop", "{DESKTOP}"),
        ("cloud_documents", "Documents", "{DOCUMENTS}"),
        ("cloud_pictures", "Pictures", "{PICTURES}"),
    ];
    for (id, label, template) in cloud_specs {
        let Ok(Some(path)) = resolver.resolve_target(template) else {
            continue;
        };
        if !path.is_dir() {
            continue;
        }
        let st = scan_dir_stats(&path, rules, &[], true, ItemCategory::PersonalCloud);
        *excluded_total = excluded_total.saturating_add(st.excluded_bytes);
        if st.file_count == 0 && st.skipped_cloud_only == 0 {
            continue;
        }
        let note = if st.skipped_cloud_only > 0 {
            Some(format!(
                "Cloud-safe snapshot: skipped {} online-only placeholder file(s) without hydrating.",
                st.skipped_cloud_only
            ))
        } else {
            Some("Cloud-safe local snapshot.".to_string())
        };
        items.push(DiscoveredItem {
            id: id.to_string(),
            name: format!("Personal / Cloud Snapshot: {label}"),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![path.to_string_lossy().into_owned()],
            restore_target: template.to_string(),
            source_mappings: Vec::new(),
            size_bytes: st.size_bytes,
            file_count: st.file_count,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: false,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: note,
            restore_phase: 6,
        });
    }
}

fn is_safe_dedicated_service_dir(dir: &Path, resolver: &WindowsPathResolver) -> bool {
    let comp_count = dir.components().count();
    if comp_count < 3 {
        return false;
    }
    let dir_lower = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let dir_trimmed = dir_lower.trim_end_matches('\\');
    for token in [
        "USERPROFILE",
        "DESKTOP",
        "DOCUMENTS",
        "DOWNLOADS",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Some(p) = resolver.resolve_token(token) {
            let p_lower = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            if dir_trimmed == p_lower.trim_end_matches('\\') {
                return false;
            }
        }
    }
    true
}

fn build_portable_service_sources(
    svc: &crate::settings::PortableServiceSpec,
    resolver: &WindowsPathResolver,
    rules: &ExclusionRules,
) -> (Vec<String>, Vec<SourceTargetMapping>, u64, u64, String) {
    let exe_path = Path::new(&svc.binary_path);
    if let Some(parent) = exe_path.parent() {
        if parent.is_dir()
            && !is_symlink_or_junction_dir(parent)
            && is_safe_dedicated_service_dir(parent, resolver)
        {
            let st = scan_dir_stats(parent, rules, &[], false, ItemCategory::WindowsSettings);
            if st.file_count > 0
                && st.file_count <= PORTABLE_SERVICE_DIR_MAX_FILES
                && st.size_bytes <= PORTABLE_SERVICE_DIR_MAX_BYTES
            {
                let dir_str = parent.to_string_lossy().into_owned();
                return (
                    vec![dir_str.clone()],
                    vec![SourceTargetMapping {
                        source_path: dir_str.clone(),
                        restore_target: dir_str.clone(),
                    }],
                    st.size_bytes,
                    st.file_count,
                    dir_str,
                );
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut paths = Vec::new();
    let mut mappings = Vec::new();
    let mut size = 0u64;

    let mut push_file = |p: &Path| {
        if !p.is_file() {
            return;
        }
        let s = p.to_string_lossy().into_owned();
        if seen.insert(s.to_ascii_lowercase()) {
            size = size.saturating_add(fs::symlink_metadata(p).map(|m| m.len()).unwrap_or(0));
            mappings.push(SourceTargetMapping {
                source_path: s.clone(),
                restore_target: s.clone(),
            });
            paths.push(s);
        }
    };

    push_file(exe_path);
    for drv in &svc.bundled_driver_files {
        push_file(Path::new(drv));
    }
    if let Some(parent) = exe_path.parent() {
        if let Ok(rd) = fs::read_dir(parent) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    if ext.eq_ignore_ascii_case("dll") || ext.eq_ignore_ascii_case("sys") {
                        push_file(&p);
                    }
                }
            }
        }
    }

    let count = paths.len() as u64;
    (paths, mappings, size, count, svc.binary_path.clone())
}

fn load_recipes_resilient(extra_recipes_dir: Option<&Path>) -> Vec<Recipe> {
    match load_recipes_with_overrides(extra_recipes_dir) {
        Ok(recipes) => recipes,
        Err(err) => {
            eprintln!(
                "Warning: failed to load recipe overrides ({err}); falling back to built-in recipes."
            );
            load_builtin_recipes()
        }
    }
}

pub fn run_full_scan(config: &ScanConfig) -> ScanResult {
    let (os, drives, packages, hardware, win_settings, network) = std::thread::scope(|s| {
        let os_h = s.spawn(detect_os_info);
        let drives_h = s.spawn(list_physical_drives);
        let pkg_h = s.spawn(discover_packages);
        let hw_h = s.spawn(capture_hardware_and_drivers);
        let settings_h = s.spawn(capture_windows_settings);
        let net_h = s.spawn(capture_network_profiles_for_scan);

        (
            os_h.join().unwrap_or_else(|_| detect_os_info()),
            drives_h.join().unwrap_or_default(),
            pkg_h.join().unwrap_or_default(),
            hw_h.join().unwrap_or_default(),
            settings_h.join().unwrap_or_default(),
            net_h.join().unwrap_or_default(),
        )
    });

    let resolver = WindowsPathResolver::detect();
    let rules = ExclusionRules::with_screenshot_cap_mb(config.steam_screenshot_cap_mb);

    let mut items = Vec::new();
    let mut excluded_estimate_bytes = 0u64;
    let mut item_exclude_patterns = BTreeMap::new();
    let mut comfyui_custom_nodes = Vec::new();

    if !packages.entries.is_empty() {
        let approx_bytes = serde_json::to_vec(&packages)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        items.push(DiscoveredItem {
            id: "apps_packages_inventory".to_string(),
            name: format!("Installed Apps & Toolchains ({})", packages.entries.len()),
            category: ItemCategory::AppsToolchains,
            source_paths: Vec::new(),
            restore_target: "packages.json".to_string(),
            source_mappings: Vec::new(),
            size_bytes: approx_bytes,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(
                "Lists only (winget, Scoop, Chocolatey, Store, Uninstall Registry, IDE extensions, npm/pip/cargo/gh)."
                    .to_string(),
            ),
            restore_phase: 2,
        });
    }

    discover_browsers(&resolver, &rules, &mut items, &mut excluded_estimate_bytes);
    discover_game_saves(&resolver, &rules, &mut items, &mut excluded_estimate_bytes);

    let recipes = load_recipes_resilient(config.extra_recipes_dir.as_deref());
    evaluate_recipes(
        &recipes,
        &resolver,
        &rules,
        &mut items,
        &mut excluded_estimate_bytes,
    );

    for (idx, custom_dir) in config.custom_folders.iter().enumerate() {
        if !custom_dir.exists() {
            continue;
        }
        let st = scan_dir_stats(custom_dir, &rules, &[], true, ItemCategory::PersonalCloud);
        excluded_estimate_bytes = excluded_estimate_bytes.saturating_add(st.excluded_bytes);
        if st.file_count == 0 {
            continue;
        }
        items.push(DiscoveredItem {
            id: format!("custom_folder_{idx}"),
            name: format!("Custom Folder: {}", custom_dir.to_string_lossy()),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![custom_dir.to_string_lossy().into_owned()],
            restore_target: custom_dir.to_string_lossy().into_owned(),
            source_mappings: Vec::new(),
            size_bytes: st.size_bytes,
            file_count: st.file_count,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 6,
        });
    }

    discover_dev_and_ai(
        config,
        &resolver,
        &rules,
        &mut items,
        &mut excluded_estimate_bytes,
        &mut item_exclude_patterns,
        &mut comfyui_custom_nodes,
    );
    let wsl_distros = discover_wsl_distros();

    let common_reg_count = win_settings
        .registry_values
        .iter()
        .filter(|v| v.os_compat == OsCompat::Common)
        .count();
    let win10_reg_count = win_settings
        .registry_values
        .iter()
        .filter(|v| v.os_compat == OsCompat::Win10Only)
        .count();
    let win11_reg_count = win_settings
        .registry_values
        .iter()
        .filter(|v| v.os_compat == OsCompat::Win11Only)
        .count();

    if common_reg_count > 0 || !win_settings.env_vars.is_empty() {
        let est = serde_json::to_vec(&win_settings)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        items.push(DiscoveredItem {
            id: "windows_settings_common".to_string(),
            name: "Windows Settings (Common)".to_string(),
            category: ItemCategory::WindowsSettings,
            source_paths: Vec::new(),
            restore_target: "windows_settings.json".to_string(),
            source_mappings: Vec::new(),
            size_bytes: est,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(format!(
                "{common_reg_count} common registry values, {} env var(s), {} display(s).",
                win_settings.env_vars.len(),
                win_settings.displays.len()
            )),
            restore_phase: 3,
        });
    }

    if win10_reg_count > 0 {
        items.push(DiscoveredItem {
            id: "windows_settings_win10".to_string(),
            name: "Windows 10 Taskbar & Shell Preferences".to_string(),
            category: ItemCategory::WindowsSettings,
            source_paths: Vec::new(),
            restore_target: "windows_settings_win10.json".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 2048,
            file_count: 1,
            os_compat: OsCompat::Win10Only,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: !os.is_win11(),
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(format!(
                "{win10_reg_count} Windows 10-only registry setting(s); auto-disabled on Windows 11."
            )),
            restore_phase: 3,
        });
    }

    if win11_reg_count > 0 {
        items.push(DiscoveredItem {
            id: "windows_settings_win11".to_string(),
            name: "Windows 11 Taskbar & Explorer Preferences".to_string(),
            category: ItemCategory::WindowsSettings,
            source_paths: Vec::new(),
            restore_target: "windows_settings_win11.json".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 2048,
            file_count: 1,
            os_compat: OsCompat::Win11Only,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: os.is_win11(),
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(format!(
                "{win11_reg_count} Windows 11-only registry setting(s)."
            )),
            restore_phase: 3,
        });
    }

    if let Some(hosts) = &win_settings.hosts_content {
        let hosts_path = crate::winutil::system32_dir()
            .join("drivers")
            .join("etc")
            .join("hosts")
            .to_string_lossy()
            .into_owned();
        items.push(DiscoveredItem {
            id: "windows_hosts".to_string(),
            name: "Windows Hosts File".to_string(),
            category: ItemCategory::WindowsSettings,
            source_paths: vec![hosts_path.clone()],
            restore_target: hosts_path,
            source_mappings: Vec::new(),
            size_bytes: hosts.len() as u64,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        });
    }

    for svc in &win_settings.portable_services {
        let (svc_paths, svc_mappings, svc_size, svc_files, svc_target) =
            build_portable_service_sources(svc, &resolver, &rules);
        items.push(DiscoveredItem {
            id: format!("portable_service_{}", svc.service_name.to_ascii_lowercase()),
            name: format!("Portable Service: {}", svc.display_name),
            category: ItemCategory::WindowsSettings,
            source_paths: svc_paths,
            restore_target: svc_target,
            source_mappings: svc_mappings,
            size_bytes: svc_size,
            file_count: svc_files,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            selected_by_default: false,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(format!(
                "Portable non-MS service '{}' with bundled drivers/DLLs (opt-in).",
                svc.service_name
            )),
            restore_phase: 1,
        });
    }

    if !win_settings.scheduled_tasks.is_empty() {
        let total_xml: u64 = win_settings
            .scheduled_tasks
            .iter()
            .map(|t| t.xml_content.len() as u64)
            .sum();
        items.push(DiscoveredItem {
            id: "windows_scheduled_tasks".to_string(),
            name: format!(
                "Custom Scheduled Tasks ({})",
                win_settings.scheduled_tasks.len()
            ),
            category: ItemCategory::WindowsSettings,
            source_paths: Vec::new(),
            restore_target: "scheduled_tasks.json".to_string(),
            source_mappings: Vec::new(),
            size_bytes: total_xml,
            file_count: win_settings.scheduled_tasks.len() as u64,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            selected_by_default: false,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        });
    }

    if !win_settings.icc_profiles.is_empty() {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let color_dir = format!("{sys_root}\\System32\\spool\\drivers\\color");
        let mut size = 0u64;
        let mut paths = Vec::new();
        let mut mappings = Vec::new();
        for icc in &win_settings.icc_profiles {
            size = size.saturating_add(
                fs::symlink_metadata(&icc.source_path)
                    .map(|m| m.len())
                    .unwrap_or(0),
            );
            paths.push(icc.source_path.clone());
            mappings.push(SourceTargetMapping {
                source_path: icc.source_path.clone(),
                restore_target: format!("{color_dir}\\{}", icc.file_name),
            });
        }
        items.push(DiscoveredItem {
            id: "windows_icc_profiles".to_string(),
            name: format!("Color ICC Profiles ({})", win_settings.icc_profiles.len()),
            category: ItemCategory::WindowsSettings,
            source_paths: paths,
            restore_target: color_dir,
            source_mappings: mappings,
            size_bytes: size,
            file_count: win_settings.icc_profiles.len() as u64,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        });
    }

    if !network.wifi_profiles.is_empty()
        || !network.dns_configs.is_empty()
        || !network.vpn_configs.is_empty()
    {
        let est = serde_json::to_vec(&network)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let vpn_paths: Vec<String> = network
            .vpn_configs
            .iter()
            .map(|v| v.source_path.clone())
            .collect();
        let vpn_mappings: Vec<SourceTargetMapping> = network
            .vpn_configs
            .iter()
            .map(|v| SourceTargetMapping {
                source_path: v.source_path.clone(),
                restore_target: v.restore_target.clone(),
            })
            .collect();
        let primary_target = network
            .vpn_configs
            .first()
            .map(|v| v.restore_target.clone())
            .unwrap_or_else(|| "network_profiles.json".to_string());
        let mut network_notes =
            "Wi-Fi keys are exported only when backup starts. Enabling AES-256-GCM encryption is strongly recommended."
                .to_string();
        if let Some(dpapi_warn) =
            crate::network_hw::wireguard_dpapi_warning_for_configs(&network.vpn_configs)
        {
            network_notes.push(' ');
            network_notes.push_str(&dpapi_warn);
        }
        items.push(DiscoveredItem {
            id: "network_vpn_profiles".to_string(),
            name: format!(
                "Network & VPN ({} Wi-Fi, {} DNS, {} VPN)",
                network.wifi_profiles.len(),
                network.dns_configs.len(),
                network.vpn_configs.len()
            ),
            category: ItemCategory::NetworkVpn,
            source_paths: vpn_paths,
            restore_target: primary_target,
            source_mappings: vpn_mappings,
            size_bytes: est,
            file_count: (network.wifi_profiles.len()
                + network.dns_configs.len()
                + network.vpn_configs.len()) as u64,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Sensitive,
            requires_admin: true,
            selected_by_default: false,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: Some(network_notes),
            restore_phase: 3,
        });
    }

    let hw_bytes = serde_json::to_vec(&hardware)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    items.push(DiscoveredItem {
        id: "hardware_driver_report".to_string(),
        name: format!(
            "Hardware & Driver Inventory ({} 3rd-party drivers)",
            hardware.drivers.len()
        ),
        category: ItemCategory::HardwareDrivers,
        source_paths: Vec::new(),
        restore_target: "hardware_drivers.json".to_string(),
        source_mappings: Vec::new(),
        size_bytes: hw_bytes,
        file_count: 1,
        os_compat: OsCompat::Common,
        sensitivity: Sensitivity::Normal,
        requires_admin: false,
        selected_by_default: true,
        process_names: Vec::new(),
        registry_keys: Vec::new(),
        notes: Some("Metadata and version/date report only; zero binary driver files.".to_string()),
        restore_phase: 3,
    });

    discover_personal_and_cloud(&resolver, &rules, &mut items, &mut excluded_estimate_bytes);

    ScanResult {
        os,
        drives,
        items,
        packages,
        hardware,
        wsl_distros,
        excluded_estimate_bytes,
        comfyui_custom_nodes,
        item_exclude_patterns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_modern_and_legacy_steam_libraryfolders_vdf() {
        let modern_vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path"      "C:\\Program Files (x86)\\Steam"
        "label"     ""
        "apps"
        {
            "730"       "42000000000"
            "431960"    "500000000"
        }
    }
    "1"
    {
        "path"      "D:\\SteamLibrary"
        "apps"
        {
            "1091500"   "75000000000"
        }
    }
}
"#;
        let libs = parse_steam_library_folders_vdf(modern_vdf);
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[0].path, PathBuf::from(r"C:\Program Files (x86)\Steam"));
        assert_eq!(libs[0].app_ids, vec!["730", "431960"]);
        assert_eq!(libs[1].path, PathBuf::from(r"D:\SteamLibrary"));
        assert_eq!(libs[1].app_ids, vec!["1091500"]);

        let legacy_vdf = r#"
"LibraryFolders"
{
    "TimeNextStatsReport"   "1700000000"
    "1"     "E:\\Games\\Steam"
}
"#;
        let legacy = parse_steam_library_folders_vdf(legacy_vdf);
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].path, PathBuf::from(r"E:\Games\Steam"));
    }

    #[test]
    fn windows_path_resolver_resolves_tokens_and_rejects_unsafe_existing_dir() {
        let dir = tempdir().expect("tempdir");
        let steam_lib = dir.path().join("SteamLib");
        let steamapps = steam_lib.join("steamapps");
        let cs2_common = steamapps
            .join("common")
            .join("Counter-Strike Global Offensive");
        fs::create_dir_all(&cs2_common).expect("mkdir cs2");
        fs::write(
            steamapps.join("appmanifest_730.acf"),
            r#""AppState" { "appid" "730" "installdir" "Counter-Strike Global Offensive" }"#,
        )
        .expect("write acf");

        let mut tokens = BTreeMap::new();
        tokens.insert("USERPROFILE".to_string(), dir.path().join("Users\\test"));
        tokens.insert("APPDATA".to_string(), dir.path().join("AppData\\Roaming"));
        tokens.insert(
            "LOCALAPPDATA".to_string(),
            dir.path().join("AppData\\Local"),
        );
        tokens.insert("DOCUMENTS".to_string(), dir.path().join("Documents"));
        tokens.insert("PROGRAMDATA".to_string(), dir.path().join("ProgramData"));
        tokens.insert("PROGRAMFILES".to_string(), dir.path().join("ProgramFiles"));
        tokens.insert(
            "PROGRAMFILES_X86".to_string(),
            dir.path().join("ProgramFilesX86"),
        );

        let missing_userdata = dir.path().join("Steam\\userdata_not_created_yet");
        let resolver = WindowsPathResolver::from_parts(
            tokens,
            Some(missing_userdata),
            vec![SteamLibraryInfo {
                path: steam_lib,
                app_ids: vec!["730".to_string()],
            }],
        );

        assert!(resolver
            .resolve_token("EXISTING_DIR:\\\\attacker\\share")
            .is_none());
        assert!(resolver
            .resolve_token("EXISTING_DIR:\\\\.\\C:\\Windows")
            .is_none());
        assert!(resolver
            .resolve_token("EXISTING_DIR:relative\\path")
            .is_none());
        assert!(resolver.resolve_token("EXISTING_DIR:C:drive_rel").is_none());

        let existing_repo = dir.path().join("cloned_repo");
        fs::create_dir_all(&existing_repo).expect("mkdir repo");
        let found_repo = resolver
            .resolve_target(&format!(
                "{{EXISTING_DIR:{}}}\\.env",
                existing_repo.to_string_lossy()
            ))
            .expect("resolve existing repo")
            .expect("repo exists");
        assert_eq!(found_repo, existing_repo.join(".env"));
    }

    #[test]
    fn scan_dir_stats_uses_relative_paths_so_temp_or_build_ancestors_are_not_dropped() {
        let dir = tempdir().expect("tempdir");
        let under_build = dir.path().join("build").join("my_custom_folder");
        fs::create_dir_all(&under_build).expect("mkdir");
        fs::write(under_build.join("important.json"), b"{}").expect("write");

        let rules = ExclusionRules::default();
        let st = scan_dir_stats(
            &under_build,
            &rules,
            &[],
            false,
            ItemCategory::PersonalCloud,
        );
        assert_eq!(st.file_count, 1);
        assert_eq!(st.size_bytes, 2);
    }

    #[test]
    fn chromium_unreal_recipes_and_comfyui_populate_exact_source_mappings() {
        let dir = tempdir().expect("tempdir");
        let local_app = dir.path().join("AppData\\Local");
        let appdata = dir.path().join("AppData\\Roaming");
        let prog_files = dir.path().join("ProgramFiles");

        let brave_def = local_app.join("BraveSoftware\\Brave-Browser\\User Data\\Default");
        let brave_p1 = local_app.join("BraveSoftware\\Brave-Browser\\User Data\\Profile 1");
        fs::create_dir_all(brave_def.join("Local Extension Settings\\ext1")).expect("mkdir");
        fs::create_dir_all(&brave_p1).expect("mkdir");
        fs::write(brave_def.join("Bookmarks"), b"{}").expect("write");
        fs::write(brave_p1.join("Bookmarks"), b"{}").expect("write");
        fs::write(
            brave_def.join("Local Extension Settings\\ext1\\000003.log"),
            b"abc",
        )
        .expect("write");

        let ue_cfg = local_app.join("PalWorld\\Saved\\Config");
        let ue_sav = local_app.join("PalWorld\\Saved\\SaveGames");
        fs::create_dir_all(&ue_cfg).expect("mkdir");
        fs::create_dir_all(&ue_sav).expect("mkdir");
        fs::write(ue_cfg.join("GameUserSettings.ini"), b"x=1").expect("write");
        fs::write(ue_sav.join("slot1.sav"), b"save").expect("write");

        let wr_pf = prog_files.join("WinRAR");
        let wr_ap = appdata.join("WinRAR");
        fs::create_dir_all(wr_ap.join("Themes\\Dark")).expect("mkdir");
        fs::create_dir_all(&wr_pf).expect("mkdir");
        fs::write(wr_pf.join("rarreg.key"), b"KEY").expect("write");
        fs::write(wr_pf.join("WinRAR.exe"), b"EXE_IGNORED").expect("write");
        fs::write(wr_ap.join("Themes\\Dark\\theme.ini"), b"t=1").expect("write");

        let mut tokens = BTreeMap::new();
        tokens.insert("USERPROFILE".to_string(), dir.path().to_path_buf());
        tokens.insert("LOCALAPPDATA".to_string(), local_app);
        tokens.insert("APPDATA".to_string(), appdata);
        tokens.insert("PROGRAMFILES".to_string(), prog_files);
        let resolver = WindowsPathResolver::from_parts(tokens, None, Vec::new());
        let rules = ExclusionRules::default();

        let mut items = Vec::new();
        let mut excluded = 0u64;
        discover_browsers(&resolver, &rules, &mut items, &mut excluded);
        let brave = items
            .iter()
            .find(|i| i.id == "browser_brave")
            .expect("brave item");
        assert!(brave.source_mappings.iter().any(|m| {
            m.restore_target
                == "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Bookmarks"
        }));
        assert!(brave.source_mappings.iter().any(|m| {
            m.restore_target
                == "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data\\Profile 1\\Bookmarks"
        }));
        assert!(brave.source_mappings.iter().any(|m| {
            m.restore_target
                == "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Local Extension Settings"
        }));

        items.clear();
        discover_game_saves(&resolver, &rules, &mut items, &mut excluded);
        let ue = items
            .iter()
            .find(|i| i.id == "unreal_palworld")
            .expect("unreal item");
        assert!(ue
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{LOCALAPPDATA}\\PalWorld\\Saved\\Config"));
        assert!(ue
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{LOCALAPPDATA}\\PalWorld\\Saved\\SaveGames"));

        let winrar_recipe = Recipe {
            id: "winrar".to_string(),
            name: "WinRAR".to_string(),
            category: ItemCategory::AppSettingsMods,
            detect_paths: vec![
                "{PROGRAMFILES}\\WinRAR".to_string(),
                "{APPDATA}\\WinRAR".to_string(),
            ],
            include: vec![
                "rarreg.key".to_string(),
                "Themes/**".to_string(),
                "WinRAR.ini".to_string(),
            ],
            exclude: vec!["*.exe".to_string()],
            registry_keys: vec!["HKCU\\Software\\WinRAR".to_string()],
            os_compat: OsCompat::Common,
            process_names: vec!["WinRAR.exe".to_string()],
            restore_notes: None,
            requires_admin: true,
            sensitivity: Sensitivity::Sensitive,
        };
        items.clear();
        evaluate_recipes(
            &[winrar_recipe],
            &resolver,
            &rules,
            &mut items,
            &mut excluded,
        );
        let wr = items
            .iter()
            .find(|i| i.id == "winrar")
            .expect("winrar item");
        assert!(wr
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{PROGRAMFILES}\\WinRAR\\rarreg.key"));
        assert!(wr
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{APPDATA}\\WinRAR\\Themes"));
        assert!(!wr
            .source_mappings
            .iter()
            .any(|m| m.source_path.ends_with("WinRAR.exe")));

        let comfy = dir.path().join("ComfyUI");
        let node_git = comfy.join("custom_nodes\\ComfyUI-Manager\\.git");
        fs::create_dir_all(&node_git).expect("mkdir git");
        fs::write(
            node_git.join("config"),
            "[remote \"origin\"]\n\turl = https://github.com/ltdrdata/ComfyUI-Manager.git\n",
        )
        .expect("write git config");
        let remotes = scan_comfyui_custom_nodes(&comfy);
        assert_eq!(
            remotes,
            vec!["https://github.com/ltdrdata/ComfyUI-Manager.git".to_string()]
        );
    }

    #[test]
    fn non_ascii_unreal_game_ids_remain_unique() {
        let a = stable_unreal_item_id("ゲームA");
        let b = stable_unreal_item_id("ゲームB");
        assert_ne!(a, b);
        assert!(a.starts_with("unreal_"));
        assert!(b.starts_with("unreal_"));
    }

    #[test]
    fn ai_default_excludes_drop_antigravity_scratch_and_lmstudio_models() {
        let dir = tempdir().expect("tempdir");
        let gemini = dir.path().join(".gemini");
        fs::create_dir_all(gemini.join("antigravity\\scratch\\huge_repo")).expect("mkdir");
        fs::create_dir_all(gemini.join("config\\skills")).expect("mkdir");
        fs::write(
            gemini.join("antigravity\\scratch\\huge_repo\\file.rs"),
            vec![0u8; 4096],
        )
        .expect("write");
        fs::write(gemini.join("config\\skills\\rule.md"), b"ok").expect("write");

        let rules = ExclusionRules::default();
        let extra = default_ai_exclude_patterns("ai_gemini");
        let st = scan_dir_stats(&gemini, &rules, &extra, false, ItemCategory::DevAi);
        assert_eq!(st.file_count, 1);
        assert_eq!(st.size_bytes, 2);
    }

    #[test]
    fn portable_service_sources_include_bundled_drivers_and_sibling_dlls() {
        let dir = tempdir().expect("tempdir");
        let svc_dir = dir.path().join("Tools").join("goodbyedpi");
        fs::create_dir_all(&svc_dir).expect("mkdir");
        let exe = svc_dir.join("goodbyedpi.exe");
        let sys = svc_dir.join("WinDivert64.sys");
        let dll = svc_dir.join("WinDivert.dll");
        fs::write(&exe, b"EXE").expect("write exe");
        fs::write(&sys, b"SYS").expect("write sys");
        fs::write(&dll, b"DLL").expect("write dll");

        let spec = crate::settings::PortableServiceSpec {
            service_name: "GoodbyeDPI".to_string(),
            display_name: "GoodbyeDPI".to_string(),
            binary_path: exe.to_string_lossy().into_owned(),
            arguments: Some("-5".to_string()),
            start_type: "auto".to_string(),
            description: Some("DPI bypass".to_string()),
            bundled_driver_files: vec![sys.to_string_lossy().into_owned()],
        };

        let resolver = WindowsPathResolver::from_parts(BTreeMap::new(), None, Vec::new());
        let rules = ExclusionRules::default();
        let (paths, mappings, _size, file_count, target) =
            build_portable_service_sources(&spec, &resolver, &rules);
        assert_eq!(paths, vec![svc_dir.to_string_lossy().into_owned()]);
        assert_eq!(mappings.len(), 1);
        assert_eq!(target, svc_dir.to_string_lossy().into_owned());
        assert_eq!(file_count, 3);
    }

    #[test]
    fn gecko_profiles_include_ini_files_and_sensitive_tags_for_gecko_and_ai_dotfiles() {
        let dir = tempdir().expect("tempdir");
        let appdata = dir.path().join("AppData").join("Roaming");
        let ff_root = appdata.join("Mozilla").join("Firefox");
        let ff_prof = ff_root.join("Profiles").join("abcd1234.default-release");
        fs::create_dir_all(&ff_prof).expect("mkdir ff");
        fs::write(ff_prof.join("places.sqlite"), b"db").expect("write places");
        fs::write(
            ff_root.join("profiles.ini"),
            b"[Profile0]\nPath=Profiles/abcd1234.default-release",
        )
        .expect("write profiles.ini");
        fs::write(
            ff_root.join("installs.ini"),
            b"[1234]\nDefault=Profiles/abcd1234.default-release",
        )
        .expect("write installs.ini");

        for dotdir in [".config", ".claude", ".codex", ".gemini", ".copilot"] {
            let p = dir.path().join(dotdir);
            fs::create_dir_all(&p).expect("mkdir dotdir");
            fs::write(p.join("settings.json"), b"{}").expect("write cfg");
        }

        let mut tokens = BTreeMap::new();
        tokens.insert("USERPROFILE".to_string(), dir.path().to_path_buf());
        tokens.insert("APPDATA".to_string(), appdata);
        let resolver = WindowsPathResolver::from_parts(tokens, None, Vec::new());
        let rules = ExclusionRules::default();

        let mut items = Vec::new();
        let mut excluded = 0u64;
        discover_browsers(&resolver, &rules, &mut items, &mut excluded);
        let ff = items
            .iter()
            .find(|i| i.id == "browser_firefox")
            .expect("firefox item");
        assert_eq!(ff.sensitivity, Sensitivity::Sensitive);
        assert!(ff
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{APPDATA}\\Mozilla\\Firefox\\Profiles"));
        assert!(ff
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{APPDATA}\\Mozilla\\Firefox\\profiles.ini"));
        assert!(ff
            .source_mappings
            .iter()
            .any(|m| m.restore_target == "{APPDATA}\\Mozilla\\Firefox\\installs.ini"));

        let mut dev_items = Vec::new();
        let mut item_excludes = BTreeMap::new();
        let mut comfy_nodes = Vec::new();
        discover_dev_and_ai(
            &ScanConfig::default(),
            &resolver,
            &rules,
            &mut dev_items,
            &mut excluded,
            &mut item_excludes,
            &mut comfy_nodes,
        );
        for sensitive_id in [
            "dev_dotconfig",
            "ai_claude",
            "ai_codex",
            "ai_gemini",
            "ai_copilot",
        ] {
            let found = dev_items
                .iter()
                .find(|i| i.id == sensitive_id)
                .unwrap_or_else(|| panic!("expected {sensitive_id}"));
            assert_eq!(
                found.sensitivity,
                Sensitivity::Sensitive,
                "expected Sensitive for {sensitive_id}"
            );
        }

        let everything_json = include_str!("../../../recipes/everything.json");
        let recipe: Recipe = serde_json::from_str(everything_json).expect("parse everything.json");
        assert!(recipe.requires_admin);
    }

    #[test]
    fn scan_dir_stats_and_dotenv_exclude_project_build_dirs_and_lmstudio_bins() {
        let dir = tempdir().expect("tempdir");
        let project = dir.path().join("my_rust_app");
        fs::create_dir_all(project.join("target\\debug")).expect("mkdir target");
        fs::create_dir_all(project.join("src")).expect("mkdir src");
        fs::write(project.join("Cargo.toml"), b"[package]\nname=\"app\"").expect("write toml");
        fs::write(project.join("src\\main.rs"), b"fn main() {}").expect("write main");
        fs::write(project.join("target\\debug\\app.exe"), vec![0u8; 2048]).expect("write exe");
        fs::write(project.join("target\\.env"), b"FAKE=1").expect("write target env");
        fs::write(project.join(".env"), b"REAL=1").expect("write root env");

        let rules = ExclusionRules::default();
        let st = scan_dir_stats(&project, &rules, &[], false, ItemCategory::PersonalCloud);
        assert_eq!(st.file_count, 3);

        let lmstudio = dir.path().join(".lmstudio");
        fs::create_dir_all(lmstudio.join("sub")).expect("mkdir lmstudio");
        fs::write(lmstudio.join("sub\\weights.bin"), b"weights").expect("write bin");
        fs::write(lmstudio.join("settings.json"), b"{}").expect("write json");
        let lm_st = scan_dir_stats(&lmstudio, &rules, &[], false, ItemCategory::DevAi);
        assert_eq!(lm_st.file_count, 1);

        let resolver = WindowsPathResolver::from_parts(BTreeMap::new(), None, Vec::new());
        let mut dev_items = Vec::new();
        let mut excluded = 0u64;
        let mut item_excludes = BTreeMap::new();
        let mut comfy_nodes = Vec::new();
        let cfg = ScanConfig {
            extra_env_roots: vec![project.clone()],
            ..ScanConfig::default()
        };
        discover_dev_and_ai(
            &cfg,
            &resolver,
            &rules,
            &mut dev_items,
            &mut excluded,
            &mut item_excludes,
            &mut comfy_nodes,
        );
        let env_paths: Vec<&str> = dev_items
            .iter()
            .filter(|i| i.id.starts_with("dotenv_"))
            .flat_map(|i| i.source_paths.iter().map(String::as_str))
            .collect();
        assert_eq!(env_paths.len(), 1);
        assert!(env_paths[0].ends_with("my_rust_app\\.env"));
    }

    #[test]
    fn evaluate_recipes_deduplicates_covered_dirs_case_insensitively() {
        let dir = tempdir().expect("tempdir");
        let app_root = dir.path().join("AppData\\Roaming\\CaseApp");
        let lower_profiles = app_root.join("profiles");
        fs::create_dir_all(&lower_profiles).expect("mkdir profiles");
        fs::write(lower_profiles.join("prefs.json"), b"{\"a\":1}").expect("write prefs");
        fs::write(app_root.join("root.json"), b"{\"r\":2}").expect("write root");

        let mut tokens = BTreeMap::new();
        tokens.insert("APPDATA".to_string(), dir.path().join("AppData\\Roaming"));
        let resolver = WindowsPathResolver::from_parts(tokens, None, Vec::new());
        let rules = ExclusionRules::default();

        let recipe = Recipe {
            id: "case_app".to_string(),
            name: "Case App".to_string(),
            category: ItemCategory::AppSettingsMods,
            detect_paths: vec!["{APPDATA}\\CaseApp".to_string()],
            include: vec!["Profiles/**".to_string(), "**/*.json".to_string()],
            exclude: Vec::new(),
            registry_keys: Vec::new(),
            process_names: Vec::new(),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_notes: None,
        };

        let mut items = Vec::new();
        let mut excluded = 0u64;
        evaluate_recipes(&[recipe], &resolver, &rules, &mut items, &mut excluded);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].file_count, 2);
        assert_eq!(items[0].source_mappings.len(), 2);
        assert!(!items[0]
            .source_mappings
            .iter()
            .any(|m| m.source_path.to_ascii_lowercase().ends_with("prefs.json")));
    }

    #[test]
    fn resolver_rejects_unsafe_existing_dir_and_resilient_recipes_fallback() {
        let resolver = WindowsPathResolver::detect();
        assert!(resolver
            .resolve_token(r"EXISTING_DIR:C:\Windows\System32")
            .is_none());
        assert!(resolver.resolve_token(r"EXISTING_DIR:C:\Windows").is_none());

        let tmp = tempdir().expect("tempdir");
        fs::write(tmp.path().join("broken.json"), b"{ not valid json").expect("write bad recipe");
        let fallback = load_recipes_resilient(Some(tmp.path()));
        assert!(!fallback.is_empty());
        assert_eq!(fallback.len(), load_builtin_recipes().len());
    }

    #[test]
    fn vdf_parser_handles_quoted_braces_and_comfyui_deduplicates_paths() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "label" "{"
        "path"  "D:\\Steam{1}"
        "apps"
        {
            "730" "100"
        }
    }
}
"#;
        let libs = parse_steam_library_folders_vdf(vdf);
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].path, PathBuf::from(r"D:\Steam{1}"));
        assert_eq!(libs[0].app_ids, vec!["730"]);

        let tmp = tempdir().expect("tempdir");
        let comfy = tmp.path().join("ComfyUI");
        fs::create_dir_all(&comfy).expect("mkdir comfy");
        fs::write(comfy.join("extra_model_paths.yaml"), b"a: b").expect("write yaml");

        let cfg = ScanConfig {
            extra_env_roots: vec![tmp.path().to_path_buf(), tmp.path().to_path_buf()],
            ..ScanConfig::default()
        };
        let resolver = WindowsPathResolver::from_parts(BTreeMap::new(), None, Vec::new());
        let rules = ExclusionRules::default();
        let mut items = Vec::new();
        let mut excluded = 0u64;
        let mut item_excludes = BTreeMap::new();
        let mut comfy_nodes = Vec::new();
        discover_dev_and_ai(
            &cfg,
            &resolver,
            &rules,
            &mut items,
            &mut excluded,
            &mut item_excludes,
            &mut comfy_nodes,
        );
        let comfy_items: Vec<_> = items
            .iter()
            .filter(|i| i.id.starts_with("ai_comfyui"))
            .collect();
        assert_eq!(comfy_items.len(), 1);
    }

    #[test]
    fn recipe_exclude_with_nested_path_is_honored_under_literal_dir_include() {
        let tmp = tempdir().expect("tempdir");
        let app_root = tmp.path().join("AppData\\Roaming\\ThemeApp");
        let themes = app_root.join("Themes");
        fs::create_dir_all(themes.join("Cache")).expect("mkdir cache");
        fs::write(themes.join("good.ini"), b"ok").expect("write good");
        fs::write(themes.join("Cache\\skip.ini"), b"no").expect("write skip");

        let mut tokens = BTreeMap::new();
        tokens.insert("APPDATA".to_string(), tmp.path().join("AppData\\Roaming"));
        let resolver = WindowsPathResolver::from_parts(tokens, None, Vec::new());
        let rules = ExclusionRules::default();
        let recipe = Recipe {
            id: "theme_app".to_string(),
            name: "Theme App".to_string(),
            category: ItemCategory::AppSettingsMods,
            detect_paths: vec!["{APPDATA}\\ThemeApp".to_string()],
            include: vec!["Themes/**".to_string()],
            exclude: vec!["**/Cache/**".to_string()],
            registry_keys: Vec::new(),
            process_names: Vec::new(),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_notes: None,
        };
        let mut items = Vec::new();
        let mut excluded = 0u64;
        evaluate_recipes(&[recipe], &resolver, &rules, &mut items, &mut excluded);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].file_count, 1);
        assert!(items[0]
            .source_mappings
            .iter()
            .all(|m| !m.source_path.contains("skip.ini")));
    }
}
