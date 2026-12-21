use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reclaim_core::models::{OsCompat, OsInfo, Recipe, RollbackOperation, RollbackSession};
use reclaim_core::path_safety::{
    atomic_write_bytes, is_reparse_point_metadata, is_symlink_or_reparse_dir,
    verify_existing_file_inside_root, verify_target_ancestors_safe, windows_long_path,
};
use reclaim_core::rollback::RollbackJournal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayDevicesW, EnumDisplaySettingsW, DEVMODEW, DISPLAY_DEVICEW, ENUM_CURRENT_SETTINGS,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};
use winreg::enums::{
    RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE,
};
use winreg::{RegKey, RegValue};

use crate::network_hw::{
    capture_custom_dns_configs, wireguard_dpapi_warning_for_configs, AdapterDnsConfig,
    NetworkBundle, WifiProfile,
};
use crate::os_info::{
    decode_oem_or_utf8_with_cp, detect_os_info, detect_windows_license, LicenseInfo,
};
use crate::path_guard::{
    is_admin_protected_path, is_binary_in_admin_protected_location,
    normalize_windows_absolute_path, strip_verbatim_prefix,
};
use crate::winutil::{
    run_command_with_timeout, system32_command, system32_dir, wide_slice_to_string,
    ExclusiveTempDir, ExclusiveTempFile,
};

#[link(name = "kernel32")]
extern "system" {
    fn GetACP() -> u32;
}

const DISPLAY_DEVICE_ACTIVE: u32 = 0x0000_0001;
const MAX_RECIPE_REG_VALUE_BYTES: usize = 1024 * 1024;
const MAX_RECIPE_REG_DEPTH: usize = 6;
const MAX_HOSTS_FILE_BYTES: usize = 16 * 1024 * 1024;
const ROLLBACK_EXPORT_TIMEOUT: Duration = Duration::from_secs(15);

const IGNORED_ENV_VARS: &[&str] = &[
    "ALLUSERSPROFILE",
    "ALL_PROXY",
    "APPDATA",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMPLUS_STARTUP_HOOKS",
    "COMPUTERNAME",
    "COMSPEC",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "CORECLR_PROFILER_PATH_32",
    "CORECLR_PROFILER_PATH_64",
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "COR_PROFILER_PATH_32",
    "COR_PROFILER_PATH_64",
    "CURL_CA_BUNDLE",
    "DOTNET_ADDITIONAL_DEPS",
    "DOTNET_ROOT",
    "DOTNET_STARTUP_HOOKS",
    "DRIVERDATA",
    "ELECTRON_RUN_AS_NODE",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_TEMPLATE_DIR",
    "HOMEDRIVE",
    "HOMEPATH",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "LD_PRELOAD",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NODE_EXTRA_CA_CERTS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "NO_PROXY",
    "NUMBER_OF_PROCESSORS",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OS",
    "PATH",
    "PATHEXT",
    "PERL5LIB",
    "PERL5OPT",
    "PIP_EXTRA_INDEX_URL",
    "PIP_INDEX_URL",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PSMODULEPATH",
    "PUBLIC",
    "PYTHONEXECUTABLE",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "REQUESTS_CA_BUNDLE",
    "RUBYLIB",
    "RUBYOPT",
    "RUSTC_WRAPPER",
    "SSLKEYLOGFILE",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
    "ZES_ENABLE_SYSMAN",
    "_JAVA_OPTIONS",
];

struct AllowedRecipeRegRoot {
    module_id: &'static str,
    hive: &'static str,
    subkey: &'static str,
    os_compat: OsCompat,
    requires_admin: bool,
}

const ALLOWED_RECIPE_REGISTRY_ROOTS: &[AllowedRecipeRegRoot] = &[
    AllowedRecipeRegRoot {
        module_id: "windhawk",
        hive: "HKLM",
        subkey: "SOFTWARE\\Windhawk",
        os_compat: OsCompat::Common,
        requires_admin: true,
    },
    AllowedRecipeRegRoot {
        module_id: "equalizer-apo",
        hive: "HKLM",
        subkey: "SOFTWARE\\EqualizerAPO",
        os_compat: OsCompat::Common,
        requires_admin: true,
    },
    AllowedRecipeRegRoot {
        module_id: "winrar",
        hive: "HKCU",
        subkey: "Software\\WinRAR",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    AllowedRecipeRegRoot {
        module_id: "taskbarx",
        hive: "HKCU",
        subkey: "Software\\TaskbarX",
        os_compat: OsCompat::Win10Only,
        requires_admin: false,
    },
];

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("invalid identifier '{0}'")]
    InvalidIdentifier(String),
    #[error("service binary path is not an allowed portable path: '{0}'")]
    NonPortableServicePath(String),
    #[error("refusing unsafe service operation: '{0}'")]
    UnsafeService(String),
    #[error("refusing unsafe registry key: '{0}'")]
    UnsafeRegistryKey(String),
    #[error("refusing unsafe scheduled task: '{0}'")]
    UnsafeScheduledTask(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command failed: {0}")]
    CommandFailed(String),
    #[error("registry error: {0}")]
    Registry(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryValueKind {
    String,
    ExpandString,
    Dword,
    Qword,
    Binary,
    MultiString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedRegistryValue {
    pub module_id: String,
    pub hive: String,
    pub subkey: String,
    pub value_name: String,
    pub kind: RegistryValueKind,
    pub data: String,
    pub os_compat: OsCompat,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModeReport {
    pub device_name: String,
    pub device_string: String,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub bits_per_pixel: u32,
    pub dpi_scale_percent: Option<u32>,
}

fn default_string_kind() -> RegistryValueKind {
    RegistryValueKind::String
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVarEntry {
    pub scope: String,
    pub name: String,
    pub value: String,
    pub requires_admin: bool,
    #[serde(default = "default_string_kind")]
    pub kind: RegistryValueKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub requires_admin: bool,
    #[serde(default = "default_string_kind")]
    pub kind: RegistryValueKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableServiceSpec {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub arguments: Option<String>,
    pub start_type: String,
    pub description: Option<String>,
    #[serde(default)]
    pub bundled_driver_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskExport {
    pub task_name: String,
    pub task_path: String,
    pub xml_content: String,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IccProfileEntry {
    pub file_name: String,
    pub source_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WindowsSettingsBundle {
    pub source_os: Option<OsInfo>,
    pub license: Option<LicenseInfo>,
    #[serde(default)]
    pub registry_values: Vec<CapturedRegistryValue>,
    #[serde(default)]
    pub displays: Vec<DisplayModeReport>,
    pub hosts_content: Option<String>,
    #[serde(default)]
    pub env_vars: Vec<EnvVarEntry>,
    #[serde(default)]
    pub startup_entries: Vec<StartupEntry>,
    #[serde(default)]
    pub portable_services: Vec<PortableServiceSpec>,
    #[serde(default)]
    pub scheduled_tasks: Vec<ScheduledTaskExport>,
    #[serde(default)]
    pub icc_profiles: Vec<IccProfileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskActionPreview {
    pub command: String,
    #[serde(default)]
    pub arguments: Option<String>,
    #[serde(default)]
    pub working_directory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskPreview {
    pub task_name: String,
    pub task_path: String,
    #[serde(default)]
    pub actions: Vec<ScheduledTaskActionPreview>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SettingsApplyOptions {
    #[serde(default)]
    pub allow_os_mismatch: bool,
    #[serde(default)]
    pub skip_admin: bool,
    #[serde(default)]
    pub allow_startup_entries: bool,
    #[serde(default)]
    pub allow_portable_services: bool,
    #[serde(default)]
    pub allow_auto_start_services: bool,
    #[serde(default)]
    pub allow_scheduled_tasks: bool,
    #[serde(default)]
    pub allow_hosts: Option<bool>,
    #[serde(default)]
    pub allow_os_mismatch_item_ids: Vec<String>,
}

impl SettingsApplyOptions {
    pub fn allows_os_mismatch_for(&self, module_id: &str, os_compat: OsCompat) -> bool {
        if !self.allow_os_mismatch_item_ids.is_empty() {
            let target_bucket = match os_compat {
                OsCompat::Win10Only => Some("windows_settings_win10"),
                OsCompat::Win11Only => Some("windows_settings_win11"),
                OsCompat::Common => None,
            };
            return self.allow_os_mismatch_item_ids.iter().any(|id| {
                id.eq_ignore_ascii_case(module_id)
                    || id.eq_ignore_ascii_case("windows_settings_bundle")
                    || target_bucket.is_some_and(|b| id.eq_ignore_ascii_case(b))
            });
        }
        self.allow_os_mismatch
    }
}

pub fn filter_settings_bundle_by_os_compat(
    bundle: &WindowsSettingsBundle,
    os_compat: OsCompat,
) -> WindowsSettingsBundle {
    let mut filtered = WindowsSettingsBundle {
        source_os: bundle.source_os.clone(),
        registry_values: bundle
            .registry_values
            .iter()
            .filter(|v| v.os_compat == os_compat)
            .cloned()
            .collect(),
        ..WindowsSettingsBundle::default()
    };
    if os_compat == OsCompat::Common {
        filtered.license = bundle.license.clone();
        filtered.displays = bundle.displays.clone();
        filtered.hosts_content = bundle.hosts_content.clone();
        filtered.env_vars = bundle.env_vars.clone();
        filtered.startup_entries = bundle.startup_entries.clone();
        filtered.portable_services = bundle.portable_services.clone();
        filtered.scheduled_tasks = bundle.scheduled_tasks.clone();
        filtered.icc_profiles = bundle.icc_profiles.clone();
    }
    filtered
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SettingsApplyReport {
    pub applied_registry: usize,
    pub skipped_os_mismatch: Vec<String>,
    pub skipped_admin: Vec<String>,
    pub applied_env_vars: usize,
    #[serde(default)]
    pub applied_startup_entries: usize,
    pub applied_hosts: bool,
    pub registered_services: Vec<String>,
    pub imported_tasks: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkApplyReport {
    pub imported_wifi_profiles: Vec<String>,
    pub applied_dns_adapters: Vec<String>,
    pub skipped_admin: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

struct CuratedRegSpec {
    module_id: &'static str,
    hive: &'static str,
    subkey: &'static str,
    value_name: &'static str,
    os_compat: OsCompat,
    requires_admin: bool,
}

const CURATED_REGISTRY_SPECS: &[CuratedRegSpec] = &[
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        value_name: "AppsUseLightTheme",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        value_name: "SystemUsesLightTheme",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        value_name: "EnableTransparency",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        value_name: "ColorPrevalence",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\DWM",
        value_name: "AccentColor",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "personalization",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\DWM",
        value_name: "ColorPrevalence",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "Hidden",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "HideFileExt",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "ShowSuperHidden",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "LaunchTo",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "NavPaneShowAllFolders",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "explorer_advanced",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "UseCompactMode",
        os_compat: OsCompat::Win11Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "ShowTaskViewButton",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "TaskbarSmallIcons",
        os_compat: OsCompat::Win10Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Feeds",
        value_name: "ShellFeedsTaskbarViewMode",
        os_compat: OsCompat::Win10Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "TaskbarAl",
        os_compat: OsCompat::Win11Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "TaskbarDa",
        os_compat: OsCompat::Win11Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "TaskbarMn",
        os_compat: OsCompat::Win11Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "taskbar_settings",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Search",
        value_name: "SearchboxTaskbarMode",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "start_menu",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "Start_TrackDocs",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "start_menu",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "Start_TrackProgs",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "start_menu",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "Start_Layout",
        os_compat: OsCompat::Win11Only,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "task_manager",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager",
        value_name: "Preferences",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "notifications",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PushNotifications",
        value_name: "ToastEnabled",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "notifications",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings",
        value_name: "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "notifications",
        hive: "HKCU",
        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings",
        value_name: "NOC_GLOBAL_SETTING_TOASTS_ENABLED",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "power_plan",
        hive: "HKLM",
        subkey: "SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes",
        value_name: "ActivePowerScheme",
        os_compat: OsCompat::Common,
        requires_admin: true,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Mouse",
        value_name: "MouseSensitivity",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Mouse",
        value_name: "MouseSpeed",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Mouse",
        value_name: "MouseThreshold1",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Mouse",
        value_name: "MouseThreshold2",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Mouse",
        value_name: "SwapMouseButtons",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Keyboard",
        value_name: "KeyboardDelay",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "mouse_keyboard",
        hive: "HKCU",
        subkey: "Control Panel\\Keyboard",
        value_name: "KeyboardSpeed",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
    CuratedRegSpec {
        module_id: "keyboard_layouts",
        hive: "HKCU",
        subkey: "Control Panel\\International\\User Profile",
        value_name: "Languages",
        os_compat: OsCompat::Common,
        requires_admin: false,
    },
];

fn normalize_hive_name(hive: &str) -> Option<&'static str> {
    match hive.trim().to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => Some("HKCU"),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some("HKLM"),
        "HKU" | "HKEY_USERS" => Some("HKU"),
        _ => None,
    }
}

fn open_hive(hive: &str) -> Result<RegKey, SettingsError> {
    match normalize_hive_name(hive) {
        Some("HKCU") => Ok(RegKey::predef(HKEY_CURRENT_USER)),
        Some("HKLM") => Ok(RegKey::predef(HKEY_LOCAL_MACHINE)),
        Some("HKU") => Ok(RegKey::predef(HKEY_USERS)),
        _ => Err(SettingsError::Registry(format!(
            "unsupported hive '{hive}'"
        ))),
    }
}

fn is_valid_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn is_builtin_or_service_sid(sid: &str) -> bool {
    let lower = sid.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "s-1-5-18" | "s-1-5-19" | "s-1-5-20")
        || lower.starts_with("s-1-5-32-")
        || lower.starts_with("s-1-5-80-")
        || lower.starts_with("s-1-5-90-")
}

fn has_valid_reg_subkey_syntax(subkey: &str) -> bool {
    let trimmed = subkey.trim();
    if trimmed.is_empty()
        || trimmed != subkey
        || has_control_chars(trimmed)
        || trimmed.starts_with('\\')
        || trimmed.ends_with('\\')
        || trimmed.contains("\\\\")
    {
        return false;
    }
    trimmed
        .split('\\')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn subkey_matches_or_is_descendant(subkey: &str, root: &str) -> bool {
    if subkey.eq_ignore_ascii_case(root) {
        return true;
    }
    let sub_lower = subkey.to_ascii_lowercase();
    let root_prefix = format!("{}\\", root.to_ascii_lowercase());
    sub_lower.starts_with(&root_prefix)
}

pub fn is_allowed_bundle_registry_entry(
    entry: &CapturedRegistryValue,
    allow_startup_entries: bool,
) -> Option<(OsCompat, bool)> {
    let hive = normalize_hive_name(&entry.hive)?;
    if hive == "HKU" {
        return None;
    }
    if !has_valid_reg_subkey_syntax(&entry.subkey) || has_control_chars(&entry.value_name) {
        return None;
    }

    for spec in CURATED_REGISTRY_SPECS {
        if spec.hive.eq_ignore_ascii_case(hive)
            && spec.subkey.eq_ignore_ascii_case(&entry.subkey)
            && spec.value_name.eq_ignore_ascii_case(&entry.value_name)
        {
            return Some((spec.os_compat, spec.requires_admin));
        }
    }

    if hive == "HKCU"
        && entry
            .subkey
            .eq_ignore_ascii_case("Keyboard Layout\\Preload")
        && !entry.value_name.trim().is_empty()
        && entry.value_name.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((OsCompat::Common, false));
    }

    if allow_startup_entries
        && hive == "HKCU"
        && entry
            .subkey
            .eq_ignore_ascii_case("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
        && !entry.value_name.trim().is_empty()
        && matches!(
            entry.kind,
            RegistryValueKind::String | RegistryValueKind::ExpandString
        )
    {
        return Some((OsCompat::Common, false));
    }

    for root in ALLOWED_RECIPE_REGISTRY_ROOTS {
        if root.hive.eq_ignore_ascii_case(hive)
            && subkey_matches_or_is_descendant(&entry.subkey, root.subkey)
        {
            return Some((root.os_compat, root.requires_admin));
        }
    }

    None
}

fn encode_reg_value(val: &RegValue) -> Option<(RegistryValueKind, String)> {
    match val.vtype {
        RegType::REG_SZ => {
            let s = decode_utf16_bytes(&val.bytes);
            Some((RegistryValueKind::String, s))
        }
        RegType::REG_EXPAND_SZ => {
            let s = decode_utf16_bytes(&val.bytes);
            Some((RegistryValueKind::ExpandString, s))
        }
        RegType::REG_DWORD if val.bytes.len() >= 4 => {
            let n = u32::from_le_bytes([val.bytes[0], val.bytes[1], val.bytes[2], val.bytes[3]]);
            Some((RegistryValueKind::Dword, n.to_string()))
        }
        RegType::REG_QWORD if val.bytes.len() >= 8 => {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&val.bytes[..8]);
            Some((
                RegistryValueKind::Qword,
                u64::from_le_bytes(arr).to_string(),
            ))
        }
        RegType::REG_BINARY => Some((RegistryValueKind::Binary, hex::encode(&val.bytes))),
        RegType::REG_MULTI_SZ => {
            let list = decode_multi_utf16_bytes(&val.bytes);
            serde_json::to_string(&list)
                .ok()
                .map(|j| (RegistryValueKind::MultiString, j))
        }
        _ => None,
    }
}

fn decode_utf16_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode_multi_utf16_bytes(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let end = units[start..]
            .iter()
            .position(|&u| u == 0)
            .map(|p| start + p)
            .unwrap_or(units.len());
        if end == start {
            break;
        }
        out.push(String::from_utf16_lossy(&units[start..end]));
        start = end + 1;
    }
    out
}

fn encode_utf16_null_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn build_reg_value(kind: RegistryValueKind, data: &str) -> Result<RegValue, SettingsError> {
    match kind {
        RegistryValueKind::String => Ok(RegValue {
            bytes: encode_utf16_null_bytes(data),
            vtype: RegType::REG_SZ,
        }),
        RegistryValueKind::ExpandString => Ok(RegValue {
            bytes: encode_utf16_null_bytes(data),
            vtype: RegType::REG_EXPAND_SZ,
        }),
        RegistryValueKind::Dword => {
            let n = data
                .parse::<u32>()
                .map_err(|e| SettingsError::Registry(format!("invalid dword '{data}': {e}")))?;
            Ok(RegValue {
                bytes: n.to_le_bytes().to_vec(),
                vtype: RegType::REG_DWORD,
            })
        }
        RegistryValueKind::Qword => {
            let n = data
                .parse::<u64>()
                .map_err(|e| SettingsError::Registry(format!("invalid qword '{data}': {e}")))?;
            Ok(RegValue {
                bytes: n.to_le_bytes().to_vec(),
                vtype: RegType::REG_QWORD,
            })
        }
        RegistryValueKind::Binary => {
            let bytes = hex::decode(data)
                .map_err(|e| SettingsError::Registry(format!("invalid binary hex: {e}")))?;
            Ok(RegValue {
                bytes,
                vtype: RegType::REG_BINARY,
            })
        }
        RegistryValueKind::MultiString => {
            let items: Vec<String> = serde_json::from_str(data)
                .map_err(|e| SettingsError::Registry(format!("invalid multi_sz json: {e}")))?;
            let mut bytes = Vec::new();
            for item in items {
                for u in item.encode_utf16().chain(std::iter::once(0)) {
                    bytes.extend_from_slice(&u.to_le_bytes());
                }
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
            Ok(RegValue {
                bytes,
                vtype: RegType::REG_MULTI_SZ,
            })
        }
    }
}

fn kind_to_reg_type_str(kind: RegistryValueKind) -> &'static str {
    match kind {
        RegistryValueKind::String => "REG_SZ",
        RegistryValueKind::ExpandString => "REG_EXPAND_SZ",
        RegistryValueKind::Dword => "REG_DWORD",
        RegistryValueKind::Qword => "REG_QWORD",
        RegistryValueKind::Binary => "REG_BINARY",
        RegistryValueKind::MultiString => "REG_MULTI_SZ",
    }
}

fn parse_reg_type_str(s: &str) -> Option<RegistryValueKind> {
    match s {
        "REG_SZ" => Some(RegistryValueKind::String),
        "REG_EXPAND_SZ" => Some(RegistryValueKind::ExpandString),
        "REG_DWORD" => Some(RegistryValueKind::Dword),
        "REG_QWORD" => Some(RegistryValueKind::Qword),
        "REG_BINARY" => Some(RegistryValueKind::Binary),
        "REG_MULTI_SZ" => Some(RegistryValueKind::MultiString),
        _ => None,
    }
}

pub fn extract_service_executable_and_args(image_path: &str) -> (String, Option<String>) {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        return (String::new(), None);
    }

    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let Some(end_quote) = after_quote.find('"') else {
            return (String::new(), None);
        };
        let exe = after_quote[..end_quote].trim().to_string();
        let rest = after_quote[end_quote + 1..].trim();
        let args = if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        };
        return (exe, args);
    }

    let lower = trimmed.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut best_split: Option<usize> = None;

    for ext in [".exe", ".bat", ".cmd", ".com"] {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lower[search_from..].find(ext) {
            let split_at = search_from + rel_idx + ext.len();
            let at_boundary =
                split_at == lower_bytes.len() || lower_bytes[split_at].is_ascii_whitespace();
            if at_boundary {
                best_split = Some(match best_split {
                    Some(prev) => prev.min(split_at),
                    None => split_at,
                });
                break;
            }
            search_from = split_at;
        }
    }

    if let Some(split_at) = best_split {
        let exe = trimmed[..split_at].trim().to_string();
        let rest = trimmed[split_at..].trim();
        let args = if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        };
        return (exe, args);
    }

    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let exe = parts.next().unwrap_or_default().to_string();
    let args = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (exe, args)
}

pub fn normalize_windows_drive_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.contains('"') {
        return None;
    }

    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);

    let lower = stripped.replace('/', "\\").to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }

    let drive = &lower[..2];
    let mut stack: Vec<&str> = Vec::new();
    for seg in lower[3..].split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
            continue;
        }
        if seg.contains(':') {
            return None;
        }
        let cleaned_seg = seg.trim_end_matches(['.', ' ']);
        if cleaned_seg.is_empty() {
            return None;
        }
        stack.push(cleaned_seg);
    }

    if stack.is_empty() {
        return Some(format!("{drive}\\"));
    }
    Some(format!("{drive}\\{}", stack.join("\\")))
}

fn normalize_msi_install_location(raw: &str) -> Option<String> {
    let clean = raw.trim().trim_matches('"');
    let norm = normalize_windows_drive_path(clean)?;
    if norm.len() <= 3 {
        return None;
    }
    let trimmed = norm.trim_end_matches('\\');
    if !trimmed[3..].contains('\\') && trimmed[3..].is_empty() {
        return None;
    }
    Some(format!("{trimmed}\\"))
}

pub fn collect_msi_install_locations() -> Vec<String> {
    let roots = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    let mut locations = Vec::new();
    for (hive, subkey_path) in roots {
        let Ok(uninstall) = RegKey::predef(hive).open_subkey_with_flags(subkey_path, KEY_READ)
        else {
            continue;
        };
        for name in uninstall.enum_keys().flatten() {
            let Ok(app_key) = uninstall.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            let is_msi = app_key.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1;
            if !is_msi {
                continue;
            }
            if let Ok(loc) = app_key.get_value::<String, _>("InstallLocation") {
                if let Some(norm) = normalize_msi_install_location(&loc) {
                    if !locations.contains(&norm) {
                        locations.push(norm);
                    }
                }
            }
        }
    }
    locations
}

fn is_normalized_portable_service_path(normalized: &str, msi_install_locations: &[String]) -> bool {
    if normalized.len() <= 3 || !normalized.ends_with(".exe") {
        return false;
    }

    if is_admin_protected_path(normalized) {
        return false;
    }

    let after_drive = &normalized[2..];
    let blocked_prefixes = [
        "\\windows\\",
        "\\program files\\",
        "\\program files (x86)\\",
        "\\programdata\\microsoft\\",
        "\\programdata\\package cache\\",
    ];
    for prefix in blocked_prefixes {
        if after_drive.starts_with(prefix) {
            return false;
        }
    }

    if after_drive.contains("\\windowsapps\\")
        || after_drive.contains("\\windows\\installer\\")
        || normalized.ends_with("\\msiexec.exe")
    {
        return false;
    }

    for loc in msi_install_locations {
        if let Some(norm_loc) = normalize_msi_install_location(loc) {
            if normalized.starts_with(&norm_loc) {
                return false;
            }
        }
    }

    true
}

pub fn is_portable_service_path_with_msi(
    raw_image_path: &str,
    msi_install_locations: &[String],
) -> bool {
    let (exe_raw, _) = extract_service_executable_and_args(raw_image_path);
    let trimmed = exe_raw.trim();
    if trimmed.is_empty() || trimmed.contains('"') {
        return false;
    }

    let raw_lower = trimmed.replace('/', "\\").to_ascii_lowercase();
    if raw_lower.starts_with("\\systemroot\\")
        || raw_lower.starts_with("system32\\")
        || raw_lower.starts_with("%systemroot%")
        || raw_lower.starts_with("%windir%")
        || raw_lower.starts_with("%programfiles%")
        || raw_lower.starts_with("%programfiles(x86)%")
        || raw_lower.starts_with("\\device\\")
    {
        return false;
    }

    if is_admin_protected_path(trimmed) {
        return false;
    }

    let Some(normalized) = normalize_windows_drive_path(trimmed) else {
        return false;
    };

    if !is_normalized_portable_service_path(&normalized, msi_install_locations) {
        return false;
    }

    if let Ok(resolved_path) = normalize_windows_absolute_path(Path::new(trimmed)) {
        let resolved_raw = resolved_path.to_string_lossy();
        if is_admin_protected_path(&resolved_raw) {
            return false;
        }
        let Some(resolved_norm) = normalize_windows_drive_path(&resolved_raw) else {
            return false;
        };
        if !is_normalized_portable_service_path(&resolved_norm, msi_install_locations) {
            return false;
        }
    }

    true
}

pub fn is_portable_service_path(raw_image_path: &str) -> bool {
    is_portable_service_path_with_msi(raw_image_path, &[])
}

#[allow(clippy::too_many_arguments)]
fn capture_registry_subtree_recursive(
    root: &RegKey,
    hive_name: &str,
    subkey_path: &str,
    module_id: &str,
    os_compat: OsCompat,
    requires_admin: bool,
    depth: usize,
    out: &mut Vec<CapturedRegistryValue>,
) {
    if depth > MAX_RECIPE_REG_DEPTH {
        return;
    }
    let Ok(key) = root.open_subkey_with_flags(subkey_path, KEY_READ) else {
        return;
    };
    for val_res in key.enum_values() {
        let Ok((name, raw_val)) = val_res else {
            continue;
        };
        if raw_val.bytes.len() > MAX_RECIPE_REG_VALUE_BYTES {
            continue;
        }
        if let Some((kind, data)) = encode_reg_value(&raw_val) {
            out.push(CapturedRegistryValue {
                module_id: module_id.to_string(),
                hive: hive_name.to_string(),
                subkey: subkey_path.to_string(),
                value_name: name,
                kind,
                data,
                os_compat,
                requires_admin,
            });
        }
    }
    for sub_res in key.enum_keys() {
        let Ok(child_name) = sub_res else {
            continue;
        };
        let child_path = format!("{subkey_path}\\{child_name}");
        capture_registry_subtree_recursive(
            root,
            hive_name,
            &child_path,
            module_id,
            os_compat,
            requires_admin,
            depth + 1,
            out,
        );
    }
}

pub fn capture_recipe_registry_keys(recipes: &[Recipe]) -> Vec<CapturedRegistryValue> {
    let mut out = Vec::new();
    for recipe in recipes {
        for raw_key in &recipe.registry_keys {
            let Some((raw_hive, subkey)) = raw_key.split_once('\\') else {
                continue;
            };
            let Some(hive) = normalize_hive_name(raw_hive) else {
                continue;
            };
            if hive == "HKU" || !has_valid_reg_subkey_syntax(subkey) {
                continue;
            }
            let Ok(root) = open_hive(hive) else {
                continue;
            };
            let requires_admin = recipe.requires_admin || hive == "HKLM";
            capture_registry_subtree_recursive(
                &root,
                hive,
                subkey,
                &recipe.id,
                recipe.os_compat,
                requires_admin,
                0,
                &mut out,
            );
        }
    }
    out
}

fn is_task_manager_preferences_entry(hive: &str, subkey: &str, value_name: &str) -> bool {
    normalize_hive_name(hive) == Some("HKCU")
        && subkey.eq_ignore_ascii_case("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager")
        && value_name.eq_ignore_ascii_case("Preferences")
}

fn is_active_power_scheme_entry(hive: &str, subkey: &str, value_name: &str) -> bool {
    normalize_hive_name(hive) == Some("HKLM")
        && subkey
            .eq_ignore_ascii_case("SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes")
        && value_name.eq_ignore_ascii_case("ActivePowerScheme")
}

fn normalize_power_scheme_guid(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let expected_lens = [8usize, 4, 4, 4, 12];
    for (part, expected_len) in parts.iter().zip(expected_lens) {
        if part.len() != expected_len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

fn power_scheme_exists_in_registry(canonical_guid: &str) -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = "SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes";
    hklm.open_subkey_with_flags(format!("{base}\\{canonical_guid}"), KEY_READ)
        .is_ok()
        || hklm
            .open_subkey_with_flags(format!("{base}\\{{{canonical_guid}}}"), KEY_READ)
            .is_ok()
}

fn decode_binary_power_scheme_guid(hex_str: &str) -> Option<String> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    if bytes.is_empty() {
        return None;
    }
    if let Ok(utf8) = std::str::from_utf8(&bytes) {
        if let Some(guid) = normalize_power_scheme_guid(utf8.trim_end_matches('\0')) {
            return Some(guid);
        }
    }
    if bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let trimmed = match units.iter().position(|&u| u == 0) {
            Some(pos) => {
                if units[pos..].iter().any(|&u| u != 0) {
                    return None;
                }
                &units[..pos]
            }
            None => &units[..],
        };
        let utf16 = String::from_utf16(trimmed).ok()?;
        return normalize_power_scheme_guid(&utf16);
    }
    None
}

fn extract_rollback_power_scheme_guid(
    previous_data: Option<&str>,
    previous_type: Option<&str>,
) -> Result<String, SettingsError> {
    let raw = previous_data.ok_or_else(|| {
        SettingsError::InvalidIdentifier("missing previous ActivePowerScheme GUID".to_string())
    })?;
    let parsed = match previous_type {
        Some("REG_SZ") | Some("REG_EXPAND_SZ") => {
            normalize_power_scheme_guid(raw.trim_end_matches('\0'))
        }
        Some("REG_BINARY") => decode_binary_power_scheme_guid(raw),
        None => normalize_power_scheme_guid(raw.trim_end_matches('\0'))
            .or_else(|| decode_binary_power_scheme_guid(raw)),
        Some(_) => None,
    };
    parsed.ok_or_else(|| SettingsError::InvalidIdentifier(raw.to_string()))
}

fn remove_last_overwrite_op(session: &mut RollbackSession, module_id: &str, copy_path: &Path) {
    let copy_str = copy_path.to_string_lossy();
    if let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == module_id)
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
            session.modules.retain(|m| m.module_id != module_id);
        }
    }
}

pub fn validate_hosts_content(content: &str) -> Result<(), String> {
    if content.len() > MAX_HOSTS_FILE_BYTES {
        return Err(format!(
            "hosts content exceeds maximum size of {MAX_HOSTS_FILE_BYTES} bytes"
        ));
    }
    if content
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err("hosts content contains forbidden control characters".to_string());
    }
    for (idx, raw_line) in content.lines().enumerate() {
        let stripped = raw_line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut tokens = stripped.split_ascii_whitespace();
        let Some(ip_tok) = tokens.next() else {
            continue;
        };
        let ip_core = ip_tok.split('%').next().unwrap_or(ip_tok);
        if ip_core.parse::<IpAddr>().is_err() {
            return Err(format!(
                "invalid IP address on hosts line {}: '{}'",
                idx + 1,
                ip_tok
            ));
        }
        let mut host_count = 0usize;
        for host in tokens {
            if host.len() > 253
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(format!(
                    "invalid hostname on hosts line {}: '{}'",
                    idx + 1,
                    host
                ));
            }
            host_count += 1;
        }
        if host_count == 0 {
            return Err(format!(
                "missing hostname on hosts line {}: '{}'",
                idx + 1,
                raw_line.trim()
            ));
        }
    }
    Ok(())
}

fn apply_hosts_content_to_path_with(
    hosts_path: &Path,
    hosts_content: &str,
    mut rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
    write_fn: impl FnOnce(&Path, &[u8]) -> std::io::Result<()>,
) -> Result<(), String> {
    validate_hosts_content(hosts_content)?;
    verify_target_ancestors_safe(hosts_path)
        .map_err(|err| format!("unsafe hosts target path: {err}"))?;
    let existed_before = hosts_path.exists();
    let mut recorded_backup_copy: Option<PathBuf> = None;
    if existed_before {
        if let Some((journal, session)) = rollback.as_mut() {
            match journal.backup_before_overwrite(
                session,
                "hosts",
                "Windows Hosts File",
                3,
                true,
                hosts_path,
            ) {
                Ok(copy_path) => recorded_backup_copy = Some(copy_path),
                Err(err) => {
                    return Err(format!(
                        "hosts rollback backup failed; aborting overwrite: {err}"
                    ));
                }
            }
        }
    }
    match write_fn(hosts_path, hosts_content.as_bytes()) {
        Ok(()) => {
            if !existed_before {
                if let Some((journal, session)) = rollback.as_mut() {
                    journal.record_created_file(
                        session,
                        "hosts",
                        "Windows Hosts File",
                        3,
                        true,
                        hosts_path,
                    );
                }
            }
            Ok(())
        }
        Err(err) => {
            if let Some(copy_path) = recorded_backup_copy {
                let _ = fs::remove_file(windows_long_path(&copy_path));
                if let Some((_, session)) = rollback.as_mut() {
                    remove_last_overwrite_op(session, "hosts", &copy_path);
                }
            }
            Err(format!("failed to write hosts: {err}"))
        }
    }
}

fn capture_curated_registry_values(source_os: &OsInfo) -> Vec<CapturedRegistryValue> {
    let mut out = Vec::new();
    for spec in CURATED_REGISTRY_SPECS {
        let Ok(root) = open_hive(spec.hive) else {
            continue;
        };
        let Ok(subkey) = root.open_subkey_with_flags(spec.subkey, KEY_READ) else {
            continue;
        };
        let Ok(raw_val) = subkey.get_raw_value(spec.value_name) else {
            continue;
        };
        if let Some((kind, data)) = encode_reg_value(&raw_val) {
            let os_compat =
                if is_task_manager_preferences_entry(spec.hive, spec.subkey, spec.value_name) {
                    if source_os.is_win11() {
                        OsCompat::Win11Only
                    } else {
                        OsCompat::Win10Only
                    }
                } else {
                    spec.os_compat
                };
            out.push(CapturedRegistryValue {
                module_id: spec.module_id.to_string(),
                hive: spec.hive.to_string(),
                subkey: spec.subkey.to_string(),
                value_name: spec.value_name.to_string(),
                kind,
                data,
                os_compat,
                requires_admin: spec.requires_admin,
            });
        }
    }

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(preload) = hkcu.open_subkey_with_flags("Keyboard Layout\\Preload", KEY_READ) {
        for val_res in preload.enum_values() {
            let Ok((name, raw_val)) = val_res else {
                continue;
            };
            if let Some((kind, data)) = encode_reg_value(&raw_val) {
                out.push(CapturedRegistryValue {
                    module_id: "keyboard_layouts".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: "Keyboard Layout\\Preload".to_string(),
                    value_name: name,
                    kind,
                    data,
                    os_compat: OsCompat::Common,
                    requires_admin: false,
                });
            }
        }
    }

    for recipe_root in ALLOWED_RECIPE_REGISTRY_ROOTS {
        let Ok(root) = open_hive(recipe_root.hive) else {
            continue;
        };
        capture_registry_subtree_recursive(
            &root,
            recipe_root.hive,
            recipe_root.subkey,
            recipe_root.module_id,
            recipe_root.os_compat,
            recipe_root.requires_admin,
            0,
            &mut out,
        );
    }

    out
}

fn capture_displays() -> Vec<DisplayModeReport> {
    let dpi_scale_percent = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Control Panel\\Desktop\\WindowMetrics", KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("AppliedDPI").ok())
        .map(|dpi| (dpi.saturating_mul(100)) / 96);

    let mut displays = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut device: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
        device.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        let ok = unsafe { EnumDisplayDevicesW(std::ptr::null(), index, &mut device, 0) };
        if ok == 0 {
            break;
        }
        index += 1;

        if (device.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0 {
            continue;
        }

        let mut devmode: DEVMODEW = unsafe { std::mem::zeroed() };
        devmode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        let mode_ok = unsafe {
            EnumDisplaySettingsW(
                device.DeviceName.as_ptr(),
                ENUM_CURRENT_SETTINGS,
                &mut devmode,
            )
        };
        if mode_ok == 0 {
            continue;
        }

        displays.push(DisplayModeReport {
            device_name: wide_slice_to_string(&device.DeviceName),
            device_string: wide_slice_to_string(&device.DeviceString),
            width: devmode.dmPelsWidth,
            height: devmode.dmPelsHeight,
            refresh_hz: devmode.dmDisplayFrequency,
            bits_per_pixel: devmode.dmBitsPerPel,
            dpi_scale_percent,
        });
    }

    displays
}

fn decode_hosts_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return Some(utf8.to_string());
    }
    let acp = unsafe { GetACP() };
    Some(decode_oem_or_utf8_with_cp(acp, bytes))
}

fn capture_hosts_file() -> Option<String> {
    let path = system32_dir().join("drivers").join("etc").join("hosts");
    let bytes = fs::read(path).ok()?;
    decode_hosts_bytes(&bytes)
}

pub fn is_ignored_env_var(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains('=') || has_control_chars(trimmed) {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    IGNORED_ENV_VARS.contains(&upper.as_str())
        || upper.starts_with("COR_")
        || upper.starts_with("CORECLR_")
        || upper.starts_with("COMPLUS_")
        || upper.starts_with("CARGO_TARGET_")
        || upper.starts_with("DOTNET_STARTUP_")
}

fn preserve_string_or_expand_kind(kind: RegistryValueKind) -> RegistryValueKind {
    if kind == RegistryValueKind::ExpandString {
        RegistryValueKind::ExpandString
    } else {
        RegistryValueKind::String
    }
}

fn capture_custom_env_vars() -> Vec<EnvVarEntry> {
    let mut vars = Vec::new();
    let scopes = [
        (HKEY_CURRENT_USER, "Environment", "user", false),
        (
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            "machine",
            true,
        ),
    ];

    for (hive, subkey, scope, requires_admin) in scopes {
        let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for item in key.enum_values().flatten() {
            let (name, raw_val) = item;
            if is_ignored_env_var(&name) {
                continue;
            }
            if let Some((kind, data)) = encode_reg_value(&raw_val) {
                vars.push(EnvVarEntry {
                    scope: scope.to_string(),
                    name,
                    value: data,
                    requires_admin,
                    kind: preserve_string_or_expand_kind(kind),
                });
            }
        }
    }
    vars
}

fn capture_startup_entries() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let reg_locations = [
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKCU\\...\\Run",
            false,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\...\\Run",
            true,
        ),
    ];

    for (hive, subkey, location, requires_admin) in reg_locations {
        let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for (name, raw_val) in key.enum_values().flatten() {
            if let Some((kind, command)) = encode_reg_value(&raw_val) {
                entries.push(StartupEntry {
                    name,
                    command,
                    location: location.to_string(),
                    requires_admin,
                    kind: preserve_string_or_expand_kind(kind),
                });
            }
        }
    }

    if let Some(appdata) = std::env::var_os("APPDATA") {
        let user_startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        collect_startup_folder(&user_startup, "User Startup Folder", false, &mut entries);
    }

    if let Some(program_data) = std::env::var_os("PROGRAMDATA") {
        let common_startup = PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        collect_startup_folder(
            &common_startup,
            "All Users Startup Folder",
            true,
            &mut entries,
        );
    }

    entries
}

fn collect_startup_folder(
    dir: &Path,
    location: &str,
    requires_admin: bool,
    entries: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        entries.push(StartupEntry {
            name: name.to_string(),
            command: path.to_string_lossy().into_owned(),
            location: location.to_string(),
            requires_admin,
            kind: RegistryValueKind::String,
        });
    }
}

fn capture_portable_services() -> Vec<PortableServiceSpec> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(services_root) =
        hklm.open_subkey_with_flags("SYSTEM\\CurrentControlSet\\Services", KEY_READ)
    else {
        return Vec::new();
    };
    let msi_locations = collect_msi_install_locations();

    let mut results = Vec::new();
    for service_name in services_root.enum_keys().flatten() {
        let Ok(svc_key) = services_root.open_subkey_with_flags(&service_name, KEY_READ) else {
            continue;
        };
        let svc_type = svc_key.get_value::<u32, _>("Type").unwrap_or(0);
        if svc_type != 0x10 && svc_type != 0x20 {
            continue;
        }
        let Ok(image_path) = svc_key.get_value::<String, _>("ImagePath") else {
            continue;
        };
        if !is_portable_service_path_with_msi(&image_path, &msi_locations) {
            continue;
        }

        let (binary_path, arguments) = extract_service_executable_and_args(&image_path);
        let display_name = svc_key
            .get_value::<String, _>("DisplayName")
            .unwrap_or_else(|_| service_name.clone());
        let description = svc_key.get_value::<String, _>("Description").ok();
        let start_val = svc_key.get_value::<u32, _>("Start").unwrap_or(3);
        let start_type = match start_val {
            2 => "auto",
            4 => "disabled",
            _ => "demand",
        }
        .to_string();

        let mut bundled_driver_files = Vec::new();
        if let Some(parent) = Path::new(&binary_path).parent() {
            if let Ok(siblings) = fs::read_dir(parent) {
                for item in siblings.flatten() {
                    let p = item.path();
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        if ext.eq_ignore_ascii_case("sys") {
                            bundled_driver_files.push(p.to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }

        results.push(PortableServiceSpec {
            service_name,
            display_name,
            binary_path,
            arguments,
            start_type,
            description,
            bundled_driver_files,
        });
    }

    results
}

pub fn normalize_task_xml_for_utf8(xml: &str) -> String {
    let trimmed_bom = xml.trim_start_matches('\u{feff}');
    let Some(decl_start) = trimmed_bom.find("<?xml") else {
        return trimmed_bom.to_string();
    };
    let rest = &trimmed_bom[decl_start..];
    let Some(decl_end_rel) = rest.find("?>") else {
        return trimmed_bom.to_string();
    };
    let decl = &rest[..decl_end_rel + 2];
    let lower_decl = decl.to_ascii_lowercase();
    let mut replaced_decl = decl.to_string();

    for needle in [
        "encoding=\"utf-16le\"",
        "encoding='utf-16le'",
        "encoding=\"utf-16be\"",
        "encoding='utf-16be'",
        "encoding=\"utf-16\"",
        "encoding='utf-16'",
    ] {
        if let Some(pos) = lower_decl.find(needle) {
            let mut updated = String::with_capacity(decl.len());
            updated.push_str(&decl[..pos]);
            updated.push_str("encoding=\"UTF-8\"");
            updated.push_str(&decl[pos + needle.len()..]);
            replaced_decl = updated;
            break;
        }
    }

    let mut out = String::with_capacity(trimmed_bom.len());
    out.push_str(&trimmed_bom[..decl_start]);
    out.push_str(&replaced_decl);
    out.push_str(&rest[decl_end_rel + 2..]);
    out
}

fn decode_task_xml_bytes(bytes: &[u8]) -> String {
    let decoded = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    normalize_task_xml_for_utf8(&decoded)
}

fn capture_custom_scheduled_tasks() -> Vec<ScheduledTaskExport> {
    let tasks_dir = system32_dir().join("Tasks");
    if !tasks_dir.is_dir() {
        return Vec::new();
    }

    let mut tasks = Vec::new();
    for entry in walkdir::WalkDir::new(&tasks_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !name.eq_ignore_ascii_case("Microsoft")
        })
        .flatten()
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&tasks_dir) else {
            continue;
        };
        let task_path = format!("\\{}", rel.to_string_lossy());
        let task_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if task_name.is_empty() {
            continue;
        }
        let xml_content = match fs::read(path) {
            Ok(bytes) => decode_task_xml_bytes(&bytes),
            Err(_) => continue,
        };
        if xml_content.trim().is_empty() {
            continue;
        }
        tasks.push(ScheduledTaskExport {
            task_name,
            task_path,
            xml_content,
            requires_admin: true,
        });
    }

    tasks
}

fn capture_icc_profiles() -> Vec<IccProfileEntry> {
    let color_dir = system32_dir().join("spool").join("drivers").join("color");
    let Ok(read_dir) = fs::read_dir(&color_dir) else {
        return Vec::new();
    };

    let mut profiles = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("icc") && !ext.eq_ignore_ascii_case("icm") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name.eq_ignore_ascii_case("sRGB Color Space Profile.icm") {
            continue;
        }
        profiles.push(IccProfileEntry {
            file_name: file_name.to_string(),
            source_path: path.to_string_lossy().into_owned(),
        });
    }
    profiles
}

pub fn capture_windows_settings() -> WindowsSettingsBundle {
    let source_os = detect_os_info();
    let license = detect_windows_license();
    let registry_values = capture_curated_registry_values(&source_os);
    WindowsSettingsBundle {
        source_os: Some(source_os),
        license: Some(license),
        registry_values,
        displays: capture_displays(),
        hosts_content: capture_hosts_file(),
        env_vars: capture_custom_env_vars(),
        startup_entries: capture_startup_entries(),
        portable_services: capture_portable_services(),
        scheduled_tasks: capture_custom_scheduled_tasks(),
        icc_profiles: capture_icc_profiles(),
    }
}

fn broadcast_environment_change() {
    let env_wide: Vec<u16> = "Environment"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut result: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            2000,
            &mut result,
        );
    }
}

fn resolve_effective_hive_and_subkey(
    hive: &str,
    subkey: &str,
    target_user_sid: Option<&str>,
) -> Result<(String, String), SettingsError> {
    let Some(norm_hive) = normalize_hive_name(hive) else {
        return Err(SettingsError::Registry(format!(
            "unsupported hive '{hive}'"
        )));
    };
    if norm_hive == "HKU" {
        return Err(SettingsError::UnsafeRegistryKey(format!(
            "{hive}\\{subkey}"
        )));
    }
    if norm_hive == "HKCU" {
        if let Some(sid) = target_user_sid {
            if !is_valid_windows_sid(sid) || is_builtin_or_service_sid(sid) {
                return Err(SettingsError::InvalidIdentifier(sid.to_string()));
            }
            return Ok(("HKU".to_string(), format!("{sid}\\{subkey}")));
        }
    }
    Ok((norm_hive.to_string(), subkey.to_string()))
}

fn collect_missing_deletable_ancestors(
    root: &RegKey,
    eff_hive: &str,
    eff_subkey: &str,
    allowed_user_sid: Option<&str>,
) -> Vec<String> {
    let segments: Vec<&str> = eff_subkey.split('\\').filter(|s| !s.is_empty()).collect();
    let start_idx = if eff_hive.eq_ignore_ascii_case("HKU") {
        1
    } else {
        0
    };
    let mut missing = Vec::new();
    for idx in start_idx..segments.len() {
        let candidate = segments[..=idx].join("\\");
        if root.open_subkey_with_flags(&candidate, KEY_READ).is_err()
            && is_allowed_rollback_registry_delete_for_user(eff_hive, &candidate, allowed_user_sid)
        {
            missing.push(candidate);
        }
    }
    missing
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordedStartupRunSnapshot {
    key_path: String,
    value_name: String,
    previous_data: String,
    previous_type: String,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn wifi_backup_filename(profile_name: &str) -> String {
    format!(
        "wifi_{}.xml",
        sha256_hex(&profile_name.trim().to_ascii_lowercase())
    )
}

fn task_backup_filename(task_name: &str) -> String {
    let norm = task_name
        .trim()
        .replace('/', "\\")
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    format!("task_{}.xml", sha256_hex(&norm))
}

fn startup_run_backup_filename(key_path: &str, value_name: &str) -> String {
    let composite = format!(
        "{}\0{}",
        key_path.trim().to_ascii_uppercase(),
        value_name.trim().to_ascii_lowercase()
    );
    format!("run_{}.json", sha256_hex(&composite))
}

fn write_session_original_bytes(
    journal: &RollbackJournal,
    session: &RollbackSession,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, SettingsError> {
    let session_dir = journal.session_dir(&session.session_id);
    let originals_dir = session_dir.join("originals");
    verify_target_ancestors_safe(&originals_dir).map_err(|e| {
        SettingsError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))
    })?;
    fs::create_dir_all(windows_long_path(&originals_dir))?;
    let dest = originals_dir.join(filename);
    verify_target_ancestors_safe(&dest).map_err(|e| {
        SettingsError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))
    })?;
    atomic_write_bytes(&dest, bytes)?;
    Ok(dest)
}

fn load_verified_session_original_bytes(
    session_dir: Option<&Path>,
    filename: &str,
) -> Option<Vec<u8>> {
    let sdir = session_dir?;
    let originals_dir = sdir.join("originals");
    verify_target_ancestors_safe(&originals_dir).ok()?;
    let long_orig = windows_long_path(&originals_dir);
    let orig_meta = fs::symlink_metadata(&long_orig).ok()?;
    if is_symlink_or_reparse_dir(&orig_meta)
        || is_reparse_point_metadata(&orig_meta)
        || !orig_meta.is_dir()
    {
        return None;
    }
    let canon_orig = fs::canonicalize(&long_orig).ok()?;
    let candidate = originals_dir.join(filename);
    let safe_path =
        verify_existing_file_inside_root(&originals_dir, &canon_orig, &candidate).ok()?;
    fs::read(windows_long_path(&safe_path)).ok()
}

fn verify_recorded_startup_run_snapshot(
    session_dir: Option<&Path>,
    key_path: &str,
    value_name: &str,
    previous_data: Option<&str>,
    previous_type: Option<&str>,
) -> bool {
    let (Some(data), Some(ty)) = (previous_data, previous_type) else {
        return false;
    };
    if !matches!(ty, "REG_SZ" | "REG_EXPAND_SZ") || has_control_chars(data) {
        return false;
    }
    let filename = startup_run_backup_filename(key_path, value_name);
    let Some(bytes) = load_verified_session_original_bytes(session_dir, &filename) else {
        return false;
    };
    let Ok(snapshot) = serde_json::from_slice::<RecordedStartupRunSnapshot>(&bytes) else {
        return false;
    };
    snapshot.key_path.eq_ignore_ascii_case(key_path)
        && snapshot.value_name.eq_ignore_ascii_case(value_name)
        && snapshot.previous_data == data
        && snapshot.previous_type == ty
}

fn export_existing_scheduled_task_xml(task_name: &str) -> Option<String> {
    let mut cmd = system32_command("schtasks.exe");
    cmd.args(["/Query", "/TN", task_name, "/XML"]);
    let out = run_command_with_timeout(&mut cmd, ROLLBACK_EXPORT_TIMEOUT).ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let decoded = decode_task_xml_bytes(&out.stdout);
    if decoded.trim().is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn export_existing_wifi_profile_xml(profile_name: &str) -> Option<String> {
    let tmp_dir = ExclusiveTempDir::create_restricted("reclaim_wifi_prev").ok()?;
    let name_arg = format!("name={profile_name}");
    let folder_arg = format!("folder={}", tmp_dir.path().to_string_lossy());
    let mut cmd = system32_command("netsh.exe");
    cmd.args([
        "wlan",
        "export",
        "profile",
        &name_arg,
        "key=clear",
        &folder_arg,
    ]);
    let out = run_command_with_timeout(&mut cmd, ROLLBACK_EXPORT_TIMEOUT).ok()?;
    if !out.status.success() {
        return None;
    }
    let entries = fs::read_dir(tmp_dir.path()).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
        {
            if let Ok(xml) = fs::read_to_string(&path) {
                if !xml.trim().is_empty() {
                    return Some(xml);
                }
            }
        }
    }
    None
}

fn write_registry_with_rollback(
    entry: &CapturedRegistryValue,
    target_user_sid: Option<&str>,
    mut rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<(), SettingsError> {
    let (eff_hive, eff_subkey) =
        resolve_effective_hive_and_subkey(&entry.hive, &entry.subkey, target_user_sid)?;
    let raw = build_reg_value(entry.kind, &entry.data)?;
    let root = open_hive(&eff_hive)?;
    let missing_deletable =
        collect_missing_deletable_ancestors(&root, &eff_hive, &eff_subkey, target_user_sid);
    let (key, _) = root
        .create_subkey(&eff_subkey)
        .map_err(|e| SettingsError::Registry(format!("{eff_hive}\\{eff_subkey}: {e}")))?;

    let prev = key
        .get_raw_value(&entry.value_name)
        .ok()
        .and_then(|v| encode_reg_value(&v));

    if let Err(e) = key.set_raw_value(&entry.value_name, &raw) {
        drop(key);
        for created_subkey in missing_deletable.iter().rev() {
            let _ = root.delete_subkey(created_subkey);
        }
        return Err(SettingsError::Registry(format!(
            "{}: {e}",
            entry.value_name
        )));
    }

    let full_key_path = format!("{eff_hive}\\{eff_subkey}");
    if let Some((journal, session)) = rollback.as_mut() {
        if entry.module_id == "startup_entries" {
            if let Some((prev_kind, prev_data)) = prev.as_ref() {
                let snapshot = RecordedStartupRunSnapshot {
                    key_path: full_key_path.clone(),
                    value_name: entry.value_name.clone(),
                    previous_data: prev_data.clone(),
                    previous_type: kind_to_reg_type_str(*prev_kind).to_string(),
                };
                if let Ok(bytes) = serde_json::to_vec(&snapshot) {
                    let filename = startup_run_backup_filename(&full_key_path, &entry.value_name);
                    let _ = write_session_original_bytes(journal, session, &filename, &bytes);
                }
            }
        }
        for created_subkey in missing_deletable {
            journal.record_custom_op(
                session,
                &entry.module_id,
                &entry.module_id,
                3,
                entry.requires_admin,
                RollbackOperation::DeleteCreatedRegistryKey {
                    key_path: format!("{eff_hive}\\{created_subkey}"),
                },
            );
        }
        journal.record_custom_op(
            session,
            &entry.module_id,
            &entry.module_id,
            3,
            entry.requires_admin,
            RollbackOperation::RestoreRegistryValue {
                key_path: full_key_path,
                value_name: entry.value_name.clone(),
                previous_data: prev.as_ref().map(|(_, d)| d.clone()),
                previous_type: prev
                    .as_ref()
                    .map(|(k, _)| kind_to_reg_type_str(*k).to_string()),
            },
        );
    }

    Ok(())
}

pub fn apply_startup_entries(
    entries: &[StartupEntry],
    skip_admin: bool,
    target_user_sid: Option<&str>,
    mut rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> (usize, Vec<String>, Vec<String>) {
    let mut applied = 0usize;
    let mut skipped_admin = Vec::new();
    let mut errors = Vec::new();

    for item in entries {
        let name = item.name.trim();
        let command = item.command.trim();
        if name.is_empty()
            || command.is_empty()
            || has_control_chars(name)
            || has_control_chars(command)
        {
            errors.push(format!("rejected invalid startup entry '{}'", item.name));
            continue;
        }

        let (hive, requires_admin) = if item.location.eq_ignore_ascii_case("HKCU\\...\\Run")
            || item
                .location
                .eq_ignore_ascii_case("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
        {
            ("HKCU", false)
        } else if item.location.eq_ignore_ascii_case("HKLM\\...\\Run")
            || item
                .location
                .eq_ignore_ascii_case("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
        {
            ("HKLM", true)
        } else {
            continue;
        };

        if requires_admin && skip_admin {
            skipped_admin.push(format!("startup:{name}"));
            continue;
        }

        let reg_entry = CapturedRegistryValue {
            module_id: "startup_entries".to_string(),
            hive: hive.to_string(),
            subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: name.to_string(),
            kind: preserve_string_or_expand_kind(item.kind),
            data: command.to_string(),
            os_compat: OsCompat::Common,
            requires_admin,
        };
        let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
        match write_registry_with_rollback(&reg_entry, target_user_sid, rb) {
            Ok(()) => applied += 1,
            Err(err) => errors.push(err.to_string()),
        }
    }

    (applied, skipped_admin, errors)
}

pub fn apply_windows_settings(
    bundle: &WindowsSettingsBundle,
    current_os: &OsInfo,
    allow_os_mismatch: bool,
    skip_admin: bool,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> SettingsApplyReport {
    apply_windows_settings_for_user(
        bundle,
        current_os,
        allow_os_mismatch,
        skip_admin,
        None,
        rollback,
    )
}

pub fn apply_windows_settings_for_user(
    bundle: &WindowsSettingsBundle,
    current_os: &OsInfo,
    allow_os_mismatch: bool,
    skip_admin: bool,
    target_user_sid: Option<&str>,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> SettingsApplyReport {
    apply_windows_settings_with_options(
        bundle,
        current_os,
        SettingsApplyOptions {
            allow_os_mismatch,
            skip_admin,
            ..SettingsApplyOptions::default()
        },
        target_user_sid,
        rollback,
    )
}

pub fn apply_windows_settings_with_options(
    bundle: &WindowsSettingsBundle,
    current_os: &OsInfo,
    options: SettingsApplyOptions,
    target_user_sid: Option<&str>,
    mut rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> SettingsApplyReport {
    let mut report = SettingsApplyReport::default();

    for reg in &bundle.registry_values {
        let Some((enforced_os_compat, enforced_requires_admin)) =
            is_allowed_bundle_registry_entry(reg, options.allow_startup_entries)
        else {
            report.errors.push(format!(
                "refusing non-allowlisted registry entry {}\\{}\\{}",
                reg.hive, reg.subkey, reg.value_name
            ));
            continue;
        };

        let effective_os_compat = if enforced_os_compat != OsCompat::Common {
            enforced_os_compat
        } else if is_task_manager_preferences_entry(&reg.hive, &reg.subkey, &reg.value_name) {
            if let Some(src_os) = &bundle.source_os {
                if src_os.is_win11() {
                    OsCompat::Win11Only
                } else {
                    OsCompat::Win10Only
                }
            } else if !options.allows_os_mismatch_for(&reg.module_id, OsCompat::Common) {
                report.skipped_os_mismatch.push(format!(
                    "{}:{}\\{}\\{}",
                    reg.module_id, reg.hive, reg.subkey, reg.value_name
                ));
                continue;
            } else {
                enforced_os_compat
            }
        } else if reg.os_compat != OsCompat::Common {
            reg.os_compat
        } else {
            enforced_os_compat
        };
        let effective_requires_admin = reg.requires_admin || enforced_requires_admin;

        if !effective_os_compat.is_compatible_with(current_os)
            && !options.allows_os_mismatch_for(&reg.module_id, effective_os_compat)
        {
            report.skipped_os_mismatch.push(format!(
                "{}:{}\\{}\\{}",
                reg.module_id, reg.hive, reg.subkey, reg.value_name
            ));
            continue;
        }
        if effective_requires_admin && options.skip_admin {
            report.skipped_admin.push(format!(
                "{}:{}\\{}\\{}",
                reg.module_id, reg.hive, reg.subkey, reg.value_name
            ));
            continue;
        }

        if is_active_power_scheme_entry(&reg.hive, &reg.subkey, &reg.value_name) {
            let Some(canonical_guid) = normalize_power_scheme_guid(&reg.data) else {
                report
                    .warnings
                    .push(format!("Skipped invalid power scheme GUID '{}'.", reg.data));
                continue;
            };
            if !power_scheme_exists_in_registry(&canonical_guid) {
                report.warnings.push(format!(
                    "Skipped power scheme '{canonical_guid}' because it does not exist on this Windows installation."
                ));
                continue;
            }
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let prev = hklm
                .open_subkey_with_flags(&reg.subkey, KEY_READ)
                .ok()
                .and_then(|k| k.get_raw_value(&reg.value_name).ok())
                .and_then(|v| encode_reg_value(&v));
            match system32_command("powercfg.exe")
                .args(["/setactive", &canonical_guid])
                .output()
            {
                Ok(out) if out.status.success() => {
                    if let Some((journal, session)) = rollback.as_mut() {
                        journal.record_custom_op(
                            session,
                            &reg.module_id,
                            &reg.module_id,
                            3,
                            true,
                            RollbackOperation::RestoreRegistryValue {
                                key_path: format!("HKLM\\{}", reg.subkey),
                                value_name: reg.value_name.clone(),
                                previous_data: prev.as_ref().map(|(_, d)| d.clone()),
                                previous_type: prev
                                    .as_ref()
                                    .map(|(k, _)| kind_to_reg_type_str(*k).to_string()),
                            },
                        );
                    }
                    report.applied_registry += 1;
                }
                Ok(out) => {
                    let msg = format!(
                        "{} {}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    report.errors.push(format!(
                        "powercfg /setactive {canonical_guid} failed: {}",
                        msg.trim()
                    ));
                }
                Err(err) => report
                    .errors
                    .push(format!("failed to launch powercfg.exe: {err}")),
            }
            continue;
        }

        let mut sanitized = reg.clone();
        sanitized.os_compat = effective_os_compat;
        sanitized.requires_admin = effective_requires_admin;

        let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
        match write_registry_with_rollback(&sanitized, target_user_sid, rb) {
            Ok(()) => report.applied_registry += 1,
            Err(err) => report.errors.push(err.to_string()),
        }
    }

    let mut env_changed = false;
    for env_var in &bundle.env_vars {
        if is_ignored_env_var(&env_var.name) || has_control_chars(&env_var.value) {
            report.errors.push(format!(
                "refusing protected or invalid environment variable '{}'",
                env_var.name
            ));
            continue;
        }
        let is_machine = env_var.scope.eq_ignore_ascii_case("machine");
        let requires_admin = env_var.requires_admin || is_machine;
        if requires_admin && options.skip_admin {
            report
                .skipped_admin
                .push(format!("env:{}:{}", env_var.scope, env_var.name));
            continue;
        }
        let (hive, subkey) = if is_machine {
            (
                "HKLM",
                "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            )
        } else {
            ("HKCU", "Environment")
        };
        let entry = CapturedRegistryValue {
            module_id: "env_vars".to_string(),
            hive: hive.to_string(),
            subkey: subkey.to_string(),
            value_name: env_var.name.trim().to_string(),
            kind: preserve_string_or_expand_kind(env_var.kind),
            data: env_var.value.clone(),
            os_compat: OsCompat::Common,
            requires_admin,
        };
        let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
        match write_registry_with_rollback(&entry, target_user_sid, rb) {
            Ok(()) => {
                report.applied_env_vars += 1;
                env_changed = true;
            }
            Err(err) => report.errors.push(err.to_string()),
        }
    }
    if env_changed {
        broadcast_environment_change();
    }

    if !bundle.startup_entries.is_empty() {
        if options.allow_startup_entries {
            let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
            let (applied, skipped, errs) = apply_startup_entries(
                &bundle.startup_entries,
                options.skip_admin,
                target_user_sid,
                rb,
            );
            report.applied_startup_entries += applied;
            report.skipped_admin.extend(skipped);
            report.errors.extend(errs);
        } else {
            report.warnings.push(format!(
                "Skipped {} startup entry(ies); explicit opt-in is required to restore startup commands.",
                bundle.startup_entries.len()
            ));
        }
    }

    if let Some(hosts_content) = &bundle.hosts_content {
        if options.allow_hosts == Some(false) {
            report
                .warnings
                .push("Skipped hosts file restore; explicit opt-in was disabled.".to_string());
        } else if options.skip_admin {
            report.skipped_admin.push("hosts".to_string());
        } else {
            let hosts_path = system32_dir().join("drivers").join("etc").join("hosts");
            let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
            match apply_hosts_content_to_path_with(
                &hosts_path,
                hosts_content,
                rb,
                atomic_write_bytes,
            ) {
                Ok(()) => report.applied_hosts = true,
                Err(err) => report.errors.push(err),
            }
        }
    }

    if !bundle.portable_services.is_empty() {
        if options.allow_portable_services {
            for svc in &bundle.portable_services {
                if options.skip_admin {
                    report
                        .skipped_admin
                        .push(format!("service:{}", svc.service_name));
                    continue;
                }
                let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
                match register_portable_service_with_options(
                    svc,
                    options.allow_auto_start_services,
                    rb,
                ) {
                    Ok(warn) => {
                        report.registered_services.push(svc.service_name.clone());
                        if let Some(w) = warn {
                            report.warnings.push(w);
                        }
                    }
                    Err(err) => report.errors.push(err.to_string()),
                }
            }
        } else {
            report.warnings.push(format!(
                "Skipped {} portable service(s); explicit opt-in is required to register Windows services.",
                bundle.portable_services.len()
            ));
        }
    }

    if !bundle.scheduled_tasks.is_empty() {
        if options.allow_scheduled_tasks {
            for task in &bundle.scheduled_tasks {
                if options.skip_admin {
                    report
                        .skipped_admin
                        .push(format!("task:{}", task.task_path));
                    continue;
                }
                let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
                match import_scheduled_task_for_user(
                    &task.task_path,
                    &task.xml_content,
                    target_user_sid,
                    rb,
                ) {
                    Ok(()) => report.imported_tasks.push(task.task_path.clone()),
                    Err(err) => report.errors.push(err.to_string()),
                }
            }
        } else {
            report.warnings.push(format!(
                "Skipped {} scheduled task(s); explicit opt-in is required to import scheduled tasks.",
                bundle.scheduled_tasks.len()
            ));
        }
    }

    report
}

fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name == name.trim()
        && name.len() <= 256
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_valid_task_name(name: &str) -> bool {
    let trimmed = name.trim();
    let stripped = trimmed.trim_start_matches('\\').trim();
    !trimmed.is_empty()
        && !stripped.is_empty()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('-')
        && !trimmed.contains("..")
        && trimmed.chars().all(|c| {
            !c.is_control() && !matches!(c, '"' | '\'' | '&' | '|' | ';' | '<' | '>' | '*' | '?')
        })
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn has_unsafe_service_arg_chars(args: &str) -> bool {
    args.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '"' | '\'' | '&' | '|' | ';' | '<' | '>' | '%' | '!' | '^' | '`' | '$' | '(' | ')'
            )
    })
}

fn is_safe_service_binary_path_input(binary_path: &str) -> bool {
    if binary_path.is_empty()
        || binary_path != binary_path.trim()
        || binary_path.contains('"')
        || binary_path.contains("..")
        || has_control_chars(binary_path)
    {
        return false;
    }
    let bytes = binary_path.as_bytes();
    bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !binary_path[2..].contains(':')
}

fn canonicalize_and_verify_portable_service_exe(
    binary_path: &str,
    msi_locations: &[String],
) -> Result<String, SettingsError> {
    if !is_safe_service_binary_path_input(binary_path) {
        return Err(SettingsError::NonPortableServicePath(
            binary_path.to_string(),
        ));
    }
    if !is_portable_service_path_with_msi(binary_path, msi_locations) {
        return Err(SettingsError::NonPortableServicePath(
            binary_path.to_string(),
        ));
    }

    let raw_path = Path::new(binary_path);
    verify_target_ancestors_safe(raw_path)
        .map_err(|_| SettingsError::NonPortableServicePath(binary_path.to_string()))?;

    let meta = fs::symlink_metadata(raw_path)
        .map_err(|_| SettingsError::NonPortableServicePath(binary_path.to_string()))?;
    if !meta.is_file() || is_symlink_or_reparse_dir(&meta) || is_reparse_point_metadata(&meta) {
        return Err(SettingsError::NonPortableServicePath(
            binary_path.to_string(),
        ));
    }

    let canonical = fs::canonicalize(raw_path)
        .map_err(|_| SettingsError::NonPortableServicePath(binary_path.to_string()))?;
    let stripped = strip_verbatim_prefix(&canonical);
    let canonical_str = stripped.to_string_lossy().into_owned();

    if !canonical_str.to_ascii_lowercase().ends_with(".exe")
        || !is_portable_service_path_with_msi(&canonical_str, msi_locations)
    {
        return Err(SettingsError::NonPortableServicePath(canonical_str));
    }

    Ok(canonical_str)
}

pub fn register_portable_service(
    spec: &PortableServiceSpec,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<Option<String>, SettingsError> {
    register_portable_service_with_options(spec, false, rollback)
}

pub fn register_portable_service_with_options(
    spec: &PortableServiceSpec,
    allow_auto_start: bool,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<Option<String>, SettingsError> {
    if !is_valid_service_name(&spec.service_name)
        || has_control_chars(&spec.display_name)
        || spec.display_name.contains('"')
        || spec
            .arguments
            .as_deref()
            .is_some_and(has_unsafe_service_arg_chars)
        || spec
            .description
            .as_deref()
            .is_some_and(|d| has_control_chars(d) || d.contains('"'))
    {
        return Err(SettingsError::InvalidIdentifier(spec.service_name.clone()));
    }

    let msi_locations = collect_msi_install_locations();
    let canonical_exe =
        canonicalize_and_verify_portable_service_exe(&spec.binary_path, &msi_locations)?;

    if !is_binary_in_admin_protected_location(Path::new(&canonical_exe)) {
        return Err(SettingsError::UnsafeService(format!(
            "refusing to register LocalSystem service '{}' because binary '{}' is not in an admin-only protected directory",
            spec.service_name, canonical_exe
        )));
    }

    let bin_path_arg = match &spec.arguments {
        Some(args) if !args.trim().is_empty() => format!("\"{canonical_exe}\" {}", args.trim()),
        _ => format!("\"{canonical_exe}\""),
    };

    let requested_auto = spec.start_type == "auto";
    let start_arg = match spec.start_type.as_str() {
        "auto" if allow_auto_start => "auto",
        "disabled" => "disabled",
        _ => "demand",
    };

    let create_out = system32_command("sc.exe")
        .args([
            "create",
            &spec.service_name,
            "binPath=",
            &bin_path_arg,
            "start=",
            start_arg,
            "DisplayName=",
            &spec.display_name,
        ])
        .output()?;

    if !create_out.status.success() {
        let msg = String::from_utf8_lossy(&create_out.stdout).to_string()
            + &String::from_utf8_lossy(&create_out.stderr);
        return Err(SettingsError::CommandFailed(format!(
            "sc create {} failed: {}",
            spec.service_name,
            msg.trim()
        )));
    }

    if let Some(desc) = spec
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        let _ = system32_command("sc.exe")
            .args(["description", &spec.service_name, desc])
            .output();
    }

    if let Some((journal, session)) = rollback {
        journal.record_custom_op(
            session,
            &format!("service_{}", spec.service_name),
            &spec.display_name,
            1,
            true,
            RollbackOperation::DeleteCreatedService {
                service_name: spec.service_name.clone(),
            },
        );
    }

    let mut warning = None;
    if allow_auto_start && !spec.bundled_driver_files.is_empty() && start_arg == "auto" {
        if let Ok(start_out) = system32_command("sc.exe")
            .args(["start", &spec.service_name])
            .output()
        {
            if !start_out.status.success() {
                let text = format!(
                    "{} {}",
                    String::from_utf8_lossy(&start_out.stdout),
                    String::from_utf8_lossy(&start_out.stderr)
                );
                if text.contains("577") || text.contains("1275") {
                    warning = Some(format!(
                        "Service '{}' registered, but its bundled kernel driver failed to start (HVCI / Memory Integrity or driver signature enforcement may be blocking it).",
                        spec.service_name
                    ));
                }
            }
        }
    } else if requested_auto && !allow_auto_start {
        warning = Some(format!(
            "Service '{}' registered with manual start (demand) instead of auto-start; explicit auto-start opt-in was not granted.",
            spec.service_name
        ));
    } else if start_arg == "auto" {
        warning = Some(format!(
            "Service '{}' registered without auto-starting; verify the binary and start it manually or reboot.",
            spec.service_name
        ));
    }

    Ok(warning)
}

fn validate_service_for_deletion(
    service_name: &str,
    svc_type: Option<u32>,
    image_path: Option<&str>,
    msi_locations: &[String],
) -> Result<(), SettingsError> {
    if !is_valid_service_name(service_name) {
        return Err(SettingsError::InvalidIdentifier(service_name.to_string()));
    }
    let Some(ty) = svc_type else {
        return Err(SettingsError::UnsafeService(format!(
            "service '{service_name}' missing Type"
        )));
    };
    if ty != 0x10 && ty != 0x20 {
        return Err(SettingsError::UnsafeService(format!(
            "refusing non-Win32 service '{service_name}' (Type=0x{ty:x})"
        )));
    }
    let Some(raw_image_path) = image_path else {
        return Err(SettingsError::UnsafeService(format!(
            "service '{service_name}' missing ImagePath"
        )));
    };
    let (exe_path, _) = extract_service_executable_and_args(raw_image_path);
    if is_admin_protected_path(&exe_path)
        || !is_portable_service_path_with_msi(raw_image_path, msi_locations)
    {
        return Err(SettingsError::UnsafeService(format!(
            "refusing non-portable service '{service_name}' ({raw_image_path})"
        )));
    }
    Ok(())
}

pub fn delete_service(service_name: &str) -> Result<(), SettingsError> {
    if !is_valid_service_name(service_name) {
        return Err(SettingsError::InvalidIdentifier(service_name.to_string()));
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let svc_subkey = format!("SYSTEM\\CurrentControlSet\\Services\\{service_name}");
    let svc_key = hklm
        .open_subkey_with_flags(&svc_subkey, KEY_READ)
        .map_err(|err| {
            SettingsError::UnsafeService(format!(
                "cannot verify service '{service_name}' before deletion: {err}"
            ))
        })?;
    let svc_type = svc_key.get_value::<u32, _>("Type").ok();
    let image_path = svc_key.get_value::<String, _>("ImagePath").ok();
    let msi_locations = collect_msi_install_locations();
    validate_service_for_deletion(
        service_name,
        svc_type,
        image_path.as_deref(),
        &msi_locations,
    )?;

    let _ = system32_command("sc.exe")
        .args(["stop", service_name])
        .output();

    let out = system32_command("sc.exe")
        .args(["delete", service_name])
        .output()?;
    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(SettingsError::CommandFailed(format!(
            "sc delete {service_name} failed: {}",
            msg.trim()
        )));
    }
    Ok(())
}

fn parse_xml_tag_local_name(tag_inner: &str) -> (String, bool, bool) {
    let trimmed = tag_inner.trim();
    let is_closing = trimmed.starts_with('/');
    let is_self_closing = !is_closing && trimmed.ends_with('/');
    let after_slash = if is_closing {
        trimmed[1..].trim_start()
    } else {
        trimmed
    };
    let name_end = after_slash
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(after_slash.len());
    let full_name = &after_slash[..name_end];
    let local = full_name
        .rsplit_once(':')
        .map(|(_, l)| l)
        .unwrap_or(full_name);
    (local.to_ascii_lowercase(), is_closing, is_self_closing)
}

fn is_forbidden_task_user_id(raw_user_id: &str) -> bool {
    let normalized = raw_user_id
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized.contains('&') {
        return true;
    }
    if matches!(
        normalized.as_str(),
        "s-1-5-18"
            | "s-1-5-19"
            | "s-1-5-20"
            | "system"
            | "localsystem"
            | "localservice"
            | "networkservice"
            | "local service"
            | "network service"
            | "administrators"
    ) {
        return true;
    }
    if normalized.starts_with("s-1-5-32-")
        || normalized.starts_with("s-1-5-80-")
        || normalized.starts_with("s-1-5-90-")
        || normalized.starts_with("nt authority\\")
        || normalized.starts_with("builtin\\")
        || normalized.starts_with("nt service\\")
    {
        return true;
    }
    if let Some((_, account)) = normalized.rsplit_once('\\') {
        if matches!(
            account,
            "system"
                | "localsystem"
                | "localservice"
                | "networkservice"
                | "local service"
                | "network service"
                | "administrators"
        ) {
            return true;
        }
    }
    false
}

fn xml_escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn parse_allowed_xml_declaration(
    xml: &str,
    lt: usize,
    seen_any_tag: bool,
    seen_xml_decl: bool,
) -> Result<usize, SettingsError> {
    let Some(rel_end) = xml[lt + 2..].find("?>") else {
        return Err(SettingsError::UnsafeScheduledTask(
            "unterminated XML processing instruction in scheduled task".to_string(),
        ));
    };
    let pi_end = lt + 2 + rel_end;
    let pi_inner = &xml[lt + 2..pi_end];
    let is_leading_pos = !seen_any_tag
        && !seen_xml_decl
        && xml[..lt].trim_start_matches('\u{feff}').trim().is_empty();
    let is_xml_target = pi_inner.len() >= 4
        && pi_inner
            .as_bytes()
            .get(..3)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"xml"))
        && pi_inner.as_bytes()[3].is_ascii_whitespace()
        && !pi_inner.contains('<')
        && !pi_inner.contains('>');
    if !is_leading_pos || !is_xml_target {
        return Err(SettingsError::UnsafeScheduledTask(
            "refusing disallowed XML processing instruction in scheduled task".to_string(),
        ));
    }
    Ok(pi_end + 2)
}

fn find_xml_tag_end(s: &str, start_after_lt: usize) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (rel_idx, ch) in s[start_after_lt..].char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '>' => return Some(start_after_lt + rel_idx),
                '<' => return None,
                _ => {}
            }
        }
    }
    None
}

pub fn rewrite_scheduled_task_user_id(
    xml: &str,
    target_user_id: &str,
) -> Result<String, SettingsError> {
    let escaped = xml_escape_text(target_user_id.trim());
    let mut out = String::with_capacity(xml.len() + escaped.len());
    let mut pos = 0usize;
    let mut inside_userid = false;
    let mut seen_any_tag = false;
    let mut seen_xml_decl = false;

    while let Some(rel_lt) = xml[pos..].find('<') {
        let lt = pos + rel_lt;
        if !inside_userid {
            out.push_str(&xml[pos..lt]);
        }
        if xml[lt..].starts_with("<?") {
            if inside_userid {
                return Err(SettingsError::UnsafeScheduledTask(
                    "refusing XML processing instruction inside UserId".to_string(),
                ));
            }
            let next_pos = parse_allowed_xml_declaration(xml, lt, seen_any_tag, seen_xml_decl)?;
            out.push_str(&xml[lt..next_pos]);
            seen_xml_decl = true;
            pos = next_pos;
            continue;
        }
        let Some(gt) = find_xml_tag_end(xml, lt + 1) else {
            return Err(SettingsError::UnsafeScheduledTask(
                "malformed XML tag in scheduled task".to_string(),
            ));
        };
        let tag_inner = &xml[lt + 1..gt];
        if tag_inner.contains('<') {
            return Err(SettingsError::UnsafeScheduledTask(
                "malformed nested XML tag in scheduled task".to_string(),
            ));
        }
        seen_any_tag = true;
        let (local, is_closing, is_self_closing) = parse_xml_tag_local_name(tag_inner);

        if inside_userid {
            if is_closing && local == "userid" {
                out.push_str(&escaped);
                out.push_str(&xml[lt..=gt]);
                inside_userid = false;
            }
        } else {
            out.push_str(&xml[lt..=gt]);
            if !is_closing && !is_self_closing && local == "userid" {
                inside_userid = true;
            }
        }
        pos = gt + 1;
    }

    if inside_userid {
        return Err(SettingsError::UnsafeScheduledTask(
            "unclosed UserId element in scheduled task XML".to_string(),
        ));
    }
    if pos < xml.len() {
        out.push_str(&xml[pos..]);
    }
    Ok(out)
}

pub fn validate_scheduled_task_safety(
    task_name: &str,
    xml_content: &str,
) -> Result<(), SettingsError> {
    if !is_valid_task_name(task_name) {
        return Err(SettingsError::InvalidIdentifier(task_name.to_string()));
    }

    let normalized_name = task_name.trim().replace('/', "\\");
    let stripped_leading = normalized_name.trim_start_matches('\\');
    let lower_name = stripped_leading.to_ascii_lowercase();
    if lower_name == "microsoft" || lower_name.starts_with("microsoft\\") {
        return Err(SettingsError::UnsafeScheduledTask(format!(
            "refusing task inside \\Microsoft\\ namespace: {task_name}"
        )));
    }

    if xml_content.trim().is_empty()
        || xml_content
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(SettingsError::UnsafeScheduledTask(
            "refusing empty or control-character task XML".to_string(),
        ));
    }

    let lower_xml = xml_content.to_ascii_lowercase();
    for forbidden_construct in [
        "<!doctype",
        "<!entity",
        "<!element",
        "<!attlist",
        "<![cdata[",
        "<!--",
        "&#",
    ] {
        if lower_xml.contains(forbidden_construct) {
            return Err(SettingsError::UnsafeScheduledTask(format!(
                "refusing scheduled task XML containing forbidden construct ({forbidden_construct})"
            )));
        }
    }

    for forbidden in [
        "s-1-5-18",
        "s-1-5-19",
        "s-1-5-20",
        "s-1-5-32-",
        "nt authority\\system",
        "nt authority\\local service",
        "nt authority\\network service",
        "builtin\\administrators",
        "highestavailable",
    ] {
        if lower_xml.contains(forbidden) {
            return Err(SettingsError::UnsafeScheduledTask(format!(
                "refusing scheduled task with elevated/SYSTEM principal ({forbidden})"
            )));
        }
    }

    let mut pos = 0usize;
    let mut seen_any_tag = false;
    let mut seen_xml_decl = false;
    let mut task_depth = 0usize;
    let mut in_principals_depth = 0usize;
    let mut in_principal = false;
    let mut principal_count = 0usize;
    let mut principal_has_userid = false;
    let mut principal_has_runlevel = false;
    let mut in_userid = false;
    let mut in_runlevel = false;
    let mut userid_buf = String::new();
    let mut runlevel_buf = String::new();

    while let Some(rel_lt) = xml_content[pos..].find('<') {
        let lt = pos + rel_lt;
        let text = &xml_content[pos..lt];
        if in_userid {
            userid_buf.push_str(text);
        }
        if in_runlevel {
            runlevel_buf.push_str(text);
        }
        if xml_content[lt..].starts_with("<?") {
            let next_pos =
                parse_allowed_xml_declaration(xml_content, lt, seen_any_tag, seen_xml_decl)?;
            seen_xml_decl = true;
            pos = next_pos;
            continue;
        }
        let Some(gt) = find_xml_tag_end(xml_content, lt + 1) else {
            return Err(SettingsError::UnsafeScheduledTask(
                "malformed XML tag in scheduled task".to_string(),
            ));
        };
        let tag_inner = &xml_content[lt + 1..gt];
        if tag_inner.contains('<') {
            return Err(SettingsError::UnsafeScheduledTask(
                "malformed nested XML tag in scheduled task".to_string(),
            ));
        }
        seen_any_tag = true;

        let (local, is_closing, is_self_closing) = parse_xml_tag_local_name(tag_inner);
        match local.as_str() {
            "task" => {
                if is_self_closing {
                    return Err(SettingsError::UnsafeScheduledTask(
                        "refusing empty Task element".to_string(),
                    ));
                }
                if !is_closing {
                    task_depth += 1;
                } else {
                    task_depth = task_depth.checked_sub(1).ok_or_else(|| {
                        SettingsError::UnsafeScheduledTask(
                            "unmatched closing Task element".to_string(),
                        )
                    })?;
                }
            }
            "groupid" => {
                return Err(SettingsError::UnsafeScheduledTask(
                    "refusing scheduled task with GroupId principal".to_string(),
                ));
            }
            "registrationtrigger" => {
                return Err(SettingsError::UnsafeScheduledTask(
                    "refusing scheduled task with RegistrationTrigger".to_string(),
                ));
            }
            "comhandler" => {
                return Err(SettingsError::UnsafeScheduledTask(
                    "refusing scheduled task with ComHandler action".to_string(),
                ));
            }
            "principals" => {
                if is_self_closing {
                    return Err(SettingsError::UnsafeScheduledTask(
                        "refusing empty Principals element".to_string(),
                    ));
                }
                if !is_closing {
                    if task_depth == 0 {
                        return Err(SettingsError::UnsafeScheduledTask(
                            "refusing Principals element outside Task".to_string(),
                        ));
                    }
                    in_principals_depth += 1;
                } else {
                    in_principals_depth = in_principals_depth.checked_sub(1).ok_or_else(|| {
                        SettingsError::UnsafeScheduledTask(
                            "unmatched closing Principals element".to_string(),
                        )
                    })?;
                }
            }
            "principal" => {
                if is_self_closing {
                    return Err(SettingsError::UnsafeScheduledTask(
                        "refusing empty Principal element".to_string(),
                    ));
                }
                if !is_closing {
                    if in_principals_depth == 0 || in_principal {
                        return Err(SettingsError::UnsafeScheduledTask(
                            "malformed Principal element".to_string(),
                        ));
                    }
                    in_principal = true;
                    principal_count += 1;
                    principal_has_userid = false;
                    principal_has_runlevel = false;
                } else {
                    if !in_principal {
                        return Err(SettingsError::UnsafeScheduledTask(
                            "unmatched closing Principal element".to_string(),
                        ));
                    }
                    if !principal_has_userid || !principal_has_runlevel {
                        return Err(SettingsError::UnsafeScheduledTask(
                            "scheduled task Principal must explicitly declare UserId and LeastPrivilege RunLevel"
                                .to_string(),
                        ));
                    }
                    in_principal = false;
                }
            }
            "runlevel" => {
                if is_self_closing {
                    return Err(SettingsError::UnsafeScheduledTask(
                        "refusing empty RunLevel element".to_string(),
                    ));
                }
                if !is_closing {
                    in_runlevel = true;
                    runlevel_buf.clear();
                } else if in_runlevel {
                    let level = runlevel_buf.trim().to_ascii_lowercase();
                    if level.contains('&') || level != "leastprivilege" {
                        return Err(SettingsError::UnsafeScheduledTask(format!(
                            "refusing non-LeastPrivilege RunLevel ({})",
                            runlevel_buf.trim()
                        )));
                    }
                    if in_principal {
                        principal_has_runlevel = true;
                    }
                    in_runlevel = false;
                    runlevel_buf.clear();
                }
            }
            "userid" => {
                if is_self_closing {
                    return Err(SettingsError::UnsafeScheduledTask(
                        "refusing empty UserId element".to_string(),
                    ));
                }
                if !is_closing {
                    in_userid = true;
                    userid_buf.clear();
                } else if in_userid {
                    if is_forbidden_task_user_id(&userid_buf) {
                        return Err(SettingsError::UnsafeScheduledTask(format!(
                            "refusing forbidden UserId principal ({})",
                            userid_buf.trim()
                        )));
                    }
                    if in_principal {
                        principal_has_userid = true;
                    }
                    in_userid = false;
                    userid_buf.clear();
                }
            }
            _ => {}
        }

        pos = gt + 1;
    }

    if in_userid || in_runlevel || in_principal || in_principals_depth != 0 || task_depth != 0 {
        return Err(SettingsError::UnsafeScheduledTask(
            "unclosed principal element in scheduled task XML".to_string(),
        ));
    }

    if principal_count == 0 {
        return Err(SettingsError::UnsafeScheduledTask(
            "scheduled task XML must declare an explicit Principal with UserId and LeastPrivilege RunLevel"
                .to_string(),
        ));
    }

    Ok(())
}

pub fn extract_scheduled_task_exec_actions(
    xml_content: &str,
) -> Result<Vec<ScheduledTaskActionPreview>, SettingsError> {
    let mut actions = Vec::new();
    let mut pos = 0usize;
    let mut seen_any_tag = false;
    let mut seen_xml_decl = false;
    let mut in_exec = false;
    let mut current_field: Option<&'static str> = None;
    let mut field_buf = String::new();
    let mut cur_command = String::new();
    let mut cur_arguments: Option<String> = None;
    let mut cur_working_dir: Option<String> = None;

    while let Some(rel_lt) = xml_content[pos..].find('<') {
        let lt = pos + rel_lt;
        if current_field.is_some() {
            field_buf.push_str(&xml_content[pos..lt]);
        }
        if xml_content[lt..].starts_with("<?") {
            let next_pos =
                parse_allowed_xml_declaration(xml_content, lt, seen_any_tag, seen_xml_decl)?;
            seen_xml_decl = true;
            pos = next_pos;
            continue;
        }
        if xml_content[lt..].starts_with("<!--") {
            let Some(end) = xml_content[lt + 4..].find("-->") else {
                return Err(SettingsError::UnsafeScheduledTask(
                    "unterminated XML comment in scheduled task".to_string(),
                ));
            };
            pos = lt + 4 + end + 3;
            continue;
        }
        let Some(gt) = find_xml_tag_end(xml_content, lt + 1) else {
            return Err(SettingsError::UnsafeScheduledTask(
                "malformed XML tag in scheduled task".to_string(),
            ));
        };
        seen_any_tag = true;
        let tag_inner = &xml_content[lt + 1..gt];
        let (local, is_closing, is_self_closing) = parse_xml_tag_local_name(tag_inner);

        match local.as_str() {
            "exec" => {
                if !is_closing && !is_self_closing {
                    in_exec = true;
                    cur_command.clear();
                    cur_arguments = None;
                    cur_working_dir = None;
                    current_field = None;
                    field_buf.clear();
                } else if is_closing && in_exec {
                    let cmd = cur_command.trim().to_string();
                    if !cmd.is_empty() {
                        actions.push(ScheduledTaskActionPreview {
                            command: cmd,
                            arguments: cur_arguments
                                .take()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                            working_directory: cur_working_dir
                                .take()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                        });
                    }
                    in_exec = false;
                    current_field = None;
                    field_buf.clear();
                }
            }
            "command" if in_exec && !is_self_closing => {
                if !is_closing {
                    current_field = Some("command");
                    field_buf.clear();
                } else if current_field == Some("command") {
                    cur_command = xml_unescape_basic(&field_buf);
                    current_field = None;
                    field_buf.clear();
                }
            }
            "arguments" if in_exec && !is_self_closing => {
                if !is_closing {
                    current_field = Some("arguments");
                    field_buf.clear();
                } else if current_field == Some("arguments") {
                    cur_arguments = Some(xml_unescape_basic(&field_buf));
                    current_field = None;
                    field_buf.clear();
                }
            }
            "workingdirectory" if in_exec && !is_self_closing => {
                if !is_closing {
                    current_field = Some("workingdirectory");
                    field_buf.clear();
                } else if current_field == Some("workingdirectory") {
                    cur_working_dir = Some(xml_unescape_basic(&field_buf));
                    current_field = None;
                    field_buf.clear();
                }
            }
            _ => {}
        }

        pos = gt + 1;
    }

    Ok(actions)
}

pub fn preview_scheduled_tasks(tasks: &[ScheduledTaskExport]) -> Vec<ScheduledTaskPreview> {
    tasks
        .iter()
        .map(|task| ScheduledTaskPreview {
            task_name: task.task_name.clone(),
            task_path: task.task_path.clone(),
            actions: extract_scheduled_task_exec_actions(&task.xml_content).unwrap_or_default(),
        })
        .collect()
}

pub fn import_scheduled_task(
    task_name: &str,
    xml_content: &str,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<(), SettingsError> {
    import_scheduled_task_for_user(task_name, xml_content, None, rollback)
}

pub fn import_scheduled_task_for_user(
    task_name: &str,
    xml_content: &str,
    target_user_sid: Option<&str>,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<(), SettingsError> {
    validate_scheduled_task_safety(task_name, xml_content)?;
    let utf8_xml = normalize_task_xml_for_utf8(xml_content);

    let effective_user_id = match target_user_sid {
        Some(raw_sid) => {
            let sid = raw_sid.trim();
            if !is_valid_windows_sid(sid)
                || is_builtin_or_service_sid(sid)
                || is_forbidden_task_user_id(sid)
            {
                return Err(SettingsError::InvalidIdentifier(raw_sid.to_string()));
            }
            Some(sid.to_string())
        }
        None => crate::elevation::current_user_sid().or_else(|| {
            let computer = std::env::var("COMPUTERNAME").ok()?;
            let user = std::env::var("USERNAME").ok()?;
            if computer.trim().is_empty() || user.trim().is_empty() {
                None
            } else {
                Some(format!("{}\\{}", computer.trim(), user.trim()))
            }
        }),
    };

    if let Some(uid) = effective_user_id.as_deref() {
        if is_builtin_or_service_sid(uid) || is_forbidden_task_user_id(uid) {
            return Err(SettingsError::InvalidIdentifier(uid.to_string()));
        }
    }

    let rewritten_xml = match effective_user_id.as_deref() {
        Some(uid) => rewrite_scheduled_task_user_id(&utf8_xml, uid)?,
        None => utf8_xml,
    };

    validate_scheduled_task_safety(task_name, &rewritten_xml)?;

    let mut rollback = rollback;
    if let Some((journal, session)) = rollback.as_mut() {
        if let Some(existing_xml) = export_existing_scheduled_task_xml(task_name) {
            let filename = task_backup_filename(task_name);
            let _ =
                write_session_original_bytes(journal, session, &filename, existing_xml.as_bytes());
        }
    }

    let tmp_xml = ExclusiveTempFile::create_restricted_with_contents(
        "reclaim_task",
        "xml",
        rewritten_xml.as_bytes(),
    )?;

    let out = system32_command("schtasks.exe")
        .args([
            "/Create",
            "/TN",
            task_name,
            "/XML",
            &tmp_xml.path().to_string_lossy(),
            "/F",
        ])
        .output()?;
    drop(tmp_xml);

    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(SettingsError::CommandFailed(format!(
            "schtasks /Create {task_name} failed: {}",
            msg.trim()
        )));
    }

    if let Some((journal, session)) = rollback {
        journal.record_custom_op(
            session,
            &format!("task_{task_name}"),
            task_name,
            3,
            true,
            RollbackOperation::DeleteCreatedScheduledTask {
                task_name: task_name.to_string(),
            },
        );
    }

    Ok(())
}

pub fn delete_scheduled_task(task_name: &str) -> Result<(), SettingsError> {
    if !is_valid_task_name(task_name) {
        return Err(SettingsError::InvalidIdentifier(task_name.to_string()));
    }
    let normalized = task_name.trim().replace('/', "\\");
    let stripped = normalized.trim_start_matches('\\').trim();
    if stripped.is_empty() {
        return Err(SettingsError::InvalidIdentifier(task_name.to_string()));
    }
    let lower = stripped.to_ascii_lowercase();
    if lower == "microsoft" || lower.starts_with("microsoft\\") {
        return Err(SettingsError::UnsafeScheduledTask(task_name.to_string()));
    }
    let out = system32_command("schtasks.exe")
        .args(["/Delete", "/TN", task_name, "/F"])
        .output()?;
    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(SettingsError::CommandFailed(format!(
            "schtasks /Delete {task_name} failed: {}",
            msg.trim()
        )));
    }
    Ok(())
}

fn is_valid_wifi_profile_name(name: &str) -> bool {
    !name.trim().is_empty()
        && !has_control_chars(name)
        && !name.contains('"')
        && !name.contains('=')
        && !name.contains('*')
        && !name.contains('?')
}

fn xml_unescape_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            out.push_str(&rest[amp..]);
            return out;
        };
        let entity = &after_amp[..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after_amp[semi + 1..];
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

fn extract_wifi_profile_name_from_xml(xml: &str) -> Option<String> {
    let mut pos = 0usize;
    let mut depth = 0usize;
    let mut in_wlan_profile = false;

    while let Some(rel_lt) = xml[pos..].find('<') {
        let lt = pos + rel_lt;
        if xml[lt..].starts_with("<!--") {
            let end = xml[lt + 4..].find("-->")?;
            pos = lt + 4 + end + 3;
            continue;
        }
        if xml[lt..].starts_with("<?") {
            let end = xml[lt + 2..].find("?>")?;
            pos = lt + 2 + end + 2;
            continue;
        }
        let gt = find_xml_tag_end(xml, lt + 1)?;
        let tag_inner = &xml[lt + 1..gt];
        let (local, is_closing, is_self_closing) = parse_xml_tag_local_name(tag_inner);
        pos = gt + 1;

        if !in_wlan_profile {
            if !is_closing && !is_self_closing && local == "wlanprofile" {
                in_wlan_profile = true;
                depth = 1;
            }
            continue;
        }

        if is_closing {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
            continue;
        }

        if depth == 1 && !is_self_closing && local == "name" {
            let next_lt_rel = xml[pos..].find('<')?;
            let close_lt = pos + next_lt_rel;
            let close_gt = find_xml_tag_end(xml, close_lt + 1)?;
            let (close_local, close_is_closing, _) =
                parse_xml_tag_local_name(&xml[close_lt + 1..close_gt]);
            if !close_is_closing || close_local != "name" {
                return None;
            }
            let decoded = xml_unescape_basic(xml[pos..close_lt].trim());
            let trimmed = decoded.trim();
            if trimmed.is_empty() {
                return None;
            }
            return Some(trimmed.to_string());
        }

        if !is_self_closing {
            depth += 1;
        }
    }

    None
}

pub fn import_wifi_profile(
    profile: &WifiProfile,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<(), SettingsError> {
    let name = profile.name.trim();
    if !is_valid_wifi_profile_name(name) {
        return Err(SettingsError::InvalidIdentifier(profile.name.clone()));
    }
    let xml = profile.xml_content.trim();
    if xml.is_empty() || !xml.contains("<WLANProfile") {
        return Err(SettingsError::InvalidIdentifier(format!(
            "missing WLANProfile XML for '{name}'"
        )));
    }
    let Some(xml_name) = extract_wifi_profile_name_from_xml(xml) else {
        return Err(SettingsError::InvalidIdentifier(format!(
            "missing or invalid WLANProfile <name> for '{name}'"
        )));
    };
    if !is_valid_wifi_profile_name(&xml_name) || xml_name != name {
        return Err(SettingsError::InvalidIdentifier(format!(
            "WLANProfile <name> '{xml_name}' does not match validated profile name '{name}'"
        )));
    }

    let mut rollback = rollback;
    if let Some((journal, session)) = rollback.as_mut() {
        if let Some(existing_xml) = export_existing_wifi_profile_xml(name) {
            let filename = wifi_backup_filename(name);
            let _ =
                write_session_original_bytes(journal, session, &filename, existing_xml.as_bytes());
        }
    }

    let tmp = ExclusiveTempFile::create_restricted_with_contents(
        "reclaim_wifi_import",
        "xml",
        xml.as_bytes(),
    )?;
    let filename_arg = format!("filename={}", tmp.path().to_string_lossy());
    let out = system32_command("netsh.exe")
        .args(["wlan", "add", "profile", &filename_arg, "user=all"])
        .output()?;
    drop(tmp);

    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(SettingsError::CommandFailed(format!(
            "netsh wlan add profile '{name}' failed: {}",
            msg.trim()
        )));
    }

    if let Some((journal, session)) = rollback {
        journal.record_custom_op(
            session,
            "network_wifi",
            "Wi-Fi Profiles",
            3,
            true,
            RollbackOperation::RevertWifiProfile {
                profile_name: name.to_string(),
            },
        );
    }

    Ok(())
}

fn apply_adapter_dns_config_with<F>(
    config: &AdapterDnsConfig,
    previous_dns: Vec<String>,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
    mut run_netsh: F,
) -> Result<(), SettingsError>
where
    F: FnMut(&[&str]) -> Result<Result<(), String>, std::io::Error>,
{
    let adapter = config.adapter_name.trim();
    if adapter.is_empty()
        || has_control_chars(adapter)
        || adapter.contains('"')
        || adapter.contains('=')
    {
        return Err(SettingsError::InvalidIdentifier(
            config.adapter_name.clone(),
        ));
    }
    if config.dns_servers.is_empty() {
        return Ok(());
    }

    let mut ipv4_ips = Vec::new();
    let mut ipv6_ips = Vec::new();
    for server in &config.dns_servers {
        let parsed = server
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| SettingsError::InvalidIdentifier(server.clone()))?;
        match parsed {
            IpAddr::V4(v4) => ipv4_ips.push(v4.to_string()),
            IpAddr::V6(v6) => ipv6_ips.push(v6.to_string()),
        }
    }

    let name_arg = format!("name={adapter}");
    let mut rollback_recorded = false;
    let mut rollback = rollback;
    let mut record_rollback_once = |rb: &mut Option<(&RollbackJournal, &mut RollbackSession)>| {
        if !rollback_recorded {
            if let Some((journal, session)) = rb.as_mut() {
                journal.record_custom_op(
                    session,
                    "network_dns",
                    "Custom DNS Configuration",
                    3,
                    true,
                    RollbackOperation::RevertDnsConfig {
                        adapter_name: adapter.to_string(),
                        previous_dns: previous_dns.clone(),
                    },
                );
            }
            rollback_recorded = true;
        }
    };

    if let Some(first_v4) = ipv4_ips.first() {
        let first_arg = format!("addr={first_v4}");
        if let Err(msg) = run_netsh(&[
            "interface",
            "ip",
            "set",
            "dns",
            &name_arg,
            "source=static",
            &first_arg,
        ])? {
            return Err(SettingsError::CommandFailed(format!(
                "failed to set primary DNS on {adapter}: {msg}"
            )));
        }
        record_rollback_once(&mut rollback);

        for (idx, server) in ipv4_ips.iter().enumerate().skip(1) {
            let addr_arg = format!("addr={server}");
            let index_arg = format!("index={}", idx + 1);
            if let Err(msg) = run_netsh(&[
                "interface",
                "ip",
                "add",
                "dns",
                &name_arg,
                &addr_arg,
                &index_arg,
            ])? {
                return Err(SettingsError::CommandFailed(format!(
                    "failed to add secondary DNS {server} on {adapter}: {msg}"
                )));
            }
        }
    }

    if let Some(first_v6) = ipv6_ips.first() {
        let first_arg = format!("address={first_v6}");
        if let Err(msg) = run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            &name_arg,
            "source=static",
            &first_arg,
        ])? {
            return Err(SettingsError::CommandFailed(format!(
                "failed to set primary IPv6 DNS on {adapter}: {msg}"
            )));
        }
        record_rollback_once(&mut rollback);

        for (idx, server) in ipv6_ips.iter().enumerate().skip(1) {
            let addr_arg = format!("address={server}");
            let index_arg = format!("index={}", idx + 1);
            if let Err(msg) = run_netsh(&[
                "interface",
                "ipv6",
                "add",
                "dnsservers",
                &name_arg,
                &addr_arg,
                &index_arg,
            ])? {
                return Err(SettingsError::CommandFailed(format!(
                    "failed to add secondary IPv6 DNS {server} on {adapter}: {msg}"
                )));
            }
        }
    }

    Ok(())
}

pub fn apply_adapter_dns_config(
    config: &AdapterDnsConfig,
    previous_dns: Vec<String>,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Result<(), SettingsError> {
    apply_adapter_dns_config_with(config, previous_dns, rollback, |args| {
        let out = system32_command("netsh.exe").args(args).output()?;
        if out.status.success() {
            Ok(Ok(()))
        } else {
            let msg = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(Err(msg.trim().to_string()))
        }
    })
}

pub fn apply_network_bundle(
    bundle: &NetworkBundle,
    skip_admin: bool,
    mut rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> NetworkApplyReport {
    let mut report = NetworkApplyReport::default();

    for wifi in &bundle.wifi_profiles {
        if wifi.xml_content.trim().is_empty() {
            report.warnings.push(format!(
                "Wi-Fi profile '{}' has no exported XML payload; skipped.",
                wifi.name
            ));
            continue;
        }
        if skip_admin {
            report.skipped_admin.push(format!("wifi:{}", wifi.name));
            continue;
        }
        let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
        match import_wifi_profile(wifi, rb) {
            Ok(()) => report.imported_wifi_profiles.push(wifi.name.clone()),
            Err(err) => report.errors.push(err.to_string()),
        }
    }

    let existing_dns = if !bundle.dns_configs.is_empty() && !skip_admin {
        capture_custom_dns_configs()
    } else {
        Vec::new()
    };

    for dns in &bundle.dns_configs {
        if dns.dns_servers.is_empty() {
            continue;
        }
        if skip_admin {
            report
                .skipped_admin
                .push(format!("dns:{}", dns.adapter_name));
            continue;
        }
        let prev = existing_dns
            .iter()
            .find(|c| c.adapter_name.eq_ignore_ascii_case(&dns.adapter_name))
            .map(|c| c.dns_servers.clone())
            .unwrap_or_default();
        let rb = rollback.as_mut().map(|(j, s)| (*j, &mut **s));
        match apply_adapter_dns_config(dns, prev, rb) {
            Ok(()) => report.applied_dns_adapters.push(dns.adapter_name.clone()),
            Err(err) => report.errors.push(err.to_string()),
        }
    }

    if let Some(dpapi_warn) = wireguard_dpapi_warning_for_configs(&bundle.vpn_configs) {
        report.warnings.push(dpapi_warn);
    }

    report
}

pub fn is_safe_deletable_registry_subkey(hive: &str, subkey: &str) -> bool {
    if subkey.trim().is_empty() || has_control_chars(subkey) {
        return false;
    }
    let segments: Vec<&str> = subkey.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|&s| s == "." || s == "..") {
        return false;
    }

    let effective_segments: &[&str] =
        if hive.eq_ignore_ascii_case("HKU") || hive.eq_ignore_ascii_case("HKEY_USERS") {
            if segments.len() < 3
                || !is_valid_windows_sid(segments[0])
                || is_builtin_or_service_sid(segments[0])
            {
                return false;
            }
            &segments[1..]
        } else {
            &segments[..]
        };

    if effective_segments.len() < 2 {
        return false;
    }

    let normalized_upper = effective_segments
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("\\");

    const PROTECTED_EXACT_PATHS: &[&str] = &[
        "ENVIRONMENT",
        "KEYBOARD LAYOUT",
        "KEYBOARD LAYOUT\\PRELOAD",
        "CONTROL PANEL\\DESKTOP",
        "CONTROL PANEL\\DESKTOP\\WINDOWMETRICS",
        "CONTROL PANEL\\MOUSE",
        "CONTROL PANEL\\KEYBOARD",
        "CONTROL PANEL\\INTERNATIONAL",
        "CONTROL PANEL\\INTERNATIONAL\\USER PROFILE",
        "SOFTWARE\\MICROSOFT\\WINDOWS",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\ADVANCED",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\THEMES",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\THEMES\\PERSONALIZE",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\SEARCH",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\FEEDS",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\TASKMANAGER",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\PUSHNOTIFICATIONS",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\NOTIFICATIONS",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\NOTIFICATIONS\\SETTINGS",
        "SOFTWARE\\MICROSOFT\\WINDOWS\\DWM",
        "SOFTWARE\\MICROSOFT\\WINDOWS NT",
        "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION",
        "SYSTEM\\CURRENTCONTROLSET\\SERVICES\\TCPIP",
        "SYSTEM\\CURRENTCONTROLSET\\SERVICES\\TCPIP\\PARAMETERS",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\POWER",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\POWER\\USER",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\POWER\\USER\\POWERSCHEMES",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER\\ENVIRONMENT",
    ];
    if PROTECTED_EXACT_PATHS.contains(&normalized_upper.as_str()) {
        return false;
    }

    let first = effective_segments[0].to_ascii_uppercase();
    let second = effective_segments[1].to_ascii_uppercase();

    if first == "SOFTWARE"
        && matches!(
            second.as_str(),
            "MICROSOFT" | "POLICIES" | "CLASSES" | "WOW6432NODE"
        )
        && effective_segments.len() < 4
    {
        return false;
    }

    if first == "SYSTEM" && effective_segments.len() < 5 {
        return false;
    }

    if first == "CONTROL PANEL" && effective_segments.len() < 4 {
        return false;
    }

    true
}

fn unwrap_rollback_hive_and_subkey<'a>(
    hive: &str,
    subkey: &'a str,
    allowed_user_sid: Option<&str>,
) -> Option<(&'static str, &'a str)> {
    let norm_hive = normalize_hive_name(hive)?;
    if !has_valid_reg_subkey_syntax(subkey) {
        return None;
    }
    if norm_hive == "HKU" {
        let (sid, rest) = subkey.split_once('\\')?;
        let allowed = allowed_user_sid?.trim();
        if !is_valid_windows_sid(sid)
            || is_builtin_or_service_sid(sid)
            || !is_valid_windows_sid(allowed)
            || is_builtin_or_service_sid(allowed)
            || !sid.eq_ignore_ascii_case(allowed)
            || !has_valid_reg_subkey_syntax(rest)
        {
            return None;
        }
        Some(("HKCU", rest))
    } else {
        Some((norm_hive, subkey))
    }
}

pub fn is_allowed_rollback_registry_value(hive: &str, subkey: &str, value_name: &str) -> bool {
    let current_sid = crate::elevation::current_user_sid();
    is_allowed_rollback_registry_value_for_user(hive, subkey, value_name, current_sid.as_deref())
}

pub fn is_allowed_rollback_registry_value_for_user(
    hive: &str,
    subkey: &str,
    value_name: &str,
    allowed_user_sid: Option<&str>,
) -> bool {
    if has_control_chars(value_name) {
        return false;
    }
    let Some((eff_hive, eff_subkey)) =
        unwrap_rollback_hive_and_subkey(hive, subkey, allowed_user_sid)
    else {
        return false;
    };

    let probe = CapturedRegistryValue {
        module_id: String::new(),
        hive: eff_hive.to_string(),
        subkey: eff_subkey.to_string(),
        value_name: value_name.to_string(),
        kind: RegistryValueKind::String,
        data: String::new(),
        os_compat: OsCompat::Common,
        requires_admin: false,
    };
    if is_allowed_bundle_registry_entry(&probe, false).is_some() {
        return true;
    }

    if eff_hive == "HKCU"
        && eff_subkey.eq_ignore_ascii_case("Environment")
        && !is_ignored_env_var(value_name)
    {
        return true;
    }

    if eff_hive == "HKLM"
        && eff_subkey.eq_ignore_ascii_case(
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
        )
        && !is_ignored_env_var(value_name)
    {
        return true;
    }

    false
}

fn is_allowed_rollback_startup_delete_for_user(
    hive: &str,
    subkey: &str,
    value_name: &str,
    allowed_user_sid: Option<&str>,
) -> bool {
    if value_name.trim().is_empty() || has_control_chars(value_name) {
        return false;
    }
    let Some((eff_hive, eff_subkey)) =
        unwrap_rollback_hive_and_subkey(hive, subkey, allowed_user_sid)
    else {
        return false;
    };
    (eff_hive == "HKCU" || eff_hive == "HKLM")
        && eff_subkey.eq_ignore_ascii_case("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
}

pub fn is_allowed_rollback_registry_delete(hive: &str, subkey: &str) -> bool {
    let current_sid = crate::elevation::current_user_sid();
    is_allowed_rollback_registry_delete_for_user(hive, subkey, current_sid.as_deref())
}

pub fn is_allowed_rollback_registry_delete_for_user(
    hive: &str,
    subkey: &str,
    allowed_user_sid: Option<&str>,
) -> bool {
    if !is_safe_deletable_registry_subkey(hive, subkey) {
        return false;
    }
    let Some((eff_hive, eff_subkey)) =
        unwrap_rollback_hive_and_subkey(hive, subkey, allowed_user_sid)
    else {
        return false;
    };
    ALLOWED_RECIPE_REGISTRY_ROOTS.iter().any(|root| {
        root.hive.eq_ignore_ascii_case(eff_hive)
            && subkey_matches_or_is_descendant(eff_subkey, root.subkey)
    })
}

fn is_environment_registry_key(hive: &str, subkey: &str) -> bool {
    let Some(norm_hive) = normalize_hive_name(hive) else {
        return false;
    };
    let eff_subkey = if norm_hive == "HKU" {
        match subkey.split_once('\\') {
            Some((_, rest)) => rest,
            None => return false,
        }
    } else {
        subkey
    };
    (matches!(norm_hive, "HKCU" | "HKU") && eff_subkey.eq_ignore_ascii_case("Environment"))
        || (norm_hive == "HKLM"
            && eff_subkey.eq_ignore_ascii_case(
                "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            ))
}

pub fn apply_rollback_system_op(op: &RollbackOperation) -> Result<(), SettingsError> {
    let current_sid = crate::elevation::current_user_sid();
    apply_rollback_system_op_with_session(op, current_sid.as_deref(), None)
}

pub fn apply_rollback_system_op_for_user(
    op: &RollbackOperation,
    allowed_user_sid: Option<&str>,
) -> Result<(), SettingsError> {
    apply_rollback_system_op_with_session(op, allowed_user_sid, None)
}

pub fn apply_rollback_system_op_with_session(
    op: &RollbackOperation,
    allowed_user_sid: Option<&str>,
    session_dir: Option<&Path>,
) -> Result<(), SettingsError> {
    match op {
        RollbackOperation::RestoreRegistryValue {
            key_path,
            value_name,
            previous_data,
            previous_type,
        } => {
            let Some((hive, subkey)) = key_path.split_once('\\') else {
                return Err(SettingsError::UnsafeRegistryKey(key_path.clone()));
            };
            let startup_allowed = is_allowed_rollback_startup_delete_for_user(
                hive,
                subkey,
                value_name,
                allowed_user_sid,
            ) && (previous_data.is_none()
                || verify_recorded_startup_run_snapshot(
                    session_dir,
                    key_path,
                    value_name,
                    previous_data.as_deref(),
                    previous_type.as_deref(),
                ));
            let allowed = is_allowed_rollback_registry_value_for_user(
                hive,
                subkey,
                value_name,
                allowed_user_sid,
            ) || startup_allowed;
            if !allowed {
                return Err(SettingsError::UnsafeRegistryKey(key_path.clone()));
            }
            if is_active_power_scheme_entry(hive, subkey, value_name) {
                let canonical_guid = extract_rollback_power_scheme_guid(
                    previous_data.as_deref(),
                    previous_type.as_deref(),
                )?;
                if !power_scheme_exists_in_registry(&canonical_guid) {
                    return Err(SettingsError::Registry(format!(
                        "power scheme '{canonical_guid}' does not exist on this Windows installation"
                    )));
                }
                let out = system32_command("powercfg.exe")
                    .args(["/setactive", &canonical_guid])
                    .output()?;
                if !out.status.success() {
                    let msg = format!(
                        "{} {}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    return Err(SettingsError::CommandFailed(format!(
                        "powercfg /setactive {canonical_guid} failed: {}",
                        msg.trim()
                    )));
                }
                return Ok(());
            }
            let root = open_hive(hive)?;
            let key = match root.open_subkey_with_flags(subkey, KEY_WRITE) {
                Ok(k) => k,
                Err(err)
                    if err.kind() == std::io::ErrorKind::NotFound
                        && previous_data.is_none()
                        && previous_type.is_none() =>
                {
                    return Ok(());
                }
                Err(err) => return Err(SettingsError::Registry(format!("{key_path}: {err}"))),
            };
            match (previous_data, previous_type) {
                (Some(data), Some(ty)) => {
                    let kind = parse_reg_type_str(ty).ok_or_else(|| {
                        SettingsError::Registry(format!("unknown reg type '{ty}'"))
                    })?;
                    let val = build_reg_value(kind, data)?;
                    key.set_raw_value(value_name, &val)
                        .map_err(|e| SettingsError::Registry(e.to_string()))?;
                }
                (None, None) => match key.delete_value(value_name) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(SettingsError::Registry(format!(
                            "failed to delete value {key_path}\\{value_name}: {err}"
                        )));
                    }
                },
                _ => {
                    return Err(SettingsError::Registry(format!(
                        "inconsistent rollback record for {key_path}\\{value_name}: previous_data and previous_type must both be present or both be absent"
                    )));
                }
            }
            if is_environment_registry_key(hive, subkey) {
                broadcast_environment_change();
            }
            Ok(())
        }
        RollbackOperation::DeleteCreatedRegistryKey { key_path } => {
            let Some((hive, subkey)) = key_path.split_once('\\') else {
                return Err(SettingsError::UnsafeRegistryKey(key_path.clone()));
            };
            if !is_allowed_rollback_registry_delete_for_user(hive, subkey, allowed_user_sid) {
                return Err(SettingsError::UnsafeRegistryKey(key_path.clone()));
            }
            let root = open_hive(hive)?;
            match root.delete_subkey(subkey) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(SettingsError::Registry(format!(
                    "failed to delete registry key {key_path}: {err}"
                ))),
            }
        }
        RollbackOperation::DeleteCreatedService { service_name } => delete_service(service_name),
        RollbackOperation::DeleteCreatedScheduledTask { task_name } => {
            if !is_valid_task_name(task_name) {
                return Err(SettingsError::InvalidIdentifier(task_name.to_string()));
            }
            let normalized = task_name.trim().replace('/', "\\");
            let stripped = normalized.trim_start_matches('\\').trim();
            if stripped.is_empty() {
                return Err(SettingsError::InvalidIdentifier(task_name.to_string()));
            }
            let lower = stripped.to_ascii_lowercase();
            if lower == "microsoft" || lower.starts_with("microsoft\\") {
                return Err(SettingsError::UnsafeScheduledTask(task_name.to_string()));
            }
            if let Some(prev_bytes) =
                load_verified_session_original_bytes(session_dir, &task_backup_filename(task_name))
            {
                let prev_xml = decode_task_xml_bytes(&prev_bytes);
                if !prev_xml.trim().is_empty() {
                    let tmp_xml = ExclusiveTempFile::create_restricted_with_contents(
                        "reclaim_task_restore",
                        "xml",
                        prev_xml.as_bytes(),
                    )?;
                    let out = system32_command("schtasks.exe")
                        .args([
                            "/Create",
                            "/TN",
                            task_name,
                            "/XML",
                            &tmp_xml.path().to_string_lossy(),
                            "/F",
                        ])
                        .output()?;
                    drop(tmp_xml);
                    if !out.status.success() {
                        let msg = format!(
                            "{} {}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        );
                        return Err(SettingsError::CommandFailed(format!(
                            "failed to restore previous scheduled task {task_name}: {}",
                            msg.trim()
                        )));
                    }
                    return Ok(());
                }
            }
            delete_scheduled_task(task_name)
        }
        RollbackOperation::RevertDnsConfig {
            adapter_name,
            previous_dns,
        } => {
            if adapter_name.trim().is_empty()
                || has_control_chars(adapter_name)
                || adapter_name.contains('"')
                || adapter_name.contains('=')
            {
                return Err(SettingsError::InvalidIdentifier(adapter_name.clone()));
            }
            let mut ipv4_ips = Vec::new();
            let mut ipv6_ips = Vec::new();
            for server in previous_dns {
                let parsed = server
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| SettingsError::InvalidIdentifier(server.clone()))?;
                match parsed {
                    IpAddr::V4(v4) => ipv4_ips.push(v4.to_string()),
                    IpAddr::V6(v6) => ipv6_ips.push(v6.to_string()),
                }
            }

            let name_arg = format!("name={adapter_name}");
            if ipv4_ips.is_empty() && ipv6_ips.is_empty() {
                let out = system32_command("netsh.exe")
                    .args(["interface", "ip", "set", "dns", &name_arg, "source=dhcp"])
                    .output()?;
                if !out.status.success() {
                    return Err(SettingsError::CommandFailed(format!(
                        "failed to revert DNS to DHCP on {adapter_name}"
                    )));
                }
                let _ = system32_command("netsh.exe")
                    .args([
                        "interface",
                        "ipv6",
                        "set",
                        "dnsservers",
                        &name_arg,
                        "source=dhcp",
                    ])
                    .output();
            } else {
                if let Some(first_v4) = ipv4_ips.first() {
                    let out = system32_command("netsh.exe")
                        .args([
                            "interface",
                            "ip",
                            "set",
                            "dns",
                            &name_arg,
                            "source=static",
                            &format!("addr={first_v4}"),
                        ])
                        .output()?;
                    if !out.status.success() {
                        return Err(SettingsError::CommandFailed(format!(
                            "failed to revert primary DNS on {adapter_name}"
                        )));
                    }
                    for (idx, server) in ipv4_ips.iter().enumerate().skip(1) {
                        let add_out = system32_command("netsh.exe")
                            .args([
                                "interface",
                                "ip",
                                "add",
                                "dns",
                                &name_arg,
                                &format!("addr={server}"),
                                &format!("index={}", idx + 1),
                            ])
                            .output()?;
                        if !add_out.status.success() {
                            return Err(SettingsError::CommandFailed(format!(
                                "failed to restore secondary DNS {server} on {adapter_name}"
                            )));
                        }
                    }
                }
                if let Some(first_v6) = ipv6_ips.first() {
                    let out = system32_command("netsh.exe")
                        .args([
                            "interface",
                            "ipv6",
                            "set",
                            "dnsservers",
                            &name_arg,
                            "source=static",
                            &format!("address={first_v6}"),
                        ])
                        .output()?;
                    if !out.status.success() {
                        return Err(SettingsError::CommandFailed(format!(
                            "failed to revert primary IPv6 DNS on {adapter_name}"
                        )));
                    }
                    for (idx, server) in ipv6_ips.iter().enumerate().skip(1) {
                        let add_out = system32_command("netsh.exe")
                            .args([
                                "interface",
                                "ipv6",
                                "add",
                                "dnsservers",
                                &name_arg,
                                &format!("address={server}"),
                                &format!("index={}", idx + 1),
                            ])
                            .output()?;
                        if !add_out.status.success() {
                            return Err(SettingsError::CommandFailed(format!(
                                "failed to restore secondary IPv6 DNS {server} on {adapter_name}"
                            )));
                        }
                    }
                }
            }
            Ok(())
        }
        RollbackOperation::RevertWifiProfile { profile_name } => {
            if !is_valid_wifi_profile_name(profile_name) {
                return Err(SettingsError::InvalidIdentifier(profile_name.clone()));
            }
            if let Some(prev_bytes) = load_verified_session_original_bytes(
                session_dir,
                &wifi_backup_filename(profile_name),
            ) {
                let prev_xml = String::from_utf8_lossy(&prev_bytes);
                if prev_xml.contains("<WLANProfile") {
                    let tmp = ExclusiveTempFile::create_restricted_with_contents(
                        "reclaim_wifi_restore",
                        "xml",
                        prev_xml.as_bytes(),
                    )?;
                    let filename_arg = format!("filename={}", tmp.path().to_string_lossy());
                    let out = system32_command("netsh.exe")
                        .args(["wlan", "add", "profile", &filename_arg, "user=all"])
                        .output()?;
                    drop(tmp);
                    if !out.status.success() {
                        return Err(SettingsError::CommandFailed(format!(
                            "failed to restore previous Wi-Fi profile {profile_name}"
                        )));
                    }
                    return Ok(());
                }
            }
            let out = system32_command("netsh.exe")
                .args(["wlan", "delete", "profile", &format!("name={profile_name}")])
                .output()?;
            if !out.status.success() {
                return Err(SettingsError::CommandFailed(format!(
                    "failed to delete Wi-Fi profile {profile_name}"
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn portable_service_filter_rejects_windows_program_files_scripts_and_msi_paths() {
        assert!(!is_portable_service_path(
            r"C:\Windows\System32\svchost.exe -k netsvcs"
        ));
        assert!(!is_portable_service_path(
            r"%SystemRoot%\system32\spoolsv.exe"
        ));
        assert!(!is_portable_service_path(
            r"\SystemRoot\System32\drivers\afd.sys"
        ));
        assert!(!is_portable_service_path(
            r#""C:\Program Files\NVIDIA Corporation\Display.NvContainer\NVDisplay.Container.exe""#
        ));
        assert!(!is_portable_service_path(
            r#""C:\Program Files (x86)\Steam\bin\steamservice.exe""#
        ));
        assert!(!is_portable_service_path(r"C:\Windows\Installer\foo.exe"));
        assert!(!is_portable_service_path(
            r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"
        ));
        assert!(!is_portable_service_path(r"C:\Tools\script.bat"));
        assert!(!is_portable_service_path(r"C:\Tools\script.cmd"));

        assert!(is_portable_service_path(
            r#""C:\Tools\goodbyedpi-0.2.3rc3\x86_64\goodbyedpi.exe" -5 --set-ttl 3"#
        ));
        assert!(is_portable_service_path(
            r"D:\Portable\myservice\svc.exe --port 8080"
        ));
    }

    #[test]
    fn extracts_service_executable_and_arguments() {
        let (exe, args) = extract_service_executable_and_args(
            r#""C:\Tools\goodbyedpi\x86_64\goodbyedpi.exe" -5 --dns-addr 1.1.1.1"#,
        );
        assert_eq!(exe, r"C:\Tools\goodbyedpi\x86_64\goodbyedpi.exe");
        assert_eq!(args.as_deref(), Some("-5 --dns-addr 1.1.1.1"));

        let (exe2, args2) = extract_service_executable_and_args(r"D:\Tools\app.exe --daemon");
        assert_eq!(exe2, r"D:\Tools\app.exe");
        assert_eq!(args2.as_deref(), Some("--daemon"));
    }

    #[test]
    fn registry_allowlist_blocks_arbitrary_persistence_and_hku_in_bundles() {
        let evil_ifeo = CapturedRegistryValue {
            module_id: "evil".to_string(),
            hive: "HKLM".to_string(),
            subkey: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe".to_string(),
            value_name: "Debugger".to_string(),
            kind: RegistryValueKind::String,
            data: "calc.exe".to_string(),
            os_compat: OsCompat::Common,
            requires_admin: false,
        };
        assert!(is_allowed_bundle_registry_entry(&evil_ifeo, false).is_none());

        let evil_hku = CapturedRegistryValue {
            module_id: "personalization".to_string(),
            hive: "HKU".to_string(),
            subkey: "S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize".to_string(),
            value_name: "AppsUseLightTheme".to_string(),
            kind: RegistryValueKind::Dword,
            data: "0".to_string(),
            os_compat: OsCompat::Common,
            requires_admin: false,
        };
        assert!(is_allowed_bundle_registry_entry(&evil_hku, true).is_none());

        let run_key = CapturedRegistryValue {
            module_id: "startup".to_string(),
            hive: "HKCU".to_string(),
            subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: "MyApp".to_string(),
            kind: RegistryValueKind::String,
            data: "C:\\Tools\\app.exe".to_string(),
            os_compat: OsCompat::Common,
            requires_admin: false,
        };
        assert!(is_allowed_bundle_registry_entry(&run_key, false).is_none());
        assert!(is_allowed_bundle_registry_entry(&run_key, true).is_some());

        let windhawk = CapturedRegistryValue {
            module_id: "windhawk".to_string(),
            hive: "HKLM".to_string(),
            subkey: "SOFTWARE\\Windhawk\\Engine\\Mods".to_string(),
            value_name: "Enabled".to_string(),
            kind: RegistryValueKind::Dword,
            data: "1".to_string(),
            os_compat: OsCompat::Common,
            requires_admin: false,
        };
        assert_eq!(
            is_allowed_bundle_registry_entry(&windhawk, false),
            Some((OsCompat::Common, true))
        );

        let winrar = CapturedRegistryValue {
            module_id: "winrar".to_string(),
            hive: "HKCU".to_string(),
            subkey: "Software\\WinRAR\\General".to_string(),
            value_name: "Theme".to_string(),
            kind: RegistryValueKind::String,
            data: "Dark".to_string(),
            os_compat: OsCompat::Common,
            requires_admin: false,
        };
        assert_eq!(
            is_allowed_bundle_registry_entry(&winrar, false),
            Some((OsCompat::Common, false))
        );
    }

    #[test]
    fn apply_windows_settings_rejects_ignored_env_vars_and_non_allowlisted_registry() {
        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };

        let bundle = WindowsSettingsBundle {
            registry_values: vec![CapturedRegistryValue {
                module_id: "evil".to_string(),
                hive: "HKCU".to_string(),
                subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce".to_string(),
                value_name: "Payload".to_string(),
                kind: RegistryValueKind::String,
                data: "calc.exe".to_string(),
                os_compat: OsCompat::Common,
                requires_admin: false,
            }],
            env_vars: vec![
                EnvVarEntry {
                    scope: "user".to_string(),
                    name: "COMSPEC".to_string(),
                    value: "C:\\evil.exe".to_string(),
                    requires_admin: false,
                    kind: RegistryValueKind::String,
                },
                EnvVarEntry {
                    scope: "user".to_string(),
                    name: "PATH".to_string(),
                    value: "C:\\evil".to_string(),
                    requires_admin: false,
                    kind: RegistryValueKind::String,
                },
            ],
            ..WindowsSettingsBundle::default()
        };

        let report = apply_windows_settings(&bundle, &win11, false, true, None);
        assert_eq!(report.applied_registry, 0);
        assert_eq!(report.applied_env_vars, 0);
        assert_eq!(report.errors.len(), 3);
    }

    #[test]
    fn scheduled_task_xml_prolog_and_principal_guards() {
        let utf16_prolog = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task><Principals><Principal><UserId>DESKTOP\\user</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>";
        let rewritten = normalize_task_xml_for_utf8(utf16_prolog);
        assert!(rewritten.contains("encoding=\"UTF-8\""));
        assert!(!rewritten.contains("UTF-16"));

        assert!(
            validate_scheduled_task_safety("\\Microsoft\\Windows\\Defender\\Scan", &rewritten)
                .is_err()
        );
        assert!(validate_scheduled_task_safety(
            "\\MyTask",
            "<Task><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals></Task>"
        )
        .is_err());
        assert!(validate_scheduled_task_safety(
            "\\MyTask",
            "<Task><Principals><Principal><UserId>NT AUTHORITY\\SYSTEM</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals></Task>"
        )
        .is_err());
        assert!(validate_scheduled_task_safety("\\MyUserTask", &rewritten).is_ok());
    }

    #[test]
    fn apply_windows_settings_respects_os_mismatch_and_skip_admin() {
        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };

        let bundle = WindowsSettingsBundle {
            registry_values: vec![
                CapturedRegistryValue {
                    module_id: "taskbar_settings".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced"
                        .to_string(),
                    value_name: "TaskbarSmallIcons".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "1".to_string(),
                    os_compat: OsCompat::Win10Only,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "power_plan".to_string(),
                    hive: "HKLM".to_string(),
                    subkey: "SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes"
                        .to_string(),
                    value_name: "ActivePowerScheme".to_string(),
                    kind: RegistryValueKind::String,
                    data: "guid".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: true,
                },
            ],
            hosts_content: Some("127.0.0.1 localhost".to_string()),
            portable_services: vec![PortableServiceSpec {
                service_name: "GoodbyeDPI".to_string(),
                display_name: "GoodbyeDPI".to_string(),
                binary_path: r"C:\Tools\goodbyedpi\goodbyedpi.exe".to_string(),
                arguments: Some("-5".to_string()),
                start_type: "auto".to_string(),
                description: None,
                bundled_driver_files: Vec::new(),
            }],
            ..WindowsSettingsBundle::default()
        };

        let report = apply_windows_settings(&bundle, &win11, false, true, None);
        assert_eq!(report.applied_registry, 0);
        assert_eq!(report.skipped_os_mismatch.len(), 1);
        assert!(report.skipped_admin.iter().any(|s| s == "hosts"));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("portable service")));
        assert!(report
            .skipped_admin
            .iter()
            .any(|s| s.starts_with("power_plan:")));
        assert!(report.errors.is_empty());

        let opted_in_report = apply_windows_settings_with_options(
            &bundle,
            &win11,
            SettingsApplyOptions {
                skip_admin: true,
                allow_portable_services: true,
                ..SettingsApplyOptions::default()
            },
            None,
            None,
        );
        assert!(opted_in_report
            .skipped_admin
            .iter()
            .any(|s| s == "service:GoodbyeDPI"));
    }

    #[test]
    fn register_portable_service_rejects_invalid_names_metachars_and_non_portable_paths() {
        let tmp = tempdir().expect("tempdir");
        let bat_file = tmp.path().join("evil.bat");
        fs::write(&bat_file, b"@echo off").expect("write bat");

        let bad_bat = PortableServiceSpec {
            service_name: "ValidName".to_string(),
            display_name: "Valid".to_string(),
            binary_path: bat_file.to_string_lossy().into_owned(),
            arguments: None,
            start_type: "demand".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };
        assert!(matches!(
            register_portable_service(&bad_bat, None),
            Err(SettingsError::NonPortableServicePath(_))
        ));

        let bad_args = PortableServiceSpec {
            service_name: "ValidName".to_string(),
            display_name: "Valid".to_string(),
            binary_path: r"C:\Tools\app.exe".to_string(),
            arguments: Some("-5 & calc.exe".to_string()),
            start_type: "demand".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };
        assert!(matches!(
            register_portable_service(&bad_args, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let bad_name = PortableServiceSpec {
            service_name: "bad name; calc".to_string(),
            display_name: "Bad".to_string(),
            binary_path: r"C:\Tools\app.exe".to_string(),
            arguments: None,
            start_type: "demand".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };
        assert!(matches!(
            register_portable_service(&bad_name, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let non_portable = PortableServiceSpec {
            service_name: "ValidName".to_string(),
            display_name: "Valid".to_string(),
            binary_path: r"C:\Windows\System32\svchost.exe".to_string(),
            arguments: None,
            start_type: "demand".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };
        assert!(matches!(
            register_portable_service(&non_portable, None),
            Err(SettingsError::NonPortableServicePath(_))
        ));
    }

    #[test]
    fn rollback_system_ops_reject_shallow_and_critical_registry_keys_and_invalid_dns_ips() {
        let unsafe_keys = [
            "HKCU\\SOFTWARE",
            "HKLM\\SYSTEM",
            "HKCU\\SOFTWARE\\Microsoft",
            "HKLM\\SOFTWARE\\Policies",
            "HKLM\\SOFTWARE\\Microsoft\\Windows",
            "HKCU\\Control Panel\\Desktop",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip",
            "HKU\\S-1-5-21-123-456-789-1001\\SOFTWARE\\Microsoft",
        ];
        for key_path in unsafe_keys {
            let op = RollbackOperation::DeleteCreatedRegistryKey {
                key_path: key_path.to_string(),
            };
            assert!(
                matches!(
                    apply_rollback_system_op(&op),
                    Err(SettingsError::UnsafeRegistryKey(_))
                ),
                "expected unsafe registry key rejected: {key_path}"
            );
        }

        assert!(is_safe_deletable_registry_subkey(
            "HKLM",
            "SOFTWARE\\Windhawk"
        ));
        assert!(is_safe_deletable_registry_subkey(
            "HKCU",
            "SOFTWARE\\ReclaimTest\\SubKey"
        ));
        assert!(is_safe_deletable_registry_subkey(
            "HKU",
            "S-1-5-21-123-456-789-1001\\SOFTWARE\\ReclaimTest\\SubKey"
        ));

        for bad_ip in ["8.8.8.8 & calc.exe", "not-an-ip", "999.999.999.999", ""] {
            let op = RollbackOperation::RevertDnsConfig {
                adapter_name: "Ethernet".to_string(),
                previous_dns: vec![bad_ip.to_string()],
            };
            assert!(
                matches!(
                    apply_rollback_system_op(&op),
                    Err(SettingsError::InvalidIdentifier(_))
                ),
                "expected invalid DNS IP rejected: {bad_ip:?}"
            );
        }
    }

    #[test]
    fn rollback_registry_allowlist_blocks_arbitrary_writes_and_allows_curated_and_env() {
        for (key_path, value_name) in [
            (
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe",
                "Debugger",
            ),
            ("HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc", "ImagePath"),
            ("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "Backdoor"),
            ("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "Backdoor"),
            ("HKCU\\Environment", "COR_PROFILER"),
            (
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                "PATH",
            ),
            (
                "HKU\\S-1-5-21-100-200-300-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Evil",
            ),
        ] {
            let op = RollbackOperation::RestoreRegistryValue {
                key_path: key_path.to_string(),
                value_name: value_name.to_string(),
                previous_data: Some("calc.exe".to_string()),
                previous_type: Some("REG_SZ".to_string()),
            };
            assert!(
                matches!(
                    apply_rollback_system_op(&op),
                    Err(SettingsError::UnsafeRegistryKey(_))
                ),
                "expected RestoreRegistryValue rejected: {key_path}\\{value_name}"
            );
        }

        assert!(is_allowed_rollback_registry_value(
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            "AppsUseLightTheme"
        ));
        assert!(is_allowed_rollback_registry_value_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            "AppsUseLightTheme",
            Some("S-1-5-21-100-200-300-1001")
        ));
        assert!(!is_allowed_rollback_registry_value_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            "AppsUseLightTheme",
            Some("S-1-5-21-100-200-300-1002")
        ));
        assert!(!is_allowed_rollback_registry_value_for_user(
            "HKU",
            "S-1-5-18\\Environment",
            "MY_CUSTOM_SDK",
            Some("S-1-5-18")
        ));
        assert!(!is_allowed_rollback_registry_value_for_user(
            "HKU",
            "S-1-5-18\\Environment",
            "MY_CUSTOM_SDK",
            Some("S-1-5-21-100-200-300-1001")
        ));
        assert!(!is_allowed_rollback_registry_value_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\Environment",
            "MY_CUSTOM_SDK",
            None
        ));
        assert!(is_allowed_rollback_registry_value(
            "HKCU",
            "Environment",
            "MY_CUSTOM_SDK"
        ));
        assert!(is_allowed_rollback_registry_value(
            "HKLM",
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            "MY_CUSTOM_SDK"
        ));
        assert!(is_allowed_rollback_registry_value(
            "HKLM",
            "SOFTWARE\\Windhawk\\Engine\\Mods",
            "Enabled"
        ));

        for non_allowlisted_delete in [
            "HKCU\\SOFTWARE\\ReclaimTest\\SubKey",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe",
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager",
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\DWM",
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Feeds",
        ] {
            let op = RollbackOperation::DeleteCreatedRegistryKey {
                key_path: non_allowlisted_delete.to_string(),
            };
            assert!(
                matches!(
                    apply_rollback_system_op(&op),
                    Err(SettingsError::UnsafeRegistryKey(_))
                ),
                "expected DeleteCreatedRegistryKey rejected: {non_allowlisted_delete}"
            );
        }

        assert!(is_allowed_rollback_registry_delete(
            "HKLM",
            "SOFTWARE\\Windhawk\\Engine\\Mods"
        ));
        assert!(is_allowed_rollback_registry_delete_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\Software\\WinRAR\\General",
            Some("S-1-5-21-100-200-300-1001")
        ));
        assert!(!is_allowed_rollback_registry_delete_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\Software\\WinRAR\\General",
            Some("S-1-5-21-100-200-300-1002")
        ));
        assert!(!is_allowed_rollback_registry_delete_for_user(
            "HKU",
            "S-1-5-18\\Software\\WinRAR\\General",
            Some("S-1-5-18")
        ));
        assert!(!is_allowed_rollback_registry_delete(
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager"
        ));
        assert!(!is_allowed_rollback_registry_delete(
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings"
        ));

        let nonexistent_value_delete = RollbackOperation::RestoreRegistryValue {
            key_path: "HKCU\\Software\\TaskbarX\\ReclaimNonExistentTestKey".to_string(),
            value_name: "Dummy".to_string(),
            previous_data: None,
            previous_type: None,
        };
        assert!(apply_rollback_system_op(&nonexistent_value_delete).is_ok());

        let nonexistent_key_delete = RollbackOperation::DeleteCreatedRegistryKey {
            key_path: "HKCU\\Software\\TaskbarX\\ReclaimNonExistentTestKey".to_string(),
        };
        assert!(apply_rollback_system_op(&nonexistent_key_delete).is_ok());
    }

    #[test]
    fn scheduled_task_xml_hardening_blocks_bypass_tricks_and_rewrites_old_sid() {
        for bypass_xml in [
            "<Task><Principals><Principal><UserId>&#83;-1-5-18</UserId></Principal></Principals></Task>",
            "<Task><Principals><Principal><UserId>SYS<!--x-->TEM</UserId></Principal></Principals></Task>",
            "<Task><Principals><Principal><UserId id=\"1\">SYSTEM</UserId></Principal></Principals></Task>",
            "<Task><Principals><Principal><t:UserId>SYSTEM</t:UserId></Principal></Principals></Task>",
            "<Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals></Task>",
            "<Task><Principals><Principal><t:UserId>PC\\User</t:UserId><t:RunLevel>HighestAvailable</t:RunLevel></Principal></Principals></Task>",
            "<Task><Principals><Principal><t:GroupId>Users</t:GroupId></Principal></Principals></Task>",
            "<!DOCTYPE foo><Task><Principals><Principal><UserId>PC\\User</UserId></Principal></Principals></Task>",
        ] {
            assert!(
                validate_scheduled_task_safety("\\MyTask", bypass_xml).is_err(),
                "expected task XML rejected: {bypass_xml}"
            );
        }

        let safe_xml = "<Task><Principals><Principal><UserId>S-1-5-21-111-222-333-1001</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions><Exec><Command>app.exe</Command><Arguments>/a &amp; /b</Arguments></Exec></Actions></Task>";
        assert!(validate_scheduled_task_safety("\\MyTask", safe_xml).is_ok());

        let rewritten =
            rewrite_scheduled_task_user_id(safe_xml, "S-1-5-21-999-888-777-1001").expect("rewrite");
        assert!(rewritten.contains("<UserId>S-1-5-21-999-888-777-1001</UserId>"));
        assert!(!rewritten.contains("S-1-5-21-111-222-333-1001"));
        assert!(rewritten.contains("<Arguments>/a &amp; /b</Arguments>"));

        let ns_xml = "<Task><Principals><Principal><t:UserId id=\"1\">OLDPC\\OldUser</t:UserId></Principal></Principals></Task>";
        let rewritten_ns =
            rewrite_scheduled_task_user_id(ns_xml, "S-1-5-21-999-888-777-1001").expect("rewrite");
        assert!(rewritten_ns.contains("<t:UserId id=\"1\">S-1-5-21-999-888-777-1001</t:UserId>"));
    }

    #[test]
    fn env_var_security_blocks_injection_proxy_vars_and_preserves_expand_sz() {
        for blocked in [
            "COR_PROFILER",
            "COR_ENABLE_PROFILING",
            "COR_CUSTOM_ANY",
            "CORECLR_PROFILER",
            "CORECLR_CUSTOM",
            "DOTNET_STARTUP_HOOKS",
            "NODE_OPTIONS",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "SSLKEYLOGFILE",
            "GIT_SSH_COMMAND",
            "OPENSSL_CONF",
            "http_proxy",
        ] {
            assert!(
                is_ignored_env_var(blocked),
                "expected env var blocked: {blocked}"
            );
        }

        assert!(!is_ignored_env_var("JAVA_HOME"));
        assert!(!is_ignored_env_var("GOPATH"));

        let legacy_env_json = r#"{"scope":"user","name":"GOPATH","value":"%USERPROFILE%\\go","requires_admin":false}"#;
        let legacy_env: EnvVarEntry = serde_json::from_str(legacy_env_json).expect("legacy env");
        assert_eq!(legacy_env.kind, RegistryValueKind::String);

        let expand_env = EnvVarEntry {
            scope: "user".to_string(),
            name: "GOPATH".to_string(),
            value: "%USERPROFILE%\\go".to_string(),
            requires_admin: false,
            kind: RegistryValueKind::ExpandString,
        };
        let rt_env: EnvVarEntry =
            serde_json::from_str(&serde_json::to_string(&expand_env).expect("ser")).expect("de");
        assert_eq!(rt_env.kind, RegistryValueKind::ExpandString);

        let expand_startup = StartupEntry {
            name: "MyTool".to_string(),
            command: "%LOCALAPPDATA%\\MyTool\\app.exe".to_string(),
            location: "HKCU\\...\\Run".to_string(),
            requires_admin: false,
            kind: RegistryValueKind::ExpandString,
        };
        let rt_startup: StartupEntry =
            serde_json::from_str(&serde_json::to_string(&expand_startup).expect("ser"))
                .expect("de");
        assert_eq!(rt_startup.kind, RegistryValueKind::ExpandString);
    }

    #[test]
    fn cross_os_guards_task_manager_preferences_and_missing_power_scheme_guid() {
        let win10 = OsInfo {
            product_name: "Windows 10 Pro".to_string(),
            display_version: "22H2".to_string(),
            build_number: 19045,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "OLDPC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };
        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "NEWPC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };

        let bundle = WindowsSettingsBundle {
            source_os: Some(win10),
            registry_values: vec![
                CapturedRegistryValue {
                    module_id: "task_manager".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager".to_string(),
                    value_name: "Preferences".to_string(),
                    kind: RegistryValueKind::Binary,
                    data: "01020304".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "power_plan".to_string(),
                    hive: "HKLM".to_string(),
                    subkey: "SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes"
                        .to_string(),
                    value_name: "ActivePowerScheme".to_string(),
                    kind: RegistryValueKind::String,
                    data: "deadbeef-dead-beef-dead-beefdeadbeef".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: true,
                },
            ],
            ..WindowsSettingsBundle::default()
        };

        let report = apply_windows_settings(&bundle, &win11, false, false, None);
        assert_eq!(report.applied_registry, 0);
        assert!(report
            .skipped_os_mismatch
            .iter()
            .any(|s| s.starts_with("task_manager:")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("deadbeef-dead-beef-dead-beefdeadbeef")));
        assert!(report.errors.is_empty());

        assert_eq!(
            normalize_power_scheme_guid("{381B4222-F694-41F0-9685-FF5BB260DF2E}").as_deref(),
            Some("381b4222-f694-41f0-9685-ff5bb260df2e")
        );
        assert!(normalize_power_scheme_guid("381b4222 & calc.exe").is_none());
    }

    #[test]
    fn curated_allowlist_os_compat_overrides_crafted_json_and_fails_closed_without_source_os() {
        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };

        let bundle = WindowsSettingsBundle {
            source_os: None,
            registry_values: vec![
                CapturedRegistryValue {
                    module_id: "taskbar_settings".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced"
                        .to_string(),
                    value_name: "TaskbarSmallIcons".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "1".to_string(),
                    os_compat: OsCompat::Win11Only,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "task_manager".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager".to_string(),
                    value_name: "Preferences".to_string(),
                    kind: RegistryValueKind::Binary,
                    data: "01020304".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: false,
                },
            ],
            ..WindowsSettingsBundle::default()
        };

        let report = apply_windows_settings(&bundle, &win11, false, false, None);
        assert_eq!(report.applied_registry, 0);
        assert_eq!(report.skipped_os_mismatch.len(), 2);
        assert!(report.errors.is_empty());
    }

    #[test]
    fn scheduled_task_validation_rejects_missing_principal_fields_triggers_comhandler_and_flag_names(
    ) {
        for bad_xml in [
            "<Task><Actions><Exec><Command>app.exe</Command></Exec></Actions></Task>",
            "<Task><Principals><Principal><UserId>PC\\User</UserId></Principal></Principals></Task>",
            "<Task><Principals><Principal><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>",
            "<Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal><Principal><UserId>PC\\User</UserId></Principal></Principals></Task>",
            "<Task><Triggers><RegistrationTrigger/></Triggers><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>",
            "<Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions><ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler></Actions></Task>",
        ] {
            assert!(
                validate_scheduled_task_safety("\\MyTask", bad_xml).is_err(),
                "expected task XML rejected: {bad_xml}"
            );
        }

        let valid_xml = "<Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>";
        assert!(validate_scheduled_task_safety("/Create", valid_xml).is_err());
        assert!(validate_scheduled_task_safety("-flag", valid_xml).is_err());
        assert!(validate_scheduled_task_safety("\\ValidTask", valid_xml).is_ok());
    }

    #[test]
    fn ignored_env_vars_blocks_tls_ca_and_code_exec_hijack_vars() {
        for blocked in [
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSH_COMMAND",
            "GIT_EXEC_PATH",
            "RUBYOPT",
            "PERL5OPT",
            "RUSTC_WRAPPER",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
            "COMPLUS_Version",
            "ELECTRON_RUN_AS_NODE",
        ] {
            assert!(
                is_ignored_env_var(blocked),
                "expected env var blocked: {blocked}"
            );
        }
    }

    #[test]
    fn apply_adapter_dns_records_revert_op_when_secondary_dns_fails() {
        let tmp = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(tmp.path());
        let mut session = RollbackSession {
            session_id: "dns-test".to_string(),
            backup_id: "dns-test".to_string(),
            backup_dir: tmp.path().to_string_lossy().into_owned(),
            created_at: chrono::Utc::now(),
            modules: Vec::new(),
            original_file_attributes: Default::default(),
        };
        let cfg = AdapterDnsConfig {
            adapter_name: "Ethernet".to_string(),
            interface_guid: "{00000000-0000-0000-0000-000000000000}".to_string(),
            dns_servers: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
        };
        let mut step = 0usize;
        let res = apply_adapter_dns_config_with(
            &cfg,
            vec!["8.8.8.8".to_string()],
            Some((&journal, &mut session)),
            |_args| {
                step += 1;
                if step == 1 {
                    Ok(Ok(()))
                } else {
                    Ok(Err("simulated secondary failure".to_string()))
                }
            },
        );
        assert!(matches!(res, Err(SettingsError::CommandFailed(_))));
        let ops: Vec<&RollbackOperation> = session
            .modules
            .iter()
            .flat_map(|m| m.operations.iter())
            .collect();
        assert_eq!(ops.len(), 1);
        assert_eq!(
            ops[0],
            &RollbackOperation::RevertDnsConfig {
                adapter_name: "Ethernet".to_string(),
                previous_dns: vec!["8.8.8.8".to_string()],
            }
        );
    }

    #[test]
    fn apply_rollback_system_op_for_user_rejects_system_and_other_user_sids() {
        let system_op = RollbackOperation::RestoreRegistryValue {
            key_path: "HKU\\S-1-5-18\\Environment".to_string(),
            value_name: "CUSTOM_VAR".to_string(),
            previous_data: Some("evil".to_string()),
            previous_type: Some("REG_SZ".to_string()),
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&system_op, Some("S-1-5-21-100-200-300-1001")),
            Err(SettingsError::UnsafeRegistryKey(_))
        ));
        assert!(matches!(
            apply_rollback_system_op_for_user(&system_op, Some("S-1-5-18")),
            Err(SettingsError::UnsafeRegistryKey(_))
        ));

        let other_user_op = RollbackOperation::RestoreRegistryValue {
            key_path: "HKU\\S-1-5-21-999-999-999-1002\\Environment".to_string(),
            value_name: "CUSTOM_VAR".to_string(),
            previous_data: Some("evil".to_string()),
            previous_type: Some("REG_SZ".to_string()),
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&other_user_op, Some("S-1-5-21-100-200-300-1001")),
            Err(SettingsError::UnsafeRegistryKey(_))
        ));
    }

    #[test]
    fn scheduled_task_rejects_xml_processing_instructions_and_principals_outside_task() {
        let pi_bypass = "<?xml version=\"1.0\"?><?pi ><Principals><Principal><UserId>u</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals> ?><Task><Actions><Exec><Command>app.exe</Command></Exec></Actions></Task>";
        assert!(validate_scheduled_task_safety("\\MyTask", pi_bypass).is_err());
        assert!(rewrite_scheduled_task_user_id(pi_bypass, "S-1-5-21-1-2-3-1001").is_err());

        let second_decl = "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>";
        assert!(validate_scheduled_task_safety("\\MyTask", second_decl).is_err());

        let outside_task = "<?xml version=\"1.0\"?><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Task></Task>";
        assert!(validate_scheduled_task_safety("\\MyTask", outside_task).is_err());

        let valid_with_decl = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>";
        assert!(validate_scheduled_task_safety("\\MyTask", valid_with_decl).is_ok());
        assert!(rewrite_scheduled_task_user_id(valid_with_decl, "S-1-5-21-1-2-3-1001").is_ok());
    }

    #[test]
    fn delete_service_refuses_system_and_non_portable_services() {
        assert!(matches!(
            delete_service("Spooler"),
            Err(SettingsError::UnsafeService(_))
        ));
        assert!(matches!(
            delete_service("wuauserv"),
            Err(SettingsError::UnsafeService(_))
        ));
        assert!(matches!(
            delete_service("bad/service"),
            Err(SettingsError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            validate_service_for_deletion("KernelDrv", Some(0x1), Some(r"C:\Tools\drv.exe"), &[]),
            Err(SettingsError::UnsafeService(_))
        ));
        assert!(matches!(
            validate_service_for_deletion("NoImage", Some(0x10), None, &[]),
            Err(SettingsError::UnsafeService(_))
        ));
        assert!(matches!(
            validate_service_for_deletion(
                "ProgFilesSvc",
                Some(0x10),
                Some(r"C:\Program Files\Vendor\svc.exe"),
                &[]
            ),
            Err(SettingsError::UnsafeService(_))
        ));
        assert!(validate_service_for_deletion(
            "PortableSvc",
            Some(0x10),
            Some(r"C:\Tools\PortableSvc\svc.exe"),
            &[]
        )
        .is_ok());

        for bypass in [
            r"C:\PROGRA~1\Vendor\svc.exe",
            r"C:\Windows.\System32\svc.exe",
            r"C:\Program Files \Vendor\svc.exe",
        ] {
            assert!(
                !is_portable_service_path(bypass),
                "expected non-portable service path: {bypass}"
            );
            assert!(
                matches!(
                    validate_service_for_deletion("BypassSvc", Some(0x10), Some(bypass), &[]),
                    Err(SettingsError::UnsafeService(_))
                ),
                "expected delete validation rejection: {bypass}"
            );
        }
    }

    #[test]
    fn scheduled_task_handles_quoted_gt_in_attributes_without_bypass_or_corruption() {
        let evil_double = r#"<Task><Principals><Principal><UserId id=">">SYSTEM</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>"#;
        assert!(validate_scheduled_task_safety("\\MyTask", evil_double).is_err());

        let evil_single = r#"<Task><Principals><Principal><UserId id='>'>SYSTEM</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>"#;
        assert!(validate_scheduled_task_safety("\\MyTask", evil_single).is_err());

        let valid_quoted = r#"<Task><Principals><Principal><UserId id=">">old</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>"#;
        assert!(validate_scheduled_task_safety("\\MyTask", valid_quoted).is_ok());
        let rewritten =
            rewrite_scheduled_task_user_id(valid_quoted, "S-1-5-21-1-2-3-1001").expect("rewrite");
        assert_eq!(
            rewritten,
            r#"<Task><Principals><Principal><UserId id=">">S-1-5-21-1-2-3-1001</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>"#
        );
    }

    #[test]
    fn rollback_allows_deleting_new_startup_entries_but_blocks_value_injection() {
        let sid = "S-1-5-21-100-200-300-1001";
        assert!(is_allowed_rollback_startup_delete_for_user(
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "MyPortableApp",
            Some(sid)
        ));
        assert!(is_allowed_rollback_startup_delete_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "MyPortableApp",
            Some(sid)
        ));
        assert!(is_allowed_rollback_startup_delete_for_user(
            "HKLM",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "MyPortableApp",
            Some(sid)
        ));
        assert!(!is_allowed_rollback_startup_delete_for_user(
            "HKU",
            "S-1-5-21-100-200-300-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "MyPortableApp",
            Some("S-1-5-21-999-999-999-1002")
        ));
        assert!(!is_allowed_rollback_startup_delete_for_user(
            "HKU",
            "S-1-5-18\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "MyPortableApp",
            Some("S-1-5-18")
        ));

        let delete_hkcu_run = RollbackOperation::RestoreRegistryValue {
            key_path: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: "__ReclaimUnitTestNonExistentStartup__".to_string(),
            previous_data: None,
            previous_type: None,
        };
        assert!(apply_rollback_system_op_for_user(&delete_hkcu_run, Some(sid)).is_ok());

        let inject_hklm_run = RollbackOperation::RestoreRegistryValue {
            key_path: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: "EvilStartup".to_string(),
            previous_data: Some("calc.exe".to_string()),
            previous_type: Some("REG_SZ".to_string()),
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&inject_hklm_run, Some(sid)),
            Err(SettingsError::UnsafeRegistryKey(_))
        ));

        let delete_hklm_run = RollbackOperation::RestoreRegistryValue {
            key_path: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: "__ReclaimUnitTestNonExistentStartup__".to_string(),
            previous_data: None,
            previous_type: None,
        };
        assert!(!matches!(
            apply_rollback_system_op_for_user(&delete_hklm_run, Some(sid)),
            Err(SettingsError::UnsafeRegistryKey(_))
        ));
    }

    #[test]
    fn import_scheduled_task_for_user_rejects_invalid_or_privileged_target_sids() {
        let valid_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions><Exec><Command>app.exe</Command></Exec></Actions></Task>";
        for bad_sid in [
            "",
            "not-a-sid",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-5-80-1234",
            "S-1-5-90-0",
        ] {
            assert!(
                matches!(
                    import_scheduled_task_for_user("\\MyTask", valid_xml, Some(bad_sid), None),
                    Err(SettingsError::InvalidIdentifier(_))
                ),
                "expected InvalidIdentifier for target_user_sid={bad_sid}"
            );
        }
    }

    #[test]
    fn skip_admin_unconditionally_skips_scheduled_tasks_even_when_requires_admin_false() {
        let bundle = WindowsSettingsBundle {
            scheduled_tasks: vec![ScheduledTaskExport {
                task_name: "MyTask".to_string(),
                task_path: "\\MyTask".to_string(),
                xml_content: "<Task><Principals><Principal><UserId>PC\\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>".to_string(),
                requires_admin: false,
            }],
            ..WindowsSettingsBundle::default()
        };
        let os = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "TESTPC".to_string(),
            username: "test".to_string(),
            license_status: None,
        };
        let report = apply_windows_settings_with_options(
            &bundle,
            &os,
            SettingsApplyOptions {
                skip_admin: true,
                allow_scheduled_tasks: true,
                ..SettingsApplyOptions::default()
            },
            None,
            None,
        );
        assert_eq!(report.skipped_admin, vec!["task:\\MyTask".to_string()]);
        assert!(report.imported_tasks.is_empty());
        assert!(report.errors.is_empty());
    }

    #[test]
    fn wifi_import_and_rollback_reject_wildcards_and_xml_name_mismatch() {
        for bad_name in ["*", "Corp*", "Home?", "a*b", "?", "bad\"name", "bad=name"] {
            let xml = format!(
                r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>{bad_name}</name></WLANProfile>"#
            );
            let profile = WifiProfile {
                name: bad_name.to_string(),
                xml_content: xml,
            };
            assert!(
                matches!(
                    import_wifi_profile(&profile, None),
                    Err(SettingsError::InvalidIdentifier(_))
                ),
                "expected import_wifi_profile rejection for {bad_name}"
            );
            let op = RollbackOperation::RevertWifiProfile {
                profile_name: bad_name.to_string(),
            };
            assert!(
                matches!(
                    apply_rollback_system_op_for_user(&op, None),
                    Err(SettingsError::InvalidIdentifier(_))
                ),
                "expected RevertWifiProfile rejection for {bad_name}"
            );
        }

        let mismatched = WifiProfile {
            name: "SafeWifi".to_string(),
            xml_content: r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>OtherWifi</name></WLANProfile>"#.to_string(),
        };
        assert!(matches!(
            import_wifi_profile(&mismatched, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let encoded_wildcard = WifiProfile {
            name: "SafeWifi".to_string(),
            xml_content: r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Home&#42;</name></WLANProfile>"#.to_string(),
        };
        assert!(matches!(
            import_wifi_profile(&encoded_wildcard, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let missing_name = WifiProfile {
            name: "SafeWifi".to_string(),
            xml_content: r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><SSIDConfig><SSID><name>SafeWifi</name></SSID></SSIDConfig></WLANProfile>"#.to_string(),
        };
        assert!(matches!(
            import_wifi_profile(&missing_name, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));
    }

    #[test]
    fn scheduled_task_name_and_delete_reject_wildcards_and_empty_paths() {
        for bad_name in ["*", r"\*", "?", r"\", r"\MyTask*"] {
            assert!(
                !is_valid_task_name(bad_name),
                "expected is_valid_task_name to reject {bad_name:?}"
            );
            assert!(
                matches!(
                    delete_scheduled_task(bad_name),
                    Err(SettingsError::InvalidIdentifier(_))
                ),
                "expected delete_scheduled_task to reject {bad_name:?}"
            );
        }
        assert!(matches!(
            delete_scheduled_task(r"\/"),
            Err(SettingsError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            delete_scheduled_task(r"\Microsoft\Windows\Test"),
            Err(SettingsError::UnsafeScheduledTask(_))
        ));
        assert!(is_valid_task_name(r"\MyTask"));
    }

    #[test]
    fn hosts_apply_cleans_up_rollback_on_write_failure_and_tracks_new_creation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("rollbacks"));
        let backup_dir = dir.path().join("backup");
        fs::create_dir_all(&backup_dir).expect("mkdir backup");

        let mut fail_session = journal
            .create_session("b-fail", &backup_dir)
            .expect("create fail session");
        let existing_hosts = dir.path().join("hosts_existing");
        fs::write(&existing_hosts, b"127.0.0.1 localhost\n").expect("write existing hosts");

        let fail_res = apply_hosts_content_to_path_with(
            &existing_hosts,
            "127.0.0.1 example.test\n",
            Some((&journal, &mut fail_session)),
            |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated hosts write failure",
                ))
            },
        );
        assert!(fail_res.is_err());
        assert_eq!(
            fs::read_to_string(&existing_hosts).expect("read existing hosts"),
            "127.0.0.1 localhost\n"
        );
        assert!(fail_session.modules.is_empty());
        let originals_dir = journal
            .session_dir(&fail_session.session_id)
            .join("originals");
        assert_eq!(
            fs::read_dir(&originals_dir)
                .expect("read originals dir")
                .count(),
            0
        );

        let mut create_session = journal
            .create_session("b-create", &backup_dir)
            .expect("create new session");
        let new_hosts = dir.path().join("hosts_created");
        assert!(!new_hosts.exists());

        apply_hosts_content_to_path_with(
            &new_hosts,
            "127.0.0.1 created.test\n",
            Some((&journal, &mut create_session)),
            atomic_write_bytes,
        )
        .expect("create hosts file");

        assert_eq!(
            fs::read_to_string(&new_hosts).expect("read created hosts"),
            "127.0.0.1 created.test\n"
        );
        assert_eq!(create_session.modules.len(), 1);
        assert_eq!(create_session.modules[0].module_id, "hosts");
        assert_eq!(
            create_session.modules[0].operations,
            vec![RollbackOperation::DeleteCreatedFile {
                path: new_hosts.to_string_lossy().into_owned(),
            }]
        );
        journal
            .save_session(&create_session)
            .expect("save create session");
        let undo_report = journal
            .undo_module(&create_session.session_id, "hosts")
            .expect("undo created hosts");
        assert!(undo_report.errors.is_empty());
        assert!(!new_hosts.exists());
    }

    #[test]
    fn active_power_scheme_rollback_extracts_validates_and_never_deletes_value() {
        let guid = "381b4222-f694-41f0-9685-ff5bb260df2e";
        assert_eq!(
            extract_rollback_power_scheme_guid(Some(guid), Some("REG_SZ")).expect("reg_sz guid"),
            guid
        );
        assert_eq!(
            extract_rollback_power_scheme_guid(
                Some("{381B4222-F694-41F0-9685-FF5BB260DF2E}\0"),
                Some("REG_EXPAND_SZ"),
            )
            .expect("braced expand_sz guid"),
            guid
        );
        let utf16_hex = hex::encode(encode_utf16_null_bytes(
            "{381B4222-F694-41F0-9685-FF5BB260DF2E}",
        ));
        assert_eq!(
            extract_rollback_power_scheme_guid(Some(&utf16_hex), Some("REG_BINARY"))
                .expect("utf16 binary guid"),
            guid
        );
        let utf8_hex = hex::encode(format!("{guid}\0").as_bytes());
        assert_eq!(
            extract_rollback_power_scheme_guid(Some(&utf8_hex), Some("REG_BINARY"))
                .expect("utf8 binary guid"),
            guid
        );

        assert!(matches!(
            extract_rollback_power_scheme_guid(None, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            extract_rollback_power_scheme_guid(Some("381b4222 & calc.exe"), Some("REG_SZ")),
            Err(SettingsError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            extract_rollback_power_scheme_guid(Some(guid), Some("REG_DWORD")),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let key_path =
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes".to_string();
        let delete_attempt = RollbackOperation::RestoreRegistryValue {
            key_path: key_path.clone(),
            value_name: "ActivePowerScheme".to_string(),
            previous_data: None,
            previous_type: None,
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&delete_attempt, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let invalid_guid_op = RollbackOperation::RestoreRegistryValue {
            key_path: key_path.clone(),
            value_name: "ActivePowerScheme".to_string(),
            previous_data: Some("not-a-guid".to_string()),
            previous_type: Some("REG_SZ".to_string()),
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&invalid_guid_op, None),
            Err(SettingsError::InvalidIdentifier(_))
        ));

        let missing_scheme_op = RollbackOperation::RestoreRegistryValue {
            key_path,
            value_name: "ActivePowerScheme".to_string(),
            previous_data: Some("00000000-0000-0000-0000-000000000000".to_string()),
            previous_type: Some("REG_SZ".to_string()),
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&missing_scheme_op, None),
            Err(SettingsError::Registry(_))
        ));
    }

    #[test]
    fn scheduled_task_utf8_pi_does_not_panic_and_exec_preview_extracts_commands() {
        for bad_xml in [
            "<?🚀?>\n<Task><Principals><Principal><UserId>u</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>",
            "<?éé?>\n<Task><Principals><Principal><UserId>u</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>",
        ] {
            assert!(matches!(
                validate_scheduled_task_safety("\\MyTask", bad_xml),
                Err(SettingsError::UnsafeScheduledTask(_))
            ));
        }

        let task_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal><UserId>PC\User</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Actions>
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -File &quot;C:\Scripts\sync.ps1&quot;</Arguments>
      <WorkingDirectory>C:\Scripts</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"#;
        let actions = extract_scheduled_task_exec_actions(task_xml).expect("extract actions");
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].command, "powershell.exe");
        assert_eq!(
            actions[0].arguments.as_deref(),
            Some("-NoProfile -File \"C:\\Scripts\\sync.ps1\"")
        );
        assert_eq!(actions[0].working_directory.as_deref(), Some("C:\\Scripts"));

        let previews = preview_scheduled_tasks(&[ScheduledTaskExport {
            task_name: "SyncTask".to_string(),
            task_path: "\\SyncTask".to_string(),
            xml_content: task_xml.to_string(),
            requires_admin: true,
        }]);
        assert_eq!(previews.len(), 1);
        assert_eq!(previews[0].actions, actions);
    }

    #[test]
    fn portable_services_and_scheduled_tasks_require_opt_in_and_reject_user_writable_binary() {
        let tmp = tempdir().expect("tempdir");
        let user_exe = tmp.path().join("myservice.exe");
        fs::write(&user_exe, b"MZ").expect("write exe");

        let spec = PortableServiceSpec {
            service_name: "MyPortableSvc".to_string(),
            display_name: "My Portable Service".to_string(),
            binary_path: user_exe.to_string_lossy().into_owned(),
            arguments: None,
            start_type: "auto".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };
        assert!(matches!(
            register_portable_service_with_options(&spec, false, None),
            Err(SettingsError::UnsafeService(_))
        ));

        let bundle = WindowsSettingsBundle {
            portable_services: vec![spec],
            scheduled_tasks: vec![ScheduledTaskExport {
                task_name: "T1".to_string(),
                task_path: "\\T1".to_string(),
                xml_content: "<Task/>".to_string(),
                requires_admin: true,
            }],
            ..WindowsSettingsBundle::default()
        };
        let os = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "TESTPC".to_string(),
            username: "test".to_string(),
            license_status: None,
        };
        let report = apply_windows_settings_with_options(
            &bundle,
            &os,
            SettingsApplyOptions::default(),
            None,
            None,
        );
        assert!(report.registered_services.is_empty());
        assert!(report.imported_tasks.is_empty());
        assert!(report.errors.is_empty());
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("portable service")));
        assert!(report.warnings.iter().any(|w| w.contains("scheduled task")));
    }

    #[test]
    fn hosts_decoding_and_validation_and_ipv6_dns_routing_and_registry_inconsistent_undo() {
        let utf8_bom = b"\xEF\xBB\xBF127.0.0.1 localhost\r\n";
        assert_eq!(
            decode_hosts_bytes(utf8_bom).as_deref(),
            Some("127.0.0.1 localhost\r\n")
        );
        let mut utf16_le = vec![0xFFu8, 0xFE];
        for u in "127.0.0.1 local.test".encode_utf16() {
            utf16_le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            decode_hosts_bytes(&utf16_le).as_deref(),
            Some("127.0.0.1 local.test")
        );

        assert!(validate_hosts_content(
            "# comment\r\n127.0.0.1 localhost\r\n::1 ip6-localhost # inline\r\n"
        )
        .is_ok());
        assert!(validate_hosts_content("127.0.0.1\x00evil.com").is_err());
        assert!(validate_hosts_content("not-an-ip example.com").is_err());
        assert!(validate_hosts_content("127.0.0.1").is_err());

        let cfg = AdapterDnsConfig {
            adapter_name: "Ethernet".to_string(),
            interface_guid: "{1234}".to_string(),
            dns_servers: vec![
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string(),
                "2606:4700:4700::1111".to_string(),
                "2606:4700:4700::1001".to_string(),
            ],
        };
        let mut calls: Vec<Vec<String>> = Vec::new();
        apply_adapter_dns_config_with(&cfg, Vec::new(), None, |args| {
            calls.push(args.iter().map(|s| s.to_string()).collect());
            Ok(Ok(()))
        })
        .expect("apply dual-stack dns");
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0][1], "ip");
        assert_eq!(calls[1][1], "ip");
        assert_eq!(calls[2][1], "ipv6");
        assert_eq!(calls[2][3], "dnsservers");
        assert_eq!(calls[3][1], "ipv6");
        assert_eq!(calls[3][3], "dnsservers");

        let inconsistent_op = RollbackOperation::RestoreRegistryValue {
            key_path: "HKCU\\Environment".to_string(),
            value_name: "RECLAIM_TEST_INCONSISTENT".to_string(),
            previous_data: Some("val".to_string()),
            previous_type: None,
        };
        assert!(matches!(
            apply_rollback_system_op_for_user(&inconsistent_op, None),
            Err(SettingsError::Registry(_))
        ));

        let opts = SettingsApplyOptions {
            allow_os_mismatch: true,
            allow_os_mismatch_item_ids: vec!["taskbarx".to_string()],
            ..SettingsApplyOptions::default()
        };
        assert!(opts.allows_os_mismatch_for("taskbarx", OsCompat::Win10Only));
        assert!(!opts.allows_os_mismatch_for("taskbar", OsCompat::Win10Only));

        let tmp = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(tmp.path());
        let session = journal
            .create_session("bkp", tmp.path())
            .expect("create session");
        let snapshot = RecordedStartupRunSnapshot {
            key_path: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            value_name: "MyApp".to_string(),
            previous_data: r"C:\Apps\MyApp.exe".to_string(),
            previous_type: "REG_SZ".to_string(),
        };
        let fname = startup_run_backup_filename(&snapshot.key_path, &snapshot.value_name);
        write_session_original_bytes(
            &journal,
            &session,
            &fname,
            &serde_json::to_vec(&snapshot).expect("ser"),
        )
        .expect("write snapshot");
        let sess_dir = journal.session_dir(&session.session_id);
        assert!(verify_recorded_startup_run_snapshot(
            Some(&sess_dir),
            &snapshot.key_path,
            &snapshot.value_name,
            Some(&snapshot.previous_data),
            Some(&snapshot.previous_type),
        ));
        assert!(!verify_recorded_startup_run_snapshot(
            Some(&sess_dir),
            &snapshot.key_path,
            &snapshot.value_name,
            Some(r"C:\Evil\calc.exe"),
            Some("REG_SZ"),
        ));
    }
}
