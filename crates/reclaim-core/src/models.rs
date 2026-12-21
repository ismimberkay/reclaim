use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OsCompat {
    #[default]
    Common,
    Win10Only,
    Win11Only,
}

impl OsCompat {
    pub fn is_compatible_with(&self, os: &OsInfo) -> bool {
        match self {
            Self::Common => true,
            Self::Win10Only => !os.is_win11(),
            Self::Win11Only => os.is_win11(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemCategory {
    AppsToolchains,
    Browsers,
    GameSaves,
    AppSettingsMods,
    DevAi,
    WindowsSettings,
    NetworkVpn,
    HardwareDrivers,
    PersonalCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    #[default]
    Normal,
    Sensitive,
    DpapiWarning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub product_name: String,
    pub display_version: String,
    pub build_number: u32,
    pub major_version: u32,
    pub arch: String,
    pub computer_name: String,
    pub username: String,
    #[serde(default)]
    pub license_status: Option<String>,
}

impl OsInfo {
    pub fn is_win11(&self) -> bool {
        self.build_number >= 22000
    }

    pub fn summary(&self) -> String {
        format!(
            "{} {} (Build {})",
            self.product_name, self.display_version, self.build_number
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveInfo {
    pub drive_letter: String,
    pub label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub physical_disk_number: Option<u32>,
    pub is_system_drive: bool,
    pub same_physical_disk_as_system: bool,
    pub is_removable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTargetMapping {
    pub source_path: String,
    pub restore_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredItem {
    pub id: String,
    pub name: String,
    pub category: ItemCategory,
    pub source_paths: Vec<String>,
    pub restore_target: String,
    #[serde(default)]
    pub source_mappings: Vec<SourceTargetMapping>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub os_compat: OsCompat,
    pub sensitivity: Sensitivity,
    pub requires_admin: bool,
    pub selected_by_default: bool,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub registry_keys: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub restore_phase: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSource {
    Winget,
    Scoop,
    Chocolatey,
    StoreAppx,
    UninstallRegistry,
    NpmGlobal,
    Pip,
    Cargo,
    GhExtension,
    VscodeExtension,
    CursorExtension,
    EssentialRuntime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntry {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub source: PackageSource,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub requires_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareDriverEntry {
    pub device_class: String,
    pub device_name: String,
    pub manufacturer: Option<String>,
    pub driver_version: Option<String>,
    pub driver_date: Option<String>,
    pub inf_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipe {
    pub id: String,
    pub name: String,
    pub category: ItemCategory,
    pub detect_paths: Vec<String>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub registry_keys: Vec<String>,
    #[serde(default)]
    pub os_compat: OsCompat,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub restore_notes: Option<String>,
    #[serde(default)]
    pub requires_admin: bool,
    #[serde(default)]
    pub sensitivity: Sensitivity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub format_version: u32,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub kdf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub key_check_tag: Option<String>,
    pub created_at: DateTime<Utc>,
    pub source_os_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub item_id: String,
    pub item_name: String,
    pub category: ItemCategory,
    pub relative_payload_path: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub vault_file_id: Option<String>,
    pub source_path: String,
    pub restore_target: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub os_compat: OsCompat,
    pub sensitivity: Sensitivity,
    pub requires_admin: bool,
    pub restore_phase: u8,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub is_directory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
    #[serde(default)]
    pub locking_processes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub backup_id: String,
    pub created_at: DateTime<Utc>,
    pub source_os: OsInfo,
    pub encrypted: bool,
    #[serde(default)]
    pub user_note: Option<String>,
    #[serde(default)]
    pub entries: Vec<ManifestEntry>,
    #[serde(default)]
    pub packages: Vec<PackageEntry>,
    #[serde(default)]
    pub hardware_drivers: Vec<HardwareDriverEntry>,
    #[serde(default)]
    pub skipped_files: Vec<SkippedFile>,
    #[serde(default)]
    pub manual_checklist: Vec<String>,
    pub total_bytes: u64,
    pub total_files: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackupSelection {
    #[serde(default)]
    pub item_ids: Vec<String>,
    #[serde(default)]
    pub package_ids: Vec<String>,
    #[serde(default)]
    pub custom_folders: Vec<String>,
    #[serde(default)]
    pub extra_env_roots: Vec<String>,
    #[serde(default)]
    pub include_essential_runtimes: bool,
    #[serde(default)]
    pub steam_screenshot_cap_mb: Option<u64>,
    #[serde(default)]
    pub user_note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DryRunAction {
    Create,
    Overwrite,
    Pending,
    SkipOsMismatch,
    SkipAdminRequired,
    SkipUnsafeTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunItem {
    pub entry_id: String,
    pub item_id: String,
    pub item_name: String,
    pub category: ItemCategory,
    pub restore_phase: u8,
    pub resolved_target: String,
    pub action: DryRunAction,
    pub requires_admin: bool,
    pub os_compat: OsCompat,
    pub size_bytes: u64,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DryRunReport {
    pub items: Vec<DryRunItem>,
    pub create_count: usize,
    pub overwrite_count: usize,
    pub pending_count: usize,
    pub os_mismatch_count: usize,
    pub admin_required_count: usize,
    pub total_bytes: u64,
    #[serde(default)]
    pub conflicting_processes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEntry {
    pub id: String,
    pub backup_id: String,
    pub backup_dir: String,
    pub entry_id: String,
    pub item_id: String,
    pub item_name: String,
    pub original_target_token: String,
    pub resolved_target: Option<String>,
    pub remapped_target: Option<String>,
    pub reason: String,
    pub ready: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub encrypted: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackOperation {
    DeleteCreatedFile {
        path: String,
    },
    DeleteCreatedDir {
        path: String,
    },
    RestoreOverwrittenFile {
        target_path: String,
        backup_copy_path: String,
    },
    RestoreRegistryValue {
        key_path: String,
        value_name: String,
        previous_data: Option<String>,
        previous_type: Option<String>,
    },
    DeleteCreatedRegistryKey {
        key_path: String,
    },
    DeleteCreatedService {
        service_name: String,
    },
    DeleteCreatedScheduledTask {
        task_name: String,
    },
    RevertDnsConfig {
        adapter_name: String,
        previous_dns: Vec<String>,
    },
    RevertWifiProfile {
        profile_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackModuleRecord {
    pub module_id: String,
    pub module_name: String,
    pub phase: u8,
    pub requires_admin: bool,
    pub applied_at: DateTime<Utc>,
    pub undone: bool,
    pub operations: Vec<RollbackOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSession {
    pub session_id: String,
    pub backup_id: String,
    pub backup_dir: String,
    pub created_at: DateTime<Utc>,
    pub modules: Vec<RollbackModuleRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub original_file_attributes: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyFailureKind {
    Missing,
    HashMismatch,
    DecryptError,
    IoError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyFailure {
    pub path: String,
    pub kind: VerifyFailureKind,
    pub expected_hash: Option<String>,
    pub actual_hash: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub total_files: usize,
    pub verified_files: usize,
    pub failures: Vec<VerifyFailure>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_win10() -> OsInfo {
        OsInfo {
            product_name: "Windows 10 Pro".to_string(),
            display_version: "22H2".to_string(),
            build_number: 19045,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "DESKTOP-TEST".to_string(),
            username: "tester".to_string(),
            license_status: Some("Licensed".to_string()),
        }
    }

    fn sample_win11() -> OsInfo {
        OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "DESKTOP-NEW".to_string(),
            username: "tester".to_string(),
            license_status: Some("Licensed".to_string()),
        }
    }

    #[test]
    fn os_compat_checks_win10_vs_win11() {
        let w10 = sample_win10();
        let w11 = sample_win11();
        assert!(!w10.is_win11());
        assert!(w11.is_win11());
        assert!(OsCompat::Common.is_compatible_with(&w10));
        assert!(OsCompat::Common.is_compatible_with(&w11));
        assert!(OsCompat::Win10Only.is_compatible_with(&w10));
        assert!(!OsCompat::Win10Only.is_compatible_with(&w11));
        assert!(!OsCompat::Win11Only.is_compatible_with(&w10));
        assert!(OsCompat::Win11Only.is_compatible_with(&w11));
    }

    #[test]
    fn manifest_round_trip_serialization() {
        let now = Utc::now();
        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-001".to_string(),
            created_at: now,
            source_os: sample_win10(),
            encrypted: true,
            user_note: Some("Pre-format backup".to_string()),
            entries: vec![ManifestEntry {
                id: "entry-1".to_string(),
                item_id: "vencord".to_string(),
                item_name: "Vencord".to_string(),
                category: ItemCategory::AppSettingsMods,
                relative_payload_path: "payload/03_appdata_roaming/Vencord/settings.json"
                    .to_string(),
                vault_file_id: Some("uuid-1".to_string()),
                source_path: "C:\\Users\\tester\\AppData\\Roaming\\Vencord\\settings.json"
                    .to_string(),
                restore_target: "{APPDATA}\\Vencord\\settings.json".to_string(),
                size_bytes: 512,
                sha256: "a".repeat(64),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
                process_names: vec!["Discord.exe".to_string()],
                is_directory: false,
            }],
            packages: vec![PackageEntry {
                id: "Git.Git".to_string(),
                name: "Git".to_string(),
                version: Some("2.47.0".to_string()),
                source: PackageSource::Winget,
                selected: true,
                requires_admin: false,
            }],
            hardware_drivers: vec![HardwareDriverEntry {
                device_class: "Display".to_string(),
                device_name: "NVIDIA GeForce RTX 5070".to_string(),
                manufacturer: Some("NVIDIA".to_string()),
                driver_version: Some("32.0.15.7200".to_string()),
                driver_date: Some("2026-01-15".to_string()),
                inf_name: Some("oem12.inf".to_string()),
            }],
            skipped_files: vec![SkippedFile {
                path: "C:\\locked.db".to_string(),
                reason: "locked_by_process".to_string(),
                locking_processes: vec!["lghub.exe".to_string()],
            }],
            manual_checklist: vec!["Export Brave passwords".to_string()],
            total_bytes: 512,
            total_files: 1,
        };

        let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
        let parsed: Manifest = serde_json::from_str(&json).expect("deserialize manifest");
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn vault_header_unencrypted_omits_crypto_fields() {
        let header = VaultHeader {
            format_version: 1,
            encrypted: false,
            kdf: None,
            cipher: None,
            salt: None,
            key_check_tag: None,
            created_at: Utc::now(),
            source_os_summary: "Windows 10 Pro 22H2 (Build 19045)".to_string(),
        };
        let json = serde_json::to_string(&header).expect("serialize vault header");
        assert!(!json.contains("kdf"));
        assert!(!json.contains("cipher"));
        assert!(!json.contains("salt"));
        assert!(!json.contains("key_check_tag"));
        let parsed: VaultHeader = serde_json::from_str(&json).expect("deserialize vault header");
        assert_eq!(parsed, header);
    }

    #[test]
    fn rollback_session_round_trip_serialization() {
        let session = RollbackSession {
            session_id: "sess-1".to_string(),
            backup_id: "bkp-1".to_string(),
            backup_dir: "D:\\ReclaimBackup".to_string(),
            created_at: Utc::now(),
            modules: vec![RollbackModuleRecord {
                module_id: "windhawk".to_string(),
                module_name: "Windhawk".to_string(),
                phase: 3,
                requires_admin: true,
                applied_at: Utc::now(),
                undone: false,
                operations: vec![
                    RollbackOperation::RestoreOverwrittenFile {
                        target_path: "C:\\ProgramData\\Windhawk\\settings.ini".to_string(),
                        backup_copy_path: "C:\\Rollbacks\\sess-1\\settings.ini".to_string(),
                    },
                    RollbackOperation::DeleteCreatedFile {
                        path: "C:\\ProgramData\\Windhawk\\new.ini".to_string(),
                    },
                    RollbackOperation::RestoreRegistryValue {
                        key_path: "HKLM\\SOFTWARE\\Windhawk".to_string(),
                        value_name: "Engine".to_string(),
                        previous_data: Some("1".to_string()),
                        previous_type: Some("REG_SZ".to_string()),
                    },
                    RollbackOperation::DeleteCreatedService {
                        service_name: "GoodbyeDPI".to_string(),
                    },
                ],
            }],
            original_file_attributes: BTreeMap::new(),
        };

        let json = serde_json::to_string(&session).expect("serialize rollback session");
        let parsed: RollbackSession =
            serde_json::from_str(&json).expect("deserialize rollback session");
        assert_eq!(parsed, session);
    }
}
