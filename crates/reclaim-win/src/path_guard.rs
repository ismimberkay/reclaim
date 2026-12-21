use std::ffi::{c_void, OsString};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf, Prefix};

use chrono::{DateTime, Utc};
use reclaim_core::crypto::RecoveryKey;
use reclaim_core::models::{DriveInfo, RollbackOperation};
use reclaim_core::path_safety::{
    is_drive_anchored_windows_path, is_reparse_point_metadata, is_unc_or_device_path,
    is_windows_reserved_device_name,
    validate_absolute_target_path as core_validate_absolute_target_path,
    verify_target_ancestors_safe, windows_long_path,
};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
};
use zeroize::Zeroizing;

use crate::elevation::current_user_sid;
use crate::winutil::{
    owner_admin_sddl, to_wide_null, write_file_exclusively_restricted, LocalFreeGuard,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCardPathValidation {
    pub safe: bool,
    pub reason: Option<String>,
}

pub fn validate_absolute_target_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty target path".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("control character in target path: {trimmed}"));
    }
    if is_unc_or_device_path(trimmed)
        || trimmed.starts_with(r"\/")
        || trimmed.starts_with(r"/\")
        || trimmed.starts_with("/??/")
        || trimmed.to_ascii_uppercase().starts_with(r"\GLOBAL??\")
    {
        return Err(format!("UNC or device path rejected: {trimmed}"));
    }
    core_validate_absolute_target_path(trimmed)
}

pub fn is_drive_relative_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || (bytes[2] != b'\\' && bytes[2] != b'/'))
    {
        return true;
    }
    let mut comps = path.components();
    match comps.next() {
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {
            !matches!(comps.next(), Some(Component::RootDir))
        }
        _ => false,
    }
}

pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('/', "\\");
    if let Some(rest) = normalized.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    if let Some(rest) = normalized.strip_prefix(r"\\.\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    PathBuf::from(normalized)
}

pub fn clean_lexical_path(path: &Path) -> PathBuf {
    let mut prefix: Option<OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(seg) => parts.push(seg.to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Path::new("\\"));
    }
    for part in parts {
        out.push(part);
    }
    out
}

pub fn normalize_windows_absolute_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty path is not allowed".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("control character in path is not allowed".to_string());
    }

    let stripped = strip_verbatim_prefix(Path::new(trimmed));
    if is_drive_relative_path(&stripped) {
        return Err(format!("drive-relative path '{trimmed}' is not allowed"));
    }

    let abs = if stripped.is_absolute() {
        stripped
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current directory: {e}"))?
            .join(stripped)
    };

    let cleaned = clean_lexical_path(&abs);
    let mut existing = cleaned.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != existing => {
                existing = parent;
            }
            _ => break,
        }
    }

    let base = if existing.exists() {
        fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf())
    } else {
        existing.to_path_buf()
    };

    let mut combined = strip_verbatim_prefix(&base);
    for seg in tail.into_iter().rev() {
        combined.push(seg);
    }

    Ok(clean_lexical_path(&combined))
}

pub fn is_loopback_or_local_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower == "localhost"
        || lower == "."
        || lower == "::1"
        || lower == "[::1]"
        || lower == "127.0.0.1"
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<Ipv4Addr>() {
        if ip.is_loopback() {
            return true;
        }
    }
    if let Ok(cn) = std::env::var("COMPUTERNAME") {
        if !cn.trim().is_empty() && lower == cn.trim().to_ascii_lowercase() {
            return true;
        }
    }
    false
}

pub fn extract_drive_letter_with_fallback(
    path: &Path,
    system_drive_fallback: &str,
) -> Option<String> {
    let normalized = path.to_string_lossy().replace('/', "\\");
    let s = if let Some(rest) = normalized.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        rest.to_string()
    } else if let Some(rest) = normalized.strip_prefix(r"\\.\") {
        rest.to_string()
    } else {
        normalized
    };

    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }

    if let Some(unc_rest) = s.strip_prefix(r"\\") {
        let mut parts = unc_rest.split('\\');
        let host = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        if is_loopback_or_local_host(host) {
            let share_bytes = share.as_bytes();
            if share_bytes.len() == 2
                && share_bytes[0].is_ascii_alphabetic()
                && share_bytes[1] == b'$'
            {
                return Some(format!(
                    "{}:",
                    (share_bytes[0] as char).to_ascii_uppercase()
                ));
            }
            if share.eq_ignore_ascii_case("ADMIN$") {
                let fallback = system_drive_fallback.trim();
                if !fallback.is_empty() {
                    return Some(fallback.to_ascii_uppercase());
                }
            }
        }
    }

    None
}

pub fn extract_drive_letter(path: &Path) -> Option<String> {
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    extract_drive_letter_with_fallback(path, &sys_drive)
}

fn normalize_win32_segment(seg: &str) -> &str {
    if seg == "." || seg == ".." {
        return seg;
    }
    let trimmed = seg.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        seg
    } else {
        trimmed
    }
}

fn clean_win32_lexical_path(path: &Path) -> PathBuf {
    let mut prefix: Option<OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                parts.push(OsString::from(normalize_win32_segment(&s)));
            }
        }
    }
    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Path::new("\\"));
    }
    for part in parts {
        out.push(part);
    }
    out
}

pub fn is_path_inside_dir(candidate: &Path, dir: &Path) -> bool {
    let norm_comps = |p: &Path| -> Vec<String> {
        clean_win32_lexical_path(p)
            .components()
            .map(|c| match c {
                Component::Normal(seg) => {
                    normalize_win32_segment(&seg.to_string_lossy()).to_ascii_lowercase()
                }
                other => other.as_os_str().to_string_lossy().to_ascii_lowercase(),
            })
            .collect()
    };
    let cand_comps = norm_comps(candidate);
    let dir_comps = norm_comps(dir);

    if dir_comps.is_empty() || cand_comps.len() < dir_comps.len() {
        return false;
    }
    cand_comps[..dir_comps.len()] == dir_comps[..]
}

pub fn classify_system_disk_for_path(
    norm_path: &Path,
    drives: &[DriveInfo],
    system_drive_fallback: &str,
) -> Option<&'static str> {
    let drive_letter = extract_drive_letter_with_fallback(norm_path, system_drive_fallback)?;
    if let Some(drive) = drives
        .iter()
        .find(|d| d.drive_letter.eq_ignore_ascii_case(&drive_letter))
    {
        if drive.is_system_drive {
            return Some("system_drive");
        }
        if drive.same_physical_disk_as_system {
            return Some("same_physical_disk_as_system");
        }
        return None;
    }

    if drive_letter.eq_ignore_ascii_case(system_drive_fallback.trim()) {
        return Some("system_drive");
    }

    None
}

fn has_txt_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
}

fn has_reserved_component(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            if s.contains(':') || is_windows_reserved_device_name(&s) {
                return true;
            }
        }
    }
    false
}

pub fn validate_recovery_card_path(
    card_path: &str,
    backup_dest: &str,
    drives: &[DriveInfo],
    system_drive_fallback: &str,
) -> RecoveryCardPathValidation {
    let trimmed_card = card_path.trim();
    if trimmed_card.is_empty() {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("empty_path".to_string()),
        };
    }

    if is_unc_or_device_path(trimmed_card) {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("unc_path".to_string()),
        };
    }

    let Ok(norm_card) = normalize_windows_absolute_path(Path::new(trimmed_card)) else {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("invalid_path".to_string()),
        };
    };

    let norm_card_str = norm_card.to_string_lossy();
    if is_unc_or_device_path(&norm_card_str) {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("unc_path".to_string()),
        };
    }
    if !is_drive_anchored_windows_path(&norm_card_str)
        || validate_absolute_target_path(&norm_card_str).is_err()
        || has_reserved_component(&norm_card)
    {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("invalid_path".to_string()),
        };
    }

    if !has_txt_extension(&norm_card) {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some("invalid_extension".to_string()),
        };
    }

    let trimmed_dest = backup_dest.trim();
    if !trimmed_dest.is_empty() {
        if trimmed_dest.chars().any(char::is_control) {
            return RecoveryCardPathValidation {
                safe: false,
                reason: Some("invalid_backup_destination".to_string()),
            };
        }
        let Ok(norm_dest) = normalize_windows_absolute_path(Path::new(trimmed_dest)) else {
            return RecoveryCardPathValidation {
                safe: false,
                reason: Some("invalid_backup_destination".to_string()),
            };
        };
        if is_path_inside_dir(&norm_card, &norm_dest) {
            return RecoveryCardPathValidation {
                safe: false,
                reason: Some("inside_backup_destination".to_string()),
            };
        }
    }

    if let Some(reason) = classify_system_disk_for_path(&norm_card, drives, system_drive_fallback) {
        return RecoveryCardPathValidation {
            safe: false,
            reason: Some(reason.to_string()),
        };
    }

    RecoveryCardPathValidation {
        safe: true,
        reason: None,
    }
}

pub fn format_recovery_card_contents(
    key: &RecoveryKey,
    backup_dest: &str,
    created_at: DateTime<Utc>,
) -> Result<Zeroizing<String>, String> {
    if backup_dest.chars().any(char::is_control) {
        return Err("backup destination contains forbidden control characters".to_string());
    }
    let formatted_key = Zeroizing::new(key.formatted());
    let contents = format!(
        "================================================================\r\n\
         RECLAIM - ENCRYPTED BACKUP RECOVERY KEY CARD\r\n\
         ================================================================\r\n\r\n\
         Created At : {}\r\n\
         Backup Dest: {}\r\n\
         Key Ending : {}\r\n\r\n\
         RECOVERY KEY (54-character Crockford Base32):\r\n\
         {}\r\n\r\n\
         IMPORTANT:\r\n\
         - Store this card OFF your Windows system drive (C:) and OUTSIDE\r\n\
           your backup folder.\r\n\
         - Without this exact key, encrypted backups CANNOT be unlocked.\r\n\
         ================================================================\r\n",
        created_at.to_rfc3339(),
        backup_dest.trim(),
        key.last_four(),
        formatted_key.as_str(),
    );
    Ok(Zeroizing::new(contents))
}

pub fn write_recovery_card_exclusively(
    card_path: &Path,
    backup_dest: &str,
    key: &RecoveryKey,
) -> Result<PathBuf, String> {
    if backup_dest.chars().any(char::is_control) {
        return Err("backup destination contains forbidden control characters".to_string());
    }

    let raw_card = card_path.to_string_lossy();
    let trimmed_card = raw_card.trim();
    if trimmed_card.is_empty() || is_unc_or_device_path(trimmed_card) {
        return Err(format!(
            "UNC or device path rejected for recovery card '{}'",
            card_path.display()
        ));
    }

    let norm_card = normalize_windows_absolute_path(card_path)?;
    let norm_card_str = norm_card.to_string_lossy();
    if is_unc_or_device_path(&norm_card_str)
        || !is_drive_anchored_windows_path(&norm_card_str)
        || validate_absolute_target_path(&norm_card_str).is_err()
        || has_reserved_component(&norm_card)
    {
        return Err(format!(
            "invalid recovery card path '{}'",
            card_path.display()
        ));
    }
    if !has_txt_extension(&norm_card) {
        return Err("recovery key card file must have a .txt extension".to_string());
    }

    let trimmed_dest = backup_dest.trim();
    if !trimmed_dest.is_empty() {
        let norm_dest = normalize_windows_absolute_path(Path::new(trimmed_dest))?;
        if is_path_inside_dir(&norm_card, &norm_dest) {
            return Err("recovery key card cannot be saved inside backup destination".to_string());
        }
    }

    verify_target_ancestors_safe(&norm_card)?;

    if let Some(parent) = norm_card.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create recovery card directory: {e}"))?;
        }
    }

    let contents = format_recovery_card_contents(key, backup_dest, Utc::now())?;
    let user_sid = current_user_sid();
    let sddl = owner_admin_sddl(user_sid.as_deref());
    write_file_exclusively_restricted(&norm_card, contents.as_bytes(), &sddl).map_err(|e| {
        format!(
            "failed to exclusively create recovery card '{}': {e}",
            norm_card.display()
        )
    })?;

    Ok(norm_card)
}

fn has_path_prefix_boundary(path_upper: &str, prefix_upper: &str) -> bool {
    let trimmed_prefix = prefix_upper.trim_end_matches('\\');
    if trimmed_prefix.is_empty() {
        return false;
    }
    if path_upper == trimmed_prefix {
        return true;
    }
    path_upper
        .strip_prefix(trimmed_prefix)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn resolve_deepest_existing_ancestor(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != existing => {
                existing = parent;
            }
            _ => break,
        }
    }
    let base = if existing.exists() {
        fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf())
    } else {
        existing.to_path_buf()
    };
    let mut combined = strip_verbatim_prefix(&base);
    for seg in tail.into_iter().rev() {
        combined.push(seg);
    }
    clean_win32_lexical_path(&combined)
}

fn is_cleaned_upper_admin_protected(cleaned_str: &str) -> bool {
    let relative_after_drive = if cleaned_str.len() >= 3
        && cleaned_str.as_bytes()[0].is_ascii_alphabetic()
        && &cleaned_str[1..3] == ":\\"
    {
        Some(&cleaned_str[3..])
    } else if let Some(unc_rest) = cleaned_str.strip_prefix(r"\\") {
        let mut parts = unc_rest.splitn(3, '\\');
        let host = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        if is_loopback_or_local_host(host) {
            if share.eq_ignore_ascii_case("ADMIN$") {
                return true;
            }
            let sb = share.as_bytes();
            if sb.len() == 2 && sb[0].is_ascii_alphabetic() && sb[1] == b'$' {
                Some(rest)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some(rel) = relative_after_drive {
        for protected in [
            "WINDOWS",
            "PROGRAM FILES",
            "PROGRAM FILES (X86)",
            "PROGRAMDATA",
        ] {
            if has_path_prefix_boundary(rel, protected) {
                return true;
            }
        }
    }

    for env_key in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let env_upper = clean_win32_lexical_path(Path::new(val.trim()))
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_uppercase();
            if has_path_prefix_boundary(cleaned_str, &env_upper) {
                return true;
            }
        }
    }

    false
}

fn local_drive_candidate_from_upper_path(upper_path: &str) -> Option<PathBuf> {
    if upper_path.len() >= 3
        && upper_path.as_bytes()[0].is_ascii_alphabetic()
        && &upper_path[1..3] == ":\\"
    {
        return Some(PathBuf::from(upper_path));
    }
    if let Some(unc_rest) = upper_path.strip_prefix(r"\\") {
        let mut parts = unc_rest.splitn(3, '\\');
        let host = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        if is_loopback_or_local_host(host) {
            let sb = share.as_bytes();
            if sb.len() == 2 && sb[0].is_ascii_alphabetic() && sb[1] == b'$' {
                let drive = sb[0] as char;
                return if rest.is_empty() {
                    Some(PathBuf::from(format!("{drive}:\\")))
                } else {
                    Some(PathBuf::from(format!("{drive}:\\{rest}")))
                };
            }
        }
    }
    None
}

pub fn is_admin_protected_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return false;
    }

    let upper_raw = trimmed.replace('/', "\\").to_ascii_uppercase();
    if upper_raw.starts_with("HKLM\\")
        || upper_raw.starts_with("HKEY_LOCAL_MACHINE\\")
        || upper_raw.starts_with("HKU\\")
        || upper_raw.starts_with("HKEY_USERS\\")
        || upper_raw.starts_with("HKCR\\")
        || upper_raw.starts_with("HKEY_CLASSES_ROOT\\")
        || upper_raw.starts_with("HKCC\\")
        || upper_raw.starts_with("HKEY_CURRENT_CONFIG\\")
        || matches!(
            upper_raw.as_str(),
            "HKLM"
                | "HKEY_LOCAL_MACHINE"
                | "HKU"
                | "HKEY_USERS"
                | "HKCR"
                | "HKEY_CLASSES_ROOT"
                | "HKCC"
                | "HKEY_CURRENT_CONFIG"
        )
    {
        return true;
    }

    let stripped = if let Some(rest) = upper_raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| upper_raw.strip_prefix(r"\\.\UNC\"))
        .or_else(|| upper_raw.strip_prefix(r"\??\UNC\"))
        .or_else(|| upper_raw.strip_prefix(r"\GLOBAL??\UNC\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = upper_raw
        .strip_prefix(r"\\?\")
        .or_else(|| upper_raw.strip_prefix(r"\\.\"))
        .or_else(|| upper_raw.strip_prefix(r"\??\"))
        .or_else(|| upper_raw.strip_prefix(r"\GLOBAL??\"))
    {
        rest.to_string()
    } else {
        upper_raw
    };

    let cleaned_str = clean_win32_lexical_path(Path::new(&stripped))
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_uppercase();
    if is_cleaned_upper_admin_protected(&cleaned_str) {
        return true;
    }

    if let Some(local_candidate) = local_drive_candidate_from_upper_path(&cleaned_str)
        .or_else(|| local_drive_candidate_from_upper_path(&stripped))
    {
        let resolved_str = resolve_deepest_existing_ancestor(&clean_lexical_path(&local_candidate))
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_uppercase();
        if is_cleaned_upper_admin_protected(&resolved_str) {
            return true;
        }
    }

    false
}

const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE_U8: u8 = 9;
const INHERIT_ONLY_ACE_U8: u8 = 0x08;

const FILE_WRITE_DATA_MASK: u32 = 0x0000_0002;
const FILE_APPEND_DATA_MASK: u32 = 0x0000_0004;
const FILE_DELETE_CHILD_MASK: u32 = 0x0000_0040;
const DELETE_MASK: u32 = 0x0001_0000;
const WRITE_DAC_MASK: u32 = 0x0004_0000;
const WRITE_OWNER_MASK: u32 = 0x0008_0000;
const GENERIC_ALL_MASK: u32 = 0x1000_0000;
const GENERIC_WRITE_MASK: u32 = 0x4000_0000;

const FULL_NON_ADMIN_FORBIDDEN_MASK: u32 = FILE_WRITE_DATA_MASK
    | FILE_APPEND_DATA_MASK
    | FILE_DELETE_CHILD_MASK
    | DELETE_MASK
    | WRITE_DAC_MASK
    | WRITE_OWNER_MASK
    | GENERIC_WRITE_MASK
    | GENERIC_ALL_MASK;

const CONTAINER_NON_ADMIN_FORBIDDEN_MASK: u32 = FILE_DELETE_CHILD_MASK
    | DELETE_MASK
    | WRITE_DAC_MASK
    | WRITE_OWNER_MASK
    | GENERIC_WRITE_MASK
    | GENERIC_ALL_MASK;

fn psid_to_string(psid: *mut c_void) -> Option<String> {
    if psid.is_null() {
        return None;
    }
    let mut wide_ptr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(psid, &mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return None;
    }
    let _guard = LocalFreeGuard(wide_ptr as *mut c_void);
    let mut len = 0usize;
    unsafe {
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn is_privileged_admin_or_system_sid(sid: &str) -> bool {
    let upper = sid.trim().to_ascii_uppercase();
    if matches!(upper.as_str(), "S-1-5-18" | "S-1-5-32-544" | "S-1-5-32-551") {
        return true;
    }
    if upper.starts_with("S-1-5-80-") {
        return true;
    }
    if upper.starts_with("S-1-5-21-") {
        if let Some((_, rid)) = upper.rsplit_once('-') {
            if matches!(rid, "500" | "512" | "519") {
                return true;
            }
        }
    }
    false
}

fn is_allowed_write_trustee_sid(sid: &str) -> bool {
    if is_privileged_admin_or_system_sid(sid) {
        return true;
    }
    let upper = sid.trim().to_ascii_uppercase();
    matches!(upper.as_str(), "S-1-3-0" | "S-1-3-4") || upper.starts_with("S-1-19-")
}

fn verify_owner_and_dacl_admin_only(
    psid_owner: *mut c_void,
    pdacl: *const ACL,
    forbidden_mask: u32,
) -> bool {
    if psid_owner.is_null() || pdacl.is_null() {
        return false;
    }
    let Some(owner_sid) = psid_to_string(psid_owner) else {
        return false;
    };
    if !is_privileged_admin_or_system_sid(&owner_sid) {
        return false;
    }

    let mut acl_size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(
            pdacl,
            (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return false;
    }

    for idx in 0..acl_size.AceCount {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(pdacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return false;
        }
        let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
        if (header.AceFlags & INHERIT_ONLY_ACE_U8) != 0 {
            continue;
        }
        if header.AceType == ACCESS_ALLOWED_ACE_TYPE_U8
            || header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE_U8
        {
            let allow_ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            if (allow_ace.Mask & forbidden_mask) == 0 {
                continue;
            }
            let sid_ptr = std::ptr::addr_of!(allow_ace.SidStart) as *mut c_void;
            let Some(trustee_sid) = psid_to_string(sid_ptr) else {
                return false;
            };
            if !is_allowed_write_trustee_sid(&trustee_sid) {
                return false;
            }
        } else if matches!(header.AceType, 4 | 5 | 11) {
            return false;
        }
    }

    true
}

fn path_dacl_is_admin_only(path: &Path, forbidden_mask: u32) -> bool {
    let ext = windows_long_path(path);
    let wide = to_wide_null(&ext.to_string_lossy());
    let mut psid_owner: *mut c_void = std::ptr::null_mut();
    let mut pdacl: *mut ACL = std::ptr::null_mut();
    let mut psd: *mut c_void = std::ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut psid_owner,
            std::ptr::null_mut(),
            &mut pdacl,
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    if status != ERROR_SUCCESS || psd.is_null() {
        return false;
    }
    let _sd_guard = LocalFreeGuard(psd);

    verify_owner_and_dacl_admin_only(psid_owner, pdacl, forbidden_mask)
}

fn canonical_program_data_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("ProgramData")?;
    let p = PathBuf::from(raw);
    let canon = fs::canonicalize(windows_long_path(&p)).ok()?;
    Some(clean_lexical_path(&strip_verbatim_prefix(&canon)))
}

fn is_under_user_or_temp_dir(canon: &Path) -> bool {
    let mut roots = vec![std::env::temp_dir()];
    for var in ["TEMP", "TMP", "USERPROFILE", "PUBLIC"] {
        if let Some(raw) = std::env::var_os(var) {
            if !raw.is_empty() {
                roots.push(PathBuf::from(raw));
            }
        }
    }
    for root in roots {
        let resolved = fs::canonicalize(windows_long_path(&root))
            .map(|p| clean_lexical_path(&strip_verbatim_prefix(&p)))
            .unwrap_or_else(|_| clean_lexical_path(&root));
        if is_path_inside_dir(canon, &resolved) {
            return true;
        }
    }
    false
}

pub(crate) fn is_directory_in_admin_protected_location(dir: &Path) -> bool {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() {
        return false;
    }
    if verify_target_ancestors_safe(dir).is_err() {
        return false;
    }
    let long_input = windows_long_path(dir);
    let Ok(meta) = fs::symlink_metadata(&long_input) else {
        return false;
    };
    if !meta.is_dir() || is_reparse_point_metadata(&meta) {
        return false;
    }

    let Ok(canon_raw) = fs::canonicalize(&long_input) else {
        return false;
    };
    let canon = clean_lexical_path(&strip_verbatim_prefix(&canon_raw));
    let canon_str = canon.to_string_lossy();
    if is_unc_or_device_path(&canon_str) || !is_drive_anchored_windows_path(&canon_str) {
        return false;
    }
    if is_under_user_or_temp_dir(&canon) {
        return false;
    }

    let program_data_canon = canonical_program_data_dir();
    let mut depth = 0usize;
    let mut cursor: Option<&Path> = Some(canon.as_path());
    while let Some(node) = cursor {
        let is_drive_root = node.file_name().is_none();
        let is_program_data_ancestor = depth >= 1
            && program_data_canon.as_ref().is_some_and(|pd| {
                pd.to_string_lossy()
                    .eq_ignore_ascii_case(&node.to_string_lossy())
            });

        let forbidden_mask = if depth >= 1 && (is_drive_root || is_program_data_ancestor) {
            CONTAINER_NON_ADMIN_FORBIDDEN_MASK
        } else if depth == 0 && is_drive_root {
            return false;
        } else {
            FULL_NON_ADMIN_FORBIDDEN_MASK
        };

        if !path_dacl_is_admin_only(node, forbidden_mask) {
            return false;
        }

        if is_drive_root {
            break;
        }
        cursor = node.parent();
        depth += 1;
    }

    true
}

pub fn is_binary_in_admin_protected_location(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return false;
    }
    if verify_target_ancestors_safe(path).is_err() {
        return false;
    }
    let long_input = windows_long_path(path);
    let Ok(meta) = fs::symlink_metadata(&long_input) else {
        return false;
    };
    if !meta.is_file() || is_reparse_point_metadata(&meta) {
        return false;
    }

    let Ok(canon_raw) = fs::canonicalize(&long_input) else {
        return false;
    };
    let canon = clean_lexical_path(&strip_verbatim_prefix(&canon_raw));
    let canon_str = canon.to_string_lossy();
    if is_unc_or_device_path(&canon_str) || !is_drive_anchored_windows_path(&canon_str) {
        return false;
    }
    if is_under_user_or_temp_dir(&canon) {
        return false;
    }

    let program_data_canon = canonical_program_data_dir();

    let mut depth = 0usize;
    let mut cursor: Option<&Path> = Some(canon.as_path());
    while let Some(node) = cursor {
        let is_drive_root = node.file_name().is_none();
        let is_program_data_ancestor = depth >= 2
            && program_data_canon.as_ref().is_some_and(|pd| {
                pd.to_string_lossy()
                    .eq_ignore_ascii_case(&node.to_string_lossy())
            });

        let forbidden_mask = if depth >= 2 && (is_drive_root || is_program_data_ancestor) {
            CONTAINER_NON_ADMIN_FORBIDDEN_MASK
        } else if depth >= 1 && is_drive_root {
            // A binary placed directly at the drive root (e.g. C:\svc.exe) is never in an admin-protected subfolder
            return false;
        } else {
            FULL_NON_ADMIN_FORBIDDEN_MASK
        };

        if !path_dacl_is_admin_only(node, forbidden_mask) {
            return false;
        }

        if is_drive_root {
            break;
        }
        cursor = node.parent();
        depth += 1;
    }

    true
}

pub fn is_admin_rollback_op(op: &RollbackOperation) -> bool {
    match op {
        RollbackOperation::DeleteCreatedService { .. }
        | RollbackOperation::DeleteCreatedScheduledTask { .. }
        | RollbackOperation::RevertDnsConfig { .. }
        | RollbackOperation::RevertWifiProfile { .. } => true,
        RollbackOperation::RestoreRegistryValue { key_path, .. }
        | RollbackOperation::DeleteCreatedRegistryKey { key_path } => {
            is_admin_protected_path(key_path)
        }
        RollbackOperation::DeleteCreatedFile { path }
        | RollbackOperation::DeleteCreatedDir { path } => is_admin_protected_path(path),
        RollbackOperation::RestoreOverwrittenFile { target_path, .. } => {
            is_admin_protected_path(target_path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_drives() -> Vec<DriveInfo> {
        vec![
            DriveInfo {
                drive_letter: "C:".to_string(),
                label: "Windows".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000,
                free_bytes: 100_000,
                physical_disk_number: Some(0),
                is_system_drive: true,
                same_physical_disk_as_system: true,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "D:".to_string(),
                label: "SameSSD".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000,
                free_bytes: 300_000,
                physical_disk_number: Some(0),
                is_system_drive: false,
                same_physical_disk_as_system: true,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "E:".to_string(),
                label: "External".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 2_000_000,
                free_bytes: 1_500_000,
                physical_disk_number: Some(1),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: true,
            },
        ]
    }

    #[test]
    fn normalizes_paths_collapses_dotdot_and_rejects_drive_relative() {
        assert!(normalize_windows_absolute_path(Path::new("E:foo\\bar.txt")).is_err());
        assert!(normalize_windows_absolute_path(Path::new("C:relative.txt")).is_err());
        assert!(normalize_windows_absolute_path(Path::new("")).is_err());

        let collapsed =
            normalize_windows_absolute_path(Path::new(r"E:\NonExistentParent\A\B\..\..\card.txt"))
                .expect("normalize");
        assert_eq!(collapsed, PathBuf::from(r"E:\NonExistentParent\card.txt"));

        let stripped = normalize_windows_absolute_path(Path::new(r"\\?\E:\Safe\card.txt"))
            .expect("strip verbatim");
        assert_eq!(stripped, PathBuf::from(r"E:\Safe\card.txt"));

        let dev_stripped = normalize_windows_absolute_path(Path::new(r"\\.\E:\Safe\card.txt"))
            .expect("strip device");
        assert_eq!(dev_stripped, PathBuf::from(r"E:\Safe\card.txt"));
    }

    #[test]
    fn classifies_system_disk_including_loopback_unc_and_device_paths() {
        let drives = sample_drives();
        for p in [
            r"C:\Reclaim\backup",
            r"\\?\C:\Reclaim\backup",
            r"\\.\C:\Reclaim\backup",
            r"\\localhost\C$\Reclaim\backup",
            r"\\127.0.0.1\C$\Reclaim\backup",
            r"\\localhost\ADMIN$\Temp",
        ] {
            assert_eq!(
                classify_system_disk_for_path(Path::new(p), &drives, "C:"),
                Some("system_drive"),
                "expected system_drive for {p}"
            );
        }
        assert_eq!(
            classify_system_disk_for_path(Path::new(r"D:\Reclaim"), &drives, "C:"),
            Some("same_physical_disk_as_system")
        );
        assert_eq!(
            classify_system_disk_for_path(Path::new(r"E:\Reclaim"), &drives, "C:"),
            None
        );
    }

    #[test]
    fn validates_recovery_card_extension_containment_and_control_chars() {
        let drives = sample_drives();

        let bad_ext = validate_recovery_card_path(r"E:\card.bat", r"E:\Backup", &drives, "C:");
        assert!(!bad_ext.safe);
        assert_eq!(bad_ext.reason.as_deref(), Some("invalid_extension"));

        let bad_dest = validate_recovery_card_path(r"E:\card.txt", "E:relative", &drives, "C:");
        assert!(!bad_dest.safe);
        assert_eq!(
            bad_dest.reason.as_deref(),
            Some("invalid_backup_destination")
        );

        let inside =
            validate_recovery_card_path(r"E:\Backup\sub\..\card.txt", r"E:\Backup", &drives, "C:");
        assert!(!inside.safe);
        assert_eq!(inside.reason.as_deref(), Some("inside_backup_destination"));

        let ok = validate_recovery_card_path(r"E:\Keys\card.txt", r"E:\Backup", &drives, "C:");
        assert!(ok.safe);
        assert_eq!(ok.reason, None);
    }

    #[test]
    fn writes_recovery_card_exclusively_and_rejects_newline_injection() {
        let tmp = tempdir().expect("tempdir");
        let key = RecoveryKey::generate();
        let card = tmp.path().join("recovery-key.txt");

        assert!(write_recovery_card_exclusively(&card, "E:\\Backup\r\nInjected: 1", &key).is_err());
        assert!(
            write_recovery_card_exclusively(&tmp.path().join("card.bat"), r"E:\Backup", &key)
                .is_err()
        );

        let saved = write_recovery_card_exclusively(&card, r"E:\Backup", &key).expect("write card");
        assert!(saved.is_file());
        assert!(write_recovery_card_exclusively(&card, r"E:\Backup", &key).is_err());

        let text = fs::read_to_string(&saved).expect("read card");
        assert!(text.contains(&key.last_four()));
        assert!(text.contains(r"E:\Backup"));
    }

    #[test]
    fn detects_admin_protected_paths_and_hives() {
        for protected in [
            r"C:\Windows\System32\drivers\etc\hosts",
            r"C:\Program Files\WinRAR\rarreg.key",
            r"C:\Program Files (x86)\MSI Afterburner\Profiles",
            r"C:\ProgramData\Windhawk\settings.ini",
            r"\\localhost\C$\Windows\System32\hosts",
            r"\\127.0.0.1\ADMIN$\System32",
            r"HKLM\SOFTWARE\Windhawk",
            r"HKEY_LOCAL_MACHINE\SYSTEM",
            r"HKU\S-1-5-21-1-2-3-1001\Software\Test",
            r"HKEY_USERS\.DEFAULT\Control Panel",
        ] {
            assert!(
                is_admin_protected_path(protected),
                "expected admin-protected: {protected}"
            );
        }

        assert!(!is_admin_protected_path(
            r"C:\Users\tester\AppData\Roaming\Vencord"
        ));
        assert!(!is_admin_protected_path(r"HKCU\Software\WinRAR"));
    }

    #[test]
    fn detects_hkcr_hkcc_nt_native_and_loopback_unc_short_name_admin_paths() {
        for protected in [
            r"HKCR",
            r"HKCR\.txt",
            r"HKEY_CLASSES_ROOT\CLSID\{00000000-0000-0000-0000-000000000000}",
            r"HKCC",
            r"HKCC\System\CurrentControlSet",
            r"HKEY_CURRENT_CONFIG\Software\Fonts",
            r"\??\C:\Windows\System32\drivers\etc\hosts",
            r"\??\C:\PROGRA~1\WinRAR\rarreg.key",
            r"\??\UNC\localhost\C$\Windows\System32\hosts",
            r"\\localhost\C$\PROGRA~1\NonExistent\app.exe",
            r"\\127.0.0.1\C$\PROGRA~1\App\svc.exe",
        ] {
            assert!(
                is_admin_protected_path(protected),
                "expected admin-protected: {protected}"
            );
        }
    }

    #[test]
    fn verifies_binary_in_admin_protected_location_via_acl_and_ancestors() {
        let sc_exe = crate::winutil::system32_exe("sc.exe");
        assert!(
            is_binary_in_admin_protected_location(&sc_exe),
            "expected System32\\sc.exe to be in admin-protected location"
        );

        let tmp = tempdir().expect("tempdir");
        let user_exe = tmp.path().join("portable_svc.exe");
        fs::write(&user_exe, b"MZ").expect("write temp exe");
        assert!(
            !is_binary_in_admin_protected_location(&user_exe),
            "expected user temp binary to be rejected"
        );
        assert!(!is_binary_in_admin_protected_location(
            &tmp.path().join("missing.exe")
        ));

        use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};
        let check_sddl = |sddl: &str| -> bool {
            let sd = crate::winutil::allocate_security_descriptor(sddl).expect("valid SDDL");
            let mut owner: *mut c_void = std::ptr::null_mut();
            let mut owner_defaulted: i32 = 0;
            assert_ne!(
                unsafe { GetSecurityDescriptorOwner(sd.0, &mut owner, &mut owner_defaulted) },
                0
            );
            let mut dacl_present: i32 = 0;
            let mut pdacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted: i32 = 0;
            assert_ne!(
                unsafe {
                    GetSecurityDescriptorDacl(
                        sd.0,
                        &mut dacl_present,
                        &mut pdacl,
                        &mut dacl_defaulted,
                    )
                },
                0
            );
            verify_owner_and_dacl_admin_only(owner, pdacl, FULL_NON_ADMIN_FORBIDDEN_MASK)
        };

        // Admin/SYSTEM write + Users RX only -> allowed
        assert!(check_sddl(
            "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
        ));
        // Users Inherit-Only full control -> does not apply to object itself -> allowed
        assert!(check_sddl(
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;FA;;;AU)"
        ));
        // Everyone (WD = S-1-1-0) write -> rejected
        assert!(!check_sddl("O:SYD:P(A;;FA;;;SY)(A;;0x0002;;;WD)"));
        // Authenticated Users (AU = S-1-5-11) FILE_APPEND_DATA -> rejected
        assert!(!check_sddl("O:SYD:P(A;;FA;;;SY)(A;;0x0004;;;AU)"));
        // Builtin Users (BU = S-1-5-32-545) DELETE -> rejected
        assert!(!check_sddl("O:SYD:P(A;;FA;;;SY)(A;;0x00010000;;;BU)"));
        // Non-admin owner even with admin-only DACL -> rejected (implicit WRITE_DAC)
        assert!(!check_sddl(
            "O:S-1-5-21-111-222-333-1001D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        ));
    }

    #[test]
    fn detects_trailing_dot_space_and_short_name_bypasses() {
        assert!(is_admin_protected_path(
            r"C:\Windows.\System32\drivers\etc\hosts"
        ));
        assert!(is_admin_protected_path(r"C:\ProgramData.\"));
        assert!(is_admin_protected_path(r"C:\Program Files \WinRAR"));
        assert!(is_admin_protected_path(r"C:\PROGRA~1"));
        assert!(is_admin_protected_path(r"C:\PROGRA~1\NonExistent\app.exe"));
        assert!(is_path_inside_dir(
            Path::new(r"E:\Backup.\card.txt"),
            Path::new(r"E:\Backup")
        ));
        assert!(!is_path_inside_dir(
            Path::new(r"E:\Backup2\card.txt"),
            Path::new(r"E:\Backup")
        ));
    }

    #[test]
    fn rejects_unc_and_device_paths_for_recovery_card() {
        let drives = sample_drives();
        let key = RecoveryKey::generate();

        for bad in [
            r"\\server\share\card.txt",
            r"//server/share/card.txt",
            r"\\?\UNC\server\share\card.txt",
            r"\\localhost\C$\card.txt",
            r"\\.\PhysicalDrive0\card.txt",
            r"\??\E:\card.txt",
            r"\\?\E:\card.txt",
        ] {
            let val = validate_recovery_card_path(bad, r"E:\Backup", &drives, "C:");
            assert!(!val.safe, "expected unsafe recovery card path: {bad}");
            assert_eq!(
                val.reason.as_deref(),
                Some("unc_path"),
                "expected unc_path for {bad}"
            );
            assert!(
                write_recovery_card_exclusively(Path::new(bad), r"E:\Backup", &key).is_err(),
                "expected write_recovery_card_exclusively to reject {bad}"
            );
        }
    }

    #[test]
    fn validate_absolute_target_path_rejects_unc_device_relative_and_control_paths() {
        for bad in [
            "",
            "   ",
            "relative\\path.txt",
            ".\\local.txt",
            "C:drive_relative.txt",
            "\\root_relative.txt",
            r"\\attacker\share\file.txt",
            r"//attacker/share/file.txt",
            r"\/attacker\share\file.txt",
            r"/\attacker/share/file.txt",
            r"\\.\PhysicalDrive0",
            r"\\.\C:\Windows\System32",
            r"\\?\C:\Windows\System32",
            r"\??\C:\Windows\System32",
            r"/??/C:/Windows/System32",
            r"\GLOBAL??\C:\Windows\System32",
            "C:\\Safe\\bad\nline.txt",
            "C:\\Safe\\..\\escape.txt",
            "C:\\Safe\\CON.txt",
        ] {
            assert!(
                validate_absolute_target_path(bad).is_err(),
                "expected rejected target path: {bad:?}"
            );
        }

        assert!(validate_absolute_target_path(r"C:\Users\tester\Documents\file.txt").is_ok());
        assert!(validate_absolute_target_path(r"D:\Backups\Reclaim").is_ok());
    }
}
