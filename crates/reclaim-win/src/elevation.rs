use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use reclaim_core::backup::{inspect_backup, unlock_vault_crypto};
use reclaim_core::crypto::RecoveryKey;
use reclaim_core::models::{
    PackageEntry, RollbackModuleRecord, RollbackOperation, RollbackSession,
};
use reclaim_core::path_safety::{
    is_reparse_point_metadata, is_symlink_or_junction_path, validate_absolute_target_path,
    validate_safe_restore_target, verify_existing_file_inside_root, verify_target_ancestors_safe,
    windows_long_path,
};
use reclaim_core::pending::PendingQueue;
use reclaim_core::restore::{execute_restore, PathTokenResolver, RestoreSelection};
use reclaim_core::rollback::RollbackJournal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PATH_NOT_FOUND,
    ERROR_PIPE_CONNECTED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, TokenElevation, TokenUser,
    WinBuiltinAdministratorsSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileBasicInfo, FileDispositionInfo, FlushFileBuffers,
    GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW, MoveFileExW,
    ReadFile, SetFileAttributesW, SetFileInformationByHandle, WriteFile,
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use zeroize::{Zeroize, Zeroizing};

use crate::apps::install_elevated_packages;
use crate::discovery::WindowsPathResolver;
use crate::network_hw::NetworkBundle;
use crate::os_info::detect_os_info;
use crate::path_guard::{
    is_admin_protected_path, is_directory_in_admin_protected_location, is_path_inside_dir,
    normalize_windows_absolute_path, strip_verbatim_prefix,
};
use crate::settings::{
    apply_network_bundle, apply_rollback_system_op_with_session, apply_windows_settings_for_user,
    apply_windows_settings_with_options, delete_scheduled_task, delete_service,
    import_scheduled_task_for_user, register_portable_service_with_options, PortableServiceSpec,
    SettingsApplyOptions, WindowsSettingsBundle,
};
use crate::winutil::{allocate_security_descriptor, to_wide_null, HandleGuard, LocalFreeGuard};

const ACCESS_DELETE: u32 = 0x0001_0000;
const ACCESS_READ_CONTROL: u32 = 0x0002_0000;
const ACCESS_FILE_READ_ATTRIBUTES: u32 = 0x0080;
const ACCESS_FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const ADMIN_ROLLBACKS_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_IO_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_ACTION_IO_TIMEOUT: Duration = Duration::from_secs(120);
const PIPE_LONG_ACTION_IO_TIMEOUT: Duration = Duration::from_secs(600);
const PIPE_CLIENT_ABORT_FRAME: &[u8] = b"{\"abort\":\"token_mismatch\"}";
const CLIENT_PROOF_DOMAIN: &str = "reclaim:worker:client:";
const SERVER_PROOF_DOMAIN: &str = "reclaim:worker:server:";

#[derive(Debug, Error)]
pub enum ElevationError {
    #[error("invalid pipe name '{0}'")]
    InvalidPipeName(String),
    #[error("invalid worker token")]
    InvalidToken,
    #[error("missing or invalid user SID")]
    MissingUserSid,
    #[error("failed to construct security descriptor (code {0})")]
    SecurityDescriptor(u32),
    #[error("token verification failed")]
    TokenMismatch,
    #[error("client identity verification failed: {0}")]
    ClientIdentityMismatch(String),
    #[error("failed to launch elevated worker via UAC (code {0})")]
    UacLaunchFailed(isize),
    #[error("timed out waiting for elevated worker pipe '{0}'")]
    ConnectTimeout(String),
    #[error("named pipe error: {0}")]
    Pipe(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("worker rejected request: {0}")]
    WorkerFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    pub username: String,
    pub user_sid: Option<String>,
    pub user_profile: String,
    pub appdata: String,
    pub local_appdata: String,
    pub documents: String,
}

impl UserContext {
    pub fn current() -> Self {
        let username = std::env::var("USERNAME").unwrap_or_default();
        let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let documents = if user_profile.is_empty() {
            String::new()
        } else {
            format!("{user_profile}\\Documents")
        };
        Self {
            username,
            user_sid: current_user_sid(),
            user_profile,
            appdata,
            local_appdata,
            documents,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerTokenFile {
    pub secret: String,
    pub user_sid: String,
    #[serde(default)]
    pub client_pid: Option<u32>,
    #[serde(default)]
    pub client_exe: Option<String>,
}

impl Drop for WorkerTokenFile {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElevatedAction {
    Ping,
    ApplySystemSettings {
        bundle: Box<WindowsSettingsBundle>,
        allow_os_mismatch: bool,
    },
    ApplySystemSettingsWithOptions {
        bundle: Box<WindowsSettingsBundle>,
        #[serde(default)]
        options: SettingsApplyOptions,
    },
    ApplyNetworkBundle {
        bundle: NetworkBundle,
    },
    RegisterPortableService {
        spec: PortableServiceSpec,
    },
    RegisterPortableServiceWithOptions {
        spec: PortableServiceSpec,
        #[serde(default)]
        allow_auto_start: bool,
    },
    DeleteService {
        service_name: String,
    },
    ImportScheduledTask {
        task_name: String,
        xml_content: String,
    },
    DeleteScheduledTask {
        task_name: String,
    },
    ExecuteRollbackSystemOps {
        operations: Vec<RollbackOperation>,
    },
    RestoreAdminFiles {
        backup_dir: String,
        #[serde(default)]
        recovery_key: Option<String>,
        entry_ids: Vec<String>,
        #[serde(default)]
        remaps: BTreeMap<String, String>,
        allow_os_mismatch: bool,
    },
    UndoAdminFileOps {
        session_id: String,
        operations: Vec<RollbackOperation>,
    },
    InstallElevatedPackages {
        packages: Vec<PackageEntry>,
        include_runtimes: bool,
    },
}

impl Drop for ElevatedAction {
    fn drop(&mut self) {
        if let ElevatedAction::RestoreAdminFiles {
            recovery_key: Some(ref mut key),
            ..
        } = self
        {
            key.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevatedWorkerRequest {
    pub proof: String,
    pub user_context: UserContext,
    pub action: ElevatedAction,
    #[serde(default)]
    pub rollback_session_id: Option<String>,
}

impl Drop for ElevatedWorkerRequest {
    fn drop(&mut self) {
        self.proof.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevatedWorkerResponse {
    pub ok: bool,
    pub proof: String,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub rollback_operations: Vec<RollbackOperation>,
    #[serde(default)]
    pub rollback_modules: Vec<RollbackModuleRecord>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevatedActionOutput {
    pub result: serde_json::Value,
    pub rollback_operations: Vec<RollbackOperation>,
    pub rollback_modules: Vec<RollbackModuleRecord>,
}

pub fn is_valid_user_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

pub fn build_token_file_sddl(user_sid: &str) -> Result<String, ElevationError> {
    if !is_valid_user_sid(user_sid) {
        return Err(ElevationError::MissingUserSid);
    }
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;SD;;;OW)(A;;SD;;;{user_sid})"
    ))
}

fn build_pipe_sddl(user_sid: &str) -> Result<String, ElevationError> {
    if !is_valid_user_sid(user_sid) {
        return Err(ElevationError::MissingUserSid);
    }
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{user_sid})"))
}

fn allocate_sd(sddl: &str) -> Result<LocalFreeGuard, ElevationError> {
    allocate_security_descriptor(sddl).map_err(ElevationError::SecurityDescriptor)
}

pub fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let _guard = HandleGuard(token);

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut return_len: u32 = 0;
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
    };

    if info_ok == 0 || elevation.TokenIsElevated == 0 {
        return false;
    }

    let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = admin_sid.len() as u32;
    let sid_ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            admin_sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    };
    if sid_ok == 0 {
        return false;
    }

    let mut is_member: i32 = 0;
    let member_ok = unsafe {
        CheckTokenMembership(
            std::ptr::null_mut(),
            admin_sid.as_mut_ptr().cast(),
            &mut is_member,
        )
    };
    member_ok != 0 && is_member != 0
}

pub fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }
    let _guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if info_ok == 0 {
        return None;
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut wide_sid: *mut u16 = std::ptr::null_mut();
    let conv_ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut wide_sid) };
    if conv_ok == 0 || wide_sid.is_null() {
        return None;
    }
    let _sid_guard = LocalFreeGuard(wide_sid as *mut c_void);

    let mut len = 0usize;
    unsafe {
        while *wide_sid.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_sid, len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn query_process_image_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

pub fn generate_worker_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    bytes.zeroize();
    token
}

pub fn generate_pipe_name() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("reclaim-worker-{}", hex::encode(bytes))
}

pub fn derive_client_proof(secret: &str, pipe_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CLIENT_PROOF_DOMAIN.as_bytes());
    hasher.update(secret.as_bytes());
    hasher.update(b":");
    hasher.update(pipe_name.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn derive_server_proof(secret: &str, pipe_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SERVER_PROOF_DOMAIN.as_bytes());
    hasher.update(secret.as_bytes());
    hasher.update(b":");
    hasher.update(pipe_name.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_token_constant_time(expected: &str, actual: &str) -> bool {
    if expected.is_empty() || expected.len() != actual.len() {
        return false;
    }
    expected.as_bytes().ct_eq(actual.as_bytes()).into()
}

pub fn validate_pipe_name(pipe_name: &str) -> Result<String, ElevationError> {
    let trimmed = pipe_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.starts_with("reclaim-worker-")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ElevationError::InvalidPipeName(pipe_name.to_string()));
    }
    Ok(format!(r"\\.\pipe\{trimmed}"))
}

fn validate_worker_secret(secret: &str) -> Result<(), ElevationError> {
    if secret.len() < 32 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ElevationError::InvalidToken);
    }
    Ok(())
}

pub fn write_worker_token_file(secret: &str, user_sid: &str) -> Result<PathBuf, ElevationError> {
    let client_pid = std::process::id();
    let client_exe = std::env::current_exe()
        .ok()
        .and_then(|p| normalize_windows_absolute_path(&p).ok())
        .map(|p| p.to_string_lossy().into_owned());
    write_worker_token_file_for_client(secret, user_sid, Some(client_pid), client_exe)
}

pub fn write_worker_token_file_for_client(
    secret: &str,
    user_sid: &str,
    client_pid: Option<u32>,
    client_exe: Option<String>,
) -> Result<PathBuf, ElevationError> {
    validate_worker_secret(secret)?;
    let sddl = build_token_file_sddl(user_sid)?;
    let sd_guard = allocate_sd(&sddl)?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: 0,
    };

    let token_struct = WorkerTokenFile {
        secret: secret.to_string(),
        user_sid: user_sid.to_string(),
        client_pid,
        client_exe,
    };
    let payload = Zeroizing::new(serde_json::to_vec(&token_struct)?);
    drop(token_struct);

    let base = std::env::temp_dir();
    for _ in 0..8 {
        let mut rand_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut rand_bytes);
        let path = base.join(format!("reclaim_wtok_{}.json", hex::encode(rand_bytes)));
        let wide_path = to_wide_null(&path.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        let guard = HandleGuard(handle);
        if let Err(err) = pipe_write_all_sync(guard.0, &payload) {
            drop(guard);
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        unsafe {
            FlushFileBuffers(guard.0);
        }
        drop(guard);
        return Ok(path);
    }

    Err(ElevationError::Pipe(
        "failed to create exclusive worker token file".to_string(),
    ))
}

fn is_valid_worker_token_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(rest) = name.strip_prefix("reclaim_wtok_") else {
        return false;
    };
    let Some(hex_part) = rest.strip_suffix(".json") else {
        return false;
    };
    hex_part.len() == 32 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_allowed_worker_token_dir(norm_path: &Path) -> bool {
    if is_admin_protected_path(&norm_path.to_string_lossy()) {
        return false;
    }
    if let Ok(norm_temp) = normalize_windows_absolute_path(&std::env::temp_dir()) {
        if crate::path_guard::is_path_inside_dir(norm_path, &norm_temp) {
            return true;
        }
    }
    let parts: Vec<String> = norm_path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    parts.len() >= 6
        && parts[0] == "users"
        && !parts[1].is_empty()
        && parts[2] == "appdata"
        && parts[3] == "local"
        && parts[4] == "temp"
}

fn query_handle_owner_sid(handle: HANDLE) -> Option<String> {
    let mut psid_owner: *mut c_void = std::ptr::null_mut();
    let mut psd: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut psid_owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    if status != ERROR_SUCCESS || psd.is_null() || psid_owner.is_null() {
        return None;
    }
    let _sd_guard = LocalFreeGuard(psd);

    let mut wide_sid: *mut u16 = std::ptr::null_mut();
    let conv_ok = unsafe { ConvertSidToStringSidW(psid_owner, &mut wide_sid) };
    if conv_ok == 0 || wide_sid.is_null() {
        return None;
    }
    let _sid_guard = LocalFreeGuard(wide_sid as *mut c_void);

    let mut len = 0usize;
    unsafe {
        while *wide_sid.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_sid, len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn mark_handle_delete_on_close(handle: HANDLE) -> std::io::Result<()> {
    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn clear_readonly_on_handle(handle: HANDLE, current_attrs: u32) -> std::io::Result<()> {
    if (current_attrs & FILE_ATTRIBUTE_READONLY) == 0 {
        return Ok(());
    }
    let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    basic.FileAttributes = current_attrs & !FILE_ATTRIBUTE_READONLY;
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn final_path_for_handle(handle: HANDLE) -> std::io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) }
        as usize;
    if len == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len >= buf.len() {
        buf = vec![0u16; len + 1];
        let len2 =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) }
                as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len2])));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

fn is_token_owner_sid_allowed(owner_sid: &str, token_user_sid: &str) -> bool {
    owner_sid.eq_ignore_ascii_case(token_user_sid)
        || owner_sid.eq_ignore_ascii_case("S-1-5-32-544")
        || owner_sid.eq_ignore_ascii_case("S-1-5-18")
}

fn read_validated_worker_token_file_and_delete(
    path: &Path,
    require_client_pid: bool,
) -> Result<WorkerTokenFile, ElevationError> {
    let raw_path = path.to_string_lossy();
    let validated = validate_absolute_target_path(&raw_path)
        .map_err(|e| ElevationError::Pipe(format!("invalid worker token path: {e}")))?;
    verify_target_ancestors_safe(&validated)
        .map_err(|e| ElevationError::Pipe(format!("unsafe worker token path ancestor: {e}")))?;

    let norm_validated = normalize_windows_absolute_path(&validated)
        .map_err(|e| ElevationError::Pipe(format!("invalid worker token path: {e}")))?;
    if is_admin_protected_path(&raw_path)
        || is_admin_protected_path(&norm_validated.to_string_lossy())
    {
        return Err(ElevationError::Pipe(
            "refusing admin-protected worker token path".to_string(),
        ));
    }
    if !is_valid_worker_token_filename(&norm_validated) {
        return Err(ElevationError::Pipe(
            "refusing worker token file with unexpected filename".to_string(),
        ));
    }
    if !is_allowed_worker_token_dir(&norm_validated) {
        return Err(ElevationError::Pipe(
            "refusing worker token file outside expected temp directory".to_string(),
        ));
    }

    let meta = fs::symlink_metadata(&validated)?;
    if meta.file_type().is_symlink() || is_reparse_point_metadata(&meta) || !meta.is_file() {
        return Err(ElevationError::Pipe(
            "refusing symlink or non-regular worker token file".to_string(),
        ));
    }

    let wide = to_wide_null(&validated.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | ACCESS_DELETE | ACCESS_READ_CONTROL,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(ElevationError::Io(std::io::Error::last_os_error()));
    }
    let guard = HandleGuard(handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let info_ok = unsafe { GetFileInformationByHandle(guard.0, &mut info) };
    if info_ok == 0 {
        return Err(ElevationError::Io(std::io::Error::last_os_error()));
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(ElevationError::Pipe(
            "refusing reparse point worker token file".to_string(),
        ));
    }

    let owner_sid = query_handle_owner_sid(guard.0).ok_or_else(|| {
        ElevationError::ClientIdentityMismatch(
            "failed to query worker token file owner SID".to_string(),
        )
    })?;

    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 4096];
    loop {
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            ReadFile(
                guard.0,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut bytes_read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            chunk.zeroize();
            return Err(ElevationError::Io(err));
        }
        if bytes_read == 0 {
            break;
        }
        if raw.len().saturating_add(bytes_read as usize) > MAX_TOKEN_FILE_BYTES {
            chunk.zeroize();
            return Err(ElevationError::InvalidToken);
        }
        raw.extend_from_slice(&chunk[..bytes_read as usize]);
    }
    chunk.zeroize();

    let parsed: WorkerTokenFile = serde_json::from_slice(&raw)?;
    validate_worker_secret(&parsed.secret)?;
    if !is_valid_user_sid(&parsed.user_sid) {
        return Err(ElevationError::MissingUserSid);
    }
    if !is_token_owner_sid_allowed(&owner_sid, &parsed.user_sid) {
        return Err(ElevationError::ClientIdentityMismatch(format!(
            "worker token file owner SID '{owner_sid}' does not match expected user SID '{}'",
            parsed.user_sid
        )));
    }
    if require_client_pid && !parsed.client_pid.is_some_and(|pid| pid != 0) {
        return Err(ElevationError::ClientIdentityMismatch(
            "worker token file missing required client_pid".to_string(),
        ));
    }

    let _ = mark_handle_delete_on_close(guard.0);
    drop(guard);

    Ok(parsed)
}

pub fn read_and_delete_worker_token_file(path: &Path) -> Result<WorkerTokenFile, ElevationError> {
    read_validated_worker_token_file_and_delete(path, false)
}

fn pipe_write_all_sync(handle: HANDLE, mut data: &[u8]) -> Result<(), ElevationError> {
    while !data.is_empty() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr(),
                data.len().min(u32::MAX as usize) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(ElevationError::Pipe(format!("WriteFile failed: {err}")));
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn wait_overlapped(
    handle: HANDLE,
    overlapped: &mut OVERLAPPED,
    event: HANDLE,
    timeout: Duration,
    op_name: &str,
) -> Result<u32, ElevationError> {
    let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let wait_rc = unsafe { WaitForSingleObject(event, ms) };
    if wait_rc == WAIT_TIMEOUT {
        unsafe {
            CancelIoEx(handle, overlapped);
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, 1);
        }
        return Err(ElevationError::ConnectTimeout(op_name.to_string()));
    }
    if wait_rc != WAIT_OBJECT_0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CancelIoEx(handle, overlapped);
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, 1);
        }
        return Err(ElevationError::Pipe(format!(
            "WaitForSingleObject failed during {op_name}: {err}"
        )));
    }
    let mut transferred: u32 = 0;
    let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(ElevationError::Pipe(format!(
            "GetOverlappedResult failed during {op_name}: {err}"
        )));
    }
    Ok(transferred)
}

fn connect_pipe_with_timeout(
    pipe_handle: HANDLE,
    pipe_name: &str,
    timeout: Duration,
) -> Result<(), ElevationError> {
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        let err = unsafe { GetLastError() };
        return Err(ElevationError::Pipe(format!("CreateEventW failed: {err}")));
    }
    let _event_guard = HandleGuard(event);

    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = event;

    let connected = unsafe { ConnectNamedPipe(pipe_handle, &mut overlapped) };
    if connected != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if err == ERROR_IO_PENDING {
        wait_overlapped(pipe_handle, &mut overlapped, event, timeout, pipe_name)?;
        return Ok(());
    }
    Err(ElevationError::Pipe(format!(
        "ConnectNamedPipe failed: {err}"
    )))
}

fn pipe_write_all_overlapped(
    handle: HANDLE,
    mut data: &[u8],
    timeout: Duration,
) -> Result<(), ElevationError> {
    while !data.is_empty() {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(ElevationError::Pipe("CreateEventW failed".to_string()));
        }
        let _event_guard = HandleGuard(event);
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event;
        let mut written: u32 = 0;

        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr(),
                data.len().min(u32::MAX as usize) as u32,
                &mut written,
                &mut overlapped,
            )
        };
        let actual_written = if ok != 0 {
            written
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                wait_overlapped(handle, &mut overlapped, event, timeout, "pipe_write")?
            } else {
                return Err(ElevationError::Pipe(format!("WriteFile failed: {err}")));
            }
        };
        if actual_written == 0 {
            return Err(ElevationError::Pipe("WriteFile wrote 0 bytes".to_string()));
        }
        data = &data[actual_written as usize..];
    }
    Ok(())
}

fn pipe_read_exact_overlapped(
    handle: HANDLE,
    buf: &mut [u8],
    timeout: Duration,
) -> Result<(), ElevationError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(ElevationError::Pipe("CreateEventW failed".to_string()));
        }
        let _event_guard = HandleGuard(event);
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event;
        let mut read_bytes: u32 = 0;
        let remaining = &mut buf[offset..];

        let ok = unsafe {
            ReadFile(
                handle,
                remaining.as_mut_ptr(),
                remaining.len().min(u32::MAX as usize) as u32,
                &mut read_bytes,
                &mut overlapped,
            )
        };
        let actual_read = if ok != 0 {
            read_bytes
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                wait_overlapped(handle, &mut overlapped, event, timeout, "pipe_read")?
            } else {
                return Err(ElevationError::Pipe(format!("ReadFile failed: {err}")));
            }
        };
        if actual_read == 0 {
            return Err(ElevationError::Pipe("ReadFile reached EOF".to_string()));
        }
        offset += actual_read as usize;
    }
    Ok(())
}

fn pipe_read_frame_overlapped(
    handle: HANDLE,
    timeout: Duration,
) -> Result<Vec<u8>, ElevationError> {
    let mut len_buf = [0u8; 4];
    pipe_read_exact_overlapped(handle, &mut len_buf, timeout)?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_IPC_FRAME_BYTES {
        return Err(ElevationError::Pipe(format!(
            "invalid IPC frame length: {frame_len}"
        )));
    }
    let mut body = vec![0u8; frame_len];
    pipe_read_exact_overlapped(handle, &mut body, timeout)?;
    Ok(body)
}

fn pipe_write_frame_overlapped(
    handle: HANDLE,
    body: &[u8],
    timeout: Duration,
) -> Result<(), ElevationError> {
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(ElevationError::Pipe(
            "response exceeds max frame size".to_string(),
        ));
    }
    let len_bytes = (body.len() as u32).to_le_bytes();
    pipe_write_all_overlapped(handle, &len_bytes, timeout)?;
    pipe_write_all_overlapped(handle, body, timeout)?;
    unsafe {
        FlushFileBuffers(handle);
    }
    Ok(())
}

fn effective_target_user_sid(ctx: &UserContext) -> Option<&str> {
    let requested = ctx.user_sid.as_deref()?;
    if !is_valid_user_sid(requested) {
        return None;
    }
    let current = current_user_sid();
    if current.as_deref() == Some(requested) {
        None
    } else {
        Some(requested)
    }
}

pub fn validate_user_local_appdata(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    let validated = validate_absolute_target_path(trimmed)?;
    if is_admin_protected_path(trimmed) {
        return Err(format!(
            "refusing admin-protected local_appdata path '{trimmed}'"
        ));
    }
    verify_target_ancestors_safe(&validated)?;
    let long_validated = windows_long_path(&validated);
    match fs::symlink_metadata(&long_validated) {
        Ok(meta) => {
            if is_symlink_or_junction_path(&validated, &meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink, junction, or non-directory local_appdata path '{}'",
                    validated.display()
                ));
            }
            let canonical = fs::canonicalize(&long_validated)
                .map_err(|e| format!("failed to canonicalize local_appdata path: {e}"))?;
            if is_admin_protected_path(&canonical.to_string_lossy()) {
                return Err(format!(
                    "refusing admin-protected canonical local_appdata path '{}'",
                    canonical.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect local_appdata path '{}': {err}",
                validated.display()
            ));
        }
    }
    Ok(validated)
}

fn validate_non_admin_data_path(path: &Path, expect_dir: bool) -> Result<(), String> {
    if is_admin_protected_path(&path.to_string_lossy()) {
        return Err(format!(
            "refusing admin-protected data path '{}'",
            path.display()
        ));
    }
    verify_target_ancestors_safe(path)?;
    let long_path = windows_long_path(path);
    match fs::symlink_metadata(&long_path) {
        Ok(meta) => {
            if is_symlink_or_junction_path(path, &meta) {
                return Err(format!(
                    "refusing symlink or junction at '{}'",
                    path.display()
                ));
            }
            if expect_dir && !meta.is_dir() {
                return Err(format!("expected directory at '{}'", path.display()));
            }
            if !expect_dir && !meta.is_file() {
                return Err(format!("expected regular file at '{}'", path.display()));
            }
            let canonical = fs::canonicalize(&long_path)
                .map_err(|e| format!("failed to canonicalize '{}': {e}", path.display()))?;
            if is_admin_protected_path(&canonical.to_string_lossy()) {
                return Err(format!(
                    "refusing admin-protected canonical target '{}'",
                    canonical.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to inspect '{}': {err}", path.display())),
    }
}

pub fn admin_rollbacks_root() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .or_else(|| std::env::var_os("PROGRAMDATA"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Reclaim").join("Rollbacks")
}

pub fn admin_rollbacks_sddl() -> &'static str {
    ADMIN_ROLLBACKS_SDDL
}

pub fn verify_admin_rollback_dir_protected(dir: &Path) -> Result<(), String> {
    verify_target_ancestors_safe(dir)?;
    if !is_directory_in_admin_protected_location(dir) {
        return Err(format!(
            "admin rollback directory '{}' is not protected by admin-only ACLs",
            dir.display()
        ));
    }
    Ok(())
}

fn create_dir_with_admin_sddl_if_missing(dir: &Path) -> Result<(), String> {
    verify_target_ancestors_safe(dir)?;
    let long_dir = windows_long_path(dir);
    if long_dir.exists() {
        let meta = fs::symlink_metadata(&long_dir)
            .map_err(|e| format!("failed to stat '{}': {e}", dir.display()))?;
        if is_symlink_or_junction_path(dir, &meta) || !meta.is_dir() {
            return Err(format!(
                "refusing symlink, junction, or non-directory at '{}'",
                dir.display()
            ));
        }
        return Ok(());
    }
    let sd_guard = allocate_security_descriptor(ADMIN_ROLLBACKS_SDDL)
        .map_err(|code| format!("failed to allocate admin rollback SDDL (code {code})"))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: 0,
    };
    let wide = to_wide_null(&long_dir.to_string_lossy());
    let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(format!(
                "failed to create admin rollback directory '{}': {err}",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub fn ensure_admin_rollbacks_root() -> Result<PathBuf, String> {
    let rb_root = admin_rollbacks_root();
    let Some(reclaim_root) = rb_root.parent() else {
        return Err("invalid admin rollbacks root".to_string());
    };
    create_dir_with_admin_sddl_if_missing(reclaim_root)?;
    create_dir_with_admin_sddl_if_missing(&rb_root)?;
    verify_admin_rollback_dir_protected(&rb_root)?;
    Ok(rb_root)
}

fn validate_admin_rollback_session_paths(rb_root: &Path, session_id: &str) -> Result<(), String> {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['\\', '/', ':', '\0'])
        || trimmed.contains("..")
    {
        return Err(format!("invalid rollback session id '{session_id}'"));
    }
    verify_admin_rollback_dir_protected(rb_root)?;
    let session_dir = rb_root.join(trimmed);
    verify_target_ancestors_safe(&session_dir)?;
    for candidate in [
        session_dir.as_path(),
        &session_dir.join("originals"),
        &session_dir.join("rollback.json"),
    ] {
        let long_c = windows_long_path(candidate);
        match fs::symlink_metadata(&long_c) {
            Ok(meta) => {
                if is_symlink_or_junction_path(candidate, &meta) {
                    return Err(format!(
                        "refusing symlink or junction at '{}'",
                        candidate.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect rollback path '{}': {err}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

fn persist_admin_rollback_session(rb_root: &Path, session: &RollbackSession) -> Result<(), String> {
    if session.modules.is_empty() {
        return Ok(());
    }
    validate_admin_rollback_session_paths(rb_root, &session.session_id)?;
    let journal = RollbackJournal::new(rb_root);
    let mut merged = match journal.load_session(&session.session_id) {
        Ok(existing) => existing,
        Err(_) => {
            let session_dir = journal.session_dir(&session.session_id);
            create_dir_with_admin_sddl_if_missing(&session_dir)?;
            create_dir_with_admin_sddl_if_missing(&session_dir.join("originals"))?;
            RollbackSession {
                session_id: session.session_id.clone(),
                backup_id: session.backup_id.clone(),
                backup_dir: session.backup_dir.clone(),
                created_at: session.created_at,
                modules: Vec::new(),
                original_file_attributes: BTreeMap::new(),
            }
        }
    };
    for module in &session.modules {
        if let Some(existing) = merged
            .modules
            .iter_mut()
            .find(|m| m.module_id == module.module_id)
        {
            existing.operations.extend(module.operations.clone());
            existing.undone = false;
        } else {
            merged.modules.push(module.clone());
        }
    }
    for (k, v) in &session.original_file_attributes {
        merged.original_file_attributes.insert(k.clone(), *v);
    }
    journal.save_session(&merged).map_err(|e| e.to_string())
}

pub fn is_approved_elevated_restore_target(path: &Path, user_ctx: &UserContext) -> bool {
    if validate_safe_restore_target(path).is_err() {
        return false;
    }
    let Ok(norm) = normalize_windows_absolute_path(path) else {
        return false;
    };
    if validate_safe_restore_target(&norm).is_err() {
        return false;
    }
    let admin_rb_root = admin_rollbacks_root();
    if is_path_inside_dir(&norm, &admin_rb_root) {
        return false;
    }

    let sys_dir = crate::winutil::system32_dir();
    let hosts_path = sys_dir.join("drivers").join("etc").join("hosts");
    if let Ok(norm_hosts) = normalize_windows_absolute_path(&hosts_path) {
        if norm
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm_hosts.to_string_lossy())
        {
            return true;
        }
    }
    let color_dir = sys_dir.join("spool").join("drivers").join("color");
    if let Ok(norm_color) = normalize_windows_absolute_path(&color_dir) {
        if is_path_inside_dir(&norm, &norm_color) && norm.parent() == Some(norm_color.as_path()) {
            let ext_ok = norm
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("icc") || e.eq_ignore_ascii_case("icm"));
            if ext_ok {
                return true;
            }
        }
    }

    let mut approved_roots: Vec<PathBuf> = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(val) = std::env::var_os(env_key) {
            if let Ok(p) = normalize_windows_absolute_path(Path::new(&val)) {
                approved_roots.push(p);
            }
        }
    }
    if let Some(pub_dir) = std::env::var_os("PUBLIC") {
        let pub_docs = PathBuf::from(pub_dir).join("Documents");
        if let Ok(p) = normalize_windows_absolute_path(&pub_docs) {
            approved_roots.push(p);
        }
    }
    for raw in [
        &user_ctx.user_profile,
        &user_ctx.appdata,
        &user_ctx.local_appdata,
        &user_ctx.documents,
    ] {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Ok(p) = normalize_windows_absolute_path(Path::new(trimmed)) {
                approved_roots.push(p);
            }
        }
    }

    approved_roots
        .iter()
        .any(|root| is_path_inside_dir(&norm, root))
}

#[cfg(test)]
fn validate_rollback_session_paths(rb_root: &Path, session_id: &str) -> Result<(), String> {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['\\', '/', ':', '\0'])
        || trimmed.contains("..")
    {
        return Err(format!("invalid rollback session id '{session_id}'"));
    }
    validate_non_admin_data_path(rb_root, true)?;
    let session_dir = rb_root.join(trimmed);
    validate_non_admin_data_path(&session_dir, true)?;
    validate_non_admin_data_path(&session_dir.join("originals"), true)?;
    validate_non_admin_data_path(&session_dir.join("rollback.json"), false)?;
    Ok(())
}

fn validated_reclaim_data_root(ctx: &UserContext) -> Result<PathBuf, String> {
    let base = validate_user_local_appdata(&ctx.local_appdata)?;
    let data_root = base.join("Reclaim");
    validate_non_admin_data_path(&data_root, true)?;
    validate_non_admin_data_path(&data_root.join("Rollbacks"), true)?;
    validate_non_admin_data_path(&data_root.join("pending_restores.json"), false)?;
    Ok(data_root)
}

fn build_user_scoped_resolver(
    ctx: &UserContext,
    remaps: &BTreeMap<String, String>,
) -> Result<WindowsPathResolver, String> {
    let mut base_tokens = BTreeMap::new();
    let mut insert_if_valid = |key: &str, raw: &str| {
        if let Ok(p) = validate_absolute_target_path(raw) {
            base_tokens.insert(key.to_string(), p);
        }
    };

    insert_if_valid("USERPROFILE", &ctx.user_profile);
    insert_if_valid("APPDATA", &ctx.appdata);
    insert_if_valid("LOCALAPPDATA", &ctx.local_appdata);
    insert_if_valid("DOCUMENTS", &ctx.documents);
    if let Ok(up) = validate_absolute_target_path(&ctx.user_profile) {
        base_tokens.insert("LOCALLOW".to_string(), up.join("AppData").join("LocalLow"));
        base_tokens.insert("SAVED_GAMES".to_string(), up.join("Saved Games"));
    }

    let public_docs = std::env::var_os("PUBLIC")
        .map(|p| PathBuf::from(p).join("Documents"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\Documents"));
    let program_data = std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    let program_files_x86 = std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));

    base_tokens.insert("PUBLIC_DOCUMENTS".to_string(), public_docs);
    base_tokens.insert("PROGRAMDATA".to_string(), program_data);
    base_tokens.insert("PROGRAMFILES".to_string(), program_files);
    base_tokens.insert("PROGRAMFILES_X86".to_string(), program_files_x86);

    let detected = WindowsPathResolver::detect();
    let mut resolver = WindowsPathResolver::from_parts(
        base_tokens,
        detected.steam_userdata().map(Path::to_path_buf),
        detected.steam_libraries().to_vec(),
    );

    for (token, target) in remaps {
        let validated = validate_absolute_target_path(target)?;
        validate_safe_restore_target(&validated)?;
        resolver = resolver.with_remap(token.clone(), validated);
    }

    Ok(resolver)
}

fn make_in_memory_rollback_session(
    rollback_session_id: Option<&str>,
    rb_root: &Path,
) -> RollbackSession {
    let session_id = rollback_session_id
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && !s.contains(['\\', '/', ':', '\0'])
                && !s.contains("..")
        })
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    RollbackSession {
        session_id,
        backup_id: "elevated-worker".to_string(),
        backup_dir: rb_root.to_string_lossy().into_owned(),
        created_at: Utc::now(),
        modules: Vec::new(),
        original_file_attributes: Default::default(),
    }
}

fn temp_sibling_path(dst: &Path) -> PathBuf {
    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let suffix = hex::encode(rand_suffix);
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("reclaim");
    let tmp_name = format!(".{name}.{suffix}.tmp");
    match dst.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    const ERROR_ACCESS_DENIED: i32 = 5;

    let long_src = windows_long_path(src);
    let long_dst = windows_long_path(dst);
    let src_wide = to_wide_null(&long_src.to_string_lossy());
    let dst_wide = to_wide_null(&long_dst.to_string_lossy());

    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        return Ok(());
    }

    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        let prev_attrs = unsafe { GetFileAttributesW(dst_wide.as_ptr()) };
        if prev_attrs != INVALID_FILE_ATTRIBUTES && (prev_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            let cleared = prev_attrs & !FILE_ATTRIBUTE_READONLY;
            if unsafe { SetFileAttributesW(dst_wide.as_ptr(), cleared) } != 0 {
                let retry_ok = unsafe {
                    MoveFileExW(
                        src_wide.as_ptr(),
                        dst_wide.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if retry_ok != 0 {
                    return Ok(());
                }
                let retry_err = std::io::Error::last_os_error();
                unsafe {
                    SetFileAttributesW(dst_wide.as_ptr(), prev_attrs);
                }
                return Err(retry_err);
            }
        }
    }

    Err(err)
}

fn delete_file_by_handle(target: &Path) -> Result<(), String> {
    let long_target = windows_long_path(target);
    let wide = to_wide_null(&long_target.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            ACCESS_DELETE | ACCESS_FILE_READ_ATTRIBUTES | ACCESS_FILE_WRITE_ATTRIBUTES,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        return Err(format!(
            "open {} for delete: {}",
            target.display(),
            std::io::Error::from_raw_os_error(code as i32)
        ));
    }
    let guard = HandleGuard(handle);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(guard.0, &mut info) } == 0 {
        return Err(format!(
            "stat {}: {}",
            target.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(format!("refusing non-regular target: {}", target.display()));
    }
    let _ = clear_readonly_on_handle(guard.0, info.dwFileAttributes);
    mark_handle_delete_on_close(guard.0).map_err(|e| format!("delete {}: {e}", target.display()))
}

fn delete_empty_dir_by_handle(target: &Path) -> Result<bool, String> {
    let long_target = windows_long_path(target);
    let wide = to_wide_null(&long_target.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            ACCESS_DELETE | ACCESS_FILE_READ_ATTRIBUTES | ACCESS_FILE_WRITE_ATTRIBUTES,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(true);
        }
        return Err(format!(
            "open dir {} for delete: {}",
            target.display(),
            std::io::Error::from_raw_os_error(code as i32)
        ));
    }
    let guard = HandleGuard(handle);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(guard.0, &mut info) } == 0 {
        return Err(format!(
            "stat dir {}: {}",
            target.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(format!(
            "refusing symlink, junction, or non-dir target: {}",
            target.display()
        ));
    }
    let _ = clear_readonly_on_handle(guard.0, info.dwFileAttributes);
    match mark_handle_delete_on_close(guard.0) {
        Ok(()) => Ok(true),
        Err(err) if err.raw_os_error() == Some(145) => Ok(false),
        Err(_) => Ok(false),
    }
}

fn copy_backup_handle_to_temp_sibling(
    safe_backup: &Path,
    canonical_originals: &Path,
    tmp_path: &Path,
) -> std::io::Result<()> {
    let long_backup = windows_long_path(safe_backup);
    let wide_src = to_wide_null(&long_backup.to_string_lossy());
    let src_handle = unsafe {
        CreateFileW(
            wide_src.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if src_handle.is_null() || src_handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let src_guard = HandleGuard(src_handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(src_guard.0, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing reparse point or directory backup copy",
        ));
    }

    let final_src = strip_verbatim_prefix(&final_path_for_handle(src_guard.0)?);
    let canon_root_stripped = strip_verbatim_prefix(canonical_originals);
    if !is_path_inside_dir(&final_src, &canon_root_stripped)
        || final_src
            .to_string_lossy()
            .eq_ignore_ascii_case(&canon_root_stripped.to_string_lossy())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "backup copy handle resolved outside session originals directory",
        ));
    }

    let long_tmp = windows_long_path(tmp_path);
    let wide_dst = to_wide_null(&long_tmp.to_string_lossy());
    let dst_handle = unsafe {
        CreateFileW(
            wide_dst.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if dst_handle.is_null() || dst_handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let dst_guard = HandleGuard(dst_handle);

    let mut buf = [0u8; 64 * 1024];
    loop {
        let mut read_bytes: u32 = 0;
        let read_ok = unsafe {
            ReadFile(
                src_guard.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read_bytes,
                std::ptr::null_mut(),
            )
        };
        if read_ok == 0 {
            let err = std::io::Error::last_os_error();
            drop(dst_guard);
            let _ = fs::remove_file(&long_tmp);
            return Err(err);
        }
        if read_bytes == 0 {
            break;
        }
        let mut offset = 0usize;
        let total = read_bytes as usize;
        while offset < total {
            let mut written: u32 = 0;
            let write_ok = unsafe {
                WriteFile(
                    dst_guard.0,
                    buf[offset..total].as_ptr(),
                    (total - offset) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if write_ok == 0 || written == 0 {
                let err = std::io::Error::last_os_error();
                drop(dst_guard);
                let _ = fs::remove_file(&long_tmp);
                return Err(err);
            }
            offset += written as usize;
        }
    }
    unsafe {
        FlushFileBuffers(dst_guard.0);
    }
    Ok(())
}

fn execute_admin_file_undo_ops(
    rb_root: &Path,
    session_id: &str,
    operations: &[RollbackOperation],
    allowed_user_sid: Option<&str>,
) -> Result<(usize, Vec<String>), String> {
    let trimmed_id = session_id.trim();
    if trimmed_id.is_empty()
        || trimmed_id == "."
        || trimmed_id == ".."
        || trimmed_id.contains(['\\', '/', ':', '\0'])
        || trimmed_id.contains("..")
    {
        return Err(format!("invalid rollback session id '{session_id}'"));
    }

    let session_dir = rb_root.join(trimmed_id);
    let originals_dir = session_dir.join("originals");
    let canonical_originals: Result<PathBuf, String> = (|| {
        verify_target_ancestors_safe(&originals_dir)?;
        for dir in [rb_root, session_dir.as_path(), originals_dir.as_path()] {
            let long_dir = windows_long_path(dir);
            let meta = fs::symlink_metadata(&long_dir)
                .map_err(|_| format!("originals directory missing for session '{trimmed_id}'"))?;
            if is_symlink_or_junction_path(dir, &meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink, junction, or non-directory rollback path '{}'",
                    dir.display()
                ));
            }
        }
        fs::canonicalize(windows_long_path(&originals_dir))
            .map_err(|e| format!("failed to canonicalize originals dir: {e}"))
    })();

    let mut applied = 0usize;
    let mut errors = Vec::new();

    for op in operations.iter().rev() {
        match op {
            RollbackOperation::DeleteCreatedFile { path } => {
                let target = match validate_absolute_target_path(path) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if let Err(e) = verify_target_ancestors_safe(&target) {
                    errors.push(e);
                    continue;
                }
                match delete_file_by_handle(&target) {
                    Ok(()) => applied += 1,
                    Err(e) => errors.push(e),
                }
            }
            RollbackOperation::DeleteCreatedDir { path } => {
                let target = match validate_absolute_target_path(path) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if let Err(e) = verify_target_ancestors_safe(&target) {
                    errors.push(e);
                    continue;
                }
                match delete_empty_dir_by_handle(&target) {
                    Ok(true) => applied += 1,
                    Ok(false) => {}
                    Err(e) => errors.push(e),
                }
            }
            RollbackOperation::RestoreOverwrittenFile {
                target_path,
                backup_copy_path,
            } => {
                let target = match validate_absolute_target_path(target_path) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if let Err(e) = verify_target_ancestors_safe(&target) {
                    errors.push(e);
                    continue;
                }
                let canon_orig = match &canonical_originals {
                    Ok(path) => path,
                    Err(msg) => {
                        errors.push(msg.clone());
                        continue;
                    }
                };
                let copy_path = Path::new(backup_copy_path);
                let safe_backup = match verify_existing_file_inside_root(
                    &originals_dir,
                    canon_orig,
                    copy_path,
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        errors.push(format!(
                            "refusing backup copy outside session originals ({backup_copy_path}): {err:?}"
                        ));
                        continue;
                    }
                };
                if let Some(parent) = target.parent() {
                    if !parent.as_os_str().is_empty() {
                        let long_parent = windows_long_path(parent);
                        if let Err(e) = fs::create_dir_all(&long_parent) {
                            errors.push(format!("restore {target_path}: {e}"));
                            continue;
                        }
                    }
                }
                let tmp_path = temp_sibling_path(&target);
                let long_tmp = windows_long_path(&tmp_path);
                match copy_backup_handle_to_temp_sibling(&safe_backup, canon_orig, &tmp_path)
                    .and_then(|_| replace_file_atomically(&tmp_path, &target))
                {
                    Ok(()) => applied += 1,
                    Err(e) => {
                        let _ = fs::remove_file(&long_tmp);
                        errors.push(format!("restore {target_path}: {e}"));
                    }
                }
            }
            other => match apply_rollback_system_op_with_session(
                other,
                allowed_user_sid,
                Some(&session_dir),
            ) {
                Ok(()) => applied += 1,
                Err(e) => errors.push(e.to_string()),
            },
        }
    }

    Ok((applied, errors))
}

fn execute_builtin_elevated_action(
    request: &ElevatedWorkerRequest,
) -> Result<ElevatedActionOutput, String> {
    match &request.action {
        ElevatedAction::Ping => Ok(ElevatedActionOutput {
            result: serde_json::json!({
                "pong": true,
                "elevated": is_elevated(),
                "user_profile": request.user_context.user_profile,
                "user_sid": request.user_context.user_sid,
            }),
            rollback_operations: Vec::new(),
            rollback_modules: Vec::new(),
        }),
        ElevatedAction::DeleteService { service_name } => {
            delete_service(service_name).map_err(|e| e.to_string())?;
            Ok(ElevatedActionOutput {
                result: serde_json::json!({ "deleted_service": service_name }),
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
            })
        }
        ElevatedAction::DeleteScheduledTask { task_name } => {
            delete_scheduled_task(task_name).map_err(|e| e.to_string())?;
            Ok(ElevatedActionOutput {
                result: serde_json::json!({ "deleted_task": task_name }),
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
            })
        }
        ElevatedAction::ExecuteRollbackSystemOps { operations } => {
            let mut applied = 0usize;
            let mut errors = Vec::new();
            let allowed_sid = request.user_context.user_sid.as_deref();
            let session_dir = request.rollback_session_id.as_deref().and_then(|sid| {
                let rb_root = admin_rollbacks_root();
                if validate_admin_rollback_session_paths(&rb_root, sid).is_ok() {
                    Some(rb_root.join(sid.trim()))
                } else {
                    None
                }
            });
            for op in operations {
                match apply_rollback_system_op_with_session(op, allowed_sid, session_dir.as_deref())
                {
                    Ok(()) => applied += 1,
                    Err(e) => errors.push(e.to_string()),
                }
            }
            Ok(ElevatedActionOutput {
                result: serde_json::json!({
                    "applied": applied,
                    "errors": errors,
                }),
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
            })
        }
        ElevatedAction::UndoAdminFileOps {
            session_id,
            operations,
        } => {
            let rb_root = admin_rollbacks_root();
            validate_admin_rollback_session_paths(&rb_root, session_id)?;
            let journal = RollbackJournal::new(&rb_root);
            let trusted_session = journal
                .load_session(session_id)
                .map_err(|e| format!("failed to load protected admin rollback session: {e}"))?;
            let trusted_ops: Vec<RollbackOperation> = trusted_session
                .modules
                .iter()
                .flat_map(|m| m.operations.iter().cloned())
                .collect();
            for op in operations {
                if !trusted_ops.contains(op) {
                    return Err(format!(
                        "refusing rollback operation not recorded in protected admin journal for session '{session_id}'"
                    ));
                }
            }
            let (applied, errors) = execute_admin_file_undo_ops(
                &rb_root,
                session_id,
                operations,
                request.user_context.user_sid.as_deref(),
            )?;
            Ok(ElevatedActionOutput {
                result: serde_json::json!({
                    "applied": applied,
                    "errors": errors,
                }),
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
            })
        }
        ElevatedAction::InstallElevatedPackages {
            packages,
            include_runtimes,
        } => {
            let report = install_elevated_packages(packages, *include_runtimes, &|_| {})?;
            let result = serde_json::to_value(report).map_err(|e| e.to_string())?;
            Ok(ElevatedActionOutput {
                result,
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
            })
        }
        ElevatedAction::RestoreAdminFiles {
            backup_dir,
            recovery_key,
            entry_ids,
            remaps,
            allow_os_mismatch,
        } => {
            let data_root = validated_reclaim_data_root(&request.user_context)?;
            let rb_root = ensure_admin_rollbacks_root()?;
            let pending_path = data_root.join("pending_restores.json");
            let backup_path = validate_absolute_target_path(backup_dir)?;

            let parsed_key = parse_optional_recovery_key(recovery_key.as_deref())?;

            let inspection =
                inspect_backup(&backup_path, parsed_key.as_ref()).map_err(|e| e.to_string())?;
            let crypto_opt = if inspection.vault_header.encrypted {
                let key = parsed_key
                    .as_ref()
                    .ok_or_else(|| "recovery key required for encrypted backup".to_string())?;
                Some(
                    unlock_vault_crypto(&inspection.vault_header, key)
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };

            let current_os = detect_os_info();
            let resolver = build_user_scoped_resolver(&request.user_context, remaps)?;

            for entry in &inspection.manifest.entries {
                if !entry_ids.is_empty() && !entry_ids.iter().any(|id| id == &entry.id) {
                    continue;
                }
                match resolver.resolve_target(&entry.restore_target) {
                    Ok(Some(target)) => {
                        if !is_approved_elevated_restore_target(&target, &request.user_context) {
                            return Err(format!(
                                "refusing elevated restore target outside approved roots: {}",
                                target.display()
                            ));
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return Err(format!(
                            "refusing unsafe elevated restore target '{}': {err}",
                            entry.restore_target
                        ));
                    }
                }
            }

            let mut pending_queue = PendingQueue::load(&pending_path).map_err(|e| e.to_string())?;
            let journal = RollbackJournal::new(&rb_root);
            let cancel = AtomicBool::new(false);

            let selection = RestoreSelection {
                phases: Vec::new(),
                item_ids: Vec::new(),
                entry_ids: entry_ids.clone(),
                skip_admin: false,
                running_processes: Vec::new(),
            };

            let restore_res = execute_restore(
                &backup_path,
                &inspection.manifest,
                &current_os,
                crypto_opt.as_ref(),
                &selection,
                *allow_os_mismatch,
                &resolver,
                &mut pending_queue,
                &journal,
                &cancel,
                &|_| {},
            )
            .map_err(|e| e.to_string())?;

            let mut rollback_modules = Vec::new();
            let mut rollback_operations = Vec::new();
            if restore_res.created_files == 0 && restore_res.overwritten_files == 0 {
                if validate_admin_rollback_session_paths(&rb_root, &restore_res.session_id).is_ok()
                {
                    let _ = fs::remove_dir_all(journal.session_dir(&restore_res.session_id));
                }
            } else if let Ok(loaded) = journal.load_session(&restore_res.session_id) {
                rollback_operations = loaded
                    .modules
                    .iter()
                    .flat_map(|m| m.operations.clone())
                    .collect();
                rollback_modules = loaded.modules;
            }

            let result = serde_json::to_value(restore_res).map_err(|e| e.to_string())?;
            Ok(ElevatedActionOutput {
                result,
                rollback_operations,
                rollback_modules,
            })
        }
        ElevatedAction::ApplySystemSettings {
            bundle,
            allow_os_mismatch,
        } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            let current_os = detect_os_info();
            let target_sid = effective_target_user_sid(&request.user_context);
            let report = apply_windows_settings_for_user(
                bundle.as_ref(),
                &current_os,
                *allow_os_mismatch,
                false,
                target_sid,
                Some((&journal, &mut session)),
            );
            persist_admin_rollback_session(&rb_root, &session)?;
            let result = serde_json::to_value(report).map_err(|e| e.to_string())?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result,
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
        ElevatedAction::ApplySystemSettingsWithOptions { bundle, options } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            let current_os = detect_os_info();
            let target_sid = effective_target_user_sid(&request.user_context);
            let mut effective_options = options.clone();
            effective_options.skip_admin = false;
            let report = apply_windows_settings_with_options(
                bundle.as_ref(),
                &current_os,
                effective_options,
                target_sid,
                Some((&journal, &mut session)),
            );
            persist_admin_rollback_session(&rb_root, &session)?;
            let result = serde_json::to_value(report).map_err(|e| e.to_string())?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result,
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
        ElevatedAction::ApplyNetworkBundle { bundle } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            let report = apply_network_bundle(bundle, false, Some((&journal, &mut session)));
            persist_admin_rollback_session(&rb_root, &session)?;
            let result = serde_json::to_value(report).map_err(|e| e.to_string())?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result,
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
        ElevatedAction::RegisterPortableService { spec } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            let warning =
                register_portable_service_with_options(spec, false, Some((&journal, &mut session)))
                    .map_err(|e| e.to_string())?;
            persist_admin_rollback_session(&rb_root, &session)?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result: serde_json::json!({
                    "service_name": spec.service_name,
                    "warning": warning,
                }),
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
        ElevatedAction::RegisterPortableServiceWithOptions {
            spec,
            allow_auto_start,
        } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            let warning = register_portable_service_with_options(
                spec,
                *allow_auto_start,
                Some((&journal, &mut session)),
            )
            .map_err(|e| e.to_string())?;
            persist_admin_rollback_session(&rb_root, &session)?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result: serde_json::json!({
                    "service_name": spec.service_name,
                    "warning": warning,
                }),
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
        ElevatedAction::ImportScheduledTask {
            task_name,
            xml_content,
        } => {
            let rb_root = ensure_admin_rollbacks_root()?;
            let journal = RollbackJournal::new(&rb_root);
            let mut session =
                make_in_memory_rollback_session(request.rollback_session_id.as_deref(), &rb_root);
            validate_admin_rollback_session_paths(&rb_root, &session.session_id)?;

            import_scheduled_task_for_user(
                task_name,
                xml_content,
                request.user_context.user_sid.as_deref(),
                Some((&journal, &mut session)),
            )
            .map_err(|e| e.to_string())?;
            persist_admin_rollback_session(&rb_root, &session)?;
            let rollback_operations = session
                .modules
                .iter()
                .flat_map(|m| m.operations.clone())
                .collect();
            Ok(ElevatedActionOutput {
                result: serde_json::json!({ "imported_task": task_name }),
                rollback_operations,
                rollback_modules: session.modules,
            })
        }
    }
}

fn resolve_expected_companion_client_exe_for(
    self_exe: &Path,
    token_client_exe: Option<&str>,
) -> Option<String> {
    let norm_curr = normalize_windows_absolute_path(self_exe).ok()?;
    let self_dir = norm_curr.parent()?;

    #[cfg(debug_assertions)]
    if let Some(raw) = token_client_exe {
        if let Ok(norm) = normalize_windows_absolute_path(Path::new(raw)) {
            if crate::path_guard::is_path_inside_dir(&norm, self_dir)
                && norm.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let lower = n.to_ascii_lowercase();
                    lower.starts_with("cli_e2e-") && lower.ends_with(".exe")
                })
            {
                return Some(norm.to_string_lossy().into_owned());
            }
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = token_client_exe;

    let direct = self_dir.join("reclaim.exe");
    if direct.is_file() {
        return Some(direct.to_string_lossy().into_owned());
    }
    if self_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("binaries") || n.eq_ignore_ascii_case("resources"))
    {
        if let Some(parent_dir) = self_dir.parent() {
            let parent_reclaim = parent_dir.join("reclaim.exe");
            if parent_reclaim.is_file() {
                return Some(parent_reclaim.to_string_lossy().into_owned());
            }
        }
    }

    None
}

fn resolve_expected_companion_client_exe(token_client_exe: Option<&str>) -> Option<String> {
    let curr = std::env::current_exe().ok()?;
    resolve_expected_companion_client_exe_for(&curr, token_client_exe)
}

pub fn handle_worker_pipe_server(
    pipe_name: &str,
    token_file_path: &Path,
) -> Result<(), ElevationError> {
    validate_pipe_name(pipe_name)?;
    #[cfg(not(debug_assertions))]
    let expected_exe = resolve_expected_companion_client_exe(None).ok_or_else(|| {
        ElevationError::ClientIdentityMismatch(
            "companion reclaim.exe executable not found next to elevated worker".to_string(),
        )
    })?;
    let token_file = read_validated_worker_token_file_and_delete(token_file_path, true)?;
    let client_pid = token_file
        .client_pid
        .filter(|&pid| pid != 0)
        .ok_or_else(|| {
            ElevationError::ClientIdentityMismatch(
                "worker token file missing required client_pid".to_string(),
            )
        })?;
    #[cfg(debug_assertions)]
    let expected_exe = resolve_expected_companion_client_exe(token_file.client_exe.as_deref())
        .ok_or_else(|| {
            ElevationError::ClientIdentityMismatch(
                "companion reclaim.exe executable not found next to elevated worker".to_string(),
            )
        })?;
    handle_worker_pipe_server_with_client(
        pipe_name,
        &token_file.secret,
        &token_file.user_sid,
        Some(client_pid),
        Some(&expected_exe),
        PIPE_CONNECT_TIMEOUT,
        execute_builtin_elevated_action,
    )
}

pub fn handle_worker_pipe_server_with<F>(
    pipe_name: &str,
    expected_secret: &str,
    allowed_user_sid: &str,
    handler: F,
) -> Result<(), ElevationError>
where
    F: FnOnce(&ElevatedWorkerRequest) -> Result<ElevatedActionOutput, String>,
{
    handle_worker_pipe_server_with_client(
        pipe_name,
        expected_secret,
        allowed_user_sid,
        None,
        None,
        PIPE_CONNECT_TIMEOUT,
        handler,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_worker_pipe_server_with_client<F>(
    pipe_name: &str,
    expected_secret: &str,
    allowed_user_sid: &str,
    expected_client_pid: Option<u32>,
    expected_client_exe: Option<&str>,
    connect_timeout: Duration,
    handler: F,
) -> Result<(), ElevationError>
where
    F: FnOnce(&ElevatedWorkerRequest) -> Result<ElevatedActionOutput, String>,
{
    let full_pipe = validate_pipe_name(pipe_name)?;
    validate_worker_secret(expected_secret)?;
    let sddl = build_pipe_sddl(allowed_user_sid)?;
    let sd_guard = allocate_sd(&sddl)?;
    let wide_pipe = to_wide_null(&full_pipe);

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: 0,
    };

    let pipe_handle = unsafe {
        CreateNamedPipeW(
            wide_pipe.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            &sa,
        )
    };

    if pipe_handle.is_null() || pipe_handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(ElevationError::Pipe(format!(
            "CreateNamedPipeW failed: {err}"
        )));
    }
    let _pipe_guard = HandleGuard(pipe_handle);

    connect_pipe_with_timeout(pipe_handle, pipe_name, connect_timeout)?;

    if expected_client_pid.is_some() || expected_client_exe.is_some() {
        let mut actual_pid: u32 = 0;
        let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut actual_pid) };
        if pid_ok == 0 || actual_pid == 0 {
            unsafe {
                DisconnectNamedPipe(pipe_handle);
            }
            return Err(ElevationError::ClientIdentityMismatch(
                "failed to query client PID".to_string(),
            ));
        }
        if let Some(expected_pid) = expected_client_pid {
            if actual_pid != expected_pid {
                unsafe {
                    DisconnectNamedPipe(pipe_handle);
                }
                return Err(ElevationError::ClientIdentityMismatch(format!(
                    "expected client PID {expected_pid}, got {actual_pid}"
                )));
            }
        }
        if let Some(expected_exe) = expected_client_exe {
            let norm_expected = normalize_windows_absolute_path(Path::new(expected_exe))
                .ok()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| expected_exe.to_string());
            let actual_exe = query_process_image_path(actual_pid).and_then(|p| {
                normalize_windows_absolute_path(Path::new(&p))
                    .ok()
                    .map(|n| n.to_string_lossy().into_owned())
            });
            if !actual_exe
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&norm_expected))
            {
                unsafe {
                    DisconnectNamedPipe(pipe_handle);
                }
                return Err(ElevationError::ClientIdentityMismatch(
                    "client executable path mismatch".to_string(),
                ));
            }
        }
    }

    let expected_client_proof = Zeroizing::new(derive_client_proof(expected_secret, pipe_name));
    let server_proof = Zeroizing::new(derive_server_proof(expected_secret, pipe_name));

    pipe_write_frame_overlapped(pipe_handle, server_proof.as_bytes(), PIPE_IO_TIMEOUT)?;

    let raw_req = Zeroizing::new(pipe_read_frame_overlapped(pipe_handle, PIPE_IO_TIMEOUT)?);
    if raw_req.as_slice() == PIPE_CLIENT_ABORT_FRAME {
        unsafe {
            DisconnectNamedPipe(pipe_handle);
        }
        return Err(ElevationError::TokenMismatch);
    }
    let mut req: ElevatedWorkerRequest = serde_json::from_slice(&raw_req)?;
    drop(raw_req);
    req.user_context.user_sid = Some(allowed_user_sid.to_string());

    let response = if !verify_token_constant_time(&expected_client_proof, &req.proof) {
        ElevatedWorkerResponse {
            ok: false,
            proof: String::new(),
            result: None,
            rollback_operations: Vec::new(),
            rollback_modules: Vec::new(),
            error: Some("token_mismatch".to_string()),
        }
    } else {
        match handler(&req) {
            Ok(out) => ElevatedWorkerResponse {
                ok: true,
                proof: server_proof.as_str().to_string(),
                result: Some(out.result),
                rollback_operations: out.rollback_operations,
                rollback_modules: out.rollback_modules,
                error: None,
            },
            Err(err) => ElevatedWorkerResponse {
                ok: false,
                proof: server_proof.as_str().to_string(),
                result: None,
                rollback_operations: Vec::new(),
                rollback_modules: Vec::new(),
                error: Some(err),
            },
        }
    };

    let serialized = serde_json::to_vec(&response)?;
    let write_res = pipe_write_frame_overlapped(pipe_handle, &serialized, PIPE_IO_TIMEOUT);
    unsafe {
        DisconnectNamedPipe(pipe_handle);
    }
    write_res?;

    if response.error.as_deref() == Some("token_mismatch") {
        return Err(ElevationError::TokenMismatch);
    }
    Ok(())
}

fn action_io_timeout(action: &ElevatedAction) -> Duration {
    match action {
        ElevatedAction::InstallElevatedPackages { .. }
        | ElevatedAction::RestoreAdminFiles { .. } => PIPE_LONG_ACTION_IO_TIMEOUT,
        _ => PIPE_ACTION_IO_TIMEOUT,
    }
}

pub fn exchange_worker_request_over_pipe(
    pipe_name: &str,
    shared_secret: &str,
    request: &ElevatedWorkerRequest,
    timeout: Duration,
) -> Result<ElevatedWorkerResponse, ElevationError> {
    exchange_worker_request_over_pipe_with_io_timeout(
        pipe_name,
        shared_secret,
        request,
        timeout,
        timeout,
    )
}

fn exchange_worker_request_over_pipe_with_io_timeout(
    pipe_name: &str,
    shared_secret: &str,
    request: &ElevatedWorkerRequest,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<ElevatedWorkerResponse, ElevationError> {
    let full_pipe = validate_pipe_name(pipe_name)?;
    validate_worker_secret(shared_secret)?;
    let wide_pipe = to_wide_null(&full_pipe);

    let deadline = Instant::now() + connect_timeout;
    let client_handle = loop {
        let handle = unsafe {
            CreateFileW(
                wide_pipe.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            break HandleGuard(handle);
        }
        if Instant::now() >= deadline {
            return Err(ElevationError::ConnectTimeout(pipe_name.to_string()));
        }
        unsafe {
            WaitNamedPipeW(wide_pipe.as_ptr(), 200);
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let handshake_timeout = connect_timeout.min(io_timeout);
    let server_challenge_raw = Zeroizing::new(pipe_read_frame_overlapped(
        client_handle.0,
        handshake_timeout,
    )?);
    let expected_server_proof = Zeroizing::new(derive_server_proof(shared_secret, pipe_name));
    let server_challenge = std::str::from_utf8(&server_challenge_raw).unwrap_or("");
    if !verify_token_constant_time(&expected_server_proof, server_challenge) {
        let _ = pipe_write_frame_overlapped(
            client_handle.0,
            PIPE_CLIENT_ABORT_FRAME,
            Duration::from_millis(500),
        );
        return Err(ElevationError::TokenMismatch);
    }
    drop(server_challenge_raw);

    let payload = Zeroizing::new(serde_json::to_vec(request)?);
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(ElevationError::Pipe(
            "request exceeds max frame size".to_string(),
        ));
    }
    pipe_write_frame_overlapped(client_handle.0, &payload, handshake_timeout)?;

    let resp_body = Zeroizing::new(pipe_read_frame_overlapped(client_handle.0, io_timeout)?);
    let response: ElevatedWorkerResponse = serde_json::from_slice(&resp_body)?;
    if !verify_token_constant_time(&expected_server_proof, &response.proof) {
        return Err(ElevationError::TokenMismatch);
    }
    if !response.ok {
        return Err(ElevationError::WorkerFailed(
            response
                .error
                .unwrap_or_else(|| "unknown worker error".to_string()),
        ));
    }

    Ok(response)
}

pub fn run_elevated_worker(
    cli_exe_path: &Path,
    action: ElevatedAction,
) -> Result<ElevatedWorkerResponse, ElevationError> {
    run_elevated_worker_for_session(cli_exe_path, action, None)
}

pub fn run_elevated_worker_for_session(
    cli_exe_path: &Path,
    action: ElevatedAction,
    rollback_session_id: Option<String>,
) -> Result<ElevatedWorkerResponse, ElevationError> {
    let pipe_name = generate_pipe_name();
    let secret = Zeroizing::new(generate_worker_token());
    let _ = validate_pipe_name(&pipe_name)?;

    let user_ctx = UserContext::current();
    let user_sid = user_ctx
        .user_sid
        .clone()
        .ok_or(ElevationError::MissingUserSid)?;
    let token_file_path = write_worker_token_file(&secret, &user_sid)?;

    let token_path_str = token_file_path.to_string_lossy();
    if token_path_str.contains('"') || token_path_str.chars().any(char::is_control) {
        let _ = fs::remove_file(&token_file_path);
        return Err(ElevationError::Pipe(
            "worker token file path contains forbidden characters".to_string(),
        ));
    }

    let verb = to_wide_null("runas");
    let exe_str = cli_exe_path.to_string_lossy();
    let exe_wide = to_wide_null(&exe_str);
    let params = format!("--worker-pipe {pipe_name} --worker-token-file \"{token_path_str}\"");
    let params_wide = to_wide_null(&params);

    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe_wide.as_ptr(),
            params_wide.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    } as isize;

    if result <= 32 {
        let _ = fs::remove_file(&token_file_path);
        return Err(ElevationError::UacLaunchFailed(result));
    }

    let io_timeout = action_io_timeout(&action);
    let request = ElevatedWorkerRequest {
        proof: derive_client_proof(&secret, &pipe_name),
        user_context: user_ctx,
        action,
        rollback_session_id,
    };

    let res = exchange_worker_request_over_pipe_with_io_timeout(
        &pipe_name,
        &secret,
        &request,
        PIPE_CONNECT_TIMEOUT,
        io_timeout,
    );
    let _ = fs::remove_file(&token_file_path);
    res
}

fn parse_optional_recovery_key(recovery_key: Option<&str>) -> Result<Option<RecoveryKey>, String> {
    match recovery_key
        .map(str::trim)
        .filter(|trimmed| !trimmed.is_empty())
    {
        Some(raw_key) => {
            let key_buf = Zeroizing::new(raw_key.to_string());
            Ok(Some(
                RecoveryKey::parse(&key_buf).map_err(|e| e.to_string())?,
            ))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn is_elevated_and_current_user_context_smoke_test() {
        let _ = is_elevated();
        let ctx = UserContext::current();
        assert!(!ctx.username.is_empty());
        assert!(!ctx.user_profile.is_empty());
        let sid = ctx.user_sid.expect("current user SID");
        assert!(is_valid_user_sid(&sid));
    }

    #[test]
    fn validates_pipe_names_sids_sddl_and_domain_separated_proofs() {
        assert!(validate_pipe_name("reclaim-worker-abcdef012345").is_ok());
        assert!(validate_pipe_name("..\\bad").is_err());
        assert!(validate_pipe_name("other-pipe").is_err());
        assert!(validate_pipe_name("reclaim-worker-a\\b").is_err());

        assert!(is_valid_user_sid("S-1-5-21-100-200-300-1001"));
        assert!(!is_valid_user_sid("S-1-5-21)(A;;GA;;;WD"));
        assert!(!is_valid_user_sid("IU"));
        assert!(build_token_file_sddl("INVALID").is_err());
        assert!(build_pipe_sddl("INVALID").is_err());

        let token_sddl = build_token_file_sddl("S-1-5-21-100-200-300-1001").expect("token sddl");
        assert!(!token_sddl.contains("GRGW"));
        assert!(token_sddl.contains("(A;;SD;;;S-1-5-21-100-200-300-1001)"));

        let secret = generate_worker_token();
        let pipe = "reclaim-worker-0123456789abcdef";
        let client_proof = derive_client_proof(&secret, pipe);
        let server_proof = derive_server_proof(&secret, pipe);
        assert_eq!(client_proof.len(), 64);
        assert_eq!(server_proof.len(), 64);
        assert_ne!(client_proof, server_proof);
        assert_ne!(client_proof, secret);
        assert_ne!(server_proof, secret);
    }

    #[test]
    fn token_file_restricts_unelevated_read_and_parses_pid_and_deletes() {
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");
        let restricted_path = write_worker_token_file(&secret, &sid).expect("write token file");
        assert!(restricted_path.is_file());

        if !is_elevated() {
            let read_attempt = fs::read(&restricted_path);
            assert!(
                read_attempt.is_err(),
                "unelevated same-user process must not be able to read worker token file"
            );
            fs::remove_file(&restricted_path).expect("parent delete on cleanup");
            assert!(!restricted_path.exists());
        } else {
            let loaded =
                read_and_delete_worker_token_file(&restricted_path).expect("elevated read");
            assert_eq!(loaded.secret, secret);
            assert_eq!(loaded.user_sid, sid);
            assert_eq!(loaded.client_pid, Some(std::process::id()));
            assert!(!restricted_path.exists());
        }

        let tmp = tempdir().expect("tempdir");
        let readable = tmp
            .path()
            .join("reclaim_wtok_0123456789abcdef0123456789abcdef.json");
        let raw = serde_json::to_vec(&WorkerTokenFile {
            secret: secret.clone(),
            user_sid: sid.clone(),
            client_pid: Some(4242),
            client_exe: Some(r"C:\Tools\reclaim.exe".to_string()),
        })
        .expect("ser");
        fs::write(&readable, raw).expect("write");

        let parsed = read_and_delete_worker_token_file(&readable).expect("read and delete");
        assert_eq!(parsed.secret, secret);
        assert_eq!(parsed.user_sid, sid);
        assert_eq!(parsed.client_pid, Some(4242));
        assert!(!readable.exists());
    }

    #[test]
    fn non_token_or_invalid_files_are_not_deleted_by_worker_token_reader() {
        let tmp = tempdir().expect("tempdir");

        let arbitrary = tmp.path().join("important_user_data.txt");
        fs::write(&arbitrary, b"do not delete me").expect("write arbitrary");
        assert!(read_and_delete_worker_token_file(&arbitrary).is_err());
        assert!(arbitrary.is_file());

        let bad_json = tmp
            .path()
            .join("reclaim_wtok_abcdef0123456789abcdef0123456789.json");
        fs::write(&bad_json, b"not valid json").expect("write bad json");
        assert!(read_and_delete_worker_token_file(&bad_json).is_err());
        assert!(bad_json.is_file());

        let bad_secret = tmp
            .path()
            .join("reclaim_wtok_fedcba9876543210fedcba9876543210.json");
        fs::write(
            &bad_secret,
            br#"{"secret":"too_short","user_sid":"S-1-5-21-1-2-3-1001"}"#,
        )
        .expect("write bad secret");
        assert!(read_and_delete_worker_token_file(&bad_secret).is_err());
        assert!(bad_secret.is_file());

        let valid_tok = tmp
            .path()
            .join("reclaim_wtok_11111111111111111111111111111111.json");
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");
        let raw = serde_json::to_vec(&WorkerTokenFile {
            secret,
            user_sid: sid,
            client_pid: Some(std::process::id()),
            client_exe: None,
        })
        .expect("ser");
        fs::write(&valid_tok, raw).expect("write valid");
        assert!(handle_worker_pipe_server("invalid-pipe-name", &valid_tok).is_err());
        assert!(valid_tok.is_file());
    }

    #[test]
    fn named_pipe_server_times_out_when_no_client_connects() {
        let pipe = generate_pipe_name();
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");

        let res = handle_worker_pipe_server_with_client(
            &pipe,
            &secret,
            &sid,
            Some(std::process::id()),
            None,
            Duration::from_millis(120),
            |_| {
                Ok(ElevatedActionOutput {
                    result: serde_json::json!({}),
                    rollback_operations: Vec::new(),
                    rollback_modules: Vec::new(),
                })
            },
        );
        assert!(matches!(res, Err(ElevationError::ConnectTimeout(_))));
    }

    #[test]
    fn named_pipe_verifies_client_pid_and_overrides_spoofed_sid() {
        let pipe = generate_pipe_name();
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");
        let my_pid = std::process::id();

        let server_pipe = pipe.clone();
        let server_secret = secret.clone();
        let server_sid = sid.clone();

        let server_thread = std::thread::spawn(move || {
            handle_worker_pipe_server_with_client(
                &server_pipe,
                &server_secret,
                &server_sid,
                Some(my_pid),
                None,
                Duration::from_secs(5),
                |req| {
                    assert_eq!(
                        req.user_context.user_sid.as_deref(),
                        Some(server_sid.as_str())
                    );
                    Ok(ElevatedActionOutput {
                        result: serde_json::json!({
                            "bound_sid": req.user_context.user_sid,
                        }),
                        rollback_operations: vec![RollbackOperation::DeleteCreatedService {
                            service_name: "GoodbyeDPI".to_string(),
                        }],
                        rollback_modules: Vec::new(),
                    })
                },
            )
        });

        let mut spoofed_ctx = UserContext::current();
        spoofed_ctx.user_sid = Some("S-1-5-21-999-999-999-500".to_string());
        let request = ElevatedWorkerRequest {
            proof: derive_client_proof(&secret, &pipe),
            user_context: spoofed_ctx,
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };

        let response =
            exchange_worker_request_over_pipe(&pipe, &secret, &request, Duration::from_secs(5))
                .expect("named pipe round-trip");

        assert!(response.ok);
        assert_eq!(response.proof, derive_server_proof(&secret, &pipe));
        assert_eq!(response.rollback_operations.len(), 1);
        assert_eq!(
            response
                .result
                .as_ref()
                .and_then(|v| v.get("bound_sid"))
                .and_then(|v| v.as_str()),
            Some(sid.as_str())
        );

        server_thread
            .join()
            .expect("join server")
            .expect("server ok");
    }

    #[test]
    fn named_pipe_rejects_wrong_client_pid_and_mismatched_proofs() {
        let pipe_pid = generate_pipe_name();
        let secret_pid = generate_worker_token();
        let sid = current_user_sid().expect("current SID");

        let sp = pipe_pid.clone();
        let ss = secret_pid.clone();
        let ssid = sid.clone();
        let wrong_pid = std::process::id().wrapping_add(999_999);
        let server_pid_thread = std::thread::spawn(move || {
            handle_worker_pipe_server_with_client(
                &sp,
                &ss,
                &ssid,
                Some(wrong_pid),
                None,
                Duration::from_secs(5),
                |_| {
                    Ok(ElevatedActionOutput {
                        result: serde_json::json!({}),
                        rollback_operations: Vec::new(),
                        rollback_modules: Vec::new(),
                    })
                },
            )
        });

        let req_pid = ElevatedWorkerRequest {
            proof: derive_client_proof(&secret_pid, &pipe_pid),
            user_context: UserContext::current(),
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };
        let _ = exchange_worker_request_over_pipe(
            &pipe_pid,
            &secret_pid,
            &req_pid,
            Duration::from_secs(5),
        );
        let srv_pid_res = server_pid_thread.join().expect("join");
        assert!(matches!(
            srv_pid_res,
            Err(ElevationError::ClientIdentityMismatch(_))
        ));

        let pipe = generate_pipe_name();
        let server_secret = generate_worker_token();
        let bad_secret = generate_worker_token();
        let sp2 = pipe.clone();
        let es2 = server_secret.clone();
        let ssid2 = sid;
        let server_thread = std::thread::spawn(move || {
            handle_worker_pipe_server_with(&sp2, &es2, &ssid2, |_| {
                Ok(ElevatedActionOutput {
                    result: serde_json::json!({}),
                    rollback_operations: Vec::new(),
                    rollback_modules: Vec::new(),
                })
            })
        });

        let request = ElevatedWorkerRequest {
            proof: derive_client_proof(&bad_secret, &pipe),
            user_context: UserContext::current(),
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };

        let client_res =
            exchange_worker_request_over_pipe(&pipe, &bad_secret, &request, Duration::from_secs(5));
        assert!(matches!(client_res, Err(ElevationError::TokenMismatch)));

        let server_res = server_thread.join().expect("join server");
        assert!(matches!(server_res, Err(ElevationError::TokenMismatch)));
    }

    #[test]
    fn validates_local_appdata_and_blocks_admin_paths() {
        assert!(validate_user_local_appdata(r"C:\Windows\System32").is_err());
        assert!(validate_user_local_appdata(r"\\attacker\share\Local").is_err());
        assert!(validate_user_local_appdata(r"C:\Users\tester\..\Windows").is_err());
        assert!(validate_user_local_appdata(r"C:\Users\tester\AppData\Local").is_ok());
    }

    #[test]
    fn validated_reclaim_data_root_rejects_junctions_at_reclaim_rollbacks_and_originals() {
        let tmp = tempdir().expect("tempdir");
        let target_dir = tmp.path().join("redirect_target");
        fs::create_dir_all(&target_dir).expect("mkdir target");

        let local_appdata_1 = tmp.path().join("local1");
        fs::create_dir_all(&local_appdata_1).expect("mkdir local1");
        let reclaim_junc = local_appdata_1.join("Reclaim");
        let mk1 = crate::winutil::system32_command("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &reclaim_junc.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .expect("mklink reclaim");
        assert!(mk1.status.success());

        let mut ctx1 = UserContext::current();
        ctx1.local_appdata = local_appdata_1.to_string_lossy().into_owned();
        assert!(validated_reclaim_data_root(&ctx1).is_err());

        let local_appdata_2 = tmp.path().join("local2");
        let reclaim_real = local_appdata_2.join("Reclaim");
        fs::create_dir_all(&reclaim_real).expect("mkdir reclaim_real");
        let rollbacks_junc = reclaim_real.join("Rollbacks");
        let mk2 = crate::winutil::system32_command("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &rollbacks_junc.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .expect("mklink rollbacks");
        assert!(mk2.status.success());

        let mut ctx2 = UserContext::current();
        ctx2.local_appdata = local_appdata_2.to_string_lossy().into_owned();
        assert!(validated_reclaim_data_root(&ctx2).is_err());

        let local_appdata_3 = tmp.path().join("local3");
        let rb_real = local_appdata_3.join("Reclaim").join("Rollbacks");
        let sess_dir = rb_real.join("sess-1");
        fs::create_dir_all(&sess_dir).expect("mkdir sess");
        let orig_junc = sess_dir.join("originals");
        let mk3 = crate::winutil::system32_command("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &orig_junc.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .expect("mklink originals");
        assert!(mk3.status.success());

        let mut ctx3 = UserContext::current();
        ctx3.local_appdata = local_appdata_3.to_string_lossy().into_owned();
        assert!(validated_reclaim_data_root(&ctx3).is_ok());
        assert!(validate_rollback_session_paths(&rb_real, "sess-1").is_err());
    }

    #[test]
    fn undo_admin_file_ops_enforces_originals_containment_and_restores_valid_backup() {
        let tmp = tempdir().expect("tempdir");
        let rb_root = tmp.path().join("Rollbacks");
        let originals = rb_root.join("sess-1").join("originals");
        fs::create_dir_all(&originals).expect("mkdir originals");

        let target_file = tmp.path().join("target.ini");
        fs::write(&target_file, b"new-content").expect("write target");
        let valid_backup = originals.join("orig-1");
        fs::write(&valid_backup, b"old-content").expect("write backup");

        let outside_backup = tmp.path().join("outside.txt");
        fs::write(&outside_backup, b"evil").expect("write outside");

        let ops = vec![
            RollbackOperation::RestoreOverwrittenFile {
                target_path: target_file.to_string_lossy().into_owned(),
                backup_copy_path: valid_backup.to_string_lossy().into_owned(),
            },
            RollbackOperation::RestoreOverwrittenFile {
                target_path: target_file.to_string_lossy().into_owned(),
                backup_copy_path: outside_backup.to_string_lossy().into_owned(),
            },
        ];

        let sid = current_user_sid();
        let (applied, errors) =
            execute_admin_file_undo_ops(&rb_root, "sess-1", &ops, sid.as_deref()).expect("undo");
        assert_eq!(applied, 1);
        assert_eq!(errors.len(), 1);
        assert_eq!(fs::read(&target_file).expect("read target"), b"old-content");
    }

    #[test]
    fn undo_admin_file_ops_rejects_junction_originals_and_cross_user_hku_ops() {
        let tmp = tempdir().expect("tempdir");
        let rb_root = tmp.path().join("Rollbacks");
        let session_dir = rb_root.join("sess-junc");
        fs::create_dir_all(&session_dir).expect("mkdir session");

        let secret_dir = tmp.path().join("secret_source");
        fs::create_dir_all(&secret_dir).expect("mkdir secret");
        let secret_file = secret_dir.join("priv.txt");
        fs::write(&secret_file, b"sensitive").expect("write secret");

        let originals_junction = session_dir.join("originals");
        let mklink = crate::winutil::system32_command("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &originals_junction.to_string_lossy(),
                &secret_dir.to_string_lossy(),
            ])
            .output()
            .expect("mklink");
        assert!(mklink.status.success());

        let target_file = tmp.path().join("exfil.txt");
        let ops = vec![
            RollbackOperation::RestoreOverwrittenFile {
                target_path: target_file.to_string_lossy().into_owned(),
                backup_copy_path: originals_junction
                    .join("priv.txt")
                    .to_string_lossy()
                    .into_owned(),
            },
            RollbackOperation::RestoreRegistryValue {
                key_path: "HKU\\S-1-5-18\\Environment".to_string(),
                value_name: "CUSTOM_VAR".to_string(),
                previous_data: Some("evil".to_string()),
                previous_type: Some("REG_SZ".to_string()),
            },
            RollbackOperation::RestoreRegistryValue {
                key_path: "HKU\\S-1-5-21-999-999-999-1002\\Environment".to_string(),
                value_name: "CUSTOM_VAR".to_string(),
                previous_data: Some("evil".to_string()),
                previous_type: Some("REG_SZ".to_string()),
            },
        ];

        let (applied, errors) = execute_admin_file_undo_ops(
            &rb_root,
            "sess-junc",
            &ops,
            Some("S-1-5-21-100-200-300-1001"),
        )
        .expect("undo");
        assert_eq!(applied, 0);
        assert_eq!(errors.len(), 3);
        assert!(!target_file.exists());
    }

    #[test]
    fn companion_client_exe_resolution_rejects_arbitrary_basename_fallback() {
        let tmp = tempdir().expect("tempdir");
        let worker_dir = tmp.path().join("standalone");
        fs::create_dir_all(&worker_dir).expect("mkdir standalone");
        let worker_exe = worker_dir.join("reclaim-cli.exe");
        fs::write(&worker_exe, b"stub").expect("write worker");

        let attacker_dir = tmp.path().join("attacker");
        fs::create_dir_all(&attacker_dir).expect("mkdir attacker");
        let fake_reclaim = attacker_dir.join("reclaim.exe");
        let fake_cli = attacker_dir.join("reclaim-cli.exe");
        fs::write(&fake_reclaim, b"evil").expect("write fake reclaim");
        fs::write(&fake_cli, b"evil").expect("write fake cli");

        assert_eq!(
            resolve_expected_companion_client_exe_for(
                &worker_exe,
                Some(&fake_reclaim.to_string_lossy())
            ),
            None
        );
        assert_eq!(
            resolve_expected_companion_client_exe_for(
                &worker_exe,
                Some(&fake_cli.to_string_lossy())
            ),
            None
        );

        let sibling_reclaim = worker_dir.join("reclaim.exe");
        fs::write(&sibling_reclaim, b"gui").expect("write sibling");
        assert_eq!(
            resolve_expected_companion_client_exe_for(
                &worker_exe,
                Some(&fake_reclaim.to_string_lossy())
            ),
            Some(
                normalize_windows_absolute_path(&sibling_reclaim)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            )
        );

        let bundle_root = tmp.path().join("bundle");
        let binaries_dir = bundle_root.join("binaries");
        fs::create_dir_all(&binaries_dir).expect("mkdir binaries");
        let bundled_worker = binaries_dir.join("reclaim-cli.exe");
        let parent_reclaim = bundle_root.join("reclaim.exe");
        fs::write(&bundled_worker, b"worker").expect("write bundled worker");
        fs::write(&parent_reclaim, b"gui").expect("write parent gui");
        assert_eq!(
            resolve_expected_companion_client_exe_for(
                &bundled_worker,
                Some(&fake_reclaim.to_string_lossy())
            ),
            Some(
                normalize_windows_absolute_path(&parent_reclaim)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            )
        );

        #[cfg(debug_assertions)]
        {
            let deps_dir = worker_dir.join("deps");
            fs::create_dir_all(&deps_dir).expect("mkdir deps");
            let e2e_inside = deps_dir.join("cli_e2e-deadbeef.exe");
            let e2e_outside = attacker_dir.join("cli_e2e-deadbeef.exe");
            fs::write(&e2e_inside, b"test").expect("write e2e inside");
            fs::write(&e2e_outside, b"evil").expect("write e2e outside");
            assert_eq!(
                resolve_expected_companion_client_exe_for(
                    &worker_exe,
                    Some(&e2e_inside.to_string_lossy())
                ),
                Some(
                    normalize_windows_absolute_path(&e2e_inside)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                )
            );
            assert_eq!(
                resolve_expected_companion_client_exe_for(
                    &worker_exe,
                    Some(&e2e_outside.to_string_lossy())
                ),
                Some(
                    normalize_windows_absolute_path(&sibling_reclaim)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                )
            );
        }
    }

    #[test]
    fn ping_does_not_create_orphaned_rollback_sessions() {
        let tmp = tempdir().expect("tempdir");
        let mut ctx = UserContext::current();
        ctx.local_appdata = tmp.path().to_string_lossy().into_owned();
        let req = ElevatedWorkerRequest {
            proof: "0".repeat(64),
            user_context: ctx,
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };
        let out = execute_builtin_elevated_action(&req).expect("ping");
        assert!(out.rollback_operations.is_empty());
        assert!(!tmp.path().join("Reclaim").join("Rollbacks").exists());
    }

    #[test]
    fn token_sddl_restricts_owner_rights_and_rejects_unsafe_token_paths() {
        let token_sddl = build_token_file_sddl("S-1-5-21-100-200-300-1001").expect("token sddl");
        assert!(token_sddl.contains("(A;;SD;;;OW)"));

        assert!(read_and_delete_worker_token_file(Path::new(r"\\server\share\tok.json")).is_err());

        let tmp = tempdir().expect("tempdir");
        assert!(read_and_delete_worker_token_file(tmp.path()).is_err());
    }

    #[test]
    fn named_pipe_rejects_wrong_client_exe_even_without_pid_and_times_out_hung_server() {
        let pipe = generate_pipe_name();
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");

        let sp = pipe.clone();
        let ss = secret.clone();
        let ssid = sid.clone();
        let server_thread = std::thread::spawn(move || {
            handle_worker_pipe_server_with_client(
                &sp,
                &ss,
                &ssid,
                None,
                Some(r"C:\NonExistent\definitely_not_me.exe"),
                Duration::from_secs(5),
                |_| {
                    Ok(ElevatedActionOutput {
                        result: serde_json::json!({}),
                        rollback_operations: Vec::new(),
                        rollback_modules: Vec::new(),
                    })
                },
            )
        });

        let req = ElevatedWorkerRequest {
            proof: derive_client_proof(&secret, &pipe),
            user_context: UserContext::current(),
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };
        let _ = exchange_worker_request_over_pipe(&pipe, &secret, &req, Duration::from_secs(2));
        let srv_res = server_thread.join().expect("join server");
        assert!(matches!(
            srv_res,
            Err(ElevationError::ClientIdentityMismatch(_))
        ));

        let hung_pipe = generate_pipe_name();
        let hung_full = validate_pipe_name(&hung_pipe).expect("pipe");
        let sddl = build_pipe_sddl(&sid).expect("sddl");
        let sd_guard = allocate_sd(&sddl).expect("sd");
        let wide = to_wide_null(&hung_full);
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let raw_handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                &sa,
            )
        };
        assert!(!raw_handle.is_null() && raw_handle != INVALID_HANDLE_VALUE);
        let raw_handle_usize = raw_handle as usize;
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let hung_server = std::thread::spawn(move || {
            let guard = HandleGuard(raw_handle_usize as HANDLE);
            let _ = connect_pipe_with_timeout(guard.0, "hung", Duration::from_secs(2));
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(guard);
        });

        let hung_req = ElevatedWorkerRequest {
            proof: derive_client_proof(&secret, &hung_pipe),
            user_context: UserContext::current(),
            action: ElevatedAction::Ping,
            rollback_session_id: None,
        };
        let client_res = exchange_worker_request_over_pipe(
            &hung_pipe,
            &secret,
            &hung_req,
            Duration::from_millis(150),
        );
        let _ = release_tx.send(());
        assert!(matches!(client_res, Err(ElevationError::ConnectTimeout(_))));
        hung_server.join().expect("join hung server");
    }

    #[test]
    fn parse_optional_recovery_key_treats_blank_and_whitespace_as_none() {
        assert!(parse_optional_recovery_key(None).expect("none").is_none());
        assert!(parse_optional_recovery_key(Some(""))
            .expect("empty")
            .is_none());
        assert!(parse_optional_recovery_key(Some("   \t\r\n  "))
            .expect("whitespace")
            .is_none());
        let generated = RecoveryKey::generate();
        let formatted = generated.formatted();
        assert!(
            parse_optional_recovery_key(Some(&format!("  {formatted}  ")))
                .expect("valid")
                .is_some()
        );
        assert!(parse_optional_recovery_key(Some("not-a-valid-key")).is_err());
    }

    #[test]
    fn approved_elevated_restore_targets_block_system32_startup_and_admin_rollbacks() {
        let ctx = UserContext::current();
        for blocked in [
            r"C:\Windows\System32\evil.dll",
            r"C:\Windows\SysWOW64\evil.dll",
            r"C:\Windows\explorer.exe",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk",
            r"C:\ProgramData\Reclaim\Rollbacks\sess-1\rollback.json",
            r"C:\UnapprovedRoot\file.txt",
        ] {
            assert!(
                !is_approved_elevated_restore_target(Path::new(blocked), &ctx),
                "expected blocked elevated target: {blocked}"
            );
        }

        for allowed in [
            r"C:\Windows\System32\drivers\etc\hosts",
            r"C:\Windows\System32\spool\drivers\color\custom.icm",
            r"C:\Program Files\WinRAR\rarreg.key",
            r"C:\ProgramData\Windhawk\settings.ini",
        ] {
            assert!(
                is_approved_elevated_restore_target(Path::new(allowed), &ctx),
                "expected allowed elevated target: {allowed}"
            );
        }
    }

    #[test]
    fn elevated_worker_rejects_user_scoped_packages_and_missing_client_pid_token() {
        let req = ElevatedWorkerRequest {
            proof: "0".repeat(64),
            user_context: UserContext::current(),
            action: ElevatedAction::InstallElevatedPackages {
                packages: vec![PackageEntry {
                    id: "ripgrep".to_string(),
                    name: "ripgrep".to_string(),
                    version: None,
                    source: reclaim_core::models::PackageSource::Scoop,
                    selected: true,
                    requires_admin: true,
                }],
                include_runtimes: false,
            },
            rollback_session_id: None,
        };
        assert!(execute_builtin_elevated_action(&req).is_err());

        let tmp = tempdir().expect("tempdir");
        let no_pid_tok = tmp
            .path()
            .join("reclaim_wtok_22222222222222222222222222222222.json");
        let secret = generate_worker_token();
        let sid = current_user_sid().expect("current SID");
        let raw = serde_json::to_vec(&WorkerTokenFile {
            secret,
            user_sid: sid,
            client_pid: None,
            client_exe: None,
        })
        .expect("ser");
        fs::write(&no_pid_tok, raw).expect("write token");
        assert!(matches!(
            read_validated_worker_token_file_and_delete(&no_pid_tok, true),
            Err(ElevationError::ClientIdentityMismatch(_))
        ));
        assert!(no_pid_tok.is_file());

        assert!(is_token_owner_sid_allowed(
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001"
        ));
        assert!(!is_token_owner_sid_allowed(
            "S-1-5-21-1-2-3-1002",
            "S-1-5-21-1-2-3-1001"
        ));
    }

    #[test]
    fn handle_bound_undo_deletes_readonly_file_and_empty_dir() {
        let tmp = tempdir().expect("tempdir");
        let rb_root = tmp.path().join("Rollbacks");
        fs::create_dir_all(rb_root.join("sess-del").join("originals")).expect("mkdir originals");

        let sub_dir = tmp.path().join("created_dir");
        fs::create_dir_all(&sub_dir).expect("mkdir sub");
        let created_file = sub_dir.join("readonly.txt");
        fs::write(&created_file, b"hello").expect("write");
        let mut perms = fs::metadata(&created_file).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&created_file, perms).expect("set readonly");

        let ops = vec![
            RollbackOperation::DeleteCreatedDir {
                path: sub_dir.to_string_lossy().into_owned(),
            },
            RollbackOperation::DeleteCreatedFile {
                path: created_file.to_string_lossy().into_owned(),
            },
        ];
        let (applied, errors) =
            execute_admin_file_undo_ops(&rb_root, "sess-del", &ops, None).expect("undo");
        assert_eq!(applied, 2);
        assert!(errors.is_empty());
        assert!(!created_file.exists());
        assert!(!sub_dir.exists());
    }
}
