use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

use crate::winutil::{to_wide_null, wide_slice_to_string};

pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
pub const CLOUD_ONLY_ATTRIBUTE_MASK: u32 =
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub app_name: String,
    pub service_short_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
}

pub fn has_cloud_only_attributes(attributes: u32) -> bool {
    (attributes & CLOUD_ONLY_ATTRIBUTE_MASK) != 0
}

pub fn is_cloud_only_file(path: &Path) -> bool {
    let long_path = reclaim_core::path_safety::windows_long_path(path);
    match fs::symlink_metadata(&long_path) {
        Ok(meta) => meta.is_file() && has_cloud_only_attributes(meta.file_attributes()),
        Err(_) => false,
    }
}

struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        unsafe {
            RmEndSession(self.0);
        }
    }
}

struct SnapshotGuard(HANDLE);

impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn detect_locking_processes(path: &Path) -> Vec<LockingProcess> {
    let mut session_handle: u32 = 0;
    let mut session_key = vec![0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    let start_rc = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if start_rc != ERROR_SUCCESS {
        return Vec::new();
    }
    let _guard = RmSessionGuard(session_handle);

    let wide_path = to_wide_null(&path.as_os_str().to_string_lossy());
    let files = [wide_path.as_ptr()];

    let reg_rc = unsafe {
        RmRegisterResources(
            session_handle,
            files.len() as u32,
            files.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_rc != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    let mut rc = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    if rc == ERROR_SUCCESS || needed == 0 {
        return Vec::new();
    }

    let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
    let mut attempts = 0usize;
    while rc == ERROR_MORE_DATA && attempts < 5 {
        attempts += 1;
        let alloc = (needed as usize).saturating_add(4);
        infos = vec![unsafe { std::mem::zeroed::<RM_PROCESS_INFO>() }; alloc];
        count = alloc as u32;
        rc = unsafe {
            RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
    }

    if rc != ERROR_SUCCESS {
        return Vec::new();
    }

    infos
        .into_iter()
        .take(count as usize)
        .map(|info| {
            let app_name = wide_slice_to_string(&info.strAppName);
            let svc = wide_slice_to_string(&info.strServiceShortName);
            LockingProcess {
                pid: info.Process.dwProcessId,
                app_name,
                service_short_name: if svc.is_empty() { None } else { Some(svc) },
            }
        })
        .collect()
}

pub fn list_running_processes() -> Vec<RunningProcess> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let _guard = SnapshotGuard(snapshot);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut results = Vec::new();
    if unsafe { Process32FirstW(snapshot, &mut entry) } == 0 {
        return results;
    }

    loop {
        let name = wide_slice_to_string(&entry.szExeFile);
        if !name.is_empty() {
            results.push(RunningProcess {
                pid: entry.th32ProcessID,
                name,
            });
        }
        if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
            break;
        }
    }

    results
}

fn process_name_matches(running_name: &str, query: &str) -> bool {
    let running_lower = running_name.trim().to_ascii_lowercase();
    let query_lower = query.trim().to_ascii_lowercase();
    if running_lower.is_empty() || query_lower.is_empty() {
        return false;
    }
    if running_lower == query_lower {
        return true;
    }
    let running_stem = running_lower.strip_suffix(".exe").unwrap_or(&running_lower);
    let query_stem = query_lower.strip_suffix(".exe").unwrap_or(&query_lower);
    !running_stem.is_empty() && running_stem == query_stem
}

pub fn find_running_processes(process_names: &[String]) -> Vec<RunningProcess> {
    if process_names.is_empty() {
        return Vec::new();
    }
    list_running_processes()
        .into_iter()
        .filter(|proc_info| {
            process_names
                .iter()
                .any(|target| process_name_matches(&proc_info.name, target))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cloud_only_attribute_bitmask_detects_all_placeholder_flags() {
        assert_eq!(CLOUD_ONLY_ATTRIBUTE_MASK, 0x0044_1000);
        assert!(!has_cloud_only_attributes(0));
        assert!(!has_cloud_only_attributes(0x0000_0020));
        assert!(has_cloud_only_attributes(FILE_ATTRIBUTE_OFFLINE));
        assert!(has_cloud_only_attributes(FILE_ATTRIBUTE_RECALL_ON_OPEN));
        assert!(has_cloud_only_attributes(
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
        assert!(has_cloud_only_attributes(
            0x0000_0020 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
    }

    #[test]
    fn regular_local_temp_file_is_not_cloud_only_and_not_locked() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("local.txt");
        fs::write(&file, b"hello").expect("write file");

        assert!(!is_cloud_only_file(&file));
        let lockers = detect_locking_processes(&file);
        assert!(lockers.is_empty());
    }

    #[test]
    fn process_name_matching_handles_exe_suffix_and_case() {
        assert!(process_name_matches("Discord.exe", "discord.exe"));
        assert!(process_name_matches("Discord.exe", "discord"));
        assert!(process_name_matches("brave.EXE", "Brave.exe"));
        assert!(process_name_matches("Obs64.Exe", "obs64"));
        assert!(process_name_matches("obs64", "Obs64.Exe"));
        assert!(process_name_matches("DISCORD.EXE", "discord.exe"));
        assert!(!process_name_matches("explorer.exe", "brave.exe"));
    }

    #[test]
    fn list_running_processes_finds_current_system_processes() {
        let running = list_running_processes();
        assert!(!running.is_empty());
    }

    #[test]
    fn cloud_only_detection_handles_long_paths_and_ignores_directories() {
        use windows_sys::Win32::Storage::FileSystem::SetFileAttributesW;

        let dir = tempdir().expect("tempdir");

        let marked_dir = dir.path().join("cloud_folder");
        fs::create_dir(&marked_dir).expect("create dir");
        let wide_dir = to_wide_null(
            &reclaim_core::path_safety::windows_long_path(&marked_dir).to_string_lossy(),
        );
        let dir_attrs = fs::symlink_metadata(&marked_dir)
            .expect("dir meta")
            .file_attributes();
        let set_dir_ok =
            unsafe { SetFileAttributesW(wide_dir.as_ptr(), dir_attrs | FILE_ATTRIBUTE_OFFLINE) };
        assert_ne!(set_dir_ok, 0);
        assert!(
            (fs::symlink_metadata(&marked_dir)
                .expect("dir meta after")
                .file_attributes()
                & FILE_ATTRIBUTE_OFFLINE)
                != 0
        );
        assert!(!is_cloud_only_file(&marked_dir));

        let mut deep_dir = dir.path().to_path_buf();
        for i in 0..8 {
            deep_dir.push(format!("onedrive_long_segment_{i:02}_aaaaaaaaaa"));
        }
        let long_logical_file = deep_dir.join("placeholder_document.docx");
        assert!(long_logical_file.to_string_lossy().len() > 260);
        let long_extended_dir = reclaim_core::path_safety::windows_long_path(&deep_dir);
        let long_extended_file = reclaim_core::path_safety::windows_long_path(&long_logical_file);
        fs::create_dir_all(&long_extended_dir).expect("create deep dir");
        fs::write(&long_extended_file, b"stub").expect("write deep file");
        assert!(!is_cloud_only_file(&long_logical_file));

        let wide_file = to_wide_null(&long_extended_file.to_string_lossy());
        let file_attrs = fs::symlink_metadata(&long_extended_file)
            .expect("file meta")
            .file_attributes();
        let set_file_ok =
            unsafe { SetFileAttributesW(wide_file.as_ptr(), file_attrs | FILE_ATTRIBUTE_OFFLINE) };
        assert_ne!(set_file_ok, 0);
        assert!(is_cloud_only_file(&long_logical_file));
    }
}
