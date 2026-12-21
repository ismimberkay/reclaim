use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use rand::rngs::OsRng;
use rand::RngCore;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FindClose, FindFirstFileW, FlushFileBuffers, WriteFile,
    CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

pub struct HandleGuard(pub HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub struct LocalFreeGuard(pub *mut c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn allocate_security_descriptor(sddl: &str) -> Result<LocalFreeGuard, u32> {
    let wide = to_wide_null(sddl);
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd_ptr.is_null() {
        return Err(unsafe { GetLastError() });
    }
    Ok(LocalFreeGuard(sd_ptr))
}

pub fn owner_admin_sddl(user_sid: Option<&str>) -> String {
    match user_sid {
        Some(sid) if crate::elevation::is_valid_user_sid(sid) => {
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
        }
        _ => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string(),
    }
}

pub fn system32_dir() -> PathBuf {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    }
    if len >= buf.len() {
        let mut big = vec![0u16; len + 1];
        let len2 = unsafe { GetSystemDirectoryW(big.as_mut_ptr(), big.len() as u32) } as usize;
        if len2 > 0 && len2 < big.len() {
            return PathBuf::from(String::from_utf16_lossy(&big[..len2]));
        }
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root).join("System32")
}

pub fn system32_exe(name: &str) -> PathBuf {
    system32_dir().join(name)
}

pub fn powershell_exe() -> PathBuf {
    system32_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn system_command(exe_path: &Path) -> Command {
    let mut cmd = Command::new(exe_path);
    cmd.env("NoDefaultCurrentDirectoryInExePath", "1");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub fn system32_command(exe_name: &str) -> Command {
    system_command(&system32_exe(exe_name))
}

pub fn powershell_command() -> Command {
    system_command(&powershell_exe())
}

pub fn command_without_cwd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env("NoDefaultCurrentDirectoryInExePath", "1");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[link(name = "kernel32")]
extern "system" {
    fn ExpandEnvironmentStringsW(lp_src: *const u16, lp_dst: *mut u16, n_size: u32) -> u32;
}

pub fn expand_windows_env_vars(raw: &str) -> String {
    if raw.is_empty() || !raw.contains('%') {
        return raw.to_string();
    }
    let wide_src = to_wide_null(raw);
    let needed = unsafe { ExpandEnvironmentStringsW(wide_src.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return raw.to_string();
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(wide_src.as_ptr(), buf.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return raw.to_string();
    }
    wide_slice_to_string(&buf[..written as usize])
}

pub fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::{Output, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stdout_tx.send(buf);
    });

    let (stderr_tx, stderr_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stderr_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_default();
                let stderr = stderr_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_default();
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("command timed out after {timeout:?}"),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(15)));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }
    }
}

pub fn is_symlink_or_junction_dir(path: &Path) -> bool {
    let extended = reclaim_core::path_safety::windows_long_path(path);
    let raw = extended.to_string_lossy();
    let trimmed = raw.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return false;
    }
    let wide = to_wide_null(trimmed);
    let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut find_data) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    unsafe {
        FindClose(handle);
    }
    let is_dir = (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    let is_reparse = (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if !is_dir || !is_reparse {
        return false;
    }
    find_data.dwReserved0 == IO_REPARSE_TAG_SYMLINK
        || find_data.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT
}

pub fn write_file_exclusively_restricted(
    path: &Path,
    contents: &[u8],
    sddl: &str,
) -> std::io::Result<()> {
    let sd_guard = allocate_security_descriptor(sddl)
        .map_err(|code| std::io::Error::from_raw_os_error(code as i32))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: 0,
    };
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
        return Err(std::io::Error::last_os_error());
    }
    let guard = HandleGuard(handle);

    let mut remaining = contents;
    while !remaining.is_empty() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                guard.0,
                remaining.as_ptr(),
                remaining.len().min(u32::MAX as usize) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            drop(guard);
            let _ = fs::remove_file(path);
            return Err(err);
        }
        remaining = &remaining[written as usize..];
    }
    unsafe {
        FlushFileBuffers(guard.0);
    }
    Ok(())
}

pub struct ExclusiveTempDir {
    path: PathBuf,
}

impl ExclusiveTempDir {
    pub fn create(prefix: &str) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let mut rand_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut rand_bytes);
            let candidate = base.join(format!("{prefix}_{}", hex::encode(rand_bytes)));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate exclusive temp directory",
        ))
    }

    pub fn create_restricted(prefix: &str) -> std::io::Result<Self> {
        let user_sid = crate::elevation::current_user_sid();
        let sddl = owner_admin_sddl(user_sid.as_deref());
        let sd_guard = allocate_security_descriptor(&sddl)
            .map_err(|code| std::io::Error::from_raw_os_error(code as i32))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let mut rand_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut rand_bytes);
            let candidate = base.join(format!("{prefix}_{}", hex::encode(rand_bytes)));
            let wide = to_wide_null(&candidate.to_string_lossy());
            let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
            if ok != 0 {
                return Ok(Self { path: candidate });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(err);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate restricted temp directory",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ExclusiveTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct ExclusiveTempFile {
    path: PathBuf,
}

impl ExclusiveTempFile {
    pub fn create_with_contents(prefix: &str, ext: &str, contents: &[u8]) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let mut bytes = [0u8; 16];
            OsRng.fill_bytes(&mut bytes);
            let candidate = base.join(format!("{prefix}_{}.{ext}", hex::encode(bytes)));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut file) => {
                    if let Err(err) = file.write_all(contents) {
                        drop(file);
                        let _ = fs::remove_file(&candidate);
                        return Err(err);
                    }
                    return Ok(Self { path: candidate });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create exclusive temp file",
        ))
    }

    pub fn create_restricted_with_contents(
        prefix: &str,
        ext: &str,
        contents: &[u8],
    ) -> std::io::Result<Self> {
        let user_sid = crate::elevation::current_user_sid();
        let sddl = owner_admin_sddl(user_sid.as_deref());
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let mut bytes = [0u8; 16];
            OsRng.fill_bytes(&mut bytes);
            let candidate = base.join(format!("{prefix}_{}.{ext}", hex::encode(bytes)));
            match write_file_exclusively_restricted(&candidate, contents, &sddl) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create restricted temp file",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ExclusiveTempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_system32_executables_and_powershell_to_existing_files() {
        let sys32 = system32_dir();
        assert!(sys32.is_dir());
        assert!(system32_exe("sc.exe").is_file());
        assert!(system32_exe("schtasks.exe").is_file());
        assert!(system32_exe("netsh.exe").is_file());
        assert!(system32_exe("where.exe").is_file());
        assert!(powershell_exe().is_file());
    }

    #[test]
    fn restricted_temp_dir_and_file_are_created_and_cleaned_up() {
        let dir_path;
        {
            let dir = ExclusiveTempDir::create_restricted("reclaim_ut").expect("temp dir");
            dir_path = dir.path().to_path_buf();
            assert!(dir_path.is_dir());
        }
        assert!(!dir_path.exists());

        let file_path;
        {
            let f = ExclusiveTempFile::create_restricted_with_contents(
                "reclaim_uf",
                "txt",
                b"secret-test",
            )
            .expect("temp file");
            file_path = f.path().to_path_buf();
            assert!(file_path.is_file());
            assert_eq!(fs::read(&file_path).expect("read"), b"secret-test");
        }
        assert!(!file_path.exists());
    }

    #[test]
    fn expands_windows_environment_variables() {
        let expanded = expand_windows_env_vars("%SystemRoot%\\System32");
        assert!(!expanded.contains("%SystemRoot%"));
        assert!(expanded.to_ascii_lowercase().ends_with("system32"));
    }

    #[test]
    fn expand_windows_env_vars_preserves_unmatched_percent_and_double_percent() {
        let sys_root = std::env::var("SystemRoot").expect("SystemRoot set on Windows");
        let mixed = expand_windows_env_vars("50% done %SystemRoot%\\test");
        assert_eq!(mixed, format!("50% done {sys_root}\\test"));

        assert_eq!(expand_windows_env_vars("a%%b"), "a%%b");

        let appdata = std::env::var("APPDATA").expect("APPDATA set on Windows");
        assert_eq!(
            expand_windows_env_vars("%APPDATA%\\Reclaim"),
            format!("{appdata}\\Reclaim")
        );
    }

    #[test]
    fn run_command_with_timeout_captures_output_and_kills_hung_process() {
        let mut ok_cmd = system32_command("cmd.exe");
        ok_cmd.args(["/C", "echo", "reclaim-timeout-ok"]);
        let out = run_command_with_timeout(&mut ok_cmd, std::time::Duration::from_secs(5))
            .expect("fast command should succeed");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("reclaim-timeout-ok"));

        let mut slow_cmd = system32_command("ping.exe");
        slow_cmd.args(["-n", "20", "127.0.0.1"]);
        let start = std::time::Instant::now();
        let err = run_command_with_timeout(&mut slow_cmd, std::time::Duration::from_millis(150))
            .expect_err("hung command should time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn is_symlink_or_junction_dir_handles_long_paths_over_260_chars() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("target");
        fs::create_dir_all(&target).expect("mkdir target");

        let mut deep = tmp.path().to_path_buf();
        for seg in ["a", "b", "c", "d", "e"] {
            deep = deep.join(seg.repeat(55));
        }
        let regular_dir = deep.join("regular_dir");
        let junc_path = deep.join("long_junc");
        assert!(junc_path.to_string_lossy().len() > 260);

        let ext_regular = reclaim_core::path_safety::windows_long_path(&regular_dir);
        fs::create_dir_all(&ext_regular).expect("mkdir deep regular dir");
        assert!(!is_symlink_or_junction_dir(&regular_dir));

        let ext_junc = reclaim_core::path_safety::windows_long_path(&junc_path);
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &ext_junc.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .expect("run mklink");
        assert!(
            status.status.success(),
            "mklink failed: {} {}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );

        assert!(is_symlink_or_junction_dir(&junc_path));
        let _ = fs::remove_dir(&ext_junc);
    }
}
