use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use walkdir::WalkDir;

use crate::crypto::{replace_file_atomically, temp_sibling_path};

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

pub const MAX_VAULT_HEADER_BYTES: u64 = 64 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_METADATA_ARTIFACT_BYTES: u64 = 32 * 1024 * 1024;

pub const PRESERVED_WIN32_FILE_ATTRIBUTES_MASK: u32 =
    0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0020;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00b9}",
    "COM\u{00b2}",
    "COM\u{00b3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00b9}",
    "LPT\u{00b2}",
    "LPT\u{00b3}",
];

#[derive(Debug)]
pub enum ContainedPathError {
    Missing,
    Unsafe(String),
    Io(std::io::Error),
}

pub fn is_symlink_or_junction_reparse_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT
}

#[cfg(windows)]
pub fn windows_long_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }
    if raw.encode_utf16().count() < 240 {
        return path.to_path_buf();
    }
    to_windows_extended_if_drive_anchored(path)
}

#[cfg(not(windows))]
pub fn windows_long_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
pub(crate) fn to_windows_extended_if_drive_anchored(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }
    if !is_drive_anchored_windows_path(&raw) {
        return path.to_path_buf();
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(r"\"),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    let norm_str = normalized.to_string_lossy().replace('/', "\\");
    PathBuf::from(format!(r"\\?\{norm_str}"))
}

#[cfg(not(windows))]
pub(crate) fn to_windows_extended_if_drive_anchored(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
pub(crate) fn strip_windows_extended_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        if is_drive_anchored_windows_path(stripped) {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(not(windows))]
pub(crate) fn strip_windows_extended_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
pub(crate) fn clear_readonly_attribute(path: &Path) -> Option<u32> {
    clear_blocking_attributes(path, 0x0000_0001)
}

#[cfg(windows)]
pub(crate) fn clear_blocking_overwrite_attributes(path: &Path) -> Option<u32> {
    // Clear READONLY | HIDDEN | SYSTEM so MoveFileExW can atomically replace protected files
    clear_blocking_attributes(path, 0x0000_0001 | 0x0000_0002 | 0x0000_0004)
}

#[cfg(windows)]
fn clear_blocking_attributes(path: &Path, mask_to_clear: u32) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;

    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
    }

    let ext = windows_long_path(path);
    let wide: Vec<u16> = ext
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES || (attrs & mask_to_clear) == 0 {
        return None;
    }
    let cleared = attrs & !mask_to_clear;
    let to_set = if cleared == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        cleared
    };
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), to_set) };
    if ok != 0 {
        Some(attrs)
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn restore_file_attributes(path: &Path, attrs: u32) {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
    }

    let ext = windows_long_path(path);
    let wide: Vec<u16> = ext
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        SetFileAttributesW(wide.as_ptr(), attrs);
    }
}

#[cfg(not(windows))]
pub(crate) fn clear_readonly_attribute(_path: &Path) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn get_win32_file_attributes(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;

    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
    }

    let ext = windows_long_path(path);
    let wide: Vec<u16> = ext
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        None
    } else {
        Some(attrs & PRESERVED_WIN32_FILE_ATTRIBUTES_MASK)
    }
}

#[cfg(not(windows))]
pub fn get_win32_file_attributes(_path: &Path) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn set_win32_file_attributes(path: &Path, attrs: u32) {
    use std::os::windows::ffi::OsStrExt;

    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
    }

    let masked = attrs & PRESERVED_WIN32_FILE_ATTRIBUTES_MASK;
    let to_apply = if masked == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        masked
    };
    let ext = windows_long_path(path);
    let wide: Vec<u16> = ext
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        SetFileAttributesW(wide.as_ptr(), to_apply);
    }
}

#[cfg(not(windows))]
pub fn set_win32_file_attributes(_path: &Path, _attrs: u32) {}

pub(crate) fn clear_readonly_recursively(root: &Path) {
    let walk_root = to_windows_extended_if_drive_anchored(root);
    let walker = WalkDir::new(&walk_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() && is_reparse_point_dir(e.path()) {
                return false;
            }
            true
        });
    for entry in walker.flatten() {
        let _ = clear_readonly_attribute(entry.path());
    }
    let _ = clear_readonly_attribute(root);
}

#[cfg(windows)]
fn query_windows_find_attrs_and_tag(path: &Path) -> Option<(u32, u32)> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> *mut c_void;
        fn FindClose(h_find_file: *mut c_void) -> i32;
    }

    let ext = windows_long_path(path);
    let raw = ext.to_string_lossy();
    let trimmed = raw.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return None;
    }
    let wide: Vec<u16> = Path::new(trimmed)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut find_data: Win32FindDataW = unsafe { std::mem::zeroed() };
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut find_data) };
    let invalid = (-1isize) as *mut c_void;
    if handle.is_null() || handle == invalid {
        return None;
    }
    unsafe {
        FindClose(handle);
    }
    Some((find_data.dw_file_attributes, find_data.dw_reserved0))
}

#[cfg(windows)]
pub fn is_reparse_point_metadata(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub fn is_reparse_point_metadata(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

pub fn is_symlink_or_reparse_dir(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.is_dir() && is_reparse_point_metadata(meta))
}

#[cfg(windows)]
pub fn is_symlink_or_junction_path(path: &Path, meta: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if !is_reparse_point_metadata(meta) {
        return false;
    }
    if let Some((attrs, tag)) = query_windows_find_attrs_and_tag(path) {
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && is_symlink_or_junction_reparse_tag(tag);
    }
    meta.file_type().is_symlink()
}

#[cfg(not(windows))]
pub fn is_symlink_or_junction_path(_path: &Path, meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
pub fn is_reparse_point_dir(path: &Path) -> bool {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if let Some((attrs, tag)) = query_windows_find_attrs_and_tag(path) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && is_symlink_or_junction_reparse_tag(tag);
    }
    let long = windows_long_path(path);
    fs::symlink_metadata(&long)
        .map(|meta| meta.file_type().is_symlink() && meta.is_dir())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_reparse_point_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| is_symlink_or_reparse_dir(&meta))
        .unwrap_or(false)
}

pub fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    WINDOWS_RESERVED_NAMES.contains(&upper.as_str())
}

pub fn is_unc_or_device_path(raw: &str) -> bool {
    raw.starts_with("\\\\") || raw.starts_with("//") || raw.starts_with("\\??\\")
}

pub fn is_drive_anchored_windows_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub fn validate_absolute_target_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty target path".to_string());
    }
    if trimmed.contains('\0') {
        return Err("null byte in target path".to_string());
    }
    if is_unc_or_device_path(trimmed) {
        return Err(format!("UNC or device path rejected: {trimmed}"));
    }

    let remainder = if is_drive_anchored_windows_path(trimmed) {
        &trimmed[2..]
    } else {
        #[cfg(not(windows))]
        {
            if trimmed.starts_with('/') && !trimmed.starts_with("//") {
                trimmed
            } else {
                return Err(format!(
                    "relative or drive-relative path rejected: {trimmed}"
                ));
            }
        }
        #[cfg(windows)]
        {
            return Err(format!(
                "relative or drive-relative path rejected: {trimmed}"
            ));
        }
    };

    if remainder.contains(':') {
        return Err(format!("alternate data stream rejected: {trimmed}"));
    }

    for segment in remainder.split(['\\', '/']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(format!("parent traversal rejected: {trimmed}"));
        }
        if is_windows_reserved_device_name(segment) {
            return Err(format!("reserved device name rejected: {trimmed}"));
        }
    }

    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!("parent traversal rejected: {trimmed}"));
            }
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.contains(':') || is_windows_reserved_device_name(&s) {
                    return Err(format!("unsafe path component rejected: {trimmed}"));
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }

    Ok(path)
}

pub fn verify_target_ancestors_safe(target_path: &Path) -> Result<(), String> {
    let long_target = windows_long_path(target_path);
    match fs::symlink_metadata(&long_target) {
        Ok(meta) => {
            if is_symlink_or_junction_path(target_path, &meta) {
                return Err(format!(
                    "symlink or reparse point rejected at target: {}",
                    target_path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect target {}: {err}",
                target_path.display()
            ));
        }
    }

    let mut cursor = target_path.parent();
    while let Some(anc) = cursor {
        if anc.file_name().is_none() {
            break;
        }
        let long_anc = windows_long_path(anc);
        match fs::symlink_metadata(&long_anc) {
            Ok(meta) => {
                if is_symlink_or_junction_path(anc, &meta) {
                    return Err(format!(
                        "symlink or reparse point rejected in ancestor: {}",
                        anc.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect ancestor {}: {err}",
                    anc.display()
                ));
            }
        }
        cursor = anc.parent();
    }

    Ok(())
}

pub fn parse_safe_relative_components(relative_path: &str) -> Option<Vec<String>> {
    if relative_path.is_empty()
        || relative_path.contains(':')
        || relative_path.contains('\0')
        || relative_path.starts_with('/')
        || relative_path.starts_with('\\')
    {
        return None;
    }

    let normalized = relative_path.replace('\\', "/");
    let mut normal_components = Vec::new();

    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str()?;
                if s.is_empty() || s.contains(':') || is_windows_reserved_device_name(s) {
                    return None;
                }
                normal_components.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    if normal_components.is_empty() {
        return None;
    }

    Some(normal_components)
}

#[cfg(windows)]
fn strip_prefix_platform(path: &Path, root: &Path) -> Option<PathBuf> {
    let root_norm = strip_windows_extended_prefix(root);
    let path_norm = strip_windows_extended_prefix(path);
    let root_comps: Vec<Component<'_>> = root_norm.components().collect();
    let path_comps: Vec<Component<'_>> = path_norm.components().collect();
    if path_comps.len() < root_comps.len() {
        return None;
    }
    for (rc, pc) in root_comps.iter().zip(path_comps.iter()) {
        let rs = rc.as_os_str().to_string_lossy().to_lowercase();
        let ps = pc.as_os_str().to_string_lossy().to_lowercase();
        if rs != ps {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for comp in &path_comps[root_comps.len()..] {
        rel.push(comp.as_os_str());
    }
    Some(rel)
}

#[cfg(not(windows))]
fn strip_prefix_platform(path: &Path, root: &Path) -> Option<PathBuf> {
    path.strip_prefix(root).ok().map(Path::to_path_buf)
}

#[cfg(windows)]
fn path_starts_with_platform(path: &Path, base: &Path) -> bool {
    strip_prefix_platform(path, base).is_some()
}

#[cfg(not(windows))]
fn path_starts_with_platform(path: &Path, base: &Path) -> bool {
    path.starts_with(base)
}

#[cfg(windows)]
fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    strip_prefix_platform(a, b).is_some_and(|rel| rel.as_os_str().is_empty())
}

#[cfg(not(windows))]
fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    a == b
}

pub fn verify_contained_path(
    root: &Path,
    canonical_root: &Path,
    relative_components: &[String],
) -> Result<PathBuf, ContainedPathError> {
    let mut cursor = root.to_path_buf();

    for part in relative_components {
        cursor.push(part);
        let long_cursor = windows_long_path(&cursor);
        match fs::symlink_metadata(&long_cursor) {
            Ok(meta) => {
                if is_symlink_or_junction_path(&cursor, &meta) {
                    return Err(ContainedPathError::Unsafe(
                        "symlink or reparse point rejected".to_string(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ContainedPathError::Missing);
            }
            Err(err) => return Err(ContainedPathError::Io(err)),
        }
    }

    let long_cursor = windows_long_path(&cursor);
    match fs::canonicalize(&long_cursor) {
        Ok(canonical_target) => {
            if !path_starts_with_platform(&canonical_target, canonical_root) {
                Err(ContainedPathError::Unsafe(
                    "canonical path escapes root".to_string(),
                ))
            } else {
                Ok(cursor)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(ContainedPathError::Missing),
        Err(err) => Err(ContainedPathError::Io(err)),
    }
}

pub fn verify_existing_file_inside_root(
    root: &Path,
    canonical_root: &Path,
    path: &Path,
) -> Result<PathBuf, ContainedPathError> {
    let Some(rel) = strip_prefix_platform(path, root) else {
        return Err(ContainedPathError::Unsafe(
            "path is outside root".to_string(),
        ));
    };
    if rel.as_os_str().is_empty() {
        return Err(ContainedPathError::Unsafe("path equals root".to_string()));
    }

    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cursor.push(part);
                let long_cursor = windows_long_path(&cursor);
                match fs::symlink_metadata(&long_cursor) {
                    Ok(meta) => {
                        if is_symlink_or_junction_path(&cursor, &meta) {
                            return Err(ContainedPathError::Unsafe(
                                "symlink or reparse point rejected".to_string(),
                            ));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ContainedPathError::Missing);
                    }
                    Err(err) => return Err(ContainedPathError::Io(err)),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ContainedPathError::Unsafe(
                    "unsafe path component rejected".to_string(),
                ));
            }
        }
    }

    let long_path = windows_long_path(path);
    let meta = match fs::symlink_metadata(&long_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ContainedPathError::Missing);
        }
        Err(err) => return Err(ContainedPathError::Io(err)),
    };

    if is_symlink_or_junction_path(path, &meta) || !meta.is_file() {
        return Err(ContainedPathError::Unsafe(
            "symlink or non-regular file rejected".to_string(),
        ));
    }

    let canonical = match fs::canonicalize(&long_path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ContainedPathError::Missing);
        }
        Err(err) => return Err(ContainedPathError::Io(err)),
    };

    if !path_starts_with_platform(&canonical, canonical_root)
        || paths_equal_platform(&canonical, canonical_root)
    {
        return Err(ContainedPathError::Unsafe(
            "canonical path escapes root".to_string(),
        ));
    }

    Ok(path.to_path_buf())
}

pub fn atomic_write_bytes(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let long_dst = windows_long_path(dst);
    if let Some(parent) = long_dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = temp_sibling_path(dst);
    let long_tmp = windows_long_path(&tmp_path);
    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&long_tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&long_tmp);
        return Err(err);
    }

    if let Err(err) = replace_file_atomically(&tmp_path, dst) {
        let _ = fs::remove_file(&long_tmp);
        return Err(err);
    }

    Ok(())
}

pub fn validate_safe_restore_target(path: &Path) -> Result<(), String> {
    let stripped = strip_windows_extended_prefix(path);
    let raw_str = stripped.to_string_lossy();
    let validated = validate_absolute_target_path(&raw_str)?;
    validate_single_restore_target_path(&validated)?;

    if let Some(resolved_anc_target) = resolve_deepest_existing_ancestor(&validated) {
        let resolved_stripped = strip_windows_extended_prefix(&resolved_anc_target);
        validate_single_restore_target_path(&resolved_stripped)?;
    }

    Ok(())
}

fn resolve_deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cursor = Some(path);
    let mut suffix_parts: Vec<OsString> = Vec::new();

    while let Some(current) = cursor {
        let long_current = windows_long_path(current);
        if let Ok(canon) = fs::canonicalize(&long_current) {
            let mut rebuilt = strip_windows_extended_prefix(&canon);
            for part in suffix_parts.iter().rev() {
                rebuilt.push(part);
            }
            return Some(rebuilt);
        }
        if let Some(name) = current.file_name() {
            suffix_parts.push(name.to_os_string());
            cursor = current.parent();
        } else {
            break;
        }
    }
    None
}

type DriveAndSegments = (Option<char>, Vec<String>, Vec<String>);

fn extract_drive_and_segments(path: &Path) -> Result<DriveAndSegments, String> {
    let s = path.to_string_lossy();
    let drive_letter = if is_drive_anchored_windows_path(&s) {
        Some(s.as_bytes()[0].to_ascii_lowercase() as char)
    } else {
        None
    };

    let after_drive = if drive_letter.is_some() {
        &s[2..]
    } else {
        s.as_ref()
    };
    let mut raw_segs = Vec::new();
    let mut norm_segs = Vec::new();

    for seg in after_drive.split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("parent traversal rejected: {}", path.display()));
        }
        let norm = seg.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        if norm.is_empty() {
            return Err(format!("invalid empty path segment: {}", path.display()));
        }
        raw_segs.push(seg.to_string());
        norm_segs.push(norm);
    }

    Ok((drive_letter, raw_segs, norm_segs))
}

fn has_direct_icc_or_icm_extension(filename: &str) -> bool {
    if filename != filename.trim_end_matches(['.', ' ']) {
        return false;
    }
    let Some((stem, ext)) = filename.rsplit_once('.') else {
        return false;
    };
    !stem.trim().is_empty()
        && !is_windows_reserved_device_name(filename)
        && (ext.eq_ignore_ascii_case("icm") || ext.eq_ignore_ascii_case("icc"))
}

fn is_allowed_windows_subpath(raw_after_win: &[String], norm_after_win: &[String]) -> bool {
    if raw_after_win
        .iter()
        .any(|s| s.as_str() != s.trim_end_matches(['.', ' ']))
    {
        return false;
    }

    if norm_after_win == ["system32", "drivers", "etc", "hosts"] {
        return true;
    }

    if norm_after_win.len() == 5
        && norm_after_win[..4] == ["system32", "spool", "drivers", "color"]
        && has_direct_icc_or_icm_extension(&raw_after_win[4])
    {
        return true;
    }

    false
}

fn configured_system_root_parts() -> Option<(Option<char>, Vec<String>)> {
    let raw = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("SYSTEMROOT"))
        .or_else(|| std::env::var_os("WINDIR"))?;
    let p = strip_windows_extended_prefix(Path::new(&raw));
    let (drive, _raw_segs, norm_segs) = extract_drive_and_segments(&p).ok()?;
    if norm_segs.is_empty() {
        return None;
    }
    Some((drive, norm_segs))
}

fn validate_single_restore_target_path(path: &Path) -> Result<(), String> {
    let (drive, raw_segs, norm_segs) = extract_drive_and_segments(path)?;
    if norm_segs.is_empty() {
        return Err(format!(
            "restore target cannot be filesystem root: {}",
            path.display()
        ));
    }

    // Reject all Windows Startup persistence directories (both user and machine)
    const STARTUP_SEQ_5: [&str; 5] = ["microsoft", "windows", "start menu", "programs", "startup"];
    const STARTUP_SEQ_3: [&str; 3] = ["start menu", "programs", "startup"];
    if norm_segs
        .windows(STARTUP_SEQ_5.len())
        .any(|w| w == STARTUP_SEQ_5)
        || norm_segs
            .windows(STARTUP_SEQ_3.len())
            .any(|w| w == STARTUP_SEQ_3)
    {
        return Err(format!(
            "restore target inside Windows Startup persistence directory is blocked: {}",
            path.display()
        ));
    }

    // Reject boot / EFI / bootmgr targets at drive root
    if matches!(
        norm_segs[0].as_str(),
        "boot" | "efi" | "bootmgr" | "system volume information"
    ) {
        return Err(format!(
            "restore target inside protected boot/system root is blocked: {}",
            path.display()
        ));
    }

    // Reject <Drive>:\Windows\... except hosts and direct color/*.icm|*.icc
    if norm_segs[0] == "windows" && !is_allowed_windows_subpath(&raw_segs[1..], &norm_segs[1..]) {
        return Err(format!(
            "restore target inside protected Windows directory is blocked: {}",
            path.display()
        ));
    }

    // Also check %SystemRoot% if custom-named (e.g. D:\WinNT)
    if let Some((sys_drive, sys_segs)) = configured_system_root_parts() {
        if drive == sys_drive
            && norm_segs.len() >= sys_segs.len()
            && norm_segs[..sys_segs.len()] == sys_segs[..]
            && !is_allowed_windows_subpath(
                &raw_segs[sys_segs.len()..],
                &norm_segs[sys_segs.len()..],
            )
        {
            return Err(format!(
                "restore target inside protected SystemRoot directory is blocked: {}",
                path.display()
            ));
        }
    }

    Ok(())
}

pub fn read_bounded_bytes(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let long_path = windows_long_path(path);
    let file = File::open(&long_path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file '{}' size ({meta_len} bytes) exceeds maximum limit ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }

    let initial_cap = usize::try_from(meta_len.min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeded maximum limit ({max_bytes} bytes) while reading",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

pub fn read_bounded_string(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file '{}' is not valid UTF-8: {err}", path.display()),
        )
    })
}

pub fn write_and_sync_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let long_path = windows_long_path(path);
    if let Some(parent) = long_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut file = File::create(&long_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn reparse_tag_classification_allows_cloud_and_blocks_symlink_and_mount_point() {
        assert!(is_symlink_or_junction_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(is_symlink_or_junction_reparse_tag(
            IO_REPARSE_TAG_MOUNT_POINT
        ));
        assert!(!is_symlink_or_junction_reparse_tag(0x9000_001A));
        assert!(!is_symlink_or_junction_reparse_tag(0x9000_101A));
        assert!(!is_symlink_or_junction_reparse_tag(0x9000_901A));
        assert!(!is_symlink_or_junction_reparse_tag(0x8000_001B));
        assert!(!is_symlink_or_junction_reparse_tag(0));
    }

    #[cfg(windows)]
    #[test]
    fn verify_existing_file_inside_root_is_case_insensitive_on_windows() {
        let dir = tempdir().expect("tempdir");
        let root = dir.path().join("MixedCaseRoot");
        let sub = root.join("SubDir");
        let outside = dir.path().join("OutsideDir");
        fs::create_dir_all(&sub).expect("mkdir sub");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let ok_file = sub.join("ok.txt");
        fs::write(&ok_file, b"ok").expect("write ok");
        fs::write(outside.join("secret.txt"), b"secret").expect("write secret");

        let junc = root.join("JuncDir");
        let created = std::process::Command::new("cmd")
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
        assert!(created, "create test junction");
        assert!(is_reparse_point_dir(&junc));
        assert!(!is_reparse_point_dir(&sub));

        let canonical_root = fs::canonicalize(&root).expect("canonicalize root");
        let lower_root = PathBuf::from(root.to_string_lossy().to_lowercase());
        let upper_ok = PathBuf::from(ok_file.to_string_lossy().to_uppercase());
        let upper_junc_file =
            PathBuf::from(junc.join("secret.txt").to_string_lossy().to_uppercase());

        assert!(verify_existing_file_inside_root(&lower_root, &canonical_root, &upper_ok).is_ok());
        assert!(matches!(
            verify_existing_file_inside_root(&lower_root, &canonical_root, &upper_junc_file),
            Err(ContainedPathError::Unsafe(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_long_path_prefixes_deep_paths_only() {
        let short = Path::new(r"C:\Users\demo\file.txt");
        assert_eq!(windows_long_path(short), short);

        let deep = format!(r"C:\{}\file.txt", "segment_".repeat(35));
        let extended = windows_long_path(Path::new(&deep));
        assert!(extended.to_string_lossy().starts_with(r"\\?\C:\"));
        assert_eq!(windows_long_path(&extended), extended);
    }

    #[test]
    fn verify_existing_file_inside_root_fails_closed_on_prefix_mismatch() {
        let dir = tempdir().expect("tempdir");
        let root = dir.path().join("root");
        let other = dir.path().join("other");
        fs::create_dir_all(&root).expect("mkdir root");
        fs::create_dir_all(&other).expect("mkdir other");
        let file = other.join("secret.txt");
        fs::write(&file, b"secret").expect("write secret");

        let canonical_other = fs::canonicalize(&other).expect("canonicalize other");
        assert!(matches!(
            verify_existing_file_inside_root(&root, &canonical_other, &file),
            Err(ContainedPathError::Unsafe(_))
        ));
    }

    #[test]
    fn reserved_device_name_rejects_trailing_spaces_before_extension() {
        for bad in ["CON .txt", "NUL   .log", "COM1 .cfg", "lpt9  .ini", "AUX ."] {
            assert!(
                is_windows_reserved_device_name(bad),
                "expected reserved device name: {bad}"
            );
            let full = format!(r"C:\Temp\{bad}");
            assert!(
                validate_absolute_target_path(&full).is_err(),
                "expected target path rejection: {full}"
            );
        }
        assert!(!is_windows_reserved_device_name("config.txt"));
        assert!(!is_windows_reserved_device_name("console .txt"));
    }

    #[test]
    fn reserved_device_names_include_superscript_variants_and_relative_component_checks() {
        for sup in [
            "COM\u{00b9}",
            "com\u{00b2}.txt",
            "COM\u{00b3} .log",
            "LPT\u{00b9}",
            "lpt\u{00b2}.ini",
            "LPT\u{00b3}.",
        ] {
            assert!(
                is_windows_reserved_device_name(sup),
                "expected superscript device name reserved: {sup}"
            );
            assert!(
                parse_safe_relative_components(&format!("payload/{sup}")).is_none(),
                "expected relative component rejection for: {sup}"
            );
        }
        assert!(parse_safe_relative_components("payload/CON/file.txt").is_none());
        assert!(parse_safe_relative_components("payload/dir/NUL.json").is_none());
    }

    #[test]
    fn validate_safe_restore_target_blocks_system_boot_and_startup_except_hosts_and_icc() {
        let allowed = [
            r"C:\Windows\System32\drivers\etc\hosts",
            r"c:/windows/system32/drivers/etc/HOSTS",
            r"D:\Windows\System32\spool\drivers\color\sRGB_v4.icm",
            r"C:\Windows\System32\spool\drivers\color\DisplayP3.ICC",
            r"C:\Users\Alice\AppData\Roaming\Vencord\settings.json",
            r"C:\Users\Alice\AppData\Local\Microsoft\Windows\Terminal\settings.json",
            r"C:\ProgramData\Windhawk\engine.ini",
        ];
        for ok_path in allowed {
            assert!(
                validate_safe_restore_target(Path::new(ok_path)).is_ok(),
                "expected allowed restore target: {ok_path}"
            );
        }

        let blocked = [
            r"C:\Windows",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\evil.dll",
            r"C:\Windows\System32\drivers\evil.sys",
            r"C:\Windows\System32\drivers\etc\networks",
            r"C:\Windows\System32\drivers\etc\hosts.",
            r"C:\Windows\System32\Tasks\PersistTask",
            r"C:\Windows\System32\config\SAM",
            r"C:\Windows\System32\spool\drivers\color",
            r"C:\Windows\System32\spool\drivers\color\evil.dll",
            r"C:\Windows\System32\spool\drivers\color\sub\profile.icm",
            r"C:\Windows\System32\spool\drivers\color\.icm",
            r"C:\Windows\SysWOW64\kernel32.dll",
            r"C:\Windows\Tasks\evil.job",
            r"C:\Windows\WinSxS\manifest.xml",
            r"C:\Boot\BCD",
            r"C:\EFI\Microsoft\Boot\bootmgfw.efi",
            r"C:\bootmgr",
            r"D:\bootmgr",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\backdoor.bat",
            r"D:\ProgramData\microsoft\windows\start menu\programs\startup\run.cmd",
        ];
        for bad_path in blocked {
            assert!(
                validate_safe_restore_target(Path::new(bad_path)).is_err(),
                "expected blocked restore target: {bad_path}"
            );
        }

        #[cfg(windows)]
        {
            let dir = tempdir().expect("tempdir");
            let fake_startup = dir
                .path()
                .join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
            fs::create_dir_all(&fake_startup).expect("mkdir fake startup");
            let alias = dir.path().join("innocent_alias");
            let ok = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &alias.to_string_lossy(),
                    &fake_startup.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            assert!(ok, "create startup junction");
            assert!(
                validate_safe_restore_target(&alias.join("payload.bat")).is_err(),
                "canonicalized ancestor pointing to Startup must be rejected"
            );
        }
    }

    #[test]
    fn read_bounded_bytes_and_string_reject_oversized_files() {
        let dir = tempdir().expect("tempdir");
        let small = dir.path().join("small.json");
        let large = dir.path().join("large.json");
        fs::write(&small, b"{\"ok\":true}").expect("write small");
        fs::write(&large, vec![b'x'; 2048]).expect("write large");

        assert_eq!(
            read_bounded_string(&small, 64).expect("read small"),
            "{\"ok\":true}"
        );
        let err = read_bounded_bytes(&large, 1024).expect_err("must reject >1024 bytes");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err_str = read_bounded_string(&large, 1024).expect_err("must reject >1024 string");
        assert_eq!(err_str.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(windows)]
    #[test]
    fn win32_attributes_preserved_across_atomic_replace() {
        const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;

        let dir = tempdir().expect("tempdir");
        let dst = dir.path().join("hidden_ro.ini");
        fs::write(&dst, b"old").expect("write dst");
        let desired = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE;
        set_win32_file_attributes(&dst, desired);
        assert_eq!(get_win32_file_attributes(&dst), Some(desired));

        let tmp = temp_sibling_path(&dst);
        fs::write(&tmp, b"new").expect("write tmp");
        replace_file_atomically(&tmp, &dst).expect("replace atomically");
        assert_eq!(fs::read_to_string(&dst).expect("read dst"), "new");
        assert_eq!(get_win32_file_attributes(&dst), Some(desired));

        set_win32_file_attributes(&dst, 0);
        assert_eq!(get_win32_file_attributes(&dst), Some(0));
    }
}
