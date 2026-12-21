use std::collections::BTreeMap;
use std::ffi::c_void;
use std::time::Duration;

use reclaim_core::models::DriveInfo;
use serde::Deserialize;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW,
    GetVolumeInformationW, QueryDosDeviceW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    DISK_EXTENT, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::winutil::{
    powershell_command, run_command_with_timeout, to_wide_null, wide_slice_to_string, HandleGuard,
};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const FILE_DEVICE_DISK: u32 = 0x0000_0007;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

fn query_dos_device_target(drive_letter: &str) -> Option<String> {
    let clean = drive_letter.trim().trim_end_matches('\\');
    let wide = to_wide_null(clean);
    let mut buf = vec![0u16; 512];
    let len = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    Some(wide_slice_to_string(&buf))
}

fn extract_subst_target_drive(dos_target: &str) -> Option<String> {
    let rest = dos_target
        .strip_prefix(r"\??\")
        .or_else(|| dos_target.strip_prefix(r"\\?\"))?;
    let bytes = rest.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }
    None
}

fn resolve_subst_drive_letter_with<F>(drive_letter: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut current = drive_letter
        .trim()
        .trim_end_matches('\\')
        .to_ascii_uppercase();
    for _ in 0..8 {
        let Some(target) = lookup(&current) else {
            break;
        };
        let Some(next) = extract_subst_target_drive(&target) else {
            break;
        };
        if next.eq_ignore_ascii_case(&current) {
            break;
        }
        current = next;
    }
    current
}

fn resolve_effective_drive_letter(drive_letter: &str) -> String {
    resolve_subst_drive_letter_with(drive_letter, query_dos_device_target)
}

fn is_physical_harddisk_dos_device(drive_letter: &str) -> bool {
    let effective = resolve_effective_drive_letter(drive_letter);
    let Some(target) = query_dos_device_target(&effective) else {
        return true;
    };
    let lower = target.to_ascii_lowercase();
    lower.starts_with(r"\device\harddiskvolume") || lower.starts_with(r"\device\harddisk")
}

fn volume_disk_extents_buffer_bytes(extent_capacity: usize) -> usize {
    let cap = extent_capacity.max(1);
    std::mem::size_of::<VOLUME_DISK_EXTENTS>()
        .saturating_add((cap - 1).saturating_mul(std::mem::size_of::<DISK_EXTENT>()))
}

fn parse_volume_disk_extents_buffer(buf: &[u64], bytes_returned: usize) -> Vec<u32> {
    let buf_bytes = std::mem::size_of_val(buf);
    let usable = bytes_returned.min(buf_bytes);
    let header_offset = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let extent_size = std::mem::size_of::<DISK_EXTENT>();
    if usable < header_offset.saturating_add(extent_size) {
        return Vec::new();
    }
    let header = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
    let max_fit = (usable - header_offset) / extent_size;
    let count = (header.NumberOfDiskExtents as usize).min(max_fit);
    let extents_ptr =
        unsafe { (buf.as_ptr() as *const u8).add(header_offset) as *const DISK_EXTENT };
    let mut disks = Vec::with_capacity(count);
    for i in 0..count {
        let ext = unsafe { std::ptr::read_unaligned(extents_ptr.add(i)) };
        if ext.ExtentLength > 0 && !disks.contains(&ext.DiskNumber) {
            disks.push(ext.DiskNumber);
        }
    }
    disks
}

fn query_volume_disk_extents_with<F>(mut invoke: F) -> Vec<u32>
where
    F: FnMut(&mut [u64]) -> Result<usize, u32>,
{
    let mut capacity_extents = 1usize;
    for _ in 0..6 {
        let byte_len = volume_disk_extents_buffer_bytes(capacity_extents);
        let words = byte_len.div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        match invoke(&mut buf) {
            Ok(bytes_returned) => {
                return parse_volume_disk_extents_buffer(&buf, bytes_returned);
            }
            Err(code) if code == ERROR_MORE_DATA => {
                let reported = unsafe { *(buf.as_ptr() as *const u32) } as usize;
                let next = reported.max(capacity_extents.saturating_mul(2)).min(1024);
                if next <= capacity_extents {
                    break;
                }
                capacity_extents = next;
            }
            Err(_) => break,
        }
    }
    Vec::new()
}

fn query_physical_disk_numbers_ioctl(drive_letter: &str, drive_type: u32) -> Vec<u32> {
    let effective = resolve_effective_drive_letter(drive_letter);
    if !is_physical_harddisk_dos_device(&effective) {
        return Vec::new();
    }
    let clean = effective.trim_end_matches('\\');
    let volume_path = format!(r"\\.\{clean}");
    let wide = to_wide_null(&volume_path);

    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };

    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let _guard = HandleGuard(handle);

    let extent_disks = query_volume_disk_extents_with(|buf| {
        let mut bytes_returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                std::ptr::null(),
                0,
                buf.as_mut_ptr() as *mut c_void,
                std::mem::size_of_val(buf) as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(bytes_returned as usize)
        } else {
            Err(unsafe { GetLastError() })
        }
    });
    if !extent_disks.is_empty() {
        return extent_disks;
    }

    let mut sdn = STORAGE_DEVICE_NUMBER {
        DeviceType: 0,
        DeviceNumber: 0,
        PartitionNumber: 0,
    };
    let mut bytes_returned: u32 = 0;

    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            std::ptr::null(),
            0,
            &mut sdn as *mut STORAGE_DEVICE_NUMBER as *mut c_void,
            std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };

    if ok != 0
        && bytes_returned as usize >= std::mem::size_of::<STORAGE_DEVICE_NUMBER>()
        && sdn.DeviceType == FILE_DEVICE_DISK
        && (sdn.PartitionNumber > 0 || drive_type == DRIVE_REMOVABLE)
    {
        vec![sdn.DeviceNumber]
    } else {
        Vec::new()
    }
}

#[derive(Debug, Deserialize)]
struct RawPartitionDisk {
    #[serde(rename = "DriveLetter")]
    drive_letter: Option<String>,
    #[serde(rename = "DiskNumber")]
    disk_number: Option<u32>,
}

fn query_partition_disk_numbers_powershell() -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    let script = "Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Select-Object @{Name='DriveLetter';Expression={[string]$_.DriveLetter}},DiskNumber | ConvertTo-Json -Compress";
    let mut cmd = powershell_command();
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let Ok(out) = run_command_with_timeout(&mut cmd, Duration::from_secs(15)) else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return map;
    }

    let entries = serde_json::from_str::<Vec<RawPartitionDisk>>(trimmed)
        .ok()
        .or_else(|| {
            serde_json::from_str::<RawPartitionDisk>(trimmed)
                .ok()
                .map(|single| vec![single])
        })
        .unwrap_or_default();

    for entry in entries {
        if let (Some(letter), Some(disk_num)) = (entry.drive_letter, entry.disk_number) {
            let trimmed_letter = letter.trim().trim_end_matches(':');
            if let Some(ch) = trimmed_letter.chars().next() {
                map.insert(format!("{}:", ch.to_ascii_uppercase()), disk_num);
            }
        }
    }
    map
}

pub fn mark_system_disk_flags(drives: &mut [DriveInfo], system_drive: &str) {
    let extents: Vec<Vec<u32>> = drives
        .iter()
        .map(|d| d.physical_disk_number.into_iter().collect())
        .collect();
    mark_system_disk_flags_with_extents(drives, &extents, system_drive);
}

fn mark_system_disk_flags_with_extents(
    drives: &mut [DriveInfo],
    drive_extents: &[Vec<u32>],
    system_drive: &str,
) {
    let norm_system = system_drive
        .trim()
        .trim_end_matches('\\')
        .to_ascii_uppercase();

    let mut system_disks: Vec<u32> = Vec::new();
    if let Some((sys_idx, sys_drive)) = drives
        .iter()
        .enumerate()
        .find(|(_, d)| d.drive_letter.eq_ignore_ascii_case(&norm_system))
    {
        if let Some(exts) = drive_extents.get(sys_idx) {
            for &disk in exts {
                if !system_disks.contains(&disk) {
                    system_disks.push(disk);
                }
            }
        }
        if let Some(disk) = sys_drive.physical_disk_number {
            if !system_disks.contains(&disk) {
                system_disks.push(disk);
            }
        }
    }

    for (idx, drive) in drives.iter_mut().enumerate() {
        let is_sys = drive.drive_letter.eq_ignore_ascii_case(&norm_system);
        drive.is_system_drive = is_sys;
        let shares_extent = drive_extents
            .get(idx)
            .is_some_and(|exts| exts.iter().any(|d| system_disks.contains(d)));
        let shares_primary = drive
            .physical_disk_number
            .is_some_and(|d| system_disks.contains(&d));
        drive.same_physical_disk_as_system = is_sys || shares_extent || shares_primary;
    }
}

pub fn list_physical_drives() -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    let mut drive_extents: Vec<Vec<u32>> = Vec::new();
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return drives;
    }

    let slice = &buf[..len];
    let mut start = 0usize;
    while start < slice.len() {
        let end = slice[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|p| start + p)
            .unwrap_or(slice.len());
        if end == start {
            break;
        }
        let root_str = String::from_utf16_lossy(&slice[start..end]);
        start = end + 1;

        let wide_root = to_wide_null(&root_str);
        let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
            continue;
        }

        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let space_ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_root.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if space_ok == 0 {
            continue;
        }

        let mut vol_name = vec![0u16; 261];
        let mut fs_name = vec![0u16; 64];
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };

        let label = if vol_ok != 0 {
            wide_slice_to_string(&vol_name)
        } else {
            String::new()
        };
        let file_system = if vol_ok != 0 {
            wide_slice_to_string(&fs_name)
        } else {
            String::new()
        };

        let drive_letter = root_str.trim_end_matches('\\').to_ascii_uppercase();
        let disk_numbers = query_physical_disk_numbers_ioctl(&drive_letter, drive_type);
        let physical_disk_number = disk_numbers.first().copied();
        drive_extents.push(disk_numbers);

        drives.push(DriveInfo {
            drive_letter,
            label,
            file_system,
            total_bytes,
            free_bytes: free_available,
            physical_disk_number,
            is_system_drive: false,
            same_physical_disk_as_system: false,
            is_removable: drive_type == DRIVE_REMOVABLE,
        });
    }

    if drives.iter().any(|d| {
        d.physical_disk_number.is_none() && is_physical_harddisk_dos_device(&d.drive_letter)
    }) {
        let fallback_map = query_partition_disk_numbers_powershell();
        for (idx, drive) in drives.iter_mut().enumerate() {
            if drive.physical_disk_number.is_none()
                && is_physical_harddisk_dos_device(&drive.drive_letter)
            {
                let effective = resolve_effective_drive_letter(&drive.drive_letter);
                drive.physical_disk_number = fallback_map
                    .get(&drive.drive_letter)
                    .or_else(|| fallback_map.get(&effective))
                    .copied();
                if let Some(disk_num) = drive.physical_disk_number {
                    drive_extents[idx] = vec![disk_num];
                }
            }
        }
    }

    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    mark_system_disk_flags_with_extents(&mut drives, &drive_extents, &system_drive);
    let norm_system = system_drive
        .trim()
        .trim_end_matches('\\')
        .to_ascii_uppercase();
    for drive in &mut drives {
        if !drive.same_physical_disk_as_system
            && resolve_effective_drive_letter(&drive.drive_letter)
                .eq_ignore_ascii_case(&norm_system)
        {
            drive.same_physical_disk_as_system = true;
        }
    }
    drives
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_system_drive_and_sibling_partitions_on_same_physical_disk() {
        let mut drives = vec![
            DriveInfo {
                drive_letter: "C:".to_string(),
                label: "Windows".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000,
                free_bytes: 100_000,
                physical_disk_number: Some(0),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "D:".to_string(),
                label: "SameDiskPart".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000,
                free_bytes: 300_000,
                physical_disk_number: Some(0),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "E:".to_string(),
                label: "ExternalBackup".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 2_000_000,
                free_bytes: 1_500_000,
                physical_disk_number: Some(1),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: true,
            },
            DriveInfo {
                drive_letter: "G:".to_string(),
                label: "Google Drive".to_string(),
                file_system: "FAT32".to_string(),
                total_bytes: 100_000,
                free_bytes: 50_000,
                physical_disk_number: None,
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: false,
            },
        ];

        mark_system_disk_flags(&mut drives, "C:");

        assert!(drives[0].is_system_drive);
        assert!(drives[0].same_physical_disk_as_system);

        assert!(!drives[1].is_system_drive);
        assert!(drives[1].same_physical_disk_as_system);

        assert!(!drives[2].is_system_drive);
        assert!(!drives[2].same_physical_disk_as_system);

        assert!(!drives[3].is_system_drive);
        assert!(!drives[3].same_physical_disk_as_system);
        assert_eq!(drives[3].physical_disk_number, None);
    }

    #[test]
    fn list_physical_drives_smoke_test() {
        let drives = list_physical_drives();
        assert!(!drives.is_empty());
        assert!(drives.iter().any(|d| d.is_system_drive));
        for d in &drives {
            if d.is_system_drive {
                assert!(d.same_physical_disk_as_system);
                assert!(d.total_bytes > 0);
            }
            if d.label.eq_ignore_ascii_case("Google Drive") {
                assert_eq!(d.physical_disk_number, None);
                assert!(!d.same_physical_disk_as_system);
            }
        }
    }

    #[test]
    fn detects_subst_virtual_drives_pointing_to_system_drive() {
        assert_eq!(
            extract_subst_target_drive(r"\??\C:\Backups").as_deref(),
            Some("C:")
        );
        assert_eq!(
            extract_subst_target_drive(r"\??\d:\Data\Sub").as_deref(),
            Some("D:")
        );
        assert_eq!(extract_subst_target_drive(r"\Device\HarddiskVolume3"), None);
        assert_eq!(extract_subst_target_drive(r"\Device\WinFsp.Disk"), None);

        let resolved = resolve_subst_drive_letter_with("Z:", |drive| match drive {
            "Z:" => Some(r"\??\X:\Folder".to_string()),
            "X:" => Some(r"\??\C:\Backups".to_string()),
            "C:" => Some(r"\Device\HarddiskVolume3".to_string()),
            _ => None,
        });
        assert_eq!(resolved, "C:");

        let cyclic = resolve_subst_drive_letter_with("X:", |drive| match drive {
            "X:" => Some(r"\??\Y:\A".to_string()),
            "Y:" => Some(r"\??\X:\B".to_string()),
            _ => None,
        });
        assert!(cyclic == "X:" || cyclic == "Y:");
    }

    #[test]
    fn reallocates_volume_disk_extents_on_error_more_data_and_flags_matching_extent() {
        let simulated_extents = [
            DISK_EXTENT {
                DiskNumber: 2,
                StartingOffset: 0,
                ExtentLength: 1024,
            },
            DISK_EXTENT {
                DiskNumber: 0,
                StartingOffset: 1024,
                ExtentLength: 2048,
            },
            DISK_EXTENT {
                DiskNumber: 3,
                StartingOffset: 0,
                ExtentLength: 4096,
            },
        ];
        let header_offset = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
        let extent_size = std::mem::size_of::<DISK_EXTENT>();
        let required_bytes = header_offset + simulated_extents.len() * extent_size;

        let mut calls = 0usize;
        let disks = query_volume_disk_extents_with(|buf| {
            calls += 1;
            let buf_bytes = std::mem::size_of_val(buf);
            if buf_bytes < required_bytes {
                unsafe {
                    *(buf.as_mut_ptr() as *mut u32) = simulated_extents.len() as u32;
                }
                return Err(ERROR_MORE_DATA);
            }
            unsafe {
                *(buf.as_mut_ptr() as *mut u32) = simulated_extents.len() as u32;
                let dst = (buf.as_mut_ptr() as *mut u8).add(header_offset) as *mut DISK_EXTENT;
                for (i, ext) in simulated_extents.iter().enumerate() {
                    std::ptr::write_unaligned(dst.add(i), *ext);
                }
            }
            Ok(required_bytes)
        });
        assert_eq!(calls, 2);
        assert_eq!(disks, vec![2, 0, 3]);

        let mut drives = vec![
            DriveInfo {
                drive_letter: "C:".to_string(),
                label: "Windows".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000,
                free_bytes: 100_000,
                physical_disk_number: Some(0),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "S:".to_string(),
                label: "Spanned".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 2_000_000,
                free_bytes: 1_000_000,
                physical_disk_number: disks.first().copied(),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "E:".to_string(),
                label: "External".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 2_000_000,
                free_bytes: 1_000_000,
                physical_disk_number: Some(5),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: true,
            },
        ];
        let extents = vec![vec![0], disks, vec![5]];
        mark_system_disk_flags_with_extents(&mut drives, &extents, "C:");

        assert!(drives[0].is_system_drive);
        assert!(drives[0].same_physical_disk_as_system);
        assert!(!drives[1].is_system_drive);
        assert!(drives[1].same_physical_disk_as_system);
        assert!(!drives[2].same_physical_disk_as_system);
    }
}
