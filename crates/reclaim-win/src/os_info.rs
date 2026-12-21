use std::time::Duration;

use reclaim_core::models::OsInfo;
use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::winutil::{
    powershell_command, run_command_with_timeout, system32_command, system32_exe,
};

const WIN11_MIN_BUILD: u32 = 22000;
const LICENSE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

#[link(name = "kernel32")]
extern "system" {
    fn GetOEMCP() -> u32;
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

pub(crate) fn decode_oem_or_utf8_with_cp(code_page: u32, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.trim_start_matches('\u{feff}').to_string();
    }
    if let Ok(len) = i32::try_from(bytes.len()) {
        if code_page != 0 {
            let needed = unsafe {
                MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0)
            };
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = unsafe {
                    MultiByteToWideChar(
                        code_page,
                        0,
                        bytes.as_ptr(),
                        len,
                        wide.as_mut_ptr(),
                        needed,
                    )
                };
                if written > 0 {
                    return String::from_utf16_lossy(&wide[..written as usize]);
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub(crate) fn decode_oem_or_utf8(bytes: &[u8]) -> String {
    let cp = unsafe { GetOEMCP() };
    decode_oem_or_utf8_with_cp(cp, bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseInfo {
    pub status: String,
    pub product_name: Option<String>,
    pub partial_product_key: Option<String>,
    pub channel: Option<String>,
}

impl Default for LicenseInfo {
    fn default() -> Self {
        Self {
            status: "Unknown".to_string(),
            product_name: None,
            partial_product_key: None,
            channel: None,
        }
    }
}

pub fn classify_os_product_name(raw_product_name: &str, build_number: u32) -> String {
    let trimmed = raw_product_name.trim();
    if trimmed.is_empty() {
        return if build_number >= WIN11_MIN_BUILD {
            "Windows 11".to_string()
        } else {
            "Windows 10".to_string()
        };
    }

    if build_number >= WIN11_MIN_BUILD && trimmed.contains("Windows 10") {
        return trimmed.replacen("Windows 10", "Windows 11", 1);
    }

    trimmed.to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn build_os_info(
    raw_product_name: &str,
    display_version: &str,
    build_number: u32,
    major_version: u32,
    arch: &str,
    computer_name: &str,
    username: &str,
    license_status: Option<String>,
) -> OsInfo {
    OsInfo {
        product_name: classify_os_product_name(raw_product_name, build_number),
        display_version: display_version.to_string(),
        build_number,
        major_version,
        arch: arch.to_string(),
        computer_name: computer_name.to_string(),
        username: username.to_string(),
        license_status,
    }
}

pub fn detect_os_info() -> OsInfo {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let current_version = hklm
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .ok();

    let raw_product_name = current_version
        .as_ref()
        .and_then(|k| k.get_value::<String, _>("ProductName").ok())
        .unwrap_or_else(|| "Windows".to_string());

    let build_str = current_version
        .as_ref()
        .and_then(|k| {
            k.get_value::<String, _>("CurrentBuildNumber")
                .or_else(|_| k.get_value::<String, _>("CurrentBuild"))
                .ok()
        })
        .unwrap_or_default();
    let build_number = build_str.trim().parse::<u32>().unwrap_or(0);

    let display_version = current_version
        .as_ref()
        .and_then(|k| {
            k.get_value::<String, _>("DisplayVersion")
                .or_else(|_| k.get_value::<String, _>("ReleaseId"))
                .ok()
        })
        .unwrap_or_default();

    let major_version = current_version
        .as_ref()
        .and_then(|k| k.get_value::<u32, _>("CurrentMajorVersionNumber").ok())
        .unwrap_or(10);

    let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".to_string());
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "UNKNOWN".to_string());
    let license = detect_windows_license();
    let license_status = if license.status == "Unknown" {
        None
    } else {
        Some(license.status)
    };

    build_os_info(
        &raw_product_name,
        &display_version,
        build_number,
        major_version,
        std::env::consts::ARCH,
        &computer_name,
        &username,
        license_status,
    )
}

#[derive(Debug, Deserialize)]
struct RawLicenseProduct {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "LicenseStatus")]
    license_status: Option<u32>,
    #[serde(rename = "PartialProductKey")]
    partial_product_key: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
}

fn map_license_status_code(code: u32) -> &'static str {
    match code {
        0 => "Unlicensed",
        1 => "Licensed",
        2 => "OOBGrace",
        3 => "OOTGrace",
        4 => "NonGenuineGrace",
        5 => "Notification",
        6 => "ExtendedGrace",
        _ => "Unknown",
    }
}

pub fn parse_license_json(raw_json: &str) -> LicenseInfo {
    let trimmed = raw_json.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return LicenseInfo::default();
    }

    let parsed = serde_json::from_str::<RawLicenseProduct>(trimmed)
        .ok()
        .or_else(|| {
            serde_json::from_str::<Vec<RawLicenseProduct>>(trimmed)
                .ok()
                .and_then(|mut v| {
                    v.sort_by_key(|p| if p.license_status == Some(1) { 0 } else { 1 });
                    v.drain(..).next()
                })
        });

    let Some(item) = parsed else {
        return LicenseInfo::default();
    };

    let status = item
        .license_status
        .map(map_license_status_code)
        .unwrap_or("Unknown")
        .to_string();

    LicenseInfo {
        status,
        product_name: item.name,
        partial_product_key: item.partial_product_key,
        channel: item.description,
    }
}

pub fn parse_slmgr_dli_output(raw: &str) -> LicenseInfo {
    let mut info = LicenseInfo::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let k = key.trim().to_lowercase().replace('\u{0307}', "");
        let v = val.trim();
        if v.is_empty() {
            continue;
        }
        if k.contains("license status") || k.contains("lisans durumu") {
            let vl = v.to_lowercase().replace('\u{0307}', "");
            info.status = if vl.contains("unlicensed") || vl.contains("lisanss") {
                "Unlicensed".to_string()
            } else if vl.contains("licensed") || vl.contains("lisansl") {
                "Licensed".to_string()
            } else if vl.contains("notification") || vl.contains("bildirim") {
                "Notification".to_string()
            } else if vl.contains("grace") {
                "OOBGrace".to_string()
            } else {
                v.to_string()
            };
        } else if k == "name" || k == "ad" {
            info.product_name = Some(v.to_string());
        } else if k.contains("partial product key") || k.contains("kısmi ürün anahtarı") {
            info.partial_product_key = Some(v.to_string());
        } else if k == "description" || k == "açıklama" {
            info.channel = Some(v.to_string());
        }
    }
    info
}

fn detect_license_via_powershell() -> Option<LicenseInfo> {
    let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $app='55c92734-d682-4d71-98e3-d6ec3f16059f'; $f='ApplicationID='''+$app+''' AND PartialProductKey IS NOT NULL'; Get-CimInstance -ClassName SoftwareLicensingProduct -Filter $f -ErrorAction SilentlyContinue | Select-Object Name,LicenseStatus,PartialProductKey,Description | ConvertTo-Json -Compress";
    let mut cmd = powershell_command();
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let out = run_command_with_timeout(&mut cmd, LICENSE_DISCOVERY_TIMEOUT).ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_license_json(&stdout);
    if parsed.status != "Unknown" {
        Some(parsed)
    } else {
        None
    }
}

fn detect_license_via_slmgr() -> Option<LicenseInfo> {
    let slmgr = system32_exe("slmgr.vbs");
    if !slmgr.is_file() {
        return None;
    }
    let mut cmd = system32_command("cscript.exe");
    cmd.args(["//Nologo", &slmgr.to_string_lossy(), "/dli"]);
    let out = run_command_with_timeout(&mut cmd, LICENSE_DISCOVERY_TIMEOUT).ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = decode_oem_or_utf8(&out.stdout);
    let parsed = parse_slmgr_dli_output(&stdout);
    if parsed.status != "Unknown" {
        Some(parsed)
    } else {
        None
    }
}

fn parse_backup_product_key_fallback(backup_key: &str) -> Option<LicenseInfo> {
    let trimmed = backup_key.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 5 {
        let partial: String = chars[chars.len() - 5..].iter().collect();
        return Some(LicenseInfo {
            status: "Unknown".to_string(),
            product_name: None,
            partial_product_key: Some(partial),
            channel: None,
        });
    }
    None
}

fn detect_license_via_registry_fallback() -> Option<LicenseInfo> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let spp = hklm
        .open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform",
            KEY_READ,
        )
        .ok()?;
    let backup_key = spp.get_value::<String, _>("BackupProductKeyDefault").ok()?;
    parse_backup_product_key_fallback(&backup_key)
}

pub fn detect_windows_license() -> LicenseInfo {
    if let Some(info) = detect_license_via_powershell() {
        return info;
    }
    if let Some(info) = detect_license_via_slmgr() {
        return info;
    }
    detect_license_via_registry_fallback().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_win11_when_build_is_22000_or_higher_even_if_registry_says_win10() {
        let name = classify_os_product_name("Windows 10 Pro", 22631);
        assert_eq!(name, "Windows 11 Pro");

        let info = build_os_info(
            "Windows 10 Home",
            "24H2",
            26100,
            10,
            "x86_64",
            "PC",
            "user",
            Some("Licensed".to_string()),
        );
        assert_eq!(info.product_name, "Windows 11 Home");
        assert!(info.is_win11());
    }

    #[test]
    fn keeps_win10_for_builds_below_22000() {
        let name = classify_os_product_name("Windows 10 Pro", 19045);
        assert_eq!(name, "Windows 10 Pro");

        let info = build_os_info(
            "Windows 10 Pro",
            "22H2",
            19045,
            10,
            "x86_64",
            "PC",
            "user",
            None,
        );
        assert!(!info.is_win11());
        assert_eq!(info.product_name, "Windows 10 Pro");
    }

    #[test]
    fn parses_software_licensing_product_json_and_slmgr_output() {
        let raw = r#"{"Name":"Windows(R), Professional edition","LicenseStatus":1,"PartialProductKey":"3V66T","Description":"Windows(R) Operating System, RETAIL channel"}"#;
        let parsed = parse_license_json(raw);
        assert_eq!(parsed.status, "Licensed");
        assert_eq!(parsed.partial_product_key.as_deref(), Some("3V66T"));

        let fallback = parse_license_json("");
        assert_eq!(fallback.status, "Unknown");

        let slmgr = "Name: Windows(R), Core edition\r\nDescription: Windows(R) Operating System, RETAIL channel\r\nPartial Product Key: 8HVX7\r\nLicense Status: Licensed\r\n";
        let from_slmgr = parse_slmgr_dli_output(slmgr);
        assert_eq!(from_slmgr.status, "Licensed");
        assert_eq!(from_slmgr.partial_product_key.as_deref(), Some("8HVX7"));
    }

    #[test]
    fn detect_os_info_smoke_test() {
        let info = detect_os_info();
        assert!(!info.product_name.is_empty());
        assert!(info.build_number > 0);
        assert!(!info.computer_name.is_empty());
        assert!(info.license_status.is_some());
    }

    #[test]
    fn decodes_turkish_cp857_slmgr_output_and_unicode_keys() {
        let cp857_slmgr: &[u8] = b"Ad: Windows(R), Professional edition\r\n\
            A\x87\x8dklama: Windows(R) Operating System, RETAIL channel\r\n\
            K\x8dsmi \x9ar\x81n Anahtar\x8d: 3V66T\r\n\
            Lisans Durumu: Lisansl\x8d\r\n";
        let decoded = decode_oem_or_utf8_with_cp(857, cp857_slmgr);
        assert!(decoded.contains("Açıklama:"));
        assert!(decoded.contains("Kısmi Ürün Anahtarı:"));
        assert!(decoded.contains("Lisanslı"));

        let parsed = parse_slmgr_dli_output(&decoded);
        assert_eq!(parsed.status, "Licensed");
        assert_eq!(
            parsed.product_name.as_deref(),
            Some("Windows(R), Professional edition")
        );
        assert_eq!(parsed.partial_product_key.as_deref(), Some("3V66T"));
        assert_eq!(
            parsed.channel.as_deref(),
            Some("Windows(R) Operating System, RETAIL channel")
        );

        let utf8_bom_input = "\u{feff}Kısmi Ürün Anahtarı: 8HVX7\r\nLisans Durumu: Lisanslı\r\n";
        assert_eq!(
            decode_oem_or_utf8_with_cp(857, utf8_bom_input.as_bytes()),
            "Kısmi Ürün Anahtarı: 8HVX7\r\nLisans Durumu: Lisanslı\r\n"
        );
    }

    #[test]
    fn registry_fallback_handles_multibyte_utf8_and_sets_unknown_status() {
        let non_ascii = parse_backup_product_key_fallback("AAAAA-ÜĞİŞÇ").expect("parsed");
        assert_eq!(non_ascii.status, "Unknown");
        assert_eq!(non_ascii.partial_product_key.as_deref(), Some("ÜĞİŞÇ"));

        let ascii =
            parse_backup_product_key_fallback("VK7JG-NPHTM-C97JM-9MPGT-3V66T").expect("parsed");
        assert_eq!(ascii.status, "Unknown");
        assert_eq!(ascii.partial_product_key.as_deref(), Some("3V66T"));

        assert!(parse_backup_product_key_fallback("ÜĞİŞ").is_none());
    }
}
