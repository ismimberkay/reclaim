use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reclaim_core::models::{HardwareDriverEntry, Sensitivity};
use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::winutil::{
    powershell_command, run_command_with_timeout, system32_command, ExclusiveTempDir,
};

const NETSH_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const HARDWARE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WifiProfile {
    pub name: String,
    pub xml_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDnsConfig {
    pub adapter_name: String,
    pub interface_guid: String,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnConfigFile {
    pub kind: String,
    pub name: String,
    pub source_path: String,
    pub restore_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct NetworkBundle {
    #[zeroize(skip)]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub wifi_profiles: Vec<WifiProfile>,
    #[serde(default)]
    #[zeroize(skip)]
    pub dns_configs: Vec<AdapterDnsConfig>,
    #[serde(default)]
    #[zeroize(skip)]
    pub vpn_configs: Vec<VpnConfigFile>,
}

impl Default for NetworkBundle {
    fn default() -> Self {
        Self {
            sensitivity: Sensitivity::Sensitive,
            wifi_profiles: Vec::new(),
            dns_configs: Vec::new(),
            vpn_configs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HardwareSummary {
    #[serde(default)]
    pub cpu: Vec<String>,
    #[serde(default)]
    pub gpus: Vec<String>,
    pub motherboard: Option<String>,
    pub ram_total_gb: u64,
    #[serde(default)]
    pub ram_modules: Vec<String>,
    #[serde(default)]
    pub physical_disks: Vec<String>,
    #[serde(default)]
    pub network_adapters: Vec<String>,
    #[serde(default)]
    pub audio_devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HardwareReport {
    pub summary: HardwareSummary,
    #[serde(default)]
    pub drivers: Vec<HardwareDriverEntry>,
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

fn extract_wifi_profile_name(xml: &str, fallback_filename: &str) -> String {
    if let Some(start) = xml.find("<name>") {
        let rest = &xml[start + 6..];
        if let Some(end) = rest.find("</name>") {
            let unescaped = xml_unescape_basic(rest[..end].trim());
            let name = unescaped.trim();
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    fallback_filename.to_string()
}

pub fn parse_netsh_wifi_profile_list(raw: &str) -> Vec<String> {
    let mut profiles = Vec::new();
    let mut in_user_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_user_section = false;
            continue;
        }
        if trimmed.chars().all(|c| c == '-') && trimmed.len() >= 3 {
            in_user_section = true;
            continue;
        }
        if !in_user_section {
            continue;
        }
        if let Some((_, rhs)) = trimmed.split_once(':') {
            let name = rhs.trim();
            if !name.is_empty() && !profiles.iter().any(|p: &String| p == name) {
                profiles.push(name.to_string());
            }
        }
    }
    profiles
}

pub fn list_wifi_profile_names() -> Vec<String> {
    let mut cmd = system32_command("netsh.exe");
    cmd.args(["wlan", "show", "profiles"]);
    let Ok(output) = run_command_with_timeout(&mut cmd, NETSH_DISCOVERY_TIMEOUT) else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_netsh_wifi_profile_list(&crate::os_info::decode_oem_or_utf8(&output.stdout))
}

fn capture_wifi_profiles_for_scan() -> Vec<WifiProfile> {
    list_wifi_profile_names()
        .into_iter()
        .map(|name| WifiProfile {
            name,
            xml_content: String::new(),
        })
        .collect()
}

fn capture_wifi_profiles_with_keys() -> Vec<WifiProfile> {
    let Ok(tmp_dir) = ExclusiveTempDir::create_restricted("reclaim_wifi") else {
        return Vec::new();
    };

    let folder_arg = format!("folder={}", tmp_dir.path().to_string_lossy());
    let mut cmd = system32_command("netsh.exe");
    cmd.args(["wlan", "export", "profile", "key=clear", &folder_arg]);
    let output = run_command_with_timeout(&mut cmd, NETSH_DISCOVERY_TIMEOUT);

    let mut profiles = Vec::new();
    if output.is_ok_and(|o| o.status.success()) {
        if let Ok(entries) = fs::read_dir(tmp_dir.path()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if !path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
                {
                    continue;
                }
                let Ok(xml_content) = fs::read_to_string(&path) else {
                    continue;
                };
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("wifi")
                    .to_string();
                let name = extract_wifi_profile_name(&xml_content, &stem);
                profiles.push(WifiProfile { name, xml_content });
            }
        }
    }

    profiles
}

pub fn capture_custom_dns_configs() -> Vec<AdapterDnsConfig> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(ifaces) = hklm.open_subkey_with_flags(
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
        KEY_READ,
    ) else {
        return Vec::new();
    };

    let net_class = hklm
        .open_subkey_with_flags(
            "SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}",
            KEY_READ,
        )
        .ok();

    let mut configs = Vec::new();
    for guid in ifaces.enum_keys().flatten() {
        let Ok(iface_key) = ifaces.open_subkey_with_flags(&guid, KEY_READ) else {
            continue;
        };
        let Ok(name_server) = iface_key.get_value::<String, _>("NameServer") else {
            continue;
        };
        let servers: Vec<String> = name_server
            .split([',', ' '])
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if servers.is_empty() {
            continue;
        }

        let Some(adapter_name) = net_class
            .as_ref()
            .and_then(|nc| {
                nc.open_subkey_with_flags(format!("{guid}\\Connection"), KEY_READ)
                    .ok()
            })
            .and_then(|conn| conn.get_value::<String, _>("Name").ok())
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };

        configs.push(AdapterDnsConfig {
            adapter_name,
            interface_guid: guid,
            dns_servers: servers,
        });
    }

    configs
}

fn collect_vpn_files_in_dir(
    dir: &Path,
    kind: &str,
    extensions: &[&str],
    token_prefix: &str,
    out: &mut Vec<VpnConfigFile>,
) {
    if !dir.is_dir() {
        return;
    }
    for entry in walkdir::WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = file_name.to_ascii_lowercase();
        if !extensions.iter().any(|ext| lower.ends_with(ext)) {
            continue;
        }
        let Ok(rel) = path.strip_prefix(dir) else {
            continue;
        };
        let restore_target = format!("{token_prefix}\\{}", rel.to_string_lossy());
        out.push(VpnConfigFile {
            kind: kind.to_string(),
            name: file_name.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            restore_target,
        });
    }
}

fn capture_vpn_configs() -> Vec<VpnConfigFile> {
    let mut configs = Vec::new();

    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let ovpn_user = PathBuf::from(&profile).join("OpenVPN").join("config");
        collect_vpn_files_in_dir(
            &ovpn_user,
            "openvpn",
            &[".ovpn"],
            "{USERPROFILE}\\OpenVPN\\config",
            &mut configs,
        );
    }

    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let ovpn_sys = PathBuf::from(&pf).join("OpenVPN").join("config");
        collect_vpn_files_in_dir(
            &ovpn_sys,
            "openvpn",
            &[".ovpn"],
            "{PROGRAMFILES}\\OpenVPN\\config",
            &mut configs,
        );
        let wg_sys = PathBuf::from(&pf)
            .join("WireGuard")
            .join("Data")
            .join("Configurations");
        collect_vpn_files_in_dir(
            &wg_sys,
            "wireguard",
            &[".conf", ".conf.dpapi"],
            "{PROGRAMFILES}\\WireGuard\\Data\\Configurations",
            &mut configs,
        );
    }

    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        let wg_local = PathBuf::from(local_app)
            .join("WireGuard")
            .join("Configurations");
        collect_vpn_files_in_dir(
            &wg_local,
            "wireguard",
            &[".conf"],
            "{LOCALAPPDATA}\\WireGuard\\Configurations",
            &mut configs,
        );
    }

    configs
}

pub fn wireguard_dpapi_warning_for_configs(configs: &[VpnConfigFile]) -> Option<String> {
    let dpapi_count = configs
        .iter()
        .filter(|v| v.name.to_ascii_lowercase().ends_with(".conf.dpapi"))
        .count();
    if dpapi_count == 0 {
        None
    } else {
        Some(format!(
            "{dpapi_count} WireGuard .conf.dpapi file(s) are encrypted with this Windows installation's machine DPAPI key and will not decrypt on a clean Windows reinstall unless exported as plaintext .conf."
        ))
    }
}

pub fn capture_network_profiles_for_scan() -> NetworkBundle {
    NetworkBundle {
        sensitivity: Sensitivity::Sensitive,
        wifi_profiles: capture_wifi_profiles_for_scan(),
        dns_configs: capture_custom_dns_configs(),
        vpn_configs: capture_vpn_configs(),
    }
}

pub fn capture_network_profiles_for_backup() -> NetworkBundle {
    NetworkBundle {
        sensitivity: Sensitivity::Sensitive,
        wifi_profiles: capture_wifi_profiles_with_keys(),
        dns_configs: capture_custom_dns_configs(),
        vpn_configs: capture_vpn_configs(),
    }
}

pub fn capture_network_profiles() -> NetworkBundle {
    capture_network_profiles_for_backup()
}

#[derive(Debug, Deserialize)]
struct RawHardwarePayload {
    #[serde(default)]
    cpu: Vec<String>,
    #[serde(default)]
    gpus: Vec<String>,
    motherboard: Option<String>,
    #[serde(default)]
    ram_total_gb: u64,
    #[serde(default)]
    ram_modules: Vec<String>,
    #[serde(default)]
    physical_disks: Vec<String>,
    #[serde(default)]
    network_adapters: Vec<String>,
    #[serde(default)]
    audio_devices: Vec<String>,
    #[serde(default)]
    drivers: Vec<RawDriverRow>,
}

#[derive(Debug, Deserialize)]
struct RawDriverRow {
    #[serde(rename = "DeviceClass")]
    device_class: Option<String>,
    #[serde(rename = "DeviceName")]
    device_name: Option<String>,
    #[serde(rename = "Manufacturer")]
    manufacturer: Option<String>,
    #[serde(rename = "DriverVersion")]
    driver_version: Option<String>,
    #[serde(rename = "DriverDate")]
    driver_date: Option<String>,
    #[serde(rename = "InfName")]
    inf_name: Option<String>,
}

pub fn parse_hardware_report_json(raw: &str) -> Option<HardwareReport> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return None;
    }
    let parsed = serde_json::from_str::<RawHardwarePayload>(trimmed).ok()?;
    let drivers = parsed
        .drivers
        .into_iter()
        .filter_map(|row| {
            let device_name = row.device_name?.trim().to_string();
            if device_name.is_empty() {
                return None;
            }
            let device_class = row
                .device_class
                .unwrap_or_else(|| "Unknown".to_string())
                .trim()
                .to_string();
            Some(HardwareDriverEntry {
                device_class,
                device_name,
                manufacturer: row.manufacturer.filter(|s| !s.trim().is_empty()),
                driver_version: row.driver_version.filter(|s| !s.trim().is_empty()),
                driver_date: row.driver_date.filter(|s| !s.trim().is_empty()),
                inf_name: row.inf_name.filter(|s| !s.trim().is_empty()),
            })
        })
        .collect();

    Some(HardwareReport {
        summary: HardwareSummary {
            cpu: parsed.cpu,
            gpus: parsed.gpus,
            motherboard: parsed.motherboard.filter(|s| !s.trim().is_empty()),
            ram_total_gb: parsed.ram_total_gb,
            ram_modules: parsed.ram_modules,
            physical_disks: parsed.physical_disks,
            network_adapters: parsed.network_adapters,
            audio_devices: parsed.audio_devices,
        },
        drivers,
    })
}

fn fallback_hardware_from_registry() -> HardwareReport {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut summary = HardwareSummary::default();

    if let Ok(cpu_key) = hklm.open_subkey_with_flags(
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        KEY_READ,
    ) {
        if let Ok(name) = cpu_key.get_value::<String, _>("ProcessorNameString") {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                summary.cpu.push(trimmed.to_string());
            }
        }
    }

    if let Ok(bios_key) =
        hklm.open_subkey_with_flags("HARDWARE\\DESCRIPTION\\System\\BIOS", KEY_READ)
    {
        let mfr = bios_key
            .get_value::<String, _>("BaseBoardManufacturer")
            .unwrap_or_default();
        let prod = bios_key
            .get_value::<String, _>("BaseBoardProduct")
            .unwrap_or_default();
        let combined = format!("{} {}", mfr.trim(), prod.trim()).trim().to_string();
        if !combined.is_empty() {
            summary.motherboard = Some(combined);
        }
    }

    HardwareReport {
        summary,
        drivers: Vec::new(),
    }
}

pub fn capture_hardware_and_drivers() -> HardwareReport {
    let script = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object { $_.Name.Trim() } | Where-Object { $_ })
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name.Trim() } | Where-Object { $_ })
$bb = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$mobo = if ($bb) { ("$($bb.Manufacturer) $($bb.Product)").Trim() } else { $null }
$ramList = @(Get-CimInstance Win32_PhysicalMemory)
$ramTotalGb = [uint64][math]::Round(($ramList | Measure-Object -Property Capacity -Sum).Sum / 1GB)
$ramModules = @($ramList | ForEach-Object { "$([math]::Round($_.Capacity / 1GB))GB $($_.Speed)MHz $($_.Manufacturer)".Trim() })
$disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { "$($_.Model) ($([math]::Round($_.Size / 1GB)) GB)".Trim() })
$nics = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PhysicalAdapter -eq $true } | ForEach-Object { $_.Name.Trim() } | Where-Object { $_ })
$audio = @(Get-CimInstance Win32_SoundDevice | ForEach-Object { $_.Name.Trim() } | Where-Object { $_ })
$drivers = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.InfName -like 'oem*.inf' -and $_.DeviceName } | Select-Object DeviceClass,DeviceName,Manufacturer,DriverVersion,@{Name='DriverDate';Expression={ if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null } }},InfName)
[PSCustomObject]@{
  cpu = $cpus
  gpus = $gpus
  motherboard = $mobo
  ram_total_gb = $ramTotalGb
  ram_modules = $ramModules
  physical_disks = $disks
  network_adapters = $nics
  audio_devices = $audio
  drivers = $drivers
} | ConvertTo-Json -Depth 4 -Compress
"#;

    let mut cmd = powershell_command();
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let output = run_command_with_timeout(&mut cmd, HARDWARE_DISCOVERY_TIMEOUT);

    if let Ok(out) = output {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(report) = parse_hardware_report_json(&stdout) {
                return report;
            }
        }
    }

    fallback_hardware_from_registry()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hardware_and_third_party_driver_metadata_only() {
        let json = r#"{
            "cpu": ["AMD Ryzen 5 5600 6-Core Processor"],
            "gpus": ["NVIDIA GeForce RTX 5070"],
            "motherboard": "MSI B550M PRO-VDH",
            "ram_total_gb": 32,
            "ram_modules": ["16GB 3200MHz Corsair", "16GB 3200MHz Corsair"],
            "physical_disks": ["Samsung SSD 980 1TB (931 GB)"],
            "network_adapters": ["Realtek PCIe GbE Family Controller"],
            "audio_devices": ["Realtek High Definition Audio"],
            "drivers": [
                {
                    "DeviceClass": "Display",
                    "DeviceName": "NVIDIA GeForce RTX 5070",
                    "Manufacturer": "NVIDIA",
                    "DriverVersion": "32.0.15.7200",
                    "DriverDate": "2026-01-15",
                    "InfName": "oem12.inf"
                }
            ]
        }"#;

        let report = parse_hardware_report_json(json).expect("parse hardware report");
        assert_eq!(report.summary.ram_total_gb, 32);
        assert_eq!(report.summary.cpu.len(), 1);
        assert_eq!(report.drivers.len(), 1);
        assert_eq!(report.drivers[0].device_class, "Display");
        assert_eq!(report.drivers[0].inf_name.as_deref(), Some("oem12.inf"));
    }

    #[test]
    fn network_bundle_defaults_to_sensitive() {
        let bundle = NetworkBundle::default();
        assert_eq!(bundle.sensitivity, Sensitivity::Sensitive);
    }

    #[test]
    fn extracts_wifi_profile_name_from_xml_and_netsh_list() {
        let xml = r#"<?xml version="1.0"?><WLANProfile><name>HomeFiber5G</name></WLANProfile>"#;
        assert_eq!(extract_wifi_profile_name(xml, "fallback"), "HomeFiber5G");
        assert_eq!(
            extract_wifi_profile_name("<empty/>", "fallback"),
            "fallback"
        );

        let en = "Profiles on interface Wi-Fi:\r\n\r\nUser profiles\r\n-------------\r\n    All User Profile     : HomeFiber5G\r\n    All User Profile     : CoffeeShop\r\n";
        assert_eq!(
            parse_netsh_wifi_profile_list(en),
            vec!["HomeFiber5G".to_string(), "CoffeeShop".to_string()]
        );

        let tr = "Wi-Fi arabirimindeki profiller:\r\n\r\nKullanıcı profilleri\r\n-------------\r\n    Tüm Kullanıcı Profili : EvWifi_5G\r\n";
        assert_eq!(
            parse_netsh_wifi_profile_list(tr),
            vec!["EvWifi_5G".to_string()]
        );

        let cp857_netsh: &[u8] = b"Wi-Fi arabirimindeki profiller:\r\n\r\n\
            Kullan\x8dc\x8d profilleri\r\n-------------\r\n\
                T\x81m Kullan\x8dc\x8d Profili : Ev A\xa7\x8d \x9eubesi\r\n";
        let decoded_tr = crate::os_info::decode_oem_or_utf8_with_cp(857, cp857_netsh);
        assert_eq!(
            parse_netsh_wifi_profile_list(&decoded_tr),
            vec!["Ev Ağı Şubesi".to_string()]
        );
    }

    #[test]
    fn unescapes_wifi_profile_xml_entities_and_zeroizes_secrets() {
        let xml = r#"<?xml version="1.0"?><WLANProfile><name>AT&amp;T_5G &lt;Home&gt; &quot;Guest&quot; &apos;1&apos;</name></WLANProfile>"#;
        assert_eq!(
            extract_wifi_profile_name(xml, "fallback"),
            "AT&T_5G <Home> \"Guest\" '1'"
        );

        let double_escaped = r#"<WLANProfile><name>A&amp;lt;B</name></WLANProfile>"#;
        assert_eq!(extract_wifi_profile_name(double_escaped, "fb"), "A&lt;B");

        let mut profile = WifiProfile {
            name: "HomeNet".to_string(),
            xml_content: "<keyMaterial>SuperSecretPass123</keyMaterial>".to_string(),
        };
        profile.zeroize();
        assert!(profile.name.is_empty());
        assert!(profile.xml_content.is_empty());
    }

    #[test]
    fn multi_adapter_wifi_list_resets_sections_and_emits_dpapi_warning() {
        let multi = "Profiles on interface Wi-Fi:\r\n\r\nUser profiles\r\n-------------\r\n    All User Profile     : Home5G\r\n\r\nProfiles on interface Wi-Fi 2:\r\n    Status : Disconnected\r\n\r\nUser profiles\r\n-------------\r\n    All User Profile     : OfficeNet\r\n";
        assert_eq!(
            parse_netsh_wifi_profile_list(multi),
            vec!["Home5G".to_string(), "OfficeNet".to_string()]
        );

        let configs = vec![VpnConfigFile {
            kind: "wireguard".to_string(),
            name: "wg0.conf.dpapi".to_string(),
            source_path: r"C:\Program Files\WireGuard\Data\Configurations\wg0.conf.dpapi"
                .to_string(),
            restore_target: r"{PROGRAMFILES}\WireGuard\Data\Configurations\wg0.conf.dpapi"
                .to_string(),
        }];
        let warning = wireguard_dpapi_warning_for_configs(&configs).expect("dpapi warning");
        assert!(warning.contains(".conf.dpapi"));
        assert!(warning.contains("DPAPI"));
    }
}
