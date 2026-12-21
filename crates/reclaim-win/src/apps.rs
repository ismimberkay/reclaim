use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reclaim_core::models::{PackageEntry, PackageSource};
use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

use crate::os_info::decode_oem_or_utf8;
use crate::path_guard::is_binary_in_admin_protected_location;
use crate::winutil::{
    command_without_cwd, expand_windows_env_vars, powershell_command, run_command_with_timeout,
    system32_command, ExclusiveTempDir,
};

const WHERE_TIMEOUT: Duration = Duration::from_secs(5);
const PACKAGE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(25);
const ERROR_SUCCESS_REBOOT_REQUIRED: i32 = 3010;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PackageInventory {
    pub entries: Vec<PackageEntry>,
    pub winget_available: bool,
    pub scoop_available: bool,
    pub choco_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInstallFailure {
    pub id: String,
    pub source: PackageSource,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PackageRestoreReport {
    pub installed: Vec<String>,
    pub failed: Vec<PackageInstallFailure>,
    pub skipped: Vec<String>,
}

pub fn essential_runtime_packages() -> Vec<PackageEntry> {
    let items = [
        (
            "Microsoft.VCRedist.2005.x86",
            "Microsoft Visual C++ 2005 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2005.x64",
            "Microsoft Visual C++ 2005 Redistributable (x64)",
        ),
        (
            "Microsoft.VCRedist.2008.x86",
            "Microsoft Visual C++ 2008 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2008.x64",
            "Microsoft Visual C++ 2008 Redistributable (x64)",
        ),
        (
            "Microsoft.VCRedist.2010.x86",
            "Microsoft Visual C++ 2010 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2010.x64",
            "Microsoft Visual C++ 2010 Redistributable (x64)",
        ),
        (
            "Microsoft.VCRedist.2012.x86",
            "Microsoft Visual C++ 2012 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2012.x64",
            "Microsoft Visual C++ 2012 Redistributable (x64)",
        ),
        (
            "Microsoft.VCRedist.2013.x86",
            "Microsoft Visual C++ 2013 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2013.x64",
            "Microsoft Visual C++ 2013 Redistributable (x64)",
        ),
        (
            "Microsoft.VCRedist.2015+.x86",
            "Microsoft Visual C++ 2015-2022 Redistributable (x86)",
        ),
        (
            "Microsoft.VCRedist.2015+.x64",
            "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
        ),
        ("Microsoft.DirectX", "Microsoft DirectX End-User Runtime"),
        (
            "Microsoft.DotNet.DesktopRuntime.8",
            "Microsoft .NET Windows Desktop Runtime 8",
        ),
        (
            "Microsoft.DotNet.DesktopRuntime.9",
            "Microsoft .NET Windows Desktop Runtime 9",
        ),
    ];

    items
        .into_iter()
        .map(|(id, name)| PackageEntry {
            id: id.to_string(),
            name: name.to_string(),
            version: None,
            source: PackageSource::EssentialRuntime,
            selected: true,
            requires_admin: true,
        })
        .collect()
}

fn command_exists(program: &str, path_override: Option<&str>) -> bool {
    let mut cmd = system32_command("where.exe");
    cmd.arg(program);
    if let Some(p) = path_override {
        cmd.env("PATH", p);
    }
    run_command_with_timeout(&mut cmd, WHERE_TIMEOUT).is_ok_and(|o| o.status.success())
}

#[derive(Debug, Deserialize)]
struct WingetExport {
    #[serde(rename = "Sources", default)]
    sources: Vec<WingetExportSource>,
}

#[derive(Debug, Deserialize)]
struct WingetExportSource {
    #[serde(rename = "Packages", default)]
    packages: Vec<WingetExportPkg>,
}

#[derive(Debug, Deserialize)]
struct WingetExportPkg {
    #[serde(rename = "PackageIdentifier")]
    package_identifier: String,
    #[serde(rename = "Version", default)]
    version: Option<String>,
}

pub fn parse_winget_export_json(raw: &str) -> Vec<PackageEntry> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let Ok(export) = serde_json::from_str::<WingetExport>(trimmed) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for src in export.sources {
        for pkg in src.packages {
            let id = pkg.package_identifier.trim();
            if id.is_empty() {
                continue;
            }
            out.push(PackageEntry {
                id: id.to_string(),
                name: id.to_string(),
                version: pkg.version,
                source: PackageSource::Winget,
                selected: true,
                requires_admin: false,
            });
        }
    }
    out
}

fn discover_winget_packages() -> (bool, Vec<PackageEntry>) {
    if !command_exists("winget.exe", None) {
        return (false, Vec::new());
    }
    let Ok(tmp_dir) = ExclusiveTempDir::create("reclaim_winget") else {
        return (true, Vec::new());
    };
    let export_path = tmp_dir.path().join("export.json");

    let mut cmd = command_without_cwd("winget.exe");
    cmd.args([
        "export",
        "-o",
        &export_path.to_string_lossy(),
        "--accept-source-agreements",
        "--disable-interactivity",
    ]);
    let export_ok = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT)
        .is_ok_and(|o| o.status.success());

    let entries = if export_ok && export_path.is_file() {
        let content = fs::read_to_string(&export_path).unwrap_or_default();
        parse_winget_export_json(&content)
    } else {
        Vec::new()
    };

    (true, entries)
}

pub fn discover_scoop_packages_in(apps_dir: &Path) -> Vec<PackageEntry> {
    let mut entries = Vec::new();
    let Ok(read_dir) = fs::read_dir(apps_dir) else {
        return entries;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.eq_ignore_ascii_case("scoop") {
            continue;
        }
        let current_dir = path.join("current");
        let version = fs::read_to_string(current_dir.join("manifest.json"))
            .ok()
            .and_then(|raw| {
                serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')).ok()
            })
            .and_then(|v| {
                v.get("version")
                    .and_then(|ver| ver.as_str())
                    .map(String::from)
            });

        let bucket = fs::read_to_string(current_dir.join("install.json"))
            .ok()
            .and_then(|raw| {
                serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')).ok()
            })
            .and_then(|v| {
                v.get("bucket")
                    .and_then(|b| b.as_str())
                    .map(|s| s.trim().to_string())
            })
            .filter(|b| !b.is_empty() && !b.eq_ignore_ascii_case("main"));

        let id = match bucket {
            Some(b) => {
                let candidate = format!("{b}/{name}");
                if is_safe_package_id(PackageSource::Scoop, &candidate) {
                    candidate
                } else {
                    name.to_string()
                }
            }
            None => name.to_string(),
        };

        entries.push(PackageEntry {
            id,
            name: name.to_string(),
            version,
            source: PackageSource::Scoop,
            selected: true,
            requires_admin: false,
        });
    }
    entries
}

fn discover_scoop_packages() -> (bool, Vec<PackageEntry>) {
    let scoop_root = std::env::var_os("SCOOP")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("scoop")));

    let Some(root) = scoop_root else {
        return (false, Vec::new());
    };
    let apps_dir = root.join("apps");
    if !apps_dir.is_dir() {
        return (false, Vec::new());
    }

    (true, discover_scoop_packages_in(&apps_dir))
}

pub fn parse_choco_limit_output(raw: &str) -> Vec<PackageEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains('|') {
            continue;
        }
        let mut parts = trimmed.splitn(2, '|');
        let id = parts.next().unwrap_or_default().trim();
        let ver = parts.next().map(|v| v.trim().to_string());
        if id.is_empty() || id.eq_ignore_ascii_case("chocolatey") {
            continue;
        }
        out.push(PackageEntry {
            id: id.to_string(),
            name: id.to_string(),
            version: ver.filter(|v| !v.is_empty()),
            source: PackageSource::Chocolatey,
            selected: true,
            requires_admin: true,
        });
    }
    out
}

pub fn is_choco_v1_version(raw: &str) -> bool {
    let first_line = raw
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let major = first_line.split('.').next().unwrap_or("");
    matches!(major.parse::<u32>(), Ok(0 | 1))
}

fn discover_choco_packages() -> (bool, Vec<PackageEntry>) {
    if !command_exists("choco.exe", None) {
        return (false, Vec::new());
    }
    let mut ver_cmd = command_without_cwd("choco.exe");
    ver_cmd.arg("--version");
    let use_local_only = run_command_with_timeout(&mut ver_cmd, WHERE_TIMEOUT)
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| is_choco_v1_version(&decode_oem_or_utf8(&o.stdout)));

    let mut cmd = command_without_cwd("choco.exe");
    if use_local_only {
        cmd.args(["list", "--local-only", "--limit-output"]);
    } else {
        cmd.args(["list", "--limit-output"]);
    }
    let output = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT);
    let entries = match output {
        Ok(o) if o.status.success() => parse_choco_limit_output(&decode_oem_or_utf8(&o.stdout)),
        _ => Vec::new(),
    };
    (true, entries)
}

#[derive(Debug, Deserialize)]
struct RawAppxEntry {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "PackageFamilyName")]
    family_name: Option<String>,
    #[serde(rename = "Version")]
    version: Option<String>,
}

fn discover_store_appx_packages() -> Vec<PackageEntry> {
    let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -eq 'Store' } | Select-Object Name,PackageFamilyName,Version | ConvertTo-Json -Compress";
    let mut cmd = powershell_command();
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let Ok(out) = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let list = serde_json::from_str::<Vec<RawAppxEntry>>(trimmed)
        .ok()
        .or_else(|| {
            serde_json::from_str::<RawAppxEntry>(trimmed)
                .ok()
                .map(|one| vec![one])
        })
        .unwrap_or_default();

    list.into_iter()
        .filter_map(|item| {
            let name = item.name?;
            let id = item.family_name.unwrap_or_else(|| name.clone());
            Some(PackageEntry {
                id,
                name,
                version: item.version,
                source: PackageSource::StoreAppx,
                selected: false,
                requires_admin: false,
            })
        })
        .collect()
}

fn discover_uninstall_registry_packages() -> Vec<PackageEntry> {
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

    let mut entries = Vec::new();
    for (hive, subkey_path) in roots {
        let root_key = RegKey::predef(hive);
        let Ok(uninstall) = root_key.open_subkey(subkey_path) else {
            continue;
        };
        for name_res in uninstall.enum_keys() {
            let Ok(subkey_name) = name_res else {
                continue;
            };
            let Ok(app_key) = uninstall.open_subkey(&subkey_name) else {
                continue;
            };
            let system_component = app_key.get_value::<u32, _>("SystemComponent").unwrap_or(0);
            if system_component == 1 {
                continue;
            }
            let Ok(display_name) = app_key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let trimmed_name = display_name.trim();
            if trimmed_name.is_empty() {
                continue;
            }
            let version = app_key
                .get_value::<String, _>("DisplayVersion")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());

            entries.push(PackageEntry {
                id: subkey_name,
                name: trimmed_name.to_string(),
                version,
                source: PackageSource::UninstallRegistry,
                selected: false,
                requires_admin: false,
            });
        }
    }
    entries
}

#[derive(Debug, Deserialize)]
struct VscodeExtItem {
    identifier: Option<VscodeExtIdentifier>,
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VscodeExtIdentifier {
    id: String,
}

pub fn parse_vscode_extensions_json(raw: &str, source: PackageSource) -> Vec<PackageEntry> {
    let Ok(items) = serde_json::from_str::<Vec<VscodeExtItem>>(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| {
            let id = item.identifier?.id.trim().to_string();
            if id.is_empty() {
                return None;
            }
            Some(PackageEntry {
                id: id.clone(),
                name: id,
                version: item.version,
                source,
                selected: true,
                requires_admin: false,
            })
        })
        .collect()
}

fn discover_ide_extensions(folder_name: &str, source: PackageSource) -> Vec<PackageEntry> {
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return Vec::new();
    };
    let ext_json = PathBuf::from(profile)
        .join(folder_name)
        .join("extensions")
        .join("extensions.json");
    if !ext_json.is_file() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(&ext_json) else {
        return Vec::new();
    };
    parse_vscode_extensions_json(&raw, source)
}

#[derive(Debug, Deserialize)]
struct NpmGlobalList {
    #[serde(default)]
    dependencies: BTreeMap<String, NpmDepInfo>,
}

#[derive(Debug, Deserialize)]
struct NpmDepInfo {
    version: Option<String>,
}

pub fn parse_npm_global_json(raw: &str) -> Vec<PackageEntry> {
    let Ok(parsed) = serde_json::from_str::<NpmGlobalList>(raw) else {
        return Vec::new();
    };
    parsed
        .dependencies
        .into_iter()
        .filter(|(name, _)| name != "npm" && name != "corepack")
        .map(|(name, info)| PackageEntry {
            id: name.clone(),
            name,
            version: info.version,
            source: PackageSource::NpmGlobal,
            selected: true,
            requires_admin: false,
        })
        .collect()
}

fn discover_npm_global_packages() -> Vec<PackageEntry> {
    let npm_cmd = if command_exists("npm.cmd", None) {
        "npm.cmd"
    } else if command_exists("npm", None) {
        "npm"
    } else {
        return Vec::new();
    };
    let mut cmd = command_without_cwd(npm_cmd);
    cmd.args(["list", "-g", "--depth=0", "--json"]);
    let Ok(out) = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT) else {
        return Vec::new();
    };
    parse_npm_global_json(&String::from_utf8_lossy(&out.stdout))
}

#[derive(Debug, Deserialize)]
struct PipPackageItem {
    name: String,
    version: Option<String>,
}

pub fn parse_pip_list_json(raw: &str) -> Vec<PackageEntry> {
    let Ok(items) = serde_json::from_str::<Vec<PipPackageItem>>(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter(|p| {
            !p.name.eq_ignore_ascii_case("pip")
                && !p.name.eq_ignore_ascii_case("setuptools")
                && !p.name.eq_ignore_ascii_case("wheel")
        })
        .map(|p| PackageEntry {
            id: p.name.clone(),
            name: p.name,
            version: p.version,
            source: PackageSource::Pip,
            selected: true,
            requires_admin: false,
        })
        .collect()
}

fn discover_pip_packages() -> Vec<PackageEntry> {
    if !command_exists("pip.exe", None) && !command_exists("pip", None) {
        return Vec::new();
    }
    let mut cmd = command_without_cwd("pip");
    cmd.args(["list", "--format=json", "--disable-pip-version-check"]);
    let Ok(out) = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_pip_list_json(&String::from_utf8_lossy(&out.stdout))
}

#[derive(Debug, Deserialize)]
struct CargoCrates2 {
    #[serde(default)]
    installs: BTreeMap<String, serde_json::Value>,
}

pub fn parse_cargo_crates2_json(raw: &str) -> Vec<PackageEntry> {
    let Ok(parsed) = serde_json::from_str::<CargoCrates2>(raw) else {
        return Vec::new();
    };
    parsed
        .installs
        .into_keys()
        .filter_map(|key| {
            let mut parts = key.split_whitespace();
            let crate_name = parts.next()?.trim();
            let version = parts.next().map(|v| v.trim().to_string());
            if crate_name.is_empty() {
                return None;
            }
            Some(PackageEntry {
                id: crate_name.to_string(),
                name: crate_name.to_string(),
                version,
                source: PackageSource::Cargo,
                selected: true,
                requires_admin: false,
            })
        })
        .collect()
}

fn discover_cargo_packages() -> Vec<PackageEntry> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join(".cargo")));
    let Some(dir) = cargo_home else {
        return Vec::new();
    };
    let crates2 = dir.join(".crates2.json");
    if !crates2.is_file() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(&crates2) else {
        return Vec::new();
    };
    parse_cargo_crates2_json(&raw)
}

pub fn parse_gh_extensions_output(raw: &str) -> Vec<PackageEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let repo = if cols.len() >= 2 {
            cols[1].trim()
        } else {
            line.split_whitespace()
                .find(|tok| tok.contains('/'))
                .unwrap_or_default()
        };
        if repo.is_empty() || !repo.contains('/') {
            continue;
        }
        let version = cols
            .get(2)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        out.push(PackageEntry {
            id: repo.to_string(),
            name: repo.to_string(),
            version,
            source: PackageSource::GhExtension,
            selected: true,
            requires_admin: false,
        });
    }
    out
}

fn discover_gh_extensions() -> Vec<PackageEntry> {
    if !command_exists("gh.exe", None) && !command_exists("gh", None) {
        return Vec::new();
    }
    let mut cmd = command_without_cwd("gh");
    cmd.args(["extension", "list"]);
    let Ok(out) = run_command_with_timeout(&mut cmd, PACKAGE_DISCOVERY_TIMEOUT) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_gh_extensions_output(&String::from_utf8_lossy(&out.stdout))
}

fn deduplicate_packages(entries: Vec<PackageEntry>) -> Vec<PackageEntry> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = (format!("{:?}", entry.source), entry.id.to_ascii_lowercase());
        if seen.insert(key) {
            out.push(entry);
        }
    }
    out
}

pub fn discover_packages() -> PackageInventory {
    std::thread::scope(|s| {
        let winget_h = s.spawn(discover_winget_packages);
        let choco_h = s.spawn(discover_choco_packages);
        let appx_h = s.spawn(discover_store_appx_packages);
        let npm_h = s.spawn(discover_npm_global_packages);
        let pip_h = s.spawn(discover_pip_packages);
        let gh_h = s.spawn(discover_gh_extensions);

        let (scoop_available, scoop_entries) = discover_scoop_packages();
        let uninstall_entries = discover_uninstall_registry_packages();
        let vscode_entries = discover_ide_extensions(".vscode", PackageSource::VscodeExtension);
        let cursor_entries = discover_ide_extensions(".cursor", PackageSource::CursorExtension);
        let cargo_entries = discover_cargo_packages();

        let (winget_available, winget_entries) = winget_h.join().unwrap_or((false, Vec::new()));
        let (choco_available, choco_entries) = choco_h.join().unwrap_or((false, Vec::new()));
        let appx_entries = appx_h.join().unwrap_or_default();
        let npm_entries = npm_h.join().unwrap_or_default();
        let pip_entries = pip_h.join().unwrap_or_default();
        let gh_entries = gh_h.join().unwrap_or_default();

        let mut entries = Vec::new();
        entries.extend(winget_entries);
        entries.extend(scoop_entries);
        entries.extend(choco_entries);
        entries.extend(appx_entries);
        entries.extend(uninstall_entries);
        entries.extend(vscode_entries);
        entries.extend(cursor_entries);
        entries.extend(npm_entries);
        entries.extend(pip_entries);
        entries.extend(cargo_entries);
        entries.extend(gh_entries);

        PackageInventory {
            entries: deduplicate_packages(entries),
            winget_available,
            scoop_available,
            choco_available,
        }
    })
}

pub fn is_elevated_allowed_package_source(source: PackageSource) -> bool {
    matches!(
        source,
        PackageSource::Winget
            | PackageSource::EssentialRuntime
            | PackageSource::Chocolatey
            | PackageSource::StoreAppx
    )
}

pub fn reload_machine_path_from_registry() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let machine_path = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")
        .ok()
        .and_then(|k| k.get_value::<String, _>("Path").ok())
        .unwrap_or_default();

    let mut seen = BTreeSet::new();
    let mut segments = Vec::new();
    for raw_seg in machine_path.split(';') {
        let expanded = expand_windows_env_vars(raw_seg.trim());
        let trimmed = expanded.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            segments.push(trimmed.to_string());
        }
    }

    if segments.is_empty() {
        None
    } else {
        Some(segments.join(";"))
    }
}

pub fn reload_process_path_from_registry() -> Option<String> {
    if crate::elevation::is_elevated() {
        return reload_machine_path_from_registry();
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let machine_path = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")
        .ok()
        .and_then(|k| k.get_value::<String, _>("Path").ok())
        .unwrap_or_default();

    let user_path = hkcu
        .open_subkey("Environment")
        .ok()
        .and_then(|k| k.get_value::<String, _>("Path").ok())
        .unwrap_or_default();

    let current_path = std::env::var("PATH").unwrap_or_default();

    let mut seen = BTreeSet::new();
    let mut segments = Vec::new();
    for source in [&machine_path, &user_path, &current_path] {
        for raw_seg in source.split(';') {
            let expanded = expand_windows_env_vars(raw_seg.trim());
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if seen.insert(key) {
                segments.push(trimmed.to_string());
            }
        }
    }

    if segments.is_empty() {
        None
    } else {
        Some(segments.join(";"))
    }
}

fn is_basic_id_segment(seg: &str, allow_plus: bool) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('-') || seg.contains("..") {
        return false;
    }
    seg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (allow_plus && b == b'+')
    })
}

pub fn is_safe_package_id(source: PackageSource, id: &str) -> bool {
    if id.is_empty()
        || id != id.trim()
        || id.len() > 256
        || id.starts_with('-')
        || id.contains("..")
        || !id.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }

    match source {
        PackageSource::GhExtension => {
            let Some((owner, repo)) = id.split_once('/') else {
                return false;
            };
            !repo.contains('/')
                && !owner.starts_with('.')
                && !repo.starts_with('.')
                && is_basic_id_segment(owner, false)
                && is_basic_id_segment(repo, false)
        }
        PackageSource::NpmGlobal => {
            if let Some(after_at) = id.strip_prefix('@') {
                let Some((scope, pkg)) = after_at.split_once('/') else {
                    return false;
                };
                !pkg.contains('/')
                    && !pkg.contains('@')
                    && !scope.contains('@')
                    && is_basic_id_segment(scope, false)
                    && is_basic_id_segment(pkg, false)
            } else {
                !id.contains('/') && !id.contains('@') && is_basic_id_segment(id, false)
            }
        }
        PackageSource::Scoop => {
            if let Some((bucket, app)) = id.split_once('/') {
                !app.contains('/')
                    && is_basic_id_segment(bucket, false)
                    && is_basic_id_segment(app, true)
            } else {
                is_basic_id_segment(id, true)
            }
        }
        PackageSource::Winget
        | PackageSource::EssentialRuntime
        | PackageSource::Chocolatey
        | PackageSource::Pip
        | PackageSource::Cargo
        | PackageSource::VscodeExtension
        | PackageSource::CursorExtension
        | PackageSource::StoreAppx
        | PackageSource::UninstallRegistry => {
            !id.contains('/') && !id.contains('@') && is_basic_id_segment(id, true)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreInstallAction {
    WingetById(String),
    WingetByName(String),
    ManualRequired(String),
}

pub fn is_msstore_product_id(id: &str) -> bool {
    let valid_len = id.len() == 12 || id.len() == 14;
    valid_len
        && (id.starts_with('9') || id.starts_with("XP"))
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_safe_store_display_name(name: &str) -> bool {
    if name.is_empty()
        || name != name.trim()
        || name.len() > 128
        || name.starts_with('-')
        || name.contains("..")
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'+'))
}

pub fn plan_store_appx_install(pkg: &PackageEntry) -> StoreInstallAction {
    if is_msstore_product_id(&pkg.id) {
        return StoreInstallAction::WingetById(pkg.id.clone());
    }
    let looks_like_package_family = pkg.id.contains('_');
    if !looks_like_package_family && is_safe_package_id(PackageSource::Winget, &pkg.id) {
        return StoreInstallAction::WingetById(pkg.id.clone());
    }
    let looks_like_reverse_dns = pkg.name.contains('.') && !pkg.name.contains(' ');
    if !looks_like_reverse_dns && is_safe_store_display_name(&pkg.name) {
        return StoreInstallAction::WingetByName(pkg.name.clone());
    }
    StoreInstallAction::ManualRequired(pkg.id.clone())
}

const WINGET_EXIT_UPDATE_NOT_APPLICABLE: i32 = -1978335189;
const WINGET_EXIT_PACKAGE_ALREADY_INSTALLED: i32 = -1978335135;

pub fn is_winget_already_installed_exit_code(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(WINGET_EXIT_UPDATE_NOT_APPLICABLE | WINGET_EXIT_PACKAGE_ALREADY_INSTALLED)
    )
}

pub fn is_acceptable_installer_exit_code(program: &str, code: Option<i32>) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    if base.eq_ignore_ascii_case("winget.exe") || base.eq_ignore_ascii_case("winget") {
        return code == Some(0)
            || code == Some(ERROR_SUCCESS_REBOOT_REQUIRED)
            || is_winget_already_installed_exit_code(code);
    }
    if base.eq_ignore_ascii_case("choco.exe") || base.eq_ignore_ascii_case("choco") {
        return code == Some(0) || code == Some(ERROR_SUCCESS_REBOOT_REQUIRED);
    }
    code == Some(0)
}

fn run_install_command(program: &str, args: &[&str], effective_path: &str) -> Result<(), String> {
    let output = command_without_cwd(program)
        .args(args)
        .env("PATH", effective_path)
        .output()
        .map_err(|e| format!("failed to launch {program}: {e}"))?;

    if output.status.success() || is_acceptable_installer_exit_code(program, output.status.code()) {
        Ok(())
    } else {
        let stderr = decode_oem_or_utf8(&output.stderr).trim().to_string();
        let stdout = decode_oem_or_utf8(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!(
            "{program} exited with {:?}: {detail}",
            output.status.code()
        ))
    }
}

fn resolve_verified_winget_exe(machine_path: &str) -> Option<String> {
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let winapps = PathBuf::from(pf).join("WindowsApps");
        if let Ok(rd) = fs::read_dir(&winapps) {
            let mut dirs: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.to_ascii_lowercase()
                            .starts_with("microsoft.desktopappinstaller_")
                    })
                })
                .collect();
            dirs.sort();
            dirs.reverse();
            for dir in dirs {
                let candidate = dir.join("winget.exe");
                if is_binary_in_admin_protected_location(&candidate) {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
    }
    resolve_verified_system_exe(&["winget.exe"], machine_path)
}

fn resolve_verified_choco_exe(machine_path: &str) -> Option<String> {
    if let Some(pd) = std::env::var_os("ProgramData") {
        let candidate = PathBuf::from(pd)
            .join("chocolatey")
            .join("bin")
            .join("choco.exe");
        if is_binary_in_admin_protected_location(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    resolve_verified_system_exe(&["choco.exe"], machine_path)
}

fn resolve_verified_system_exe(candidates: &[&str], machine_path: &str) -> Option<String> {
    for dir in machine_path.split(';') {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            continue;
        }
        for candidate in candidates {
            let candidate_path = Path::new(trimmed).join(candidate);
            if is_binary_in_admin_protected_location(&candidate_path) {
                return Some(candidate_path.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn resolve_command_in_path(candidates: &[&str], effective_path: &str) -> Option<String> {
    for candidate in candidates {
        if command_exists(candidate, Some(effective_path)) {
            return Some((*candidate).to_string());
        }
        for dir in effective_path.split(';') {
            let candidate_path = Path::new(dir).join(candidate);
            if candidate_path.is_file() {
                return Some(candidate_path.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn install_single_package(
    pkg: &PackageEntry,
    effective_path: &str,
    elevated_mode: bool,
) -> Result<bool, String> {
    if elevated_mode && !is_elevated_allowed_package_source(pkg.source) {
        return Err(format!(
            "refusing user-scoped package source {:?} for '{}' in elevated mode",
            pkg.source, pkg.id
        ));
    }
    if pkg.source != PackageSource::StoreAppx && !is_safe_package_id(pkg.source, &pkg.id) {
        return Err(format!("invalid package id '{}'", pkg.id));
    }

    match pkg.source {
        PackageSource::EssentialRuntime | PackageSource::Winget => {
            let exe = if elevated_mode {
                resolve_verified_winget_exe(effective_path).ok_or_else(|| {
                    "verified admin-protected winget.exe not found in system paths".to_string()
                })?
            } else {
                "winget.exe".to_string()
            };
            run_install_command(
                &exe,
                &[
                    "install",
                    "--id",
                    &pkg.id,
                    "--exact",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ],
                effective_path,
            )?;
            Ok(true)
        }
        PackageSource::StoreAppx => {
            let exe = if elevated_mode {
                resolve_verified_winget_exe(effective_path).ok_or_else(|| {
                    "verified admin-protected winget.exe not found in system paths".to_string()
                })?
            } else {
                "winget.exe".to_string()
            };
            match plan_store_appx_install(pkg) {
                StoreInstallAction::WingetById(id) => {
                    run_install_command(
                        &exe,
                        &[
                            "install",
                            "--id",
                            &id,
                            "--source",
                            "msstore",
                            "--exact",
                            "--silent",
                            "--accept-package-agreements",
                            "--accept-source-agreements",
                            "--disable-interactivity",
                        ],
                        effective_path,
                    )?;
                    Ok(true)
                }
                StoreInstallAction::WingetByName(display_name) => {
                    run_install_command(
                        &exe,
                        &[
                            "install",
                            "--source",
                            "msstore",
                            "--name",
                            &display_name,
                            "--exact",
                            "--silent",
                            "--accept-package-agreements",
                            "--accept-source-agreements",
                            "--disable-interactivity",
                        ],
                        effective_path,
                    )?;
                    Ok(true)
                }
                StoreInstallAction::ManualRequired(_) => Ok(false),
            }
        }
        PackageSource::Scoop => {
            let exe = resolve_command_in_path(&["scoop.cmd", "scoop"], effective_path)
                .ok_or_else(|| "scoop not found in PATH".to_string())?;
            if let Some((bucket, _)) = pkg.id.split_once('/') {
                if !bucket.eq_ignore_ascii_case("main") {
                    let _ = run_install_command(&exe, &["bucket", "add", bucket], effective_path);
                }
            }
            run_install_command(&exe, &["install", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::Chocolatey => {
            let exe = if elevated_mode {
                resolve_verified_choco_exe(effective_path).ok_or_else(|| {
                    "verified admin-protected choco.exe not found in system paths".to_string()
                })?
            } else {
                resolve_command_in_path(&["choco.exe", "choco"], effective_path)
                    .ok_or_else(|| "choco not found in PATH".to_string())?
            };
            run_install_command(&exe, &["install", &pkg.id, "-y"], effective_path)?;
            Ok(true)
        }
        PackageSource::NpmGlobal => {
            let exe = resolve_command_in_path(&["npm.cmd", "npm"], effective_path)
                .ok_or_else(|| "npm not found in PATH".to_string())?;
            run_install_command(&exe, &["install", "-g", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::Pip => {
            let exe = resolve_command_in_path(&["pip.exe", "pip"], effective_path)
                .ok_or_else(|| "pip not found in PATH".to_string())?;
            run_install_command(&exe, &["install", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::Cargo => {
            let exe = resolve_command_in_path(&["cargo.exe", "cargo"], effective_path)
                .ok_or_else(|| "cargo not found in PATH".to_string())?;
            run_install_command(&exe, &["install", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::GhExtension => {
            let exe = resolve_command_in_path(&["gh.exe", "gh"], effective_path)
                .ok_or_else(|| "gh not found in PATH".to_string())?;
            run_install_command(&exe, &["extension", "install", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::VscodeExtension => {
            let exe = resolve_command_in_path(&["code.cmd", "code"], effective_path)
                .ok_or_else(|| "VS Code CLI not found in PATH".to_string())?;
            run_install_command(&exe, &["--install-extension", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::CursorExtension => {
            let exe = resolve_command_in_path(&["cursor.cmd", "cursor"], effective_path)
                .ok_or_else(|| "Cursor CLI not found in PATH".to_string())?;
            run_install_command(&exe, &["--install-extension", &pkg.id], effective_path)?;
            Ok(true)
        }
        PackageSource::UninstallRegistry => Ok(false),
    }
}

pub fn install_elevated_packages(
    selected: &[PackageEntry],
    include_runtimes: bool,
    on_progress: &dyn Fn(&str),
) -> Result<PackageRestoreReport, String> {
    for pkg in selected {
        if !is_elevated_allowed_package_source(pkg.source) {
            return Err(format!(
                "refusing user-scoped package '{}' ({:?}) in elevated installer",
                pkg.id, pkg.source
            ));
        }
    }
    Ok(install_selected_packages_inner(
        selected,
        include_runtimes,
        true,
        on_progress,
    ))
}

pub fn install_selected_packages(
    selected: &[PackageEntry],
    include_runtimes: bool,
    on_progress: &dyn Fn(&str),
) -> PackageRestoreReport {
    install_selected_packages_inner(
        selected,
        include_runtimes,
        crate::elevation::is_elevated(),
        on_progress,
    )
}

fn install_selected_packages_inner(
    selected: &[PackageEntry],
    include_runtimes: bool,
    elevated_mode: bool,
    on_progress: &dyn Fn(&str),
) -> PackageRestoreReport {
    let mut report = PackageRestoreReport::default();

    let mut stage1_runtimes: Vec<PackageEntry> = Vec::new();
    let mut stage2_managers: Vec<PackageEntry> = Vec::new();
    let mut stage3_toolchains: Vec<PackageEntry> = Vec::new();

    if include_runtimes {
        stage1_runtimes.extend(essential_runtime_packages());
    }

    for pkg in selected {
        match pkg.source {
            PackageSource::EssentialRuntime => {
                if !stage1_runtimes
                    .iter()
                    .any(|r| r.id.eq_ignore_ascii_case(&pkg.id))
                {
                    stage1_runtimes.push(pkg.clone());
                }
            }
            PackageSource::Winget
            | PackageSource::Scoop
            | PackageSource::Chocolatey
            | PackageSource::StoreAppx => stage2_managers.push(pkg.clone()),
            PackageSource::NpmGlobal
            | PackageSource::Pip
            | PackageSource::Cargo
            | PackageSource::GhExtension
            | PackageSource::VscodeExtension
            | PackageSource::CursorExtension => stage3_toolchains.push(pkg.clone()),
            PackageSource::UninstallRegistry => {
                report.skipped.push(pkg.id.clone());
            }
        }
    }

    let stages = [
        ("Stage 1: Essential Runtimes", stage1_runtimes),
        ("Stage 2: Applications & Package Managers", stage2_managers),
        ("Stage 3: Toolchains & IDE Extensions", stage3_toolchains),
    ];

    let mut effective_path = if elevated_mode {
        reload_machine_path_from_registry().unwrap_or_default()
    } else {
        reload_process_path_from_registry()
            .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default())
    };

    for (stage_label, pkgs) in stages {
        if pkgs.is_empty() {
            continue;
        }
        on_progress(stage_label);
        for pkg in &pkgs {
            on_progress(&format!("Installing {} ({:?})", pkg.id, pkg.source));
            match install_single_package(pkg, &effective_path, elevated_mode) {
                Ok(true) => report.installed.push(pkg.id.clone()),
                Ok(false) => report.skipped.push(pkg.id.clone()),
                Err(err) => report.failed.push(PackageInstallFailure {
                    id: pkg.id.clone(),
                    source: pkg.source,
                    error: err,
                }),
            }
        }
        let refreshed = if elevated_mode {
            reload_machine_path_from_registry()
        } else {
            reload_process_path_from_registry()
        };
        if let Some(refreshed) = refreshed {
            effective_path = refreshed;
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn essential_runtime_packages_include_vcpp_directx_and_dotnet() {
        let runtimes = essential_runtime_packages();
        let ids: Vec<&str> = runtimes.iter().map(|r| r.id.as_str()).collect();
        assert!(ids.contains(&"Microsoft.VCRedist.2005.x86"));
        assert!(ids.contains(&"Microsoft.VCRedist.2005.x64"));
        assert!(ids.contains(&"Microsoft.VCRedist.2015+.x86"));
        assert!(ids.contains(&"Microsoft.VCRedist.2015+.x64"));
        assert!(ids.contains(&"Microsoft.DirectX"));
        assert!(ids.contains(&"Microsoft.DotNet.DesktopRuntime.8"));
        assert!(ids.contains(&"Microsoft.DotNet.DesktopRuntime.9"));
        assert!(runtimes
            .iter()
            .all(|r| r.source == PackageSource::EssentialRuntime && r.requires_admin));
    }

    #[test]
    fn discovers_scoop_buckets_from_install_json() {
        let tmp = tempdir().expect("tempdir");
        let apps = tmp.path().join("apps");

        let rg = apps.join("ripgrep").join("current");
        fs::create_dir_all(&rg).expect("mkdir rg");
        fs::write(rg.join("manifest.json"), r#"{"version":"14.1.0"}"#).expect("write");
        fs::write(rg.join("install.json"), r#"{"bucket":"main"}"#).expect("write");

        let vsc = apps.join("vscode").join("current");
        fs::create_dir_all(&vsc).expect("mkdir vsc");
        fs::write(vsc.join("manifest.json"), r#"{"version":"1.96.0"}"#).expect("write");
        fs::write(vsc.join("install.json"), r#"{"bucket":"extras"}"#).expect("write");

        let found = discover_scoop_packages_in(&apps);
        assert_eq!(found.len(), 2);
        let ids: BTreeSet<&str> = found.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains("ripgrep"));
        assert!(ids.contains("extras/vscode"));
    }

    #[test]
    fn parses_winget_npm_pip_cargo_choco_vscode_and_gh_inventories() {
        let winget_json =
            r#"{"Sources":[{"Packages":[{"PackageIdentifier":"Git.Git","Version":"2.47.0"}]}]}"#;
        let w = parse_winget_export_json(winget_json);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].id, "Git.Git");

        let bom_winget_json = format!("\u{feff}{winget_json}");
        let w_bom = parse_winget_export_json(&bom_winget_json);
        assert_eq!(w_bom.len(), 1);
        assert_eq!(w_bom[0].id, "Git.Git");

        let npm_json =
            r#"{"dependencies":{"npm":{"version":"10.0.0"},"typescript":{"version":"5.7.0"}}}"#;
        let n = parse_npm_global_json(npm_json);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].id, "typescript");

        let pip_json = r#"[{"name":"pip","version":"24.0"},{"name":"ruff","version":"0.8.0"}]"#;
        let p = parse_pip_list_json(pip_json);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, "ruff");

        let cargo_json = r#"{"installs":{"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)":{}}}"#;
        let c = parse_cargo_crates2_json(cargo_json);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].id, "ripgrep");
        assert_eq!(c[0].version.as_deref(), Some("14.1.0"));

        let choco_out = "chocolatey|2.3.0\n7zip|24.8.0\n";
        let ch = parse_choco_limit_output(choco_out);
        assert_eq!(ch.len(), 1);
        assert_eq!(ch[0].id, "7zip");

        let vscode_json =
            r#"[{"identifier":{"id":"rust-lang.rust-analyzer"},"version":"0.3.2200"}]"#;
        let vs = parse_vscode_extensions_json(vscode_json, PackageSource::VscodeExtension);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].id, "rust-lang.rust-analyzer");

        let gh_out = "gh dash\tdlvh/gh-dash\tv4.0.0\n";
        let gh = parse_gh_extensions_output(gh_out);
        assert_eq!(gh.len(), 1);
        assert_eq!(gh[0].id, "dlvh/gh-dash");
    }

    #[test]
    fn rejects_unsafe_package_ids_and_command_injections_per_source() {
        assert!(is_safe_package_id(
            PackageSource::Winget,
            "Microsoft.VCRedist.2015+.x64"
        ));
        assert!(is_safe_package_id(PackageSource::NpmGlobal, "@types/node"));
        assert!(is_safe_package_id(PackageSource::NpmGlobal, "typescript"));
        assert!(is_safe_package_id(
            PackageSource::GhExtension,
            "dlvh/gh-dash"
        ));
        assert!(is_safe_package_id(
            PackageSource::Scoop,
            "extras/vcredist2022"
        ));
        assert!(is_safe_package_id(
            PackageSource::VscodeExtension,
            "rust-lang.rust-analyzer"
        ));

        let injections = [
            "",
            " leading",
            "trailing ",
            "--flag-injection",
            "pkg & calc.exe",
            "pkg\nwhoami",
            "$(calc.exe)",
            "pkg\" --silent",
            "'pkg'",
            "pkg%PATH%",
            "pkg!TEMP!",
            "pkg^evil",
            "http://evil.example/pkg",
            "git+https://github.com/evil/repo",
            "file:///C:/evil.whl",
            r"C:\evil\pkg",
            "pkg..escape",
            "pkg:tag",
        ];

        for bad in injections {
            for source in [
                PackageSource::Winget,
                PackageSource::Scoop,
                PackageSource::Chocolatey,
                PackageSource::NpmGlobal,
                PackageSource::Pip,
                PackageSource::Cargo,
                PackageSource::GhExtension,
                PackageSource::VscodeExtension,
                PackageSource::CursorExtension,
            ] {
                assert!(
                    !is_safe_package_id(source, bad),
                    "expected rejected for {source:?}: {bad:?}"
                );
            }
        }

        assert!(!is_safe_package_id(PackageSource::GhExtension, "no-slash"));
        assert!(!is_safe_package_id(PackageSource::GhExtension, "a/b/c"));
        assert!(!is_safe_package_id(PackageSource::NpmGlobal, "@onlyscope"));
        assert!(!is_safe_package_id(PackageSource::Pip, "pkg/sub"));
        assert!(!is_safe_package_id(PackageSource::Cargo, "crate/sub"));
    }

    #[test]
    fn store_appx_install_plan_handles_product_ids_names_and_package_families() {
        let product = PackageEntry {
            id: "9N0DX20HK701".to_string(),
            name: "Windows Terminal".to_string(),
            version: None,
            source: PackageSource::StoreAppx,
            selected: true,
            requires_admin: false,
        };
        assert_eq!(
            plan_store_appx_install(&product),
            StoreInstallAction::WingetById("9N0DX20HK701".to_string())
        );

        let family_with_friendly_name = PackageEntry {
            id: "Microsoft.WindowsTerminal_8wekyb3d8bbwe".to_string(),
            name: "Windows Terminal".to_string(),
            version: None,
            source: PackageSource::StoreAppx,
            selected: true,
            requires_admin: false,
        };
        assert_eq!(
            plan_store_appx_install(&family_with_friendly_name),
            StoreInstallAction::WingetByName("Windows Terminal".to_string())
        );

        let family_with_reverse_dns = PackageEntry {
            id: "Microsoft.WindowsTerminal_8wekyb3d8bbwe".to_string(),
            name: "Microsoft.WindowsTerminal".to_string(),
            version: None,
            source: PackageSource::StoreAppx,
            selected: true,
            requires_admin: false,
        };
        assert_eq!(
            plan_store_appx_install(&family_with_reverse_dns),
            StoreInstallAction::ManualRequired(
                "Microsoft.WindowsTerminal_8wekyb3d8bbwe".to_string()
            )
        );
    }

    #[test]
    fn reload_process_path_from_registry_returns_non_empty() {
        let path = reload_process_path_from_registry();
        assert!(path.is_some());
        assert!(!path.unwrap().is_empty());
    }

    #[test]
    fn treats_winget_already_installed_exit_codes_as_success() {
        assert!(is_winget_already_installed_exit_code(Some(-1978335189)));
        assert!(is_winget_already_installed_exit_code(Some(
            0x8A15_002B_u32 as i32
        )));
        assert!(is_winget_already_installed_exit_code(Some(-1978335135)));
        assert!(is_winget_already_installed_exit_code(Some(
            0x8A15_0061_u32 as i32
        )));
        assert!(!is_winget_already_installed_exit_code(Some(1)));
        assert!(!is_winget_already_installed_exit_code(Some(-1)));
        assert!(!is_winget_already_installed_exit_code(None));
    }

    #[test]
    fn scoop_discovery_strips_utf8_bom_and_elevated_blocks_user_sources() {
        let tmp = tempdir().expect("tempdir");
        let apps = tmp.path().join("apps");
        let tool = apps.join("fd").join("current");
        fs::create_dir_all(&tool).expect("mkdir fd");
        fs::write(
            tool.join("manifest.json"),
            "\u{feff}{\"version\":\"10.2.0\"}",
        )
        .expect("write");
        fs::write(tool.join("install.json"), "\u{feff}{\"bucket\":\"extras\"}").expect("write");

        let found = discover_scoop_packages_in(&apps);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "extras/fd");
        assert_eq!(found[0].version.as_deref(), Some("10.2.0"));

        assert!(is_elevated_allowed_package_source(PackageSource::Winget));
        assert!(is_elevated_allowed_package_source(
            PackageSource::EssentialRuntime
        ));
        assert!(is_elevated_allowed_package_source(
            PackageSource::Chocolatey
        ));
        for blocked in [
            PackageSource::Scoop,
            PackageSource::NpmGlobal,
            PackageSource::Pip,
            PackageSource::Cargo,
            PackageSource::GhExtension,
            PackageSource::VscodeExtension,
            PackageSource::CursorExtension,
        ] {
            assert!(!is_elevated_allowed_package_source(blocked));
            let err = install_elevated_packages(
                &[PackageEntry {
                    id: "pkg".to_string(),
                    name: "pkg".to_string(),
                    version: None,
                    source: blocked,
                    selected: true,
                    requires_admin: true,
                }],
                false,
                &|_| {},
            );
            assert!(err.is_err());
        }

        assert!(is_acceptable_installer_exit_code("winget.exe", Some(3010)));
        assert!(is_acceptable_installer_exit_code(
            r"C:\Program Files\WindowsApps\pkg\winget.exe",
            Some(3010)
        ));
        assert!(is_acceptable_installer_exit_code("choco.exe", Some(3010)));
        assert!(!is_acceptable_installer_exit_code("pip.exe", Some(3010)));
        assert!(is_choco_v1_version("1.4.0\n"));
        assert!(!is_choco_v1_version("2.3.0\n"));
    }
}
