use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::AtomicBool;

use reclaim_core::backup::{
    execute_backup, inspect_backup, unlock_vault_crypto, BackupError, BackupRequest,
    VAULT_HEADER_FILENAME,
};
use reclaim_core::checksum::verify_checksums;
use reclaim_core::crypto::RecoveryKey;
use reclaim_core::exclusions::ExclusionRules;
use reclaim_core::models::{
    DiscoveredItem, DryRunAction, ItemCategory, OsCompat, OsInfo, Sensitivity,
};
use reclaim_core::pending::PendingQueue;
use reclaim_core::restore::{
    compute_dry_run, execute_restore, MapPathResolver, PathTokenResolver, RestoreError,
    RestoreSelection,
};
use reclaim_core::rollback::RollbackJournal;
use tempfile::tempdir;

fn win10_os() -> OsInfo {
    OsInfo {
        product_name: "Windows 10 Pro".to_string(),
        display_version: "22H2".to_string(),
        build_number: 19045,
        major_version: 10,
        arch: "x86_64".to_string(),
        computer_name: "OLD-PC".to_string(),
        username: "demo_user".to_string(),
        license_status: Some("Licensed".to_string()),
    }
}

fn win11_os() -> OsInfo {
    OsInfo {
        product_name: "Windows 11 Pro".to_string(),
        display_version: "24H2".to_string(),
        build_number: 26100,
        major_version: 10,
        arch: "x86_64".to_string(),
        computer_name: "NEW-PC".to_string(),
        username: "demo_user".to_string(),
        license_status: Some("Licensed".to_string()),
    }
}

#[test]
fn full_encrypted_backup_verify_inspect_dry_run_restore_pending_remap_and_rollback() {
    let env = tempdir().expect("tempdir");

    let src_root = env.path().join("source_pc");
    let vencord_src = src_root.join("vencord");
    let taskbarx_src = src_root.join("taskbarx");
    let windhawk_src = src_root.join("windhawk");
    let cs2_src = src_root.join("cs2_autoexec.cfg");
    let repo_env_src = src_root.join("portfolio.env");
    let brave_src = src_root.join("Bookmarks");

    fs::create_dir_all(vencord_src.join("themes")).expect("mkdir themes");
    fs::create_dir_all(vencord_src.join("Cache")).expect("mkdir cache");
    fs::create_dir_all(&taskbarx_src).expect("mkdir taskbarx");
    fs::create_dir_all(&windhawk_src).expect("mkdir windhawk");

    let large_theme: Vec<u8> = (0..90_000usize).map(|i| b'a' + (i % 26) as u8).collect();
    fs::write(vencord_src.join("settings.json"), b"{\"backed_up\":true}").expect("write settings");
    fs::write(vencord_src.join("themes/custom.css"), &large_theme).expect("write theme");
    fs::write(vencord_src.join("Cache/junk.bin"), b"ignored cache").expect("write cache");
    fs::write(vencord_src.join("model.safetensors"), b"ignored weights").expect("write model");
    fs::write(taskbarx_src.join("config.ini"), b"center=1").expect("write taskbarx");
    fs::write(windhawk_src.join("engine.ini"), b"enabled=1").expect("write windhawk");
    fs::write(&cs2_src, b"fps_max 400\n").expect("write cs2");
    fs::write(&repo_env_src, b"DATABASE_URL=postgres://local\n").expect("write env");
    fs::write(&brave_src, b"{\"roots\":{}}").expect("write bookmarks");

    let backup_dest = env.path().join("external_drive");
    let key = RecoveryKey::generate();
    let wrong_key = RecoveryKey::generate();

    let req = BackupRequest {
        destination_root: backup_dest.clone(),
        backup_folder_name: Some("ReclaimBackup_E2E".to_string()),
        source_os: win10_os(),
        items: vec![
            DiscoveredItem {
                id: "vencord".to_string(),
                name: "Vencord".to_string(),
                category: ItemCategory::AppSettingsMods,
                source_paths: vec![vencord_src.to_string_lossy().into_owned()],
                restore_target: "{APPDATA}\\Vencord".to_string(),
                source_mappings: Vec::new(),
                size_bytes: large_theme.len() as u64 + 18,
                file_count: 2,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: vec!["Discord.exe".to_string()],
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            },
            DiscoveredItem {
                id: "taskbarx".to_string(),
                name: "TaskbarX".to_string(),
                category: ItemCategory::WindowsSettings,
                source_paths: vec![taskbarx_src.to_string_lossy().into_owned()],
                restore_target: "{APPDATA}\\TaskbarX".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 8,
                file_count: 1,
                os_compat: OsCompat::Win10Only,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            },
            DiscoveredItem {
                id: "windhawk".to_string(),
                name: "Windhawk".to_string(),
                category: ItemCategory::AppSettingsMods,
                source_paths: vec![windhawk_src.to_string_lossy().into_owned()],
                restore_target: "{PROGRAMDATA}\\Windhawk".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 9,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: true,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            },
            DiscoveredItem {
                id: "cs2_cfg".to_string(),
                name: "CS2 Config".to_string(),
                category: ItemCategory::GameSaves,
                source_paths: vec![cs2_src.to_string_lossy().into_owned()],
                restore_target: "{STEAM_LIBRARY:730}\\game\\csgo\\cfg\\autoexec.cfg".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 12,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 4,
            },
            DiscoveredItem {
                id: "repo_env".to_string(),
                name: "Portfolio .env".to_string(),
                category: ItemCategory::DevAi,
                source_paths: vec![repo_env_src.to_string_lossy().into_owned()],
                restore_target: "{DEV_REPO:portfolio}\\.env".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 30,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Sensitive,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            },
            DiscoveredItem {
                id: "brave_bookmarks".to_string(),
                name: "Brave Bookmarks".to_string(),
                category: ItemCategory::Browsers,
                source_paths: vec![brave_src.to_string_lossy().into_owned()],
                restore_target: "{LOCALAPPDATA}\\Brave\\Bookmarks".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 12,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: vec!["brave.exe".to_string()],
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 5,
            },
        ],
        packages: Vec::new(),
        hardware_drivers: Vec::new(),
        extra_artifacts: Vec::new(),
        manual_checklist: vec!["Export Brave passwords".to_string()],
        user_note: Some("Clean install to Win11".to_string()),
        exclusion_rules: ExclusionRules::default(),
        item_exclude_patterns: BTreeMap::new(),
        encrypt: true,
        recovery_key: Some(key.clone()),
        copy_binaries: Vec::new(),
    };

    let cancel = AtomicBool::new(false);
    let backup_res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
    assert_eq!(backup_res.manifest.entries.len(), 7);

    let header_raw =
        fs::read_to_string(backup_res.backup_dir.join(VAULT_HEADER_FILENAME)).expect("header");
    assert!(!header_raw.contains("demo_user"));
    assert!(!header_raw.contains("OLD-PC"));
    assert!(!header_raw.contains("vencord"));

    assert!(matches!(
        inspect_backup(&backup_res.backup_dir, None),
        Err(BackupError::KeyRequired)
    ));
    assert!(matches!(
        inspect_backup(&backup_res.backup_dir, Some(&wrong_key)),
        Err(BackupError::InvalidRecoveryKey)
    ));

    let inspected = inspect_backup(&backup_res.backup_dir, Some(&key)).expect("inspect");
    let crypto = unlock_vault_crypto(&inspected.vault_header, &key).expect("unlock");
    let verify_report = verify_checksums(
        &backup_res.backup_dir,
        &inspected.checksums_path,
        Some(&crypto),
    )
    .expect("verify");
    assert!(verify_report.ok);
    assert_eq!(verify_report.verified_files, verify_report.total_files);

    let target_pc = env.path().join("fresh_win11_pc");
    let appdata = target_pc.join("AppData\\Roaming");
    let localappdata = target_pc.join("AppData\\Local");
    let programdata = target_pc.join("ProgramData");
    let repo_dir = target_pc.join("dev\\portfolio");
    fs::create_dir_all(appdata.join("Vencord")).expect("mkdir existing vencord");
    fs::create_dir_all(&localappdata).expect("mkdir localappdata");
    fs::create_dir_all(&programdata).expect("mkdir programdata");

    let existing_vencord_settings = appdata.join("Vencord\\settings.json");
    fs::write(&existing_vencord_settings, b"{\"fresh_default\":true}")
        .expect("write existing settings");

    let mut resolver = MapPathResolver::new()
        .with_token("APPDATA", &appdata)
        .with_token("LOCALAPPDATA", &localappdata)
        .with_token("PROGRAMDATA", &programdata)
        .with_existing_only_token("DEV_REPO:portfolio", &repo_dir);

    let selection = RestoreSelection {
        running_processes: vec!["discord.exe".to_string()],
        ..RestoreSelection::default()
    };

    let win11 = win11_os();
    let dry_run = compute_dry_run(&inspected.manifest, &win11, &selection, false, &resolver);
    assert_eq!(dry_run.overwrite_count, 1);
    assert_eq!(dry_run.create_count, 3);
    assert_eq!(dry_run.os_mismatch_count, 1);
    assert_eq!(dry_run.pending_count, 2);
    assert_eq!(dry_run.admin_required_count, 1);
    assert_eq!(dry_run.conflicting_processes, vec!["Discord.exe"]);
    assert!(dry_run
        .items
        .iter()
        .any(|i| i.item_id == "taskbarx" && i.action == DryRunAction::SkipOsMismatch));

    let dry_run_override =
        compute_dry_run(&inspected.manifest, &win11, &selection, true, &resolver);
    assert_eq!(dry_run_override.os_mismatch_count, 0);
    assert_eq!(dry_run_override.create_count, 4);

    let pending_file = target_pc.join("Reclaim\\pending_restores.json");
    let mut pending_queue = PendingQueue::load(&pending_file).expect("load pending");
    let rollback_journal = RollbackJournal::new(target_pc.join("Reclaim\\Rollbacks"));

    let restore_res = execute_restore(
        &backup_res.backup_dir,
        &inspected.manifest,
        &win11,
        Some(&crypto),
        &selection,
        false,
        &resolver,
        &mut pending_queue,
        &rollback_journal,
        &cancel,
        &|_| {},
    )
    .expect("execute restore");

    assert_eq!(restore_res.overwritten_files, 1);
    assert_eq!(restore_res.created_files, 3);
    assert_eq!(restore_res.enqueued_pending, 2);
    assert_eq!(restore_res.skipped_os_mismatch, 1);

    assert_eq!(
        fs::read_to_string(&existing_vencord_settings).expect("read restored settings"),
        "{\"backed_up\":true}"
    );
    assert_eq!(
        fs::read(appdata.join("Vencord\\themes\\custom.css")).expect("read theme"),
        large_theme
    );
    assert!(!appdata.join("TaskbarX").exists());
    assert!(!repo_dir.exists());
    assert!(programdata.join("Windhawk\\engine.ini").is_file());
    assert!(localappdata.join("Brave\\Bookmarks").is_file());

    let mut reloaded_pending = PendingQueue::load(&pending_file).expect("reload pending");
    assert_eq!(reloaded_pending.len(), 2);

    fs::create_dir_all(&repo_dir).expect("simulate git clone");
    let ready_after_clone = reloaded_pending.rescan(&resolver);
    assert_eq!(ready_after_clone, 1);

    let cs2_pending_id = reloaded_pending
        .entries()
        .iter()
        .find(|e| e.item_id == "cs2_cfg")
        .expect("cs2 pending entry")
        .id
        .clone();
    let custom_cs2_target = target_pc.join("Games\\CS2\\game\\csgo\\cfg\\autoexec.cfg");
    fs::create_dir_all(custom_cs2_target.parent().unwrap()).expect("mkdir cs2 cfg dir");
    reloaded_pending
        .remap(
            &cs2_pending_id,
            custom_cs2_target.to_string_lossy().into_owned(),
        )
        .expect("remap cs2");

    let mut session = rollback_journal
        .load_session(&restore_res.session_id)
        .expect("load session");
    let apply_res = reloaded_pending
        .apply_ready(
            &backup_res.backup_dir,
            &inspected.manifest,
            Some(&crypto),
            Some(&rollback_journal),
            Some(&mut session),
        )
        .expect("apply ready pending");
    rollback_journal
        .save_session(&session)
        .expect("save session");

    assert_eq!(apply_res.applied_ids.len(), 2);
    assert!(apply_res.failed.is_empty());
    assert!(reloaded_pending.is_empty());
    assert_eq!(
        fs::read_to_string(repo_dir.join(".env")).expect("read repo env"),
        "DATABASE_URL=postgres://local\n"
    );
    assert_eq!(
        fs::read_to_string(&custom_cs2_target).expect("read cs2 cfg"),
        "fps_max 400\n"
    );

    let undo_vencord = rollback_journal
        .undo_module(&restore_res.session_id, "vencord")
        .expect("undo vencord");
    assert_eq!(undo_vencord.undone_modules, vec!["vencord"]);
    assert_eq!(
        fs::read_to_string(&existing_vencord_settings).expect("read reverted settings"),
        "{\"fresh_default\":true}"
    );
    assert!(!appdata.join("Vencord\\themes\\custom.css").exists());
    assert!(!appdata.join("Vencord\\themes").exists());
    assert!(programdata.join("Windhawk\\engine.ini").is_file());
    assert!(localappdata.join("Brave\\Bookmarks").is_file());

    let undo_phase3 = rollback_journal
        .undo_phase(&restore_res.session_id, 3)
        .expect("undo phase 3");
    assert!(undo_phase3.undone_modules.contains(&"windhawk".to_string()));
    assert!(undo_phase3.undone_modules.contains(&"repo_env".to_string()));
    assert!(!undo_phase3.undone_modules.contains(&"vencord".to_string()));
    assert!(!programdata.join("Windhawk\\engine.ini").exists());
    assert!(!repo_dir.join(".env").exists());
    assert!(localappdata.join("Brave\\Bookmarks").is_file());

    let undo_phase5 = rollback_journal
        .undo_phase(&restore_res.session_id, 5)
        .expect("undo phase 5");
    assert_eq!(undo_phase5.undone_modules, vec!["brave_bookmarks"]);
    assert!(!localappdata.join("Brave\\Bookmarks").exists());

    resolver.insert("LOCALAPPDATA", &localappdata);
    let guid_resolved = resolver
        .resolve_target(
            "{LOCALAPPDATA}\\Microsoft\\{4D36E968-E325-11CE-BFC1-08002BE10318}\\cfg.json",
        )
        .expect("valid template")
        .expect("resolve guid path");
    assert_eq!(
        guid_resolved,
        localappdata
            .join("Microsoft")
            .join("{4D36E968-E325-11CE-BFC1-08002BE10318}")
            .join("cfg.json")
    );
}

#[test]
fn cloud_only_files_are_skipped_without_opening_and_corrupt_payload_never_overwrites() {
    let env = tempdir().expect("tempdir");
    let src_dir = env.path().join("src");
    let dest_dir = env.path().join("dest");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    let normal_file = src_dir.join("config.txt");
    let cloud_file = src_dir.join("online_only.docx");
    fs::write(&normal_file, b"v1-good-config").expect("write normal");
    fs::write(&cloud_file, b"cloud-stub").expect("write cloud");

    #[cfg(windows)]
    let _exclusive_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&cloud_file)
            .expect("exclusive lock")
    };

    let req = BackupRequest {
        destination_root: dest_dir,
        backup_folder_name: Some("CloudCheck".to_string()),
        source_os: win10_os(),
        items: vec![DiscoveredItem {
            id: "docs".to_string(),
            name: "Docs".to_string(),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![src_dir.to_string_lossy().into_owned()],
            restore_target: "{DOCUMENTS}\\App".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 24,
            file_count: 2,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 6,
        }],
        packages: Vec::new(),
        hardware_drivers: Vec::new(),
        extra_artifacts: Vec::new(),
        manual_checklist: Vec::new(),
        user_note: None,
        exclusion_rules: ExclusionRules::default(),
        item_exclude_patterns: BTreeMap::new(),
        encrypt: false,
        recovery_key: None,
        copy_binaries: Vec::new(),
    };

    let cancel = AtomicBool::new(false);
    let cloud_target = cloud_file.clone();
    let backup = execute_backup(&req, &cancel, &|p| p == cloud_target, &|_| {}).expect("backup");
    assert_eq!(backup.manifest.entries.len(), 1);
    assert_eq!(backup.manifest.skipped_files.len(), 1);
    assert_eq!(
        backup.manifest.skipped_files[0].reason,
        "cloud_only_placeholder"
    );

    let payload_file = backup
        .backup_dir
        .join(&backup.manifest.entries[0].relative_payload_path);
    fs::write(&payload_file, b"CORRUPTED-PAYLOAD").expect("tamper payload");

    let target_docs = env.path().join("target_docs");
    fs::create_dir_all(target_docs.join("App")).expect("mkdir target");
    let existing_target = target_docs.join("App\\config.txt");
    fs::write(&existing_target, b"preserve-me").expect("write existing");

    let resolver = MapPathResolver::new().with_token("DOCUMENTS", &target_docs);
    let mut pending = PendingQueue::load(&env.path().join("pending.json")).expect("pending");
    let rollback = RollbackJournal::new(env.path().join("rollbacks"));

    let restore_err = execute_restore(
        &backup.backup_dir,
        &backup.manifest,
        &win10_os(),
        None,
        &RestoreSelection::default(),
        false,
        &resolver,
        &mut pending,
        &rollback,
        &cancel,
        &|_| {},
    );

    assert!(matches!(
        restore_err,
        Err(RestoreError::ChecksumMismatch { .. })
    ));
    assert_eq!(
        fs::read_to_string(&existing_target).expect("read preserved"),
        "preserve-me"
    );
}

#[cfg(windows)]
#[test]
fn locked_source_file_is_recorded_in_skipped_files_never_silent() {
    use std::os::windows::fs::OpenOptionsExt;

    let env = tempdir().expect("tempdir");
    let src_dir = env.path().join("locked_src");
    let dest_dir = env.path().join("dest");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    let ok_file = src_dir.join("ok.txt");
    let locked_file = src_dir.join("locked.db");
    fs::write(&ok_file, b"good").expect("write ok");
    fs::write(&locked_file, b"db-bytes").expect("write locked");

    let _lock_guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_file)
        .expect("lock file");

    let req = BackupRequest {
        destination_root: dest_dir,
        backup_folder_name: Some("LockedCheck".to_string()),
        source_os: win10_os(),
        items: vec![DiscoveredItem {
            id: "lghub".to_string(),
            name: "LGHUB".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_dir.to_string_lossy().into_owned()],
            restore_target: "{LOCALAPPDATA}\\LGHUB".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 12,
            file_count: 2,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: vec!["lghub.exe".to_string()],
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        }],
        packages: Vec::new(),
        hardware_drivers: Vec::new(),
        extra_artifacts: Vec::new(),
        manual_checklist: Vec::new(),
        user_note: None,
        exclusion_rules: ExclusionRules::default(),
        item_exclude_patterns: BTreeMap::new(),
        encrypt: false,
        recovery_key: None,
        copy_binaries: Vec::new(),
    };

    let cancel = AtomicBool::new(false);
    let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup with locked file");
    assert_eq!(res.manifest.entries.len(), 1);
    assert_eq!(res.manifest.skipped_files.len(), 1);
    assert_eq!(res.manifest.skipped_files[0].reason, "locked_by_process");
}

#[test]
fn e2e_security_hardening_copied_binaries_system_blocklist_wal_durability_and_attribute_roundtrip()
{
    use reclaim_core::backup::BackupArtifact;
    use reclaim_core::obs::{scan_obs_scene_assets, DEFAULT_OBS_ASSET_MAX_BYTES};
    use reclaim_core::{
        get_win32_file_attributes, rewrite_obs_scene_file_safely, set_win32_file_attributes,
        validate_safe_restore_target, verify_backup_integrity, BINARIES_CHECKSUMS_ENC_FILENAME,
    };

    let env = tempdir().expect("tempdir");
    let src_dir = env.path().join("src");
    let dest_dir = env.path().join("dest");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    let cfg_src = src_dir.join("app.ini");
    fs::write(&cfg_src, b"theme=midnight\n").expect("write cfg");

    // Simulate self-copied CLI & runtime DLL with readonly attribute set on source
    let fake_cli = env.path().join("reclaim-cli.exe");
    let fake_dll = env.path().join("vcruntime140.dll");
    fs::write(&fake_cli, b"MZ-reclaim-cli-v1").expect("write cli");
    fs::write(&fake_dll, b"MZ-vcruntime-dll").expect("write dll");
    let mut cli_perms = fs::metadata(&fake_cli).expect("cli meta").permissions();
    cli_perms.set_readonly(true);
    fs::set_permissions(&fake_cli, cli_perms).expect("set cli readonly");

    let key = RecoveryKey::generate();
    let req = BackupRequest {
        destination_root: dest_dir,
        backup_folder_name: Some("HardenedVault".to_string()),
        source_os: win11_os(),
        items: vec![DiscoveredItem {
            id: "app_cfg".to_string(),
            name: "App Config".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![cfg_src.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\MyApp\app.ini".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 15,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        }],
        packages: Vec::new(),
        hardware_drivers: Vec::new(),
        extra_artifacts: vec![BackupArtifact {
            item_id: "pending_mod".to_string(),
            item_name: "Pending Mod".to_string(),
            category: ItemCategory::GameSaves,
            relative_payload_path: "payload/09_game_saves_and_configs/pending_mod/save.dat"
                .to_string(),
            restore_target: r"{STEAM_LIBRARY:999}\save.dat".to_string(),
            bytes: b"save-state-v1".to_vec(),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 4,
        }],
        manual_checklist: Vec::new(),
        user_note: None,
        exclusion_rules: ExclusionRules::default(),
        item_exclude_patterns: BTreeMap::new(),
        encrypt: true,
        recovery_key: Some(key.clone()),
        copy_binaries: vec![fake_cli.clone(), fake_dll],
    };

    let cancel = AtomicBool::new(false);
    let backup = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("encrypted backup");
    assert!(backup
        .backup_dir
        .join(BINARIES_CHECKSUMS_ENC_FILENAME)
        .is_file());
    assert!(!fs::metadata(backup.backup_dir.join("reclaim-cli.exe"))
        .expect("copied cli meta")
        .permissions()
        .readonly());

    set_win32_file_attributes(&fake_cli, 0);

    let inspected = inspect_backup(&backup.backup_dir, Some(&key)).expect("inspect");
    let crypto = unlock_vault_crypto(&inspected.vault_header, &key).expect("unlock");

    let integrity_ok =
        verify_backup_integrity(&backup.backup_dir, &inspected.checksums_path, Some(&crypto))
            .expect("verify_backup_integrity");
    assert!(integrity_ok.ok);
    // 5 vault/metadata entries + 2 copied binaries = 7 total verified files
    assert_eq!(integrity_ok.total_files, 7);
    assert_eq!(integrity_ok.verified_files, 7);

    // Untracked side-loaded DLL in root must fail verify_backup_integrity
    let sideload_dll = backup.backup_dir.join("version.dll");
    fs::write(&sideload_dll, b"MZ-hijack").expect("write sideload dll");
    let hijack_report =
        verify_backup_integrity(&backup.backup_dir, &inspected.checksums_path, Some(&crypto))
            .expect("verify hijack");
    assert!(!hijack_report.ok);
    fs::remove_file(&sideload_dll).expect("remove hijack dll");

    // Validate safe restore target allowlist/blocklist exported from root
    assert!(validate_safe_restore_target(std::path::Path::new(
        r"C:\Windows\System32\drivers\etc\hosts"
    ))
    .is_ok());
    assert!(validate_safe_restore_target(std::path::Path::new(
        r"C:\Windows\System32\spool\drivers\color\ProPhoto.icm"
    ))
    .is_ok());
    assert!(validate_safe_restore_target(std::path::Path::new(
        r"C:\Windows\System32\drivers\etc\services"
    ))
    .is_err());
    assert!(validate_safe_restore_target(std::path::Path::new(
        r"C:\Users\demo\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.vbs"
    ))
    .is_err());

    // Restore over an existing HIDDEN | READONLY target, verify attributes preserved & restored on undo,
    // and verify pending queue saves when subsequent tampered entry errors mid-restore!
    let target_appdata = env.path().join("target_appdata");
    let existing_ini = target_appdata.join(r"MyApp\app.ini");
    fs::create_dir_all(existing_ini.parent().unwrap()).expect("mkdir MyApp");
    fs::write(&existing_ini, b"theme=classic\n").expect("write classic ini");

    #[cfg(windows)]
    set_win32_file_attributes(&existing_ini, 0x1 | 0x2); // READONLY | HIDDEN

    let mut manifest_with_bad_tail = inspected.manifest.clone();
    let mut bad_tail = manifest_with_bad_tail.entries[0].clone();
    bad_tail.id = "e-forged-system32".to_string();
    bad_tail.item_id = "forged".to_string();
    bad_tail.restore_phase = 9;
    bad_tail.restore_target = r"C:\Windows\System32\evil.dll".to_string();
    manifest_with_bad_tail.entries.push(bad_tail);

    let resolver = MapPathResolver::new().with_token("APPDATA", &target_appdata);
    let dry = compute_dry_run(
        &manifest_with_bad_tail,
        &win11_os(),
        &RestoreSelection::default(),
        false,
        &resolver,
    );
    assert!(dry
        .items
        .iter()
        .any(|i| i.entry_id == "e-forged-system32" && i.action == DryRunAction::SkipUnsafeTarget));

    let pending_path = env.path().join("pending_restores.json");
    let mut pending_queue = PendingQueue::load(&pending_path).expect("load pending");
    let journal = RollbackJournal::new(env.path().join("Rollbacks"));

    // Restore fails at phase 9 on forged System32 target AFTER overwriting app.ini (phase 3) and queueing pending_mod (phase 4)
    let err = execute_restore(
        &backup.backup_dir,
        &manifest_with_bad_tail,
        &win11_os(),
        Some(&crypto),
        &RestoreSelection::default(),
        false,
        &resolver,
        &mut pending_queue,
        &journal,
        &cancel,
        &|_| {},
    )
    .expect_err("forged System32 target must abort");
    assert!(matches!(err, RestoreError::UnsafePayloadPath(_)));

    // Pending item queued at phase 4 MUST have been saved to disk despite phase 9 error!
    let reloaded_pending = PendingQueue::load(&pending_path).expect("reload pending after error");
    assert_eq!(reloaded_pending.len(), 1);
    assert_eq!(reloaded_pending.entries()[0].item_id, "pending_mod");

    // Existing app.ini was overwritten and kept its READONLY | HIDDEN attributes, and write-ahead rollback can undo it!
    assert_eq!(
        fs::read_to_string(&existing_ini).expect("read overwritten ini"),
        "theme=midnight\n"
    );
    #[cfg(windows)]
    assert_eq!(get_win32_file_attributes(&existing_ini), Some(0x1 | 0x2));

    let sessions = journal.load_sessions().expect("load sessions");
    assert_eq!(sessions.len(), 1);
    let undo_rep = journal
        .undo_module(&sessions[0].session_id, "app_cfg")
        .expect("undo app_cfg");
    assert!(undo_rep.errors.is_empty());
    assert_eq!(
        fs::read_to_string(&existing_ini).expect("read undone ini"),
        "theme=classic\n"
    );
    #[cfg(windows)]
    assert_eq!(get_win32_file_attributes(&existing_ini), Some(0x1 | 0x2));

    // OBS BOM + directory source + safe rollback rewrite
    let obs_scenes = env.path().join(r"obs-studio\basic\scenes");
    let slides_folder = env.path().join("SlideFolder");
    fs::create_dir_all(&obs_scenes).expect("mkdir obs scenes");
    fs::create_dir_all(&slides_folder).expect("mkdir SlideFolder");
    let scene_file = obs_scenes.join("Scene.json");
    let bom_scene = format!(
        "\u{feff}{{\"sources\":[{{\"settings\":{{\"path\":\"{}\",\"local_file\":\"D:/OldMedia/clip.mp4\"}}}}]}}",
        slides_folder.to_string_lossy().replace('\\', "/")
    );
    fs::write(&scene_file, bom_scene.as_bytes()).expect("write bom scene");
    let obs_scan =
        scan_obs_scene_assets(&env.path().join("obs-studio"), DEFAULT_OBS_ASSET_MAX_BYTES)
            .expect("scan obs");
    assert_eq!(obs_scan.missing_references, vec!["D:/OldMedia/clip.mp4"]);

    let mut remaps = BTreeMap::new();
    remaps.insert("D:\\OldMedia".to_string(), "E:\\NewMedia".to_string());
    let mut obs_sess = journal
        .create_session("bkp-obs-e2e", env.path())
        .expect("create obs session");
    assert!(
        rewrite_obs_scene_file_safely(&scene_file, &remaps, Some((&journal, &mut obs_sess)))
            .expect("rewrite obs safely")
    );
    assert!(fs::read_to_string(&scene_file)
        .expect("read rewritten")
        .contains(r"E:\\NewMedia\\clip.mp4"));
}
