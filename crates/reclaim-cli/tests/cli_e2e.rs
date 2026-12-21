use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use reclaim_core::crypto::RecoveryKey;
use reclaim_core::models::BackupSelection;
use serde_json::Value;
use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_reclaim-cli")
}

fn run_cli(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("execute reclaim-cli")
}

fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stdout, got error: {err}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn create_temp_selection(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let src_dir = root.join("src_app");
    fs::create_dir_all(&src_dir).expect("mkdir src_app");
    fs::write(src_dir.join("settings.json"), r#"{"theme":"dark","v":1}"#).expect("write settings");
    fs::write(src_dir.join("data.bin.txt"), b"reclaim-e2e-payload-data").expect("write data");

    let sel = BackupSelection {
        item_ids: Vec::new(),
        package_ids: Vec::new(),
        custom_folders: vec![src_dir.to_string_lossy().into_owned()],
        extra_env_roots: Vec::new(),
        include_essential_runtimes: false,
        steam_screenshot_cap_mb: None,
        user_note: Some("E2E test note".to_string()),
    };
    let sel_path = root.join("selection.json");
    fs::write(
        &sel_path,
        serde_json::to_vec_pretty(&sel).expect("serialize selection"),
    )
    .expect("write selection");

    let dest_dir = root.join("backups");
    (src_dir, sel_path, dest_dir)
}

#[test]
fn scan_json_returns_os_drives_and_categories() {
    let out = run_cli(&["scan", "--json"], &[]);
    assert!(
        out.status.success(),
        "scan --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let val = parse_stdout_json(&out);
    assert!(val["os"]["build_number"].as_u64().unwrap_or(0) > 0);
    assert!(!val["os"]["product_name"].as_str().unwrap_or("").is_empty());
    let drives = val["drives"].as_array().expect("drives array");
    assert!(!drives.is_empty());
    let categories = val["categories"].as_array().expect("categories array");
    assert_eq!(categories.len(), 9);
}

#[test]
fn encrypted_backup_verify_inspect_dry_run_restore_and_rollback_e2e() {
    let dir = tempdir().expect("tempdir");
    let (src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let key_file = dir.path().join("recovery.key");
    let fake_local_appdata = dir.path().join("localappdata");
    fs::create_dir_all(&fake_local_appdata).expect("mkdir localappdata");

    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();
    let key_str = key_file.to_string_lossy().into_owned();
    let local_str = fake_local_appdata.to_string_lossy().into_owned();

    let bad_key_inside_dest = dest_dir.join("leak.key");
    let bad_key_str = bad_key_inside_dest.to_string_lossy().into_owned();
    let inside_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            &bad_key_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(!inside_out.status.success());
    let inside_err = parse_stdout_json(&inside_out);
    assert_eq!(inside_err["error"].as_str(), Some("invalid_key_out"));

    let system_drive = std::env::var("SystemDrive")
        .ok()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| {
            s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':'
        })
        .unwrap_or_else(|| "C:".to_string());
    if dest_str.to_ascii_uppercase().starts_with(&system_drive) {
        let sys_out = run_cli(
            &[
                "backup",
                "--dest",
                &dest_str,
                "--selection",
                &sel_str,
                "--json",
            ],
            &[],
        );
        assert!(!sys_out.status.success());
        let sys_err = parse_stdout_json(&sys_out);
        assert_eq!(sys_err["error"].as_str(), Some("system_disk_blocked"));
    }

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            &key_str,
            "--note",
            "CLI E2E Backup",
            "--copy-self",
            "--verify",
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(
        backup_out.status.success(),
        "backup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&backup_out.stdout),
        String::from_utf8_lossy(&backup_out.stderr)
    );

    let bval = parse_stdout_json(&backup_out);
    assert_eq!(bval["encrypted"].as_bool(), Some(true));
    assert!(bval.get("recovery_key").is_none());
    assert_eq!(bval["total_files"].as_u64(), Some(2));
    assert_eq!(bval["verify_report"]["ok"].as_bool(), Some(true));

    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir").to_string();
    assert!(Path::new(&backup_dir).join("reclaim-cli.exe").is_file());

    let key_raw = fs::read_to_string(&key_file).expect("read key file");
    let key_trimmed = key_raw.trim();
    assert!(RecoveryKey::parse(key_trimmed).is_ok());

    let existing_key_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            &key_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(!existing_key_out.status.success());
    let existing_err = parse_stdout_json(&existing_key_out);
    assert_eq!(existing_err["error"].as_str(), Some("key_out_failed"));

    let verify_out = run_cli(
        &[
            "verify",
            &backup_dir,
            "--key-env",
            "RECLAIM_TEST_KEY",
            "--json",
        ],
        &[("RECLAIM_TEST_KEY", key_trimmed)],
    );
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stdout)
    );
    let vval = parse_stdout_json(&verify_out);
    assert_eq!(vval["ok"].as_bool(), Some(true));
    assert_eq!(vval["encrypted"].as_bool(), Some(true));
    assert!(vval["total_files"].as_u64().unwrap_or(0) >= 4);

    let inspect_out = run_cli(
        &[
            "inspect",
            &backup_dir,
            "--key-env",
            "RECLAIM_TEST_KEY",
            "--json",
        ],
        &[("RECLAIM_TEST_KEY", key_trimmed)],
    );
    assert!(inspect_out.status.success());
    let ival = parse_stdout_json(&inspect_out);
    assert_eq!(ival["vault_header"]["encrypted"].as_bool(), Some(true));
    assert_eq!(ival["user_note"].as_str(), Some("CLI E2E Backup"));
    assert_eq!(
        ival["manifest"]["entries"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        ival["os_compatibility"]["compatible_entries"].as_u64(),
        Some(2)
    );

    let mut stdin_cmd = Command::new(cli_bin())
        .args(["inspect", &backup_dir, "--key-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inspect --key-stdin");
    stdin_cmd
        .stdin
        .as_mut()
        .expect("stdin pipe")
        .write_all(key_trimmed.as_bytes())
        .expect("write stdin key");
    let stdin_out = stdin_cmd.wait_with_output().expect("wait inspect stdin");
    assert!(stdin_out.status.success());
    let stdin_val = parse_stdout_json(&stdin_out);
    assert_eq!(stdin_val["user_note"].as_str(), Some("CLI E2E Backup"));

    let dry_out = run_cli(
        &[
            "restore",
            &backup_dir,
            "--dry-run",
            "--key-env",
            "RECLAIM_TEST_KEY",
            "--json",
        ],
        &[("RECLAIM_TEST_KEY", key_trimmed)],
    );
    assert!(dry_out.status.success());
    let dval = parse_stdout_json(&dry_out);
    assert_eq!(dval["dry_run"].as_bool(), Some(true));
    assert_eq!(dval["report"]["overwrite_count"].as_u64(), Some(2));

    fs::write(src_dir.join("settings.json"), r#"{"theme":"modified"}"#).expect("modify file");
    let restore_out = run_cli(
        &[
            "restore",
            &backup_dir,
            "--key-env",
            "RECLAIM_TEST_KEY",
            "--json",
        ],
        &[
            ("RECLAIM_TEST_KEY", key_trimmed),
            ("LOCALAPPDATA", &local_str),
        ],
    );
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stdout)
    );
    let rval = parse_stdout_json(&restore_out);
    assert_eq!(rval["result"]["overwritten_files"].as_u64(), Some(2));
    let session_id = rval["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();
    assert_eq!(
        fs::read_to_string(src_dir.join("settings.json")).expect("read restored"),
        r#"{"theme":"dark","v":1}"#
    );

    let rb_list = run_cli(
        &["rollback", "list", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(rb_list.status.success());
    let rb_list_val = parse_stdout_json(&rb_list);
    assert_eq!(rb_list_val["sessions"].as_array().map(Vec::len), Some(1));

    let rb_undo = run_cli(
        &[
            "rollback",
            "undo",
            "--session",
            &session_id,
            "--item",
            "custom_folder_0",
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(rb_undo.status.success());
    let rb_undo_val = parse_stdout_json(&rb_undo);
    assert_eq!(
        rb_undo_val["undone_modules"][0].as_str(),
        Some("custom_folder_0")
    );
    assert_eq!(
        fs::read_to_string(src_dir.join("settings.json")).expect("read rolled back"),
        r#"{"theme":"modified"}"#
    );

    let pending_list = run_cli(
        &["pending", "list", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(pending_list.status.success());
    let pending_val = parse_stdout_json(&pending_list);
    assert_eq!(pending_val["total"].as_u64(), Some(0));
}

fn require_unelevated_for_guard_test(test_name: &str) -> bool {
    let require = std::env::var("RECLAIM_REQUIRE_UNELEVATED")
        .ok()
        .is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        });
    if reclaim_win::is_elevated() {
        assert!(
            !require,
            "{test_name} requires an unelevated process because RECLAIM_REQUIRE_UNELEVATED is set"
        );
        eprintln!(
            "SKIP {test_name}: process is elevated; run under medium integrity with RECLAIM_REQUIRE_UNELEVATED=1 to enforce privilege-guard assertions"
        );
        return false;
    }
    true
}

#[test]
fn unelevated_restore_services_fails_fast_with_elevation_required_json() {
    if !require_unelevated_for_guard_test(
        "unelevated_restore_services_fails_fast_with_elevation_required_json",
    ) {
        return;
    }

    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(backup_out.status.success());
    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");

    let restore_out = run_cli(
        &["restore", backup_dir, "--phase", "services", "--json"],
        &[],
    );
    assert!(!restore_out.status.success());

    let err_val = parse_stdout_json(&restore_out);
    assert_eq!(err_val["error"].as_str(), Some("elevation_required"));
    let admin_items = err_val["admin_items"]
        .as_array()
        .expect("admin_items array");
    assert!(!admin_items.is_empty());

    let fake_local = dir.path().join("localappdata");
    fs::create_dir_all(&fake_local).expect("mkdir localappdata");
    let local_str = fake_local.to_string_lossy().into_owned();

    let skip_out = run_cli(
        &[
            "restore",
            backup_dir,
            "--phase",
            "services",
            "--skip-admin",
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(
        skip_out.status.success(),
        "restore --phase services --skip-admin failed: {}",
        String::from_utf8_lossy(&skip_out.stdout)
    );
    let skip_val = parse_stdout_json(&skip_out);
    let skipped = skip_val["skipped_admin_items"]
        .as_array()
        .expect("skipped_admin_items array");
    assert!(!skipped.is_empty());
    assert!(skipped
        .iter()
        .any(|v| v.as_str() == Some("windows_services")));
}

#[test]
fn key_out_on_system_disk_fails_without_override_and_warns_with_override() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let key_file = dir.path().join("sys_recovery.key");
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();
    let key_str = key_file.to_string_lossy().into_owned();

    let system_drive = std::env::var("SystemDrive")
        .ok()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| {
            s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':'
        })
        .unwrap_or_else(|| "C:".to_string());
    if !key_str.to_ascii_uppercase().starts_with(&system_drive) {
        return;
    }

    let blocked_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            &key_str,
            "--json",
        ],
        &[],
    );
    assert!(!blocked_out.status.success());
    let blocked_val = parse_stdout_json(&blocked_out);
    assert_eq!(
        blocked_val["error"].as_str(),
        Some("key_out_system_disk_blocked")
    );
    assert!(!key_file.exists());

    let allowed_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            &key_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(
        allowed_out.status.success(),
        "backup with --allow-system-disk failed: {}",
        String::from_utf8_lossy(&allowed_out.stdout)
    );
    let allowed_val = parse_stdout_json(&allowed_out);
    assert!(allowed_val["key_out_warning"]
        .as_str()
        .is_some_and(|w| w.contains("system disk")));
    let stderr = String::from_utf8_lossy(&allowed_out.stderr);
    assert!(
        stderr.is_empty(),
        "expected empty stderr in --json mode, got: {stderr}"
    );
    assert!(key_file.is_file());
}

#[test]
fn wrong_key_via_env_returns_non_zero_and_clean_json_error() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(backup_out.status.success());
    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");
    assert!(bval["recovery_key"].as_str().is_some());

    let wrong_key = RecoveryKey::generate().formatted();

    let inspect_wrong = run_cli(
        &[
            "inspect",
            backup_dir,
            "--key-env",
            "RECLAIM_WRONG_KEY",
            "--json",
        ],
        &[("RECLAIM_WRONG_KEY", &wrong_key)],
    );
    assert!(!inspect_wrong.status.success());
    let inspect_err = parse_stdout_json(&inspect_wrong);
    assert_eq!(inspect_err["error"].as_str(), Some("invalid_recovery_key"));

    let verify_wrong = run_cli(
        &[
            "verify",
            backup_dir,
            "--key-env",
            "RECLAIM_WRONG_KEY",
            "--json",
        ],
        &[("RECLAIM_WRONG_KEY", &wrong_key)],
    );
    assert!(!verify_wrong.status.success());
    let verify_err = parse_stdout_json(&verify_wrong);
    assert_eq!(verify_err["error"].as_str(), Some("invalid_recovery_key"));

    let inspect_malformed = run_cli(
        &[
            "inspect",
            backup_dir,
            "--key-env",
            "RECLAIM_BAD_KEY",
            "--json",
        ],
        &[("RECLAIM_BAD_KEY", "NOT-A-VALID-KEY")],
    );
    assert!(!inspect_malformed.status.success());
    let malformed_err = parse_stdout_json(&inspect_malformed);
    assert_eq!(
        malformed_err["error"].as_str(),
        Some("invalid_recovery_key")
    );
}

#[test]
fn pending_queue_remap_and_apply_e2e() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    use reclaim_core::backup::{execute_backup, BackupRequest};
    use reclaim_core::exclusions::ExclusionRules;
    use reclaim_core::models::{DiscoveredItem, ItemCategory, OsCompat, Sensitivity};

    let dir = tempdir().expect("tempdir");
    let src_file = dir.path().join("autoexec.cfg");
    fs::write(&src_file, b"fps_max 300\n").expect("write cfg");

    let dest_root = dir.path().join("dest");
    let fake_local = dir.path().join("localappdata");
    fs::create_dir_all(&fake_local).expect("mkdir localappdata");
    let remap_dir = dir.path().join("remapped_game_cfg");
    fs::create_dir_all(&remap_dir).expect("mkdir remap_dir");

    let req = BackupRequest {
        destination_root: dest_root,
        backup_folder_name: Some("PendingTestBackup".to_string()),
        source_os: reclaim_win::detect_os_info(),
        items: vec![DiscoveredItem {
            id: "cs2_cfg".to_string(),
            name: "CS2 Custom Config".to_string(),
            category: ItemCategory::GameSaves,
            source_paths: vec![src_file.to_string_lossy().into_owned()],
            restore_target: "{STEAM_LIBRARY:99999999}\\autoexec.cfg".to_string(),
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
    let bres = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
    let bdir_str = bres.backup_dir.to_string_lossy().into_owned();
    let local_str = fake_local.to_string_lossy().into_owned();
    let remap_str = remap_dir.to_string_lossy().into_owned();

    let restore_out = run_cli(
        &["restore", &bdir_str, "--phase", "saves", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(restore_out.status.success());
    let rval = parse_stdout_json(&restore_out);
    assert_eq!(rval["result"]["enqueued_pending"].as_u64(), Some(1));

    let list_out = run_cli(
        &["pending", "list", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(list_out.status.success());
    let lval = parse_stdout_json(&list_out);
    assert_eq!(lval["total"].as_u64(), Some(1));
    assert_eq!(lval["ready"].as_u64(), Some(0));
    let pending_id = lval["entries"][0]["id"]
        .as_str()
        .expect("pending id")
        .to_string();

    let rescan_out = run_cli(
        &["pending", "rescan", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(rescan_out.status.success());
    let rsval = parse_stdout_json(&rescan_out);
    assert_eq!(rsval["ready"].as_u64(), Some(0));

    let remap_out = run_cli(
        &[
            "pending",
            "remap",
            "--id",
            &pending_id,
            "--path",
            &remap_str,
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(remap_out.status.success());
    let rmval = parse_stdout_json(&remap_out);
    assert_eq!(rmval["ready"].as_bool(), Some(true));

    let dry_apply = run_cli(
        &[
            "pending",
            "apply",
            "--id",
            &pending_id,
            "--dry-run",
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(dry_apply.status.success());
    let daval = parse_stdout_json(&dry_apply);
    assert_eq!(daval["ready_entries"].as_array().map(Vec::len), Some(1));

    let apply_out = run_cli(
        &["pending", "apply", "--id", &pending_id, "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(apply_out.status.success());
    let aval = parse_stdout_json(&apply_out);
    assert_eq!(aval["applied_ids"][0].as_str(), Some(pending_id.as_str()));
    assert_eq!(
        fs::read_to_string(remap_dir.join("autoexec.cfg")).expect("read remapped"),
        "fps_max 300\n"
    );

    let list_after = run_cli(
        &["pending", "list", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(list_after.status.success());
    let after_val = parse_stdout_json(&list_after);
    assert_eq!(after_val["total"].as_u64(), Some(0));
}

#[test]
fn hidden_worker_pipe_mode_handles_ping_and_deletes_token_file() {
    use std::time::Duration;

    use reclaim_win::{
        current_user_sid, derive_client_proof, exchange_worker_request_over_pipe,
        generate_pipe_name, generate_worker_token, is_elevated, normalize_windows_absolute_path,
        write_worker_token_file, ElevatedAction, ElevatedWorkerRequest, UserContext,
        WorkerTokenFile,
    };

    let pipe = generate_pipe_name();
    let secret = generate_worker_token();
    let sid = current_user_sid().expect("current SID");

    let tmp_dir = tempdir().expect("tempdir");
    let token_file = if is_elevated() {
        write_worker_token_file(&secret, &sid).expect("write token file")
    } else {
        let restricted = write_worker_token_file(&secret, &sid).expect("write restricted token");
        assert!(fs::read(&restricted).is_err());
        let _ = fs::remove_file(&restricted);

        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| normalize_windows_absolute_path(&p).ok())
            .map(|p| p.to_string_lossy().into_owned());
        let tf = WorkerTokenFile {
            secret: secret.clone(),
            user_sid: sid.clone(),
            client_pid: Some(std::process::id()),
            client_exe: exe,
        };
        let path = tmp_dir
            .path()
            .join("reclaim_wtok_0123456789abcdef0123456789abcdef.json");
        fs::write(&path, serde_json::to_vec(&tf).expect("serialize token"))
            .expect("write test token");
        path
    };
    let token_str = token_file.to_string_lossy().into_owned();

    let mut child = Command::new(cli_bin())
        .args(["--worker-pipe", &pipe, "--worker-token-file", &token_str])
        .spawn()
        .expect("spawn worker cli");

    let req = ElevatedWorkerRequest {
        proof: derive_client_proof(&secret, &pipe),
        user_context: UserContext::current(),
        action: ElevatedAction::Ping,
        rollback_session_id: None,
    };

    let resp = exchange_worker_request_over_pipe(&pipe, &secret, &req, Duration::from_secs(10))
        .expect("worker ping");
    assert!(resp.ok);
    assert_eq!(
        resp.result
            .as_ref()
            .and_then(|v| v.get("pong"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let status = child.wait().expect("wait worker");
    assert!(status.success());
    assert!(!token_file.exists());
}

#[test]
fn utf8_bom_selection_and_key_stdin_work_for_powershell_pipelines() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());

    let raw_sel = fs::read_to_string(&sel_path).expect("read selection");
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice(raw_sel.as_bytes());
    let bom_sel_path = dir.path().join("selection_bom.json");
    fs::write(&bom_sel_path, bom_bytes).expect("write bom selection");

    let bom_sel_str = bom_sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &bom_sel_str,
            "--encrypt",
            "--verify",
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(
        backup_out.status.success(),
        "BOM selection backup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&backup_out.stdout),
        String::from_utf8_lossy(&backup_out.stderr)
    );
    assert!(backup_out.stderr.is_empty());

    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");
    let recovery_key = bval["recovery_key"].as_str().expect("recovery_key");

    let mut bom_key = vec![0xEF, 0xBB, 0xBF];
    bom_key.extend_from_slice(recovery_key.as_bytes());
    bom_key.extend_from_slice(b"\r\n");

    let mut verify_cmd = Command::new(cli_bin())
        .args(["verify", backup_dir, "--key-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify");
    verify_cmd
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&bom_key)
        .expect("write bom key");
    let verify_out = verify_cmd.wait_with_output().expect("wait verify");
    assert!(
        verify_out.status.success(),
        "BOM key-stdin verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let vval = parse_stdout_json(&verify_out);
    assert_eq!(vval["ok"].as_bool(), Some(true));

    let mut inspect_cmd = Command::new(cli_bin())
        .args(["inspect", backup_dir, "--key-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inspect");
    inspect_cmd
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&bom_key)
        .expect("write bom key");
    let inspect_out = inspect_cmd.wait_with_output().expect("wait inspect");
    assert!(inspect_out.status.success());
    let ival = parse_stdout_json(&inspect_out);
    assert_eq!(ival["vault_header"]["encrypted"].as_bool(), Some(true));
}

#[test]
fn whole_session_rollback_undo_and_failed_system_op_retention() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    use reclaim_core::backup::{execute_backup, BackupRequest};
    use reclaim_core::exclusions::ExclusionRules;
    use reclaim_core::models::{
        DiscoveredItem, ItemCategory, OsCompat, RollbackOperation, Sensitivity,
    };
    use reclaim_core::rollback::RollbackJournal;

    let dir = tempdir().expect("tempdir");
    let p3_dir = dir.path().join("phase3_app");
    let p4_dir = dir.path().join("phase4_save");
    fs::create_dir_all(&p3_dir).expect("mkdir p3");
    fs::create_dir_all(&p4_dir).expect("mkdir p4");
    let p3_file = p3_dir.join("config.ini");
    let p4_file = p4_dir.join("slot1.sav");
    fs::write(&p3_file, b"orig_p3").expect("write p3");
    fs::write(&p4_file, b"orig_p4").expect("write p4");

    let dest_root = dir.path().join("dest");
    let fake_local = dir.path().join("localappdata");
    fs::create_dir_all(&fake_local).expect("mkdir local");

    let req = BackupRequest {
        destination_root: dest_root,
        backup_folder_name: Some("WholeUndoBackup".to_string()),
        source_os: reclaim_win::detect_os_info(),
        items: vec![
            DiscoveredItem {
                id: "mod_p3".to_string(),
                name: "Phase 3 Config".to_string(),
                category: ItemCategory::AppSettingsMods,
                source_paths: vec![p3_file.to_string_lossy().into_owned()],
                restore_target: p3_file.to_string_lossy().into_owned(),
                source_mappings: Vec::new(),
                size_bytes: 7,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            },
            DiscoveredItem {
                id: "mod_p4".to_string(),
                name: "Phase 4 Save".to_string(),
                category: ItemCategory::GameSaves,
                source_paths: vec![p4_file.to_string_lossy().into_owned()],
                restore_target: p4_file.to_string_lossy().into_owned(),
                source_mappings: Vec::new(),
                size_bytes: 7,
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
        ],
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
    let bres = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
    let bdir_str = bres.backup_dir.to_string_lossy().into_owned();
    let local_str = fake_local.to_string_lossy().into_owned();

    fs::write(&p3_file, b"changed_p3").expect("modify p3");
    fs::write(&p4_file, b"changed_p4").expect("modify p4");

    let restore1 = run_cli(
        &["restore", &bdir_str, "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(restore1.status.success());
    let r1 = parse_stdout_json(&restore1);
    let sid1 = r1["result"]["session_id"].as_str().expect("sid1");
    assert_eq!(fs::read_to_string(&p3_file).expect("p3"), "orig_p3");
    assert_eq!(fs::read_to_string(&p4_file).expect("p4"), "orig_p4");

    let undo_all = run_cli(
        &["rollback", "undo", "--session", sid1, "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(
        undo_all.status.success(),
        "whole-session undo failed: {}",
        String::from_utf8_lossy(&undo_all.stdout)
    );
    let uval = parse_stdout_json(&undo_all);
    let undone = uval["undone_modules"].as_array().expect("undone_modules");
    assert_eq!(undone.len(), 2);
    assert_eq!(
        fs::read_to_string(&p3_file).expect("p3 reverted"),
        "changed_p3"
    );
    assert_eq!(
        fs::read_to_string(&p4_file).expect("p4 reverted"),
        "changed_p4"
    );

    let restore2 = run_cli(
        &["restore", &bdir_str, "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(restore2.status.success());
    let r2 = parse_stdout_json(&restore2);
    let sid2 = r2["result"]["session_id"].as_str().expect("sid2");

    let undo_phase_all = run_cli(
        &[
            "rollback",
            "undo",
            "--session",
            sid2,
            "--phase",
            "all",
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(undo_phase_all.status.success());
    let uval2 = parse_stdout_json(&undo_phase_all);
    assert_eq!(uval2["undone_modules"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        fs::read_to_string(&p3_file).expect("p3 reverted 2"),
        "changed_p3"
    );
    assert_eq!(
        fs::read_to_string(&p4_file).expect("p4 reverted 2"),
        "changed_p4"
    );

    let rb_root = fake_local.join("Reclaim").join("Rollbacks");
    let journal = RollbackJournal::new(&rb_root);
    let mut sys_session = journal
        .create_session("b-sys", dir.path())
        .expect("create sys session");
    journal.record_custom_op(
        &mut sys_session,
        "failing_reg_mod",
        "Failing Registry Module",
        3,
        false,
        RollbackOperation::DeleteCreatedRegistryKey {
            key_path: "HKCU\\Software".to_string(),
        },
    );
    journal
        .save_session(&sys_session)
        .expect("save sys session");

    let undo_fail = run_cli(
        &[
            "rollback",
            "undo",
            "--session",
            &sys_session.session_id,
            "--module",
            "failing_reg_mod",
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(!undo_fail.status.success());
    let ufval = parse_stdout_json(&undo_fail);
    assert!(ufval["undone_modules"]
        .as_array()
        .expect("undone_modules")
        .is_empty());
    assert!(!ufval["system_op_errors"]
        .as_array()
        .expect("system_op_errors")
        .is_empty());
    assert_eq!(
        ufval["pending_system_ops"].as_array().map(Vec::len),
        Some(1)
    );
    let reloaded = journal
        .load_session(&sys_session.session_id)
        .expect("reload session");
    assert!(!reloaded.modules[0].undone);
}

#[test]
fn encryption_downgrade_is_rejected_by_verify_inspect_and_restore() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(backup_out.status.success());
    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");

    let supplied_key = RecoveryKey::generate().formatted();

    for subcmd in ["verify", "inspect", "restore"] {
        let out = run_cli(
            &[
                subcmd,
                backup_dir,
                "--key-env",
                "RECLAIM_DOWNGRADE_KEY",
                "--json",
            ],
            &[("RECLAIM_DOWNGRADE_KEY", &supplied_key)],
        );
        assert!(
            !out.status.success(),
            "expected {subcmd} to reject key on encrypted=false backup"
        );
        let err = parse_stdout_json(&out);
        assert_eq!(err["error"].as_str(), Some("invalid_vault_header"));
    }
}

#[test]
fn path_guard_blocks_device_prefix_drive_relative_and_loopback_unc() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let drive_rel = run_cli(
        &[
            "backup",
            "--dest",
            "C:relative_backup",
            "--selection",
            &sel_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(!drive_rel.status.success());
    let drive_rel_err = parse_stdout_json(&drive_rel);
    assert_eq!(drive_rel_err["error"].as_str(), Some("invalid_destination"));

    let dev_prefix = run_cli(
        &[
            "backup",
            "--dest",
            r"\\.\C:\ReclaimBlockedTest",
            "--selection",
            &sel_str,
            "--json",
        ],
        &[],
    );
    assert!(!dev_prefix.status.success());
    let dev_err = parse_stdout_json(&dev_prefix);
    assert_eq!(dev_err["error"].as_str(), Some("system_disk_blocked"));

    let loopback_unc = run_cli(
        &[
            "backup",
            "--dest",
            r"\\localhost\C$\ReclaimBlockedTest",
            "--selection",
            &sel_str,
            "--json",
        ],
        &[],
    );
    assert!(!loopback_unc.status.success());
    let unc_err = parse_stdout_json(&loopback_unc);
    assert_eq!(unc_err["error"].as_str(), Some("system_disk_blocked"));

    let bad_key = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--encrypt",
            "--key-out",
            r"\\127.0.0.1\C$\leak.key",
            "--json",
        ],
        &[],
    );
    assert!(!bad_key.status.success());
    let bad_key_err = parse_stdout_json(&bad_key);
    assert_eq!(
        bad_key_err["error"].as_str(),
        Some("key_out_system_disk_blocked")
    );
}

#[test]
fn unencrypted_copy_self_records_binary_hashes_in_checksums_and_verifies() {
    let dir = tempdir().expect("tempdir");
    let (_src_dir, sel_path, dest_dir) = create_temp_selection(dir.path());
    let sel_str = sel_path.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--copy-self",
            "--verify",
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(backup_out.status.success());
    let bval = parse_stdout_json(&backup_out);
    assert_eq!(bval["verify_report"]["ok"].as_bool(), Some(true));
    let backup_dir = PathBuf::from(bval["backup_dir"].as_str().expect("backup_dir"));
    let checksums = fs::read_to_string(backup_dir.join("checksums.sha256")).expect("checksums");
    assert!(!checksums.contains("reclaim-cli.exe"));
    let binaries_checksums =
        fs::read_to_string(backup_dir.join("binaries.sha256")).expect("binaries.sha256");
    assert!(binaries_checksums.contains("reclaim-cli.exe"));
    assert!(!bval["copied_binaries"]
        .as_array()
        .expect("copied_binaries")
        .is_empty());
}

#[test]
fn restore_rewrites_obs_scene_paths_and_never_leaves_cleartext_network_json() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    use reclaim_core::backup::{execute_backup, BackupArtifact, BackupRequest};
    use reclaim_core::exclusions::ExclusionRules;
    use reclaim_core::models::{
        DiscoveredItem, ItemCategory, OsCompat, Sensitivity, SourceTargetMapping,
    };
    use reclaim_win::NetworkBundle;

    let dir = tempdir().expect("tempdir");
    let old_appdata = dir.path().join("old_appdata");
    let old_media = dir.path().join("old_user").join("media");
    let obs_scenes = old_appdata.join("obs-studio").join("basic").join("scenes");
    fs::create_dir_all(&obs_scenes).expect("mkdir scenes");
    fs::create_dir_all(&old_media).expect("mkdir media");

    let overlay = old_media.join("overlay.png");
    fs::write(&overlay, b"png-bytes").expect("write overlay");
    let scene_file = obs_scenes.join("Main.json");
    let scene_json = serde_json::json!({
        "name": "Main",
        "sources": [{
            "id": "image_source",
            "settings": {
                "file": overlay.to_string_lossy()
            }
        }]
    });
    fs::write(
        &scene_file,
        serde_json::to_string_pretty(&scene_json).expect("serialize scene"),
    )
    .expect("write scene");

    let empty_net = NetworkBundle::default();
    let net_bytes = serde_json::to_vec_pretty(&empty_net).expect("serialize net");

    let dest_root = dir.path().join("dest");
    let req = BackupRequest {
        destination_root: dest_root,
        backup_folder_name: Some("ObsNetBackup".to_string()),
        source_os: reclaim_win::detect_os_info(),
        items: vec![DiscoveredItem {
            id: "obs-studio".to_string(),
            name: "OBS Studio".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![
                old_appdata
                    .join("obs-studio")
                    .to_string_lossy()
                    .into_owned(),
                overlay.to_string_lossy().into_owned(),
            ],
            restore_target: "{APPDATA}\\obs-studio".to_string(),
            source_mappings: vec![
                SourceTargetMapping {
                    source_path: old_appdata
                        .join("obs-studio")
                        .to_string_lossy()
                        .into_owned(),
                    restore_target: "{APPDATA}\\obs-studio".to_string(),
                },
                SourceTargetMapping {
                    source_path: overlay.to_string_lossy().into_owned(),
                    restore_target: "{USERPROFILE}\\media\\overlay.png".to_string(),
                },
            ],
            size_bytes: 200,
            file_count: 2,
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
            item_id: "network_vpn_profiles".to_string(),
            item_name: "Network & VPN Profiles".to_string(),
            category: ItemCategory::NetworkVpn,
            relative_payload_path: "payload/08_network_and_hardware/network_profiles.json"
                .to_string(),
            restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\network_profiles.json"
                .to_string(),
            bytes: net_bytes,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Sensitive,
            requires_admin: false,
            restore_phase: 3,
        }],
        manual_checklist: Vec::new(),
        user_note: None,
        exclusion_rules: ExclusionRules::default(),
        item_exclude_patterns: BTreeMap::new(),
        encrypt: false,
        recovery_key: None,
        copy_binaries: Vec::new(),
    };

    let cancel = AtomicBool::new(false);
    let bres = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
    let bdir_str = bres.backup_dir.to_string_lossy().into_owned();

    let new_appdata = dir.path().join("new_appdata");
    let new_user = dir.path().join("new_user");
    let new_local = dir.path().join("new_local");
    fs::create_dir_all(&new_appdata).expect("mkdir new_appdata");
    fs::create_dir_all(&new_user).expect("mkdir new_user");
    fs::create_dir_all(&new_local).expect("mkdir new_local");

    let remap_appdata = format!("APPDATA={}", new_appdata.display());
    let remap_user = format!("USERPROFILE={}", new_user.display());
    let local_str = new_local.to_string_lossy().into_owned();

    let restore_out = run_cli(
        &[
            "restore",
            &bdir_str,
            "--remap",
            &remap_appdata,
            "--remap",
            &remap_user,
            "--json",
        ],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stdout)
    );
    let rval = parse_stdout_json(&restore_out);
    assert_eq!(rval["obs_rewritten_scenes"].as_u64(), Some(1));
    assert!(rval.get("network_report").is_some());

    let restored_scene = fs::read_to_string(
        new_appdata
            .join("obs-studio")
            .join("basic")
            .join("scenes")
            .join("Main.json"),
    )
    .expect("read restored scene");
    let expected_overlay = new_user.join("media").join("overlay.png");
    assert!(expected_overlay.is_file());
    let parsed_scene: Value = serde_json::from_str(&restored_scene).expect("parse scene");
    assert_eq!(
        parsed_scene["sources"][0]["settings"]["file"].as_str(),
        Some(expected_overlay.to_string_lossy().as_ref())
    );

    assert!(
        !new_local
            .join("Reclaim")
            .join("RestoredMetadata")
            .join("network_profiles.json")
            .exists(),
        "cleartext network_profiles.json must never be left in RestoredMetadata"
    );
}

#[test]
fn pending_apply_enforces_elevation_guard_when_unelevated() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    use reclaim_core::backup::{execute_backup, BackupRequest};
    use reclaim_core::exclusions::ExclusionRules;
    use reclaim_core::models::{DiscoveredItem, ItemCategory, OsCompat, Sensitivity};

    if !require_unelevated_for_guard_test("pending_apply_enforces_elevation_guard_when_unelevated")
    {
        return;
    }

    let dir = tempdir().expect("tempdir");
    let src_file = dir.path().join("admin_mod.ini");
    fs::write(&src_file, b"enabled=1\n").expect("write mod");

    let dest_root = dir.path().join("dest");
    let fake_local = dir.path().join("localappdata");
    let remap_dir = dir.path().join("remapped_admin_target");
    fs::create_dir_all(&fake_local).expect("mkdir local");
    fs::create_dir_all(&remap_dir).expect("mkdir remap");

    let req = BackupRequest {
        destination_root: dest_root,
        backup_folder_name: Some("PendingAdminBackup".to_string()),
        source_os: reclaim_win::detect_os_info(),
        items: vec![DiscoveredItem {
            id: "admin_pending_mod".to_string(),
            name: "Admin Pending Mod".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_file.to_string_lossy().into_owned()],
            restore_target: "{STEAM_LIBRARY:88888888}\\admin_mod.ini".to_string(),
            source_mappings: Vec::new(),
            size_bytes: 10,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 4,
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
    let bres = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
    let bdir_str = bres.backup_dir.to_string_lossy().into_owned();
    let local_str = fake_local.to_string_lossy().into_owned();
    let remap_str = remap_dir.to_string_lossy().into_owned();

    let queue_path = fake_local.join("Reclaim").join("pending_restores.json");
    let mut q = reclaim_core::pending::PendingQueue::load(&queue_path).expect("load q");
    q.enqueue(reclaim_core::models::PendingEntry {
        id: "pend-admin-1".to_string(),
        backup_id: bres.manifest.backup_id.clone(),
        backup_dir: bdir_str,
        entry_id: bres.manifest.entries[0].id.clone(),
        item_id: "admin_pending_mod".to_string(),
        item_name: "Admin Pending Mod".to_string(),
        original_target_token: "{STEAM_LIBRARY:88888888}\\admin_mod.ini".to_string(),
        resolved_target: Some(remap_str.clone()),
        remapped_target: Some(remap_str),
        reason: "target_not_ready".to_string(),
        ready: true,
        created_at: chrono::Utc::now(),
        encrypted: Some(false),
    });
    q.save().expect("save q");

    let apply_blocked = run_cli(
        &["pending", "apply", "--id", "pend-admin-1", "--json"],
        &[("LOCALAPPDATA", &local_str)],
    );
    assert!(!apply_blocked.status.success());
    let err = parse_stdout_json(&apply_blocked);
    assert_eq!(err["error"].as_str(), Some("elevation_required"));
}

#[test]
fn backup_with_items_subset_does_not_embed_unselected_packages() {
    let dir = tempdir().expect("tempdir");
    let recipes_dir = dir.path().join("recipes");
    let app_dir = dir.path().join("scoped_app");
    let dest_dir = dir.path().join("dest");
    fs::create_dir_all(&recipes_dir).expect("mkdir recipes");
    fs::create_dir_all(&app_dir).expect("mkdir app");
    fs::write(app_dir.join("prefs.json"), r#"{"ok":true}"#).expect("write prefs");

    let recipe_json = serde_json::json!({
        "id": "qa-scoped-item",
        "name": "QA Scoped Item",
        "category": "app_settings_mods",
        "detect_paths": [app_dir.to_string_lossy()],
        "include": [],
        "exclude": [],
        "registry_keys": [],
        "os_compat": "common",
        "process_names": [],
        "requires_admin": false,
        "sensitivity": "normal",
        "restore_notes": null
    });
    fs::write(
        recipes_dir.join("qa-scoped-item.json"),
        serde_json::to_vec_pretty(&recipe_json).expect("serialize recipe"),
    )
    .expect("write recipe");

    let recipes_str = recipes_dir.to_string_lossy().into_owned();
    let dest_str = dest_dir.to_string_lossy().into_owned();

    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--recipes",
            &recipes_str,
            "--items",
            "qa-scoped-item",
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(
        backup_out.status.success(),
        "scoped backup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&backup_out.stdout),
        String::from_utf8_lossy(&backup_out.stderr)
    );
    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");

    let inspect_out = run_cli(&["inspect", backup_dir, "--json"], &[]);
    assert!(inspect_out.status.success());
    let ival = parse_stdout_json(&inspect_out);
    assert_eq!(
        ival["manifest"]["packages"].as_array().map(Vec::len),
        Some(0),
        "backup --items <subset> without apps_packages_inventory must not embed packages"
    );
}

#[test]
fn custom_only_selection_writes_personal_cloud_and_phase_6() {
    let dir = tempdir().expect("tempdir");
    let custom_dir = dir.path().join("custom_docs");
    let dest_dir = dir.path().join("dest");
    fs::create_dir_all(&custom_dir).expect("mkdir custom");
    fs::write(custom_dir.join("notes.txt"), b"custom folder payload").expect("write notes");

    let sel = BackupSelection {
        item_ids: Vec::new(),
        package_ids: Vec::new(),
        custom_folders: vec![custom_dir.to_string_lossy().into_owned()],
        extra_env_roots: Vec::new(),
        include_essential_runtimes: false,
        steam_screenshot_cap_mb: None,
        user_note: None,
    };
    let sel_path = dir.path().join("selection.json");
    fs::write(
        &sel_path,
        serde_json::to_vec_pretty(&sel).expect("serialize selection"),
    )
    .expect("write selection");

    let dest_str = dest_dir.to_string_lossy().into_owned();
    let sel_str = sel_path.to_string_lossy().into_owned();
    let backup_out = run_cli(
        &[
            "backup",
            "--dest",
            &dest_str,
            "--selection",
            &sel_str,
            "--allow-system-disk",
            "--json",
        ],
        &[],
    );
    assert!(
        backup_out.status.success(),
        "custom-only backup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&backup_out.stdout),
        String::from_utf8_lossy(&backup_out.stderr)
    );
    let bval = parse_stdout_json(&backup_out);
    let backup_dir = bval["backup_dir"].as_str().expect("backup_dir");

    let inspect_out = run_cli(&["inspect", backup_dir, "--json"], &[]);
    assert!(inspect_out.status.success());
    let ival = parse_stdout_json(&inspect_out);
    let entries = ival["manifest"]["entries"]
        .as_array()
        .expect("manifest entries");
    assert!(!entries.is_empty());
    for entry in entries {
        assert_eq!(entry["category"].as_str(), Some("personal_cloud"));
        assert_eq!(entry["restore_phase"].as_u64(), Some(6));
    }
}
