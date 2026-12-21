pub mod apps;
pub mod discovery;
pub mod disks;
pub mod elevation;
pub mod network_hw;
pub mod os_info;
pub mod path_guard;
pub mod processes;
pub mod settings;
pub mod winutil;

pub use apps::{
    discover_packages, discover_scoop_packages_in, essential_runtime_packages,
    install_elevated_packages, install_selected_packages, is_acceptable_installer_exit_code,
    is_choco_v1_version, is_elevated_allowed_package_source, is_msstore_product_id,
    is_safe_package_id, plan_store_appx_install, reload_machine_path_from_registry,
    reload_process_path_from_registry, PackageInstallFailure, PackageInventory,
    PackageRestoreReport, StoreInstallAction,
};
pub use discovery::{
    default_ai_exclude_patterns, format_comfyui_custom_nodes_txt, matches_recipe_include_globs,
    parse_steam_library_folders_vdf, run_full_scan, scan_comfyui_custom_nodes, ScanConfig,
    ScanResult, SteamLibraryInfo, WindowsPathResolver,
};
pub use disks::{list_physical_drives, mark_system_disk_flags};
pub use elevation::{
    admin_rollbacks_root, admin_rollbacks_sddl, build_token_file_sddl, current_user_sid,
    derive_client_proof, derive_server_proof, ensure_admin_rollbacks_root,
    exchange_worker_request_over_pipe, generate_pipe_name, generate_worker_token,
    handle_worker_pipe_server, handle_worker_pipe_server_with,
    handle_worker_pipe_server_with_client, is_approved_elevated_restore_target, is_elevated,
    is_valid_user_sid, read_and_delete_worker_token_file, run_elevated_worker,
    run_elevated_worker_for_session, validate_pipe_name, validate_user_local_appdata,
    verify_admin_rollback_dir_protected, verify_token_constant_time, write_worker_token_file,
    write_worker_token_file_for_client, ElevatedAction, ElevatedActionOutput,
    ElevatedWorkerRequest, ElevatedWorkerResponse, ElevationError, UserContext, WorkerTokenFile,
};
pub use network_hw::{
    capture_custom_dns_configs, capture_hardware_and_drivers, capture_network_profiles,
    capture_network_profiles_for_backup, capture_network_profiles_for_scan,
    list_wifi_profile_names, parse_netsh_wifi_profile_list, wireguard_dpapi_warning_for_configs,
    AdapterDnsConfig, HardwareReport, HardwareSummary, NetworkBundle, VpnConfigFile, WifiProfile,
};
pub use os_info::{
    build_os_info, classify_os_product_name, detect_os_info, detect_windows_license,
    parse_slmgr_dli_output, LicenseInfo,
};
pub use path_guard::{
    classify_system_disk_for_path, clean_lexical_path, extract_drive_letter,
    extract_drive_letter_with_fallback, format_recovery_card_contents, is_admin_protected_path,
    is_admin_rollback_op, is_binary_in_admin_protected_location, is_drive_relative_path,
    is_loopback_or_local_host, is_path_inside_dir, normalize_windows_absolute_path,
    strip_verbatim_prefix, validate_absolute_target_path, validate_recovery_card_path,
    write_recovery_card_exclusively, RecoveryCardPathValidation,
};
pub use processes::{
    detect_locking_processes, find_running_processes, has_cloud_only_attributes,
    is_cloud_only_file, list_running_processes, LockingProcess, RunningProcess,
    CLOUD_ONLY_ATTRIBUTE_MASK, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN,
};
pub use settings::{
    apply_adapter_dns_config, apply_network_bundle, apply_rollback_system_op,
    apply_rollback_system_op_with_session, apply_startup_entries, apply_windows_settings,
    apply_windows_settings_for_user, apply_windows_settings_with_options,
    capture_recipe_registry_keys, capture_windows_settings, collect_msi_install_locations,
    delete_scheduled_task, delete_service, extract_scheduled_task_exec_actions,
    extract_service_executable_and_args, filter_settings_bundle_by_os_compat,
    import_scheduled_task, import_wifi_profile, is_allowed_bundle_registry_entry,
    is_ignored_env_var, is_portable_service_path, is_portable_service_path_with_msi,
    is_safe_deletable_registry_subkey, normalize_task_xml_for_utf8, normalize_windows_drive_path,
    preview_scheduled_tasks, register_portable_service, register_portable_service_with_options,
    validate_hosts_content, validate_scheduled_task_safety, CapturedRegistryValue,
    DisplayModeReport, EnvVarEntry, IccProfileEntry, NetworkApplyReport, PortableServiceSpec,
    RegistryValueKind, ScheduledTaskActionPreview, ScheduledTaskExport, ScheduledTaskPreview,
    SettingsApplyOptions, SettingsApplyReport, SettingsError, StartupEntry, WindowsSettingsBundle,
};
pub use winutil::{
    allocate_security_descriptor, command_without_cwd, expand_windows_env_vars,
    is_symlink_or_junction_dir, owner_admin_sddl, powershell_command, powershell_exe,
    run_command_with_timeout, system32_command, system32_dir, system32_exe, system_command,
    to_wide_null, wide_slice_to_string, write_file_exclusively_restricted, ExclusiveTempDir,
    ExclusiveTempFile, HandleGuard, LocalFreeGuard,
};
