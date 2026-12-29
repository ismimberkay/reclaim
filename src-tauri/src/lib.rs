pub mod commands;
pub mod updater;

use commands::AppState;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::get_system_summary,
            commands::scan_environment,
            commands::generate_recovery_key,
            commands::validate_recovery_key_card_path,
            commands::save_recovery_card,
            commands::check_locking_processes,
            commands::start_backup,
            commands::cancel_active_operation,
            commands::inspect_backup,
            commands::verify_backup,
            commands::compute_restore_dry_run,
            commands::execute_restore,
            commands::list_pending,
            commands::rescan_pending,
            commands::remap_pending,
            commands::apply_pending,
            commands::list_rollbacks,
            commands::undo_rollback,
            commands::open_folder_in_explorer,
            commands::check_for_updates,
            commands::open_release_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Reclaim application");
}
