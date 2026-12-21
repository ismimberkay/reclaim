pub mod backup;
pub mod checksum;
pub mod crypto;
pub mod exclusions;
pub mod leveldb;
pub mod models;
pub mod obs;
pub mod path_safety;
pub mod pending;
pub mod recipes;
pub mod restore;
pub mod rollback;

pub use checksum::{
    read_checksums, verify_backup_integrity, verify_copied_binaries_checksums_in_dir,
    BINARIES_CHECKSUMS_ENC_FILENAME, BINARIES_CHECKSUMS_FILENAME, BINARIES_CHECKSUMS_FILE_ID,
};
pub use leveldb::{crc32c, mask_crc32c, unmask_crc32c};
pub use obs::rewrite_obs_scene_file_safely;
pub use path_safety::{
    get_win32_file_attributes, read_bounded_bytes, read_bounded_string, set_win32_file_attributes,
    validate_safe_restore_target, write_and_sync_bytes, MAX_CHECKSUMS_BYTES, MAX_MANIFEST_BYTES,
    MAX_METADATA_ARTIFACT_BYTES, MAX_VAULT_HEADER_BYTES, PRESERVED_WIN32_FILE_ATTRIBUTES_MASK,
};
