use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, VaultCrypto, CHUNK_SIZE};
use crate::models::{Manifest, VerifyFailure, VerifyFailureKind, VerifyReport};
use crate::path_safety::{
    is_symlink_or_junction_path, parse_safe_relative_components, read_bounded_bytes,
    read_bounded_string, verify_contained_path, verify_existing_file_inside_root,
    windows_long_path, write_and_sync_bytes, ContainedPathError, MAX_CHECKSUMS_BYTES,
    MAX_MANIFEST_BYTES, MAX_VAULT_HEADER_BYTES,
};

pub const BINARIES_CHECKSUMS_FILENAME: &str = "binaries.sha256";
pub const BINARIES_CHECKSUMS_ENC_FILENAME: &str = "binaries.sha256.enc";
pub const BINARIES_CHECKSUMS_FILE_ID: &str = "binaries.sha256";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumEntry {
    pub sha256: String,
    pub relative_path: String,
}

#[derive(Debug, Error)]
pub enum ChecksumError {
    #[error("i/o error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid checksum line {line}: {message}")]
    InvalidFormat { line: usize, message: String },
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("recovery key required to verify encrypted checksums")]
    KeyRequired,
    #[error("encryption downgrade detected: {0}")]
    EncryptionDowngrade(String),
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),
    #[error("checksum file is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sha256_file(path: &Path) -> Result<String, ChecksumError> {
    let long_path = windows_long_path(path);
    let file = File::open(&long_path).map_err(|source| ChecksumError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];

    loop {
        let n = reader.read(&mut buf).map_err(|source| ChecksumError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

pub fn format_checksums(entries: &[ChecksumEntry]) -> String {
    let mut content = String::with_capacity(entries.len().saturating_mul(96));
    for entry in entries {
        let normalized = entry.relative_path.replace('\\', "/");
        content.push_str(&entry.sha256.to_ascii_lowercase());
        content.push_str("  ");
        content.push_str(&normalized);
        content.push('\n');
    }
    content
}

pub fn write_checksums(path: &Path, entries: &[ChecksumEntry]) -> Result<(), ChecksumError> {
    let content = format_checksums(entries);
    write_and_sync_bytes(path, content.as_bytes()).map_err(|source| ChecksumError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub fn parse_checksums(content: &str) -> Result<Vec<ChecksumEntry>, ChecksumError> {
    let mut entries = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }

        let Some((hash_part, rest)) = split_checksum_line(line) else {
            return Err(ChecksumError::InvalidFormat {
                line: line_num,
                message: "expected '<64-hex-sha256>  <path>'".to_string(),
            });
        };

        if rest.is_empty() {
            return Err(ChecksumError::InvalidFormat {
                line: line_num,
                message: "empty file path".to_string(),
            });
        }

        entries.push(ChecksumEntry {
            sha256: hash_part.to_ascii_lowercase(),
            relative_path: rest.to_string(),
        });
    }

    Ok(entries)
}

pub fn parse_checksums_file(path: &Path) -> Result<Vec<ChecksumEntry>, ChecksumError> {
    let content =
        read_bounded_string(path, MAX_CHECKSUMS_BYTES).map_err(|source| ChecksumError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    parse_checksums(&content)
}

pub fn read_checksums(path: &Path) -> Result<Vec<ChecksumEntry>, ChecksumError> {
    parse_checksums_file(path)
}

pub fn verify_backup_integrity(
    root: &Path,
    checksums_path: &Path,
    crypto: Option<&VaultCrypto>,
) -> Result<VerifyReport, ChecksumError> {
    let canonical_root =
        fs::canonicalize(windows_long_path(root)).map_err(|source| ChecksumError::Io {
            path: root.to_path_buf(),
            source,
        })?;

    let header_status = check_vault_header_encryption_consistency(root, &canonical_root, crypto)?;
    let encrypted = match header_status {
        VaultHeaderStatus::Absent => {
            return Ok(VerifyReport {
                ok: false,
                total_files: 0,
                verified_files: 0,
                failures: vec![VerifyFailure {
                    path: "vault_header.json".to_string(),
                    kind: VerifyFailureKind::Missing,
                    expected_hash: None,
                    actual_hash: None,
                    message: "vault_header.json is missing from backup root".to_string(),
                }],
            });
        }
        VaultHeaderStatus::Present { encrypted } => encrypted,
    };

    let mut report = verify_checksums(root, checksums_path, crypto)?;
    verify_copied_binaries_checksums_in_dir(root, encrypted, crypto, &mut report)?;
    Ok(report)
}

pub fn verify_copied_binaries_checksums_in_dir(
    root: &Path,
    encrypted: bool,
    crypto: Option<&VaultCrypto>,
    report: &mut VerifyReport,
) -> Result<(), ChecksumError> {
    let canonical_root =
        fs::canonicalize(windows_long_path(root)).map_err(|source| ChecksumError::Io {
            path: root.to_path_buf(),
            source,
        })?;

    if encrypted && windows_long_path(&root.join(BINARIES_CHECKSUMS_FILENAME)).exists() {
        push_unique_failure(
            report,
            VerifyFailure {
                path: BINARIES_CHECKSUMS_FILENAME.to_string(),
                kind: VerifyFailureKind::DecryptError,
                expected_hash: None,
                actual_hash: None,
                message: "plaintext binaries.sha256 rejected in encrypted backup".to_string(),
            },
        );
    }
    if !encrypted && windows_long_path(&root.join(BINARIES_CHECKSUMS_ENC_FILENAME)).exists() {
        push_unique_failure(
            report,
            VerifyFailure {
                path: BINARIES_CHECKSUMS_ENC_FILENAME.to_string(),
                kind: VerifyFailureKind::DecryptError,
                expected_hash: None,
                actual_hash: None,
                message: "encrypted binaries.sha256.enc rejected in unencrypted backup".to_string(),
            },
        );
    }

    let expected_cs_name = if encrypted {
        BINARIES_CHECKSUMS_ENC_FILENAME
    } else {
        BINARIES_CHECKSUMS_FILENAME
    };
    let expected_cs_path = root.join(expected_cs_name);

    let mut tracked_binaries_lower: HashSet<String> = HashSet::new();

    match verify_existing_file_inside_root(root, &canonical_root, &expected_cs_path) {
        Err(ContainedPathError::Missing) => {}
        Err(ContainedPathError::Unsafe(msg)) => return Err(ChecksumError::UnsafePath(msg)),
        Err(ContainedPathError::Io(source)) => {
            return Err(ChecksumError::Io {
                path: expected_cs_path,
                source,
            });
        }
        Ok(safe_bin_cs) => {
            let content_res: Result<String, (VerifyFailureKind, String)> = if encrypted {
                let Some(vault_crypto) = crypto else {
                    return Err(ChecksumError::KeyRequired);
                };
                match read_bounded_bytes(&safe_bin_cs, MAX_CHECKSUMS_BYTES) {
                    Ok(enc_bytes) => {
                        match vault_crypto.decrypt_bytes(&enc_bytes, BINARIES_CHECKSUMS_FILE_ID) {
                            Ok(dec) => {
                                let zeroized = Zeroizing::new(dec);
                                String::from_utf8(zeroized.to_vec())
                                    .map_err(|e| (VerifyFailureKind::DecryptError, e.to_string()))
                            }
                            Err(CryptoError::Io(e)) => {
                                Err((VerifyFailureKind::IoError, e.to_string()))
                            }
                            Err(e) => Err((VerifyFailureKind::DecryptError, e.to_string())),
                        }
                    }
                    Err(e) => Err((VerifyFailureKind::IoError, e.to_string())),
                }
            } else {
                read_bounded_string(&safe_bin_cs, MAX_CHECKSUMS_BYTES)
                    .map_err(|e| (VerifyFailureKind::IoError, e.to_string()))
            };

            match content_res.and_then(|s| {
                parse_checksums(&s).map_err(|e| (VerifyFailureKind::HashMismatch, e.to_string()))
            }) {
                Err((kind, message)) => {
                    report.total_files += 1;
                    push_unique_failure(
                        report,
                        VerifyFailure {
                            path: expected_cs_name.to_string(),
                            kind,
                            expected_hash: None,
                            actual_hash: None,
                            message,
                        },
                    );
                }
                Ok(entries) if entries.is_empty() => {
                    push_unique_failure(
                        report,
                        VerifyFailure {
                            path: expected_cs_name.to_string(),
                            kind: VerifyFailureKind::Missing,
                            expected_hash: None,
                            actual_hash: None,
                            message: "binaries checksums file contains no entries".to_string(),
                        },
                    );
                }
                Ok(entries) => {
                    for entry in entries {
                        report.total_files += 1;
                        let Some(comps) = parse_safe_relative_components(&entry.relative_path)
                        else {
                            push_unique_failure(
                                report,
                                VerifyFailure {
                                    path: entry.relative_path,
                                    kind: VerifyFailureKind::IoError,
                                    expected_hash: Some(entry.sha256),
                                    actual_hash: None,
                                    message: "unsafe binary relative path".to_string(),
                                },
                            );
                            continue;
                        };
                        if comps.len() != 1 {
                            push_unique_failure(
                                report,
                                VerifyFailure {
                                    path: entry.relative_path,
                                    kind: VerifyFailureKind::IoError,
                                    expected_hash: Some(entry.sha256),
                                    actual_hash: None,
                                    message: "copied binary entry must be a direct root filename"
                                        .to_string(),
                                },
                            );
                            continue;
                        }
                        let filename = &comps[0];
                        let lower_name = filename.to_lowercase();
                        if !tracked_binaries_lower.insert(lower_name) {
                            push_unique_failure(
                                report,
                                VerifyFailure {
                                    path: entry.relative_path,
                                    kind: VerifyFailureKind::HashMismatch,
                                    expected_hash: Some(entry.sha256),
                                    actual_hash: None,
                                    message: "duplicate binary checksum entry".to_string(),
                                },
                            );
                            continue;
                        }

                        let bin_path = root.join(filename);
                        match verify_existing_file_inside_root(root, &canonical_root, &bin_path) {
                            Err(ContainedPathError::Missing) => {
                                push_unique_failure(
                                    report,
                                    VerifyFailure {
                                        path: entry.relative_path,
                                        kind: VerifyFailureKind::Missing,
                                        expected_hash: Some(entry.sha256),
                                        actual_hash: None,
                                        message: "copied binary missing".to_string(),
                                    },
                                );
                            }
                            Err(ContainedPathError::Unsafe(msg)) => {
                                push_unique_failure(
                                    report,
                                    VerifyFailure {
                                        path: entry.relative_path,
                                        kind: VerifyFailureKind::IoError,
                                        expected_hash: Some(entry.sha256),
                                        actual_hash: None,
                                        message: msg,
                                    },
                                );
                            }
                            Err(ContainedPathError::Io(err)) => {
                                push_unique_failure(
                                    report,
                                    VerifyFailure {
                                        path: entry.relative_path,
                                        kind: VerifyFailureKind::IoError,
                                        expected_hash: Some(entry.sha256),
                                        actual_hash: None,
                                        message: err.to_string(),
                                    },
                                );
                            }
                            Ok(safe_bin) => match sha256_file(&safe_bin) {
                                Ok(actual_hash)
                                    if actual_hash.eq_ignore_ascii_case(&entry.sha256) =>
                                {
                                    report.verified_files += 1;
                                }
                                Ok(actual_hash) => {
                                    push_unique_failure(
                                        report,
                                        VerifyFailure {
                                            path: entry.relative_path,
                                            kind: VerifyFailureKind::HashMismatch,
                                            expected_hash: Some(entry.sha256),
                                            actual_hash: Some(actual_hash),
                                            message: "copied binary SHA-256 mismatch".to_string(),
                                        },
                                    );
                                }
                                Err(err) => {
                                    push_unique_failure(
                                        report,
                                        VerifyFailure {
                                            path: entry.relative_path,
                                            kind: VerifyFailureKind::IoError,
                                            expected_hash: Some(entry.sha256),
                                            actual_hash: None,
                                            message: err.to_string(),
                                        },
                                    );
                                }
                            },
                        }
                    }
                }
            }
        }
    }

    let dir_entries =
        fs::read_dir(windows_long_path(root)).map_err(|source| ChecksumError::Io {
            path: root.to_path_buf(),
            source,
        })?;
    for entry_res in dir_entries {
        let entry = entry_res.map_err(|source| ChecksumError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy().into_owned();
        if !is_root_executable_or_library_name(&name) {
            continue;
        }
        let child_path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(windows_long_path(&child_path)) {
            if is_symlink_or_junction_path(&child_path, &meta) {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: name,
                        kind: VerifyFailureKind::IoError,
                        expected_hash: None,
                        actual_hash: None,
                        message: "symlink or junction binary in backup root rejected".to_string(),
                    },
                );
                continue;
            }
            if meta.is_dir() {
                continue;
            }
        }
        if !tracked_binaries_lower.contains(&name.to_lowercase()) {
            push_unique_failure(
                report,
                VerifyFailure {
                    path: name,
                    kind: VerifyFailureKind::HashMismatch,
                    expected_hash: None,
                    actual_hash: None,
                    message: "untracked executable or library in backup root".to_string(),
                },
            );
        }
    }

    report.ok = report.failures.is_empty();
    Ok(())
}

pub fn verify_checksums(
    root: &Path,
    checksums_path: &Path,
    crypto: Option<&VaultCrypto>,
) -> Result<VerifyReport, ChecksumError> {
    let canonical_root =
        fs::canonicalize(windows_long_path(root)).map_err(|source| ChecksumError::Io {
            path: root.to_path_buf(),
            source,
        })?;

    let header_status = check_vault_header_encryption_consistency(root, &canonical_root, crypto)?;
    let verified_unencrypted = matches!(
        header_status,
        VaultHeaderStatus::Present { encrypted: false }
    );

    if crypto.is_some() && !has_enc_extension(checksums_path) {
        return Err(ChecksumError::EncryptionDowngrade(
            "plaintext checksums file rejected when verifying encrypted backup".to_string(),
        ));
    }

    let safe_checksums_path =
        match verify_existing_file_inside_root(root, &canonical_root, checksums_path) {
            Ok(p) => p,
            Err(ContainedPathError::Missing) => {
                return Err(ChecksumError::Io {
                    path: checksums_path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "checksums file not found",
                    ),
                });
            }
            Err(ContainedPathError::Unsafe(msg)) => return Err(ChecksumError::UnsafePath(msg)),
            Err(ContainedPathError::Io(source)) => {
                return Err(ChecksumError::Io {
                    path: checksums_path.to_path_buf(),
                    source,
                });
            }
        };

    let content =
        match (crypto, has_enc_extension(&safe_checksums_path)) {
            (Some(vault_crypto), true) => {
                let encrypted_bytes = read_bounded_bytes(&safe_checksums_path, MAX_CHECKSUMS_BYTES)
                    .map_err(|source| ChecksumError::Io {
                        path: safe_checksums_path.clone(),
                        source,
                    })?;
                let file_id = file_id_from_path(&safe_checksums_path).unwrap_or("checksums");
                let decrypted =
                    Zeroizing::new(vault_crypto.decrypt_bytes(&encrypted_bytes, file_id)?);
                String::from_utf8(decrypted.to_vec())?
            }
            (None, true) => return Err(ChecksumError::KeyRequired),
            (Some(_), false) => {
                return Err(ChecksumError::EncryptionDowngrade(
                    "plaintext checksums file rejected when verifying encrypted backup".to_string(),
                ));
            }
            (None, false) => read_bounded_string(&safe_checksums_path, MAX_CHECKSUMS_BYTES)
                .map_err(|source| ChecksumError::Io {
                    path: safe_checksums_path.clone(),
                    source,
                })?,
        };

    let entries = parse_checksums(&content)?;
    if entries.is_empty() {
        let cs_label = checksums_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("checksums.sha256")
            .to_string();
        return Ok(VerifyReport {
            ok: false,
            total_files: 0,
            verified_files: 0,
            failures: vec![VerifyFailure {
                path: cs_label,
                kind: VerifyFailureKind::Missing,
                expected_hash: None,
                actual_hash: None,
                message: "checksums file contains no entries".to_string(),
            }],
        });
    }

    let total_files = entries.len();
    let mut failures = Vec::new();
    let mut checksum_map: HashMap<String, String> = HashMap::with_capacity(entries.len());
    let mut failed_norm_keys: HashSet<String> = HashSet::new();

    for entry in entries {
        let Some(relative_components) = parse_safe_relative_components(&entry.relative_path) else {
            failures.push(VerifyFailure {
                path: entry.relative_path,
                kind: VerifyFailureKind::IoError,
                expected_hash: Some(entry.sha256),
                actual_hash: None,
                message: "unsafe relative path".to_string(),
            });
            continue;
        };

        let norm_key = normalize_checksum_lookup_key(&relative_components);
        if checksum_map.contains_key(&norm_key) {
            failed_norm_keys.insert(norm_key);
            failures.push(VerifyFailure {
                path: entry.relative_path,
                kind: VerifyFailureKind::HashMismatch,
                expected_hash: Some(entry.sha256),
                actual_hash: None,
                message: "duplicate checksum entry".to_string(),
            });
            continue;
        }
        checksum_map.insert(norm_key.clone(), entry.sha256.clone());

        let target_path = match verify_contained_path(root, &canonical_root, &relative_components) {
            Ok(p) => p,
            Err(ContainedPathError::Missing) => {
                failed_norm_keys.insert(norm_key);
                failures.push(VerifyFailure {
                    path: entry.relative_path,
                    kind: VerifyFailureKind::Missing,
                    expected_hash: Some(entry.sha256),
                    actual_hash: None,
                    message: "file missing".to_string(),
                });
                continue;
            }
            Err(ContainedPathError::Unsafe(message)) => {
                failed_norm_keys.insert(norm_key);
                failures.push(VerifyFailure {
                    path: entry.relative_path,
                    kind: VerifyFailureKind::IoError,
                    expected_hash: Some(entry.sha256),
                    actual_hash: None,
                    message,
                });
                continue;
            }
            Err(ContainedPathError::Io(err)) => {
                failed_norm_keys.insert(norm_key);
                failures.push(VerifyFailure {
                    path: entry.relative_path,
                    kind: VerifyFailureKind::IoError,
                    expected_hash: Some(entry.sha256),
                    actual_hash: None,
                    message: err.to_string(),
                });
                continue;
            }
        };

        let actual_result = match (crypto, has_enc_extension(&target_path)) {
            (Some(vault_crypto), true) => {
                let Some(file_id) = file_id_from_path(&target_path) else {
                    failed_norm_keys.insert(norm_key);
                    failures.push(VerifyFailure {
                        path: entry.relative_path,
                        kind: VerifyFailureKind::DecryptError,
                        expected_hash: Some(entry.sha256),
                        actual_hash: None,
                        message: "unable to derive vault file_id".to_string(),
                    });
                    continue;
                };
                match vault_crypto.decrypt_and_sha256_file(&target_path, file_id) {
                    Ok(hash) => Ok(hash),
                    Err(CryptoError::Io(err)) => Err((VerifyFailureKind::IoError, err.to_string())),
                    Err(err) => Err((VerifyFailureKind::DecryptError, err.to_string())),
                }
            }
            (None, true) => {
                if verified_unencrypted && is_payload_relative_path(&relative_components) {
                    sha256_file(&target_path)
                        .map_err(|err| (VerifyFailureKind::IoError, err.to_string()))
                } else {
                    Err((
                        VerifyFailureKind::DecryptError,
                        "recovery key required to verify encrypted entry".to_string(),
                    ))
                }
            }
            (Some(_), false) => {
                if is_allowed_unencrypted_vault_header(&relative_components) {
                    sha256_file(&target_path)
                        .map_err(|err| (VerifyFailureKind::IoError, err.to_string()))
                } else {
                    Err((
                        VerifyFailureKind::DecryptError,
                        "unencrypted entry in encrypted vault rejected".to_string(),
                    ))
                }
            }
            (None, false) => sha256_file(&target_path)
                .map_err(|err| (VerifyFailureKind::IoError, err.to_string())),
        };

        match actual_result {
            Ok(actual_hash) => {
                if !actual_hash.eq_ignore_ascii_case(&entry.sha256) {
                    failed_norm_keys.insert(norm_key);
                    failures.push(VerifyFailure {
                        path: entry.relative_path,
                        kind: VerifyFailureKind::HashMismatch,
                        expected_hash: Some(entry.sha256),
                        actual_hash: Some(actual_hash),
                        message: "SHA-256 hash mismatch".to_string(),
                    });
                }
            }
            Err((kind, message)) => {
                failed_norm_keys.insert(norm_key);
                failures.push(VerifyFailure {
                    path: entry.relative_path,
                    kind,
                    expected_hash: Some(entry.sha256),
                    actual_hash: None,
                    message,
                });
            }
        }
    }

    let verified_files = total_files.saturating_sub(failures.len());
    let mut report = VerifyReport {
        ok: failures.is_empty(),
        total_files,
        verified_files,
        failures,
    };

    if let VaultHeaderStatus::Present { encrypted } = header_status {
        verify_backup_metadata_and_manifest_completeness(
            root,
            &canonical_root,
            encrypted,
            crypto,
            &checksum_map,
            &failed_norm_keys,
            &mut report,
        );
    }

    report.ok = report.failures.is_empty();
    Ok(report)
}

fn split_checksum_line(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < 66 {
        return None;
    }
    if !bytes[..64].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let hash_part = &line[..64];
    let tail = &line[64..];
    if let Some(path) = tail.strip_prefix("  ") {
        Some((hash_part, path))
    } else if let Some(path) = tail.strip_prefix(" *") {
        Some((hash_part, path))
    } else {
        tail.strip_prefix(' ').map(|path| (hash_part, path))
    }
}

fn has_enc_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("enc"))
}

fn file_id_from_path(path: &Path) -> Option<&str> {
    path.file_stem().and_then(|s| s.to_str())
}

fn is_allowed_unencrypted_vault_header(components: &[String]) -> bool {
    components.len() == 1 && components[0].eq_ignore_ascii_case("vault_header.json")
}

fn is_payload_relative_path(components: &[String]) -> bool {
    components.len() >= 2 && components[0].eq_ignore_ascii_case("payload")
}

enum VaultHeaderStatus {
    Absent,
    Present { encrypted: bool },
}

fn push_unique_failure(report: &mut VerifyReport, failure: VerifyFailure) {
    let already_present = report
        .failures
        .iter()
        .any(|f| f.path.eq_ignore_ascii_case(&failure.path) && f.kind == failure.kind);
    if !already_present {
        report.failures.push(failure);
    }
    report.ok = report.failures.is_empty();
}

fn normalize_checksum_lookup_key(components: &[String]) -> String {
    #[cfg(windows)]
    {
        components
            .iter()
            .map(|c| c.to_lowercase())
            .collect::<Vec<_>>()
            .join("/")
    }
    #[cfg(not(windows))]
    {
        components.join("/")
    }
}

fn is_root_executable_or_library_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    let Some((_, ext)) = trimmed.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe" | "dll" | "sys" | "scr" | "com" | "msi" | "bat" | "cmd" | "ps1" | "vbs"
    )
}

fn verify_backup_metadata_and_manifest_completeness(
    root: &Path,
    canonical_root: &Path,
    encrypted: bool,
    crypto: Option<&VaultCrypto>,
    checksum_map: &HashMap<String, String>,
    failed_norm_keys: &HashSet<String>,
    report: &mut VerifyReport,
) {
    let header_key = "vault_header.json";
    if !checksum_map.contains_key(header_key) {
        push_unique_failure(
            report,
            VerifyFailure {
                path: header_key.to_string(),
                kind: VerifyFailureKind::Missing,
                expected_hash: None,
                actual_hash: None,
                message: "vault_header.json missing from checksums".to_string(),
            },
        );
    }

    let manifest_rel = if encrypted {
        "manifest.json.enc"
    } else {
        "manifest.json"
    };
    if !checksum_map.contains_key(manifest_rel) {
        push_unique_failure(
            report,
            VerifyFailure {
                path: manifest_rel.to_string(),
                kind: VerifyFailureKind::Missing,
                expected_hash: None,
                actual_hash: None,
                message: format!("{manifest_rel} missing from checksums"),
            },
        );
        return;
    }

    if failed_norm_keys.contains(manifest_rel) {
        return;
    }

    let manifest_disk_path = root.join(manifest_rel);
    let safe_manifest_path =
        match verify_existing_file_inside_root(root, canonical_root, &manifest_disk_path) {
            Ok(p) => p,
            Err(ContainedPathError::Missing) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::Missing,
                        expected_hash: None,
                        actual_hash: None,
                        message: format!("{manifest_rel} missing from backup root"),
                    },
                );
                return;
            }
            Err(ContainedPathError::Unsafe(msg)) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::IoError,
                        expected_hash: None,
                        actual_hash: None,
                        message: msg,
                    },
                );
                return;
            }
            Err(ContainedPathError::Io(err)) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::IoError,
                        expected_hash: None,
                        actual_hash: None,
                        message: err.to_string(),
                    },
                );
                return;
            }
        };

    let manifest_bytes: Zeroizing<Vec<u8>> = if encrypted {
        let Some(vault_crypto) = crypto else {
            push_unique_failure(
                report,
                VerifyFailure {
                    path: manifest_rel.to_string(),
                    kind: VerifyFailureKind::DecryptError,
                    expected_hash: None,
                    actual_hash: None,
                    message: "recovery key required to decrypt manifest.json.enc".to_string(),
                },
            );
            return;
        };
        let enc_bytes = match read_bounded_bytes(&safe_manifest_path, MAX_MANIFEST_BYTES) {
            Ok(b) => b,
            Err(err) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::IoError,
                        expected_hash: None,
                        actual_hash: None,
                        message: err.to_string(),
                    },
                );
                return;
            }
        };
        match vault_crypto.decrypt_bytes(&enc_bytes, "manifest.json") {
            Ok(plain) => Zeroizing::new(plain),
            Err(err) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::DecryptError,
                        expected_hash: None,
                        actual_hash: None,
                        message: err.to_string(),
                    },
                );
                return;
            }
        }
    } else {
        match read_bounded_bytes(&safe_manifest_path, MAX_MANIFEST_BYTES) {
            Ok(b) => Zeroizing::new(b),
            Err(err) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: manifest_rel.to_string(),
                        kind: VerifyFailureKind::IoError,
                        expected_hash: None,
                        actual_hash: None,
                        message: err.to_string(),
                    },
                );
                return;
            }
        }
    };

    let manifest: Manifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(err) => {
            push_unique_failure(
                report,
                VerifyFailure {
                    path: manifest_rel.to_string(),
                    kind: VerifyFailureKind::HashMismatch,
                    expected_hash: None,
                    actual_hash: None,
                    message: format!("invalid manifest JSON: {err}"),
                },
            );
            return;
        }
    };

    if manifest.encrypted != encrypted {
        push_unique_failure(
            report,
            VerifyFailure {
                path: manifest_rel.to_string(),
                kind: VerifyFailureKind::DecryptError,
                expected_hash: None,
                actual_hash: None,
                message: "manifest encrypted flag does not match vault_header.json".to_string(),
            },
        );
        return;
    }

    for entry in &manifest.entries {
        if entry.is_directory {
            continue;
        }
        let (lookup_key, display_path) = if encrypted {
            let Some(fid) = entry.vault_file_id.as_deref() else {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: entry.relative_payload_path.clone(),
                        kind: VerifyFailureKind::Missing,
                        expected_hash: Some(entry.sha256.clone()),
                        actual_hash: None,
                        message: "encrypted manifest entry missing vault_file_id".to_string(),
                    },
                );
                continue;
            };
            let vault_rel = format!("vault/{fid}.enc");
            let Some(comps) = parse_safe_relative_components(&vault_rel) else {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: vault_rel,
                        kind: VerifyFailureKind::IoError,
                        expected_hash: Some(entry.sha256.clone()),
                        actual_hash: None,
                        message: "unsafe vault_file_id in manifest".to_string(),
                    },
                );
                continue;
            };
            (normalize_checksum_lookup_key(&comps), vault_rel)
        } else {
            let Some(comps) = parse_safe_relative_components(&entry.relative_payload_path) else {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: entry.relative_payload_path.clone(),
                        kind: VerifyFailureKind::IoError,
                        expected_hash: Some(entry.sha256.clone()),
                        actual_hash: None,
                        message: "unsafe relative_payload_path in manifest".to_string(),
                    },
                );
                continue;
            };
            (
                normalize_checksum_lookup_key(&comps),
                entry.relative_payload_path.clone(),
            )
        };

        match checksum_map.get(&lookup_key) {
            None => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: display_path,
                        kind: VerifyFailureKind::Missing,
                        expected_hash: Some(entry.sha256.clone()),
                        actual_hash: None,
                        message: "manifest entry missing from checksums".to_string(),
                    },
                );
            }
            Some(cs_sha) if !cs_sha.eq_ignore_ascii_case(&entry.sha256) => {
                push_unique_failure(
                    report,
                    VerifyFailure {
                        path: display_path,
                        kind: VerifyFailureKind::HashMismatch,
                        expected_hash: Some(entry.sha256.clone()),
                        actual_hash: Some(cs_sha.clone()),
                        message: "manifest entry sha256 does not match checksums".to_string(),
                    },
                );
            }
            Some(_) => {}
        }
    }
}

fn check_vault_header_encryption_consistency(
    root: &Path,
    canonical_root: &Path,
    crypto: Option<&VaultCrypto>,
) -> Result<VaultHeaderStatus, ChecksumError> {
    let header_path = root.join("vault_header.json");
    let safe_header = match verify_existing_file_inside_root(root, canonical_root, &header_path) {
        Ok(p) => p,
        Err(ContainedPathError::Missing) => {
            if crypto.is_some() {
                return Err(ChecksumError::EncryptionDowngrade(
                    "vault_header.json is missing for encrypted verification".to_string(),
                ));
            }
            return Ok(VaultHeaderStatus::Absent);
        }
        Err(ContainedPathError::Unsafe(msg)) => return Err(ChecksumError::UnsafePath(msg)),
        Err(ContainedPathError::Io(source)) => {
            return Err(ChecksumError::Io {
                path: header_path,
                source,
            });
        }
    };

    let raw = read_bounded_string(&safe_header, MAX_VAULT_HEADER_BYTES).map_err(|source| {
        ChecksumError::Io {
            path: safe_header,
            source,
        }
    })?;
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| ChecksumError::InvalidFormat {
            line: 0,
            message: format!("invalid vault_header.json: {err}"),
        })?;

    let Some(encrypted) = parsed.get("encrypted").and_then(serde_json::Value::as_bool) else {
        return Err(ChecksumError::InvalidFormat {
            line: 0,
            message: "vault_header.json missing boolean 'encrypted' field".to_string(),
        });
    };
    if !encrypted && crypto.is_some() {
        return Err(ChecksumError::EncryptionDowngrade(
            "recovery key provided for backup reporting encrypted=false".to_string(),
        ));
    }
    if encrypted && crypto.is_none() {
        return Err(ChecksumError::KeyRequired);
    }

    Ok(VaultHeaderStatus::Present { encrypted })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RecoveryKey;
    use tempfile::tempdir;

    #[test]
    fn sha256_bytes_matches_nist_test_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn write_and_parse_checksums_round_trip() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("checksums.sha256");
        let entries = vec![
            ChecksumEntry {
                sha256: sha256_bytes(b"hello"),
                relative_path: "payload/01_system/hosts".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_bytes(b"world"),
                relative_path: "payload/03_appdata_roaming/my folder/settings.json".to_string(),
            },
        ];

        write_checksums(&path, &entries).expect("write checksums");
        let parsed = parse_checksums_file(&path).expect("parse checksums");
        assert_eq!(parsed, entries);
    }

    #[test]
    fn verify_checksums_unencrypted_ok_corrupt_and_missing() {
        let dir = tempdir().expect("tempdir");
        let f1 = dir.path().join("payload/a.txt");
        let f2 = dir.path().join("payload/b.txt");
        let f3 = dir.path().join("payload/c.txt");
        fs::create_dir_all(f1.parent().unwrap()).expect("mkdir");

        fs::write(&f1, b"alpha content").expect("write f1");
        fs::write(&f2, b"beta content").expect("write f2");
        fs::write(&f3, b"gamma content").expect("write f3");

        let entries = vec![
            ChecksumEntry {
                sha256: sha256_file(&f1).expect("hash f1"),
                relative_path: "payload/a.txt".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_file(&f2).expect("hash f2"),
                relative_path: "payload/b.txt".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_file(&f3).expect("hash f3"),
                relative_path: "payload/c.txt".to_string(),
            },
        ];
        let checksums_path = dir.path().join("checksums.sha256");
        write_checksums(&checksums_path, &entries).expect("write checksums");

        let ok_report = verify_checksums(dir.path(), &checksums_path, None).expect("verify ok");
        assert!(ok_report.ok);
        assert_eq!(ok_report.total_files, 3);
        assert_eq!(ok_report.verified_files, 3);
        assert!(ok_report.failures.is_empty());

        fs::write(&f2, b"TAMPERED beta content").expect("corrupt f2");
        fs::remove_file(&f3).expect("remove f3");

        let fail_report = verify_checksums(dir.path(), &checksums_path, None).expect("verify fail");
        assert!(!fail_report.ok);
        assert_eq!(fail_report.total_files, 3);
        assert_eq!(fail_report.verified_files, 1);
        assert_eq!(fail_report.failures.len(), 2);

        assert!(fail_report
            .failures
            .iter()
            .any(|f| { f.path == "payload/b.txt" && f.kind == VerifyFailureKind::HashMismatch }));
        assert!(fail_report
            .failures
            .iter()
            .any(|f| f.path == "payload/c.txt" && f.kind == VerifyFailureKind::Missing));
    }

    #[test]
    fn verify_checksums_encrypted_vault_ok_tampered_missing_and_wrong_key() {
        let dir = tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        let backup_dir = dir.path().join("backup");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(backup_dir.join("vault")).expect("mkdir vault");

        let big_payload: Vec<u8> = (0..160_000usize).map(|i| (i % 239) as u8).collect();
        let src1 = src_dir.join("one.bin");
        let src2 = src_dir.join("two.txt");
        fs::write(&src1, &big_payload).expect("write src1");
        fs::write(&src2, b"second secret file").expect("write src2");

        let key = RecoveryKey::generate();
        let wrong_key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);
        let wrong_crypto = VaultCrypto::new(&wrong_key, salt);

        let enc1 = backup_dir.join("vault/id-one.enc");
        let enc2 = backup_dir.join("vault/id-two.enc");
        let sha1 = crypto
            .encrypt_file(&src1, &enc1, "id-one")
            .expect("encrypt 1");
        let sha2 = crypto
            .encrypt_file(&src2, &enc2, "id-two")
            .expect("encrypt 2");

        let header_json = b"{\"encrypted\":true}";
        let manifest_json = serde_json::json!({
            "format_version": 1,
            "backup_id": "bkp-enc-test",
            "created_at": "2026-01-01T00:00:00Z",
            "source_os": {
                "product_name": "Windows 11",
                "display_version": "24H2",
                "build_number": 26100,
                "major_version": 10,
                "arch": "x86_64",
                "computer_name": "PC",
                "username": "u"
            },
            "encrypted": true,
            "entries": [],
            "total_bytes": 0,
            "total_files": 0
        })
        .to_string();
        let manifest_enc = crypto
            .encrypt_bytes(manifest_json.as_bytes(), "manifest.json")
            .expect("encrypt manifest");
        fs::write(backup_dir.join("manifest.json.enc"), &manifest_enc).expect("write manifest.enc");

        let checksums_text = format_checksums(&[
            ChecksumEntry {
                sha256: sha1,
                relative_path: "vault/id-one.enc".to_string(),
            },
            ChecksumEntry {
                sha256: sha2,
                relative_path: "vault/id-two.enc".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_bytes(header_json),
                relative_path: "vault_header.json".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_bytes(manifest_json.as_bytes()),
                relative_path: "manifest.json.enc".to_string(),
            },
        ]);
        let checksums_path = backup_dir.join("checksums.sha256.enc");
        let enc_checksums = crypto
            .encrypt_bytes(checksums_text.as_bytes(), "checksums.sha256")
            .expect("encrypt checksums");
        fs::write(&checksums_path, &enc_checksums).expect("write enc checksums");

        assert!(matches!(
            verify_checksums(&backup_dir, &checksums_path, Some(&crypto)),
            Err(ChecksumError::EncryptionDowngrade(_))
        ));

        fs::write(backup_dir.join("vault_header.json"), header_json).expect("write header");

        let ok_report = verify_checksums(&backup_dir, &checksums_path, Some(&crypto))
            .expect("verify encrypted ok");
        assert!(ok_report.ok);
        assert_eq!(ok_report.total_files, 4);
        assert_eq!(ok_report.verified_files, 4);

        assert!(matches!(
            verify_checksums(&backup_dir, &checksums_path, Some(&wrong_crypto)),
            Err(ChecksumError::Crypto(_))
        ));

        let mut raw_enc1 = fs::read(&enc1).expect("read enc1");
        let last_idx = raw_enc1.len() - 1;
        raw_enc1[last_idx] ^= 0xFF;
        fs::write(&enc1, &raw_enc1).expect("corrupt enc1");
        fs::remove_file(&enc2).expect("remove enc2");

        let tampered_report =
            verify_checksums(&backup_dir, &checksums_path, Some(&crypto)).expect("verify tampered");
        assert!(!tampered_report.ok);
        assert_eq!(tampered_report.verified_files, 2);
        assert!(tampered_report.failures.iter().any(|f| {
            f.path == "vault/id-one.enc" && f.kind == VerifyFailureKind::DecryptError
        }));
        assert!(tampered_report
            .failures
            .iter()
            .any(|f| { f.path == "vault/id-two.enc" && f.kind == VerifyFailureKind::Missing }));
    }

    #[test]
    fn parse_checksums_handles_binary_mode_paths_with_double_spaces() {
        let digest = sha256_bytes(b"double space file");
        let content =
            format!("{digest} *dir/a  b.txt\n{digest}  dir/c  d.txt\n{digest} dir/e  f.txt\n");
        let parsed = parse_checksums(&content).expect("parse checksums");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].sha256, digest);
        assert_eq!(parsed[0].relative_path, "dir/a  b.txt");
        assert_eq!(parsed[1].relative_path, "dir/c  d.txt");
        assert_eq!(parsed[2].relative_path, "dir/e  f.txt");
    }

    #[test]
    fn verify_checksums_rejects_traversal_absolute_drive_ads_and_dot_paths() {
        let dir = tempdir().expect("tempdir");
        let digest = sha256_bytes(b"x");
        let unsafe_paths = [
            "../outside.txt",
            "payload/../../outside.txt",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "payload/a.txt:stream",
            ".",
        ];

        let entries: Vec<ChecksumEntry> = unsafe_paths
            .iter()
            .map(|p| ChecksumEntry {
                sha256: digest.clone(),
                relative_path: (*p).to_string(),
            })
            .collect();

        let checksums_path = dir.path().join("checksums.sha256");
        write_checksums(&checksums_path, &entries).expect("write checksums");

        let report = verify_checksums(dir.path(), &checksums_path, None).expect("verify");
        assert!(!report.ok);
        assert_eq!(report.total_files, unsafe_paths.len());
        assert_eq!(report.verified_files, 0);
        assert_eq!(report.failures.len(), unsafe_paths.len());
        assert!(report
            .failures
            .iter()
            .all(|f| f.kind == VerifyFailureKind::IoError));
    }

    #[test]
    fn verify_checksums_blocks_missing_key_and_unencrypted_downgrade() {
        let dir = tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        let backup_dir = dir.path().join("backup");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(backup_dir.join("vault")).expect("mkdir vault");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");

        let src = src_dir.join("secret.txt");
        fs::write(&src, b"secret").expect("write src");

        let key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);

        let enc_path = backup_dir.join("vault/item-1.enc");
        let plain_sha = crypto
            .encrypt_file(&src, &enc_path, "item-1")
            .expect("encrypt");

        let header_path = backup_dir.join("vault_header.json");
        let downgraded_path = backup_dir.join("payload/downgraded.txt");
        fs::write(&downgraded_path, b"plaintext").expect("write downgraded");
        let downgraded_sha = sha256_file(&downgraded_path).expect("hash downgraded");

        let checksums_no_key = backup_dir.join("checksums_enc_only.sha256");
        write_checksums(
            &checksums_no_key,
            &[ChecksumEntry {
                sha256: sha256_file(&enc_path).expect("hash ciphertext"),
                relative_path: "vault/item-1.enc".to_string(),
            }],
        )
        .expect("write checksums");

        let no_key_report =
            verify_checksums(&backup_dir, &checksums_no_key, None).expect("verify without key");
        assert!(!no_key_report.ok);
        assert_eq!(no_key_report.failures.len(), 1);
        assert_eq!(
            no_key_report.failures[0].kind,
            VerifyFailureKind::DecryptError
        );

        fs::write(&header_path, b"{\"encrypted\":true}").expect("write header");
        let header_sha = sha256_file(&header_path).expect("hash header");

        assert!(matches!(
            verify_checksums(&backup_dir, &checksums_no_key, None),
            Err(ChecksumError::KeyRequired)
        ));

        let checksums_plaintext = backup_dir.join("checksums.sha256");
        write_checksums(
            &checksums_plaintext,
            &[ChecksumEntry {
                sha256: plain_sha.clone(),
                relative_path: "vault/item-1.enc".to_string(),
            }],
        )
        .expect("write plaintext checksums");
        assert!(matches!(
            verify_checksums(&backup_dir, &checksums_plaintext, Some(&crypto)),
            Err(ChecksumError::EncryptionDowngrade(_))
        ));

        let missing_enc = backup_dir.join("checksums.sha256.enc");
        assert!(matches!(
            verify_checksums(&backup_dir, &missing_enc, Some(&crypto)),
            Err(ChecksumError::Io { .. })
        ));

        let min_manifest_json = serde_json::json!({
            "format_version": 1,
            "backup_id": "bkp-dg",
            "created_at": "2026-01-01T00:00:00Z",
            "source_os": {
                "product_name": "Windows 11",
                "display_version": "24H2",
                "build_number": 26100,
                "major_version": 10,
                "arch": "x86_64",
                "computer_name": "PC",
                "username": "u"
            },
            "encrypted": true,
            "entries": [],
            "total_bytes": 0,
            "total_files": 0
        })
        .to_string();
        let enc_min_manifest = crypto
            .encrypt_bytes(min_manifest_json.as_bytes(), "manifest.json")
            .expect("enc min manifest");
        fs::write(backup_dir.join("manifest.json.enc"), &enc_min_manifest).expect("write mf");

        let downgrade_text = format_checksums(&[
            ChecksumEntry {
                sha256: plain_sha,
                relative_path: "vault/item-1.enc".to_string(),
            },
            ChecksumEntry {
                sha256: header_sha,
                relative_path: "vault_header.json".to_string(),
            },
            ChecksumEntry {
                sha256: sha256_bytes(min_manifest_json.as_bytes()),
                relative_path: "manifest.json.enc".to_string(),
            },
            ChecksumEntry {
                sha256: downgraded_sha,
                relative_path: "payload/downgraded.txt".to_string(),
            },
        ]);
        let checksums_downgrade = backup_dir.join("checksums.sha256.enc");
        let enc_downgrade = crypto
            .encrypt_bytes(downgrade_text.as_bytes(), "checksums.sha256")
            .expect("encrypt downgrade checksums");
        fs::write(&checksums_downgrade, enc_downgrade).expect("write enc downgrade checksums");

        let downgrade_report = verify_checksums(&backup_dir, &checksums_downgrade, Some(&crypto))
            .expect("verify with key");
        assert!(!downgrade_report.ok);
        assert_eq!(downgrade_report.total_files, 4);
        assert_eq!(downgrade_report.verified_files, 3);
        assert_eq!(downgrade_report.failures.len(), 1);
        assert_eq!(downgrade_report.failures[0].path, "payload/downgraded.txt");
        assert_eq!(
            downgrade_report.failures[0].kind,
            VerifyFailureKind::DecryptError
        );

        fs::write(&header_path, b"{\"encrypted\":false}").expect("flip header to plaintext");
        assert!(matches!(
            verify_checksums(&backup_dir, &checksums_downgrade, Some(&crypto)),
            Err(ChecksumError::EncryptionDowngrade(_))
        ));
    }

    #[test]
    fn verify_checksums_rejects_escaped_checksums_file_and_junctions() {
        let dir = tempdir().expect("tempdir");
        let root = dir.path().join("backup");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&root).expect("mkdir root");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let outside_checksums = outside.join("checksums.sha256");
        write_checksums(&outside_checksums, &[]).expect("write outside checksums");
        assert!(matches!(
            verify_checksums(&root, &outside_checksums, None),
            Err(ChecksumError::UnsafePath(_))
        ));

        #[cfg(windows)]
        {
            fs::write(outside.join("secret.txt"), b"outside").expect("write secret");
            let junc = root.join("payload_junc");
            let ok = std::process::Command::new("cmd")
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
            assert!(ok, "create test junction");

            let cs_path = root.join("checksums.sha256");
            write_checksums(
                &cs_path,
                &[ChecksumEntry {
                    sha256: sha256_bytes(b"outside"),
                    relative_path: "payload_junc/secret.txt".to_string(),
                }],
            )
            .expect("write cs");

            let report = verify_checksums(&root, &cs_path, None).expect("verify");
            assert!(!report.ok);
            assert_eq!(report.failures[0].kind, VerifyFailureKind::IoError);
        }
    }

    #[test]
    fn verify_checksums_fails_closed_when_vault_header_encrypted_missing_or_non_bool() {
        let dir = tempdir().expect("tempdir");
        let cs_path = dir.path().join("checksums.sha256");
        write_checksums(&cs_path, &[]).expect("write checksums");

        let header_path = dir.path().join("vault_header.json");
        fs::write(&header_path, b"{\"format_version\":1}").expect("write missing encrypted");
        assert!(matches!(
            verify_checksums(dir.path(), &cs_path, None),
            Err(ChecksumError::InvalidFormat { .. })
        ));

        fs::write(&header_path, b"{\"encrypted\":\"true\"}").expect("write string encrypted");
        assert!(matches!(
            verify_checksums(dir.path(), &cs_path, None),
            Err(ChecksumError::InvalidFormat { .. })
        ));
    }

    #[test]
    fn verify_checksums_allows_user_enc_files_under_payload_when_unencrypted_but_blocks_vault_enc()
    {
        let dir = tempdir().expect("tempdir");
        let root = dir.path();
        let wallet_path = root.join("payload/11_personal_local/user_app/wallet.enc");
        let vault_path = root.join("vault/abc.enc");
        fs::create_dir_all(wallet_path.parent().expect("wallet parent")).expect("mkdir wallet");
        fs::create_dir_all(vault_path.parent().expect("vault parent")).expect("mkdir vault");
        fs::write(&wallet_path, b"user-encrypted-wallet-blob").expect("write wallet");
        fs::write(&vault_path, b"ciphertext-artifact").expect("write vault");
        let header_path = root.join("vault_header.json");
        let manifest_path = root.join("manifest.json");
        let plain_manifest = serde_json::json!({
            "format_version": 1,
            "backup_id": "bkp-plain",
            "created_at": "2026-01-01T00:00:00Z",
            "source_os": {
                "product_name": "Windows 11",
                "display_version": "24H2",
                "build_number": 26100,
                "major_version": 10,
                "arch": "x86_64",
                "computer_name": "PC",
                "username": "u"
            },
            "encrypted": false,
            "entries": [],
            "total_bytes": 0,
            "total_files": 0
        })
        .to_string();
        fs::write(&header_path, b"{\"encrypted\":false}").expect("write header");
        fs::write(&manifest_path, plain_manifest.as_bytes()).expect("write manifest");

        let wallet_sha = sha256_file(&wallet_path).expect("hash wallet");
        let vault_sha = sha256_file(&vault_path).expect("hash vault");
        let header_sha = sha256_file(&header_path).expect("hash header");
        let manifest_sha = sha256_file(&manifest_path).expect("hash manifest");

        let cs_payload = root.join("checksums.sha256");
        write_checksums(
            &cs_payload,
            &[
                ChecksumEntry {
                    sha256: wallet_sha.clone(),
                    relative_path: "payload/11_personal_local/user_app/wallet.enc".to_string(),
                },
                ChecksumEntry {
                    sha256: header_sha.clone(),
                    relative_path: "vault_header.json".to_string(),
                },
                ChecksumEntry {
                    sha256: manifest_sha.clone(),
                    relative_path: "manifest.json".to_string(),
                },
            ],
        )
        .expect("write payload checksums");

        let ok_report = verify_checksums(root, &cs_payload, None).expect("verify unencrypted");
        assert!(ok_report.ok);
        assert_eq!(ok_report.total_files, 3);
        assert_eq!(ok_report.verified_files, 3);

        let cs_with_vault = root.join("checksums_with_vault.sha256");
        write_checksums(
            &cs_with_vault,
            &[
                ChecksumEntry {
                    sha256: wallet_sha,
                    relative_path: "payload/11_personal_local/user_app/wallet.enc".to_string(),
                },
                ChecksumEntry {
                    sha256: vault_sha,
                    relative_path: "vault/abc.enc".to_string(),
                },
                ChecksumEntry {
                    sha256: header_sha,
                    relative_path: "vault_header.json".to_string(),
                },
                ChecksumEntry {
                    sha256: manifest_sha,
                    relative_path: "manifest.json".to_string(),
                },
            ],
        )
        .expect("write vault checksums");

        let mixed_report =
            verify_checksums(root, &cs_with_vault, None).expect("verify with vault enc");
        assert!(!mixed_report.ok);
        assert_eq!(mixed_report.total_files, 4);
        assert_eq!(mixed_report.verified_files, 3);
        assert_eq!(mixed_report.failures.len(), 1);
        assert_eq!(mixed_report.failures[0].path, "vault/abc.enc");
        assert_eq!(
            mixed_report.failures[0].kind,
            VerifyFailureKind::DecryptError
        );
    }

    #[test]
    fn verify_checksums_rejects_empty_checksums_file() {
        let dir = tempdir().expect("tempdir");
        let cs_path = dir.path().join("checksums.sha256");
        write_checksums(&cs_path, &[]).expect("write empty checksums");

        let res = verify_checksums(dir.path(), &cs_path, None).expect("verify empty");
        assert!(!res.ok, "empty checksums must never report ok=true");
        assert!(!res.failures.is_empty());
    }

    #[test]
    fn verify_backup_integrity_enforces_manifest_completeness_and_copied_binaries_for_plain_and_encrypted(
    ) {
        use crate::backup::{execute_backup, unlock_vault_crypto, BackupRequest};
        use crate::exclusions::ExclusionRules;
        use crate::models::{DiscoveredItem, ItemCategory, OsCompat, OsInfo, Sensitivity};
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicBool;

        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("a.txt"), b"alpha").expect("write a");
        fs::write(src.join("b.txt"), b"beta").expect("write b");

        let bin_src = dir.path().join("reclaim-cli.exe");
        fs::write(&bin_src, b"MZ-fake-cli-binary").expect("write bin");

        let os = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "user".to_string(),
            license_status: None,
        };

        let req = BackupRequest {
            destination_root: dir.path().join("dest"),
            backup_folder_name: Some("IntegrityPlain".to_string()),
            source_os: os.clone(),
            items: vec![DiscoveredItem {
                id: "docs".to_string(),
                name: "Docs".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: r"{DOCUMENTS}\Docs".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 9,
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
            copy_binaries: vec![bin_src.clone()],
        };

        let cancel = AtomicBool::new(false);
        let plain_res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("plain backup");
        assert!(plain_res
            .backup_dir
            .join(BINARIES_CHECKSUMS_FILENAME)
            .is_file());

        let ok_plain =
            verify_backup_integrity(&plain_res.backup_dir, &plain_res.checksums_path, None)
                .expect("verify plain integrity");
        assert!(ok_plain.ok);

        // Plant an untracked rogue .exe in plain backup root -> must fail!
        let rogue_exe = plain_res.backup_dir.join("evil_dropper.exe");
        fs::write(&rogue_exe, b"MZ-rogue").expect("write rogue exe");
        let rogue_report =
            verify_backup_integrity(&plain_res.backup_dir, &plain_res.checksums_path, None)
                .expect("verify rogue");
        assert!(!rogue_report.ok);
        fs::remove_file(&rogue_exe).expect("remove rogue exe");

        // Omit one manifest entry from checksums.sha256 -> must fail!
        let parsed_cs = parse_checksums_file(&plain_res.checksums_path).expect("parse cs");
        let pruned_cs: Vec<ChecksumEntry> = parsed_cs
            .into_iter()
            .filter(|e| !e.relative_path.ends_with("b.txt"))
            .collect();
        write_checksums(&plain_res.checksums_path, &pruned_cs).expect("write pruned cs");
        let incomplete_report =
            verify_backup_integrity(&plain_res.backup_dir, &plain_res.checksums_path, None)
                .expect("verify incomplete cs");
        assert!(!incomplete_report.ok);

        // Also test encrypted backup integrity + tampered copied binary detection
        let key = RecoveryKey::generate();
        let enc_req = BackupRequest {
            backup_folder_name: Some("IntegrityEnc".to_string()),
            encrypt: true,
            recovery_key: Some(key.clone()),
            ..req
        };
        let enc_res = execute_backup(&enc_req, &cancel, &|_| false, &|_| {}).expect("enc backup");
        let crypto = unlock_vault_crypto(&enc_res.vault_header, &key).expect("unlock");
        let ok_enc =
            verify_backup_integrity(&enc_res.backup_dir, &enc_res.checksums_path, Some(&crypto))
                .expect("verify enc integrity");
        assert!(ok_enc.ok);

        // Tamper copied reclaim-cli.exe in encrypted backup -> must fail!
        fs::write(enc_res.backup_dir.join("reclaim-cli.exe"), b"MZ-tampered")
            .expect("tamper copied cli");
        let tampered_bin_report =
            verify_backup_integrity(&enc_res.backup_dir, &enc_res.checksums_path, Some(&crypto))
                .expect("verify tampered copied cli");
        assert!(!tampered_bin_report.ok);
    }
}
