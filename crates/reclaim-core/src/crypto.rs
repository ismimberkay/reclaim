use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::models::VaultHeader;
use crate::path_safety::windows_long_path;

pub const CHUNK_SIZE: usize = 65_536;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const SALT_SIZE: usize = 32;
pub const KEY_SIZE: usize = 32;
pub const RECOVERY_KEY_CHARS: usize = 54;
pub const KDF_NAME: &str = "HKDF-SHA256";
pub const CIPHER_NAME: &str = "AES-256-GCM";

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CRC10_POLY: u16 = 0x233;
const CRC10_INIT: u16 = 0x3FF;
const KEY_CHECK_INFO: &[u8] = b"reclaim:v1:key_check_tag";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid recovery key length: expected {expected} characters, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid recovery key character '{0}'")]
    InvalidKeyChar(char),
    #[error("invalid recovery key padding bits")]
    InvalidKeyPadding,
    #[error("recovery key checksum mismatch")]
    InvalidChecksum,
    #[error("invalid salt encoding: {0}")]
    InvalidSalt(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("key derivation failed")]
    KeyDerivationFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed: authentication tag mismatch")]
    DecryptionFailed,
    #[error("encrypted stream is truncated or malformed")]
    TruncatedStream,
    #[error("invalid chunk length {0}")]
    InvalidChunkLength(usize),
    #[error("chunk index overflow")]
    ChunkIndexOverflow,
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey {
    bytes: [u8; KEY_SIZE],
}

impl PartialEq for RecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKey")
            .field("last_four", &self.last_four())
            .finish()
    }
}

impl RecoveryKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_SIZE];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    pub fn raw_encoded(&self) -> String {
        let mut out = String::with_capacity(RECOVERY_KEY_CHARS);
        let mut acc: u32 = 0;
        let mut bits: u32 = 4;

        for &b in &self.bytes {
            acc = (acc << 8) | (b as u32);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((acc >> bits) & 0x1F) as usize;
                out.push(CROCKFORD_ALPHABET[idx] as char);
                acc &= (1u32 << bits) - 1;
            }
        }

        let checksum = crc10(&self.bytes);
        out.push(CROCKFORD_ALPHABET[((checksum >> 5) & 0x1F) as usize] as char);
        out.push(CROCKFORD_ALPHABET[(checksum & 0x1F) as usize] as char);
        out
    }

    pub fn formatted(&self) -> String {
        let raw = Zeroizing::new(self.raw_encoded());
        let mut grouped = String::with_capacity(RECOVERY_KEY_CHARS + 13);
        for (i, ch) in raw.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                grouped.push('-');
            }
            grouped.push(ch);
        }
        grouped
    }

    pub fn last_four(&self) -> String {
        let last_10_bits: u16 = (((self.bytes[30] & 0x03) as u16) << 8) | (self.bytes[31] as u16);
        let checksum = crc10(&self.bytes);
        let mut out = String::with_capacity(4);
        out.push(CROCKFORD_ALPHABET[((last_10_bits >> 5) & 0x1F) as usize] as char);
        out.push(CROCKFORD_ALPHABET[(last_10_bits & 0x1F) as usize] as char);
        out.push(CROCKFORD_ALPHABET[((checksum >> 5) & 0x1F) as usize] as char);
        out.push(CROCKFORD_ALPHABET[(checksum & 0x1F) as usize] as char);
        out
    }

    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let mut values = Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_CHARS));

        for ch in input.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            let val = decode_crockford_char(ch)?;
            values.push(val);
        }

        if values.len() != RECOVERY_KEY_CHARS {
            return Err(CryptoError::InvalidKeyLength {
                expected: RECOVERY_KEY_CHARS,
                actual: values.len(),
            });
        }

        if (values[0] & 0x1E) != 0 {
            return Err(CryptoError::InvalidKeyPadding);
        }

        let mut bytes = [0u8; KEY_SIZE];
        let mut byte_idx = 0usize;
        let mut acc: u32 = (values[0] & 1) as u32;
        let mut bits: u32 = 1;

        for &v in &values[1..52] {
            acc = (acc << 5) | (v as u32);
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                bytes[byte_idx] = ((acc >> bits) & 0xFF) as u8;
                byte_idx += 1;
                acc &= (1u32 << bits) - 1;
            }
        }

        let provided_crc = ((values[52] as u16) << 5) | (values[53] as u16);
        let expected_crc = crc10(&bytes);
        if provided_crc != expected_crc {
            bytes.zeroize();
            return Err(CryptoError::InvalidChecksum);
        }

        Ok(Self { bytes })
    }
}

fn decode_crockford_char(ch: char) -> Result<u8, CryptoError> {
    let upper = match ch.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };

    CROCKFORD_ALPHABET
        .iter()
        .position(|&c| c as char == upper)
        .map(|idx| idx as u8)
        .ok_or(CryptoError::InvalidKeyChar(ch))
}

fn crc10(data: &[u8]) -> u16 {
    let mut crc = CRC10_INIT;
    for &byte in data {
        crc ^= (byte as u16) << 2;
        for _ in 0..8 {
            if (crc & 0x200) != 0 {
                crc = ((crc << 1) ^ CRC10_POLY) & 0x3FF;
            } else {
                crc = (crc << 1) & 0x3FF;
            }
        }
    }
    crc & 0x3FF
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultCrypto {
    master_key: [u8; KEY_SIZE],
    salt: [u8; SALT_SIZE],
}

pub(crate) enum DecryptToNewFileError {
    SourceIo(std::io::Error),
    DestIo(std::io::Error),
    Crypto(CryptoError),
}

struct FlaggedReader<R> {
    inner: R,
    source_failed: bool,
}

impl<R: Read> Read for FlaggedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buf) {
            Ok(n) => Ok(n),
            Err(err) => {
                self.source_failed = true;
                Err(err)
            }
        }
    }
}

impl VaultCrypto {
    pub fn generate_salt() -> [u8; SALT_SIZE] {
        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);
        salt
    }

    pub fn new(key: &RecoveryKey, salt: [u8; SALT_SIZE]) -> Self {
        Self {
            master_key: *key.as_bytes(),
            salt,
        }
    }

    pub fn from_salt_hex(key: &RecoveryKey, salt_hex: &str) -> Result<Self, CryptoError> {
        let decoded = hex::decode(salt_hex).map_err(|e| CryptoError::InvalidSalt(e.to_string()))?;
        if decoded.len() != SALT_SIZE {
            return Err(CryptoError::InvalidSalt(format!(
                "expected {SALT_SIZE} bytes, got {}",
                decoded.len()
            )));
        }
        let mut salt = [0u8; SALT_SIZE];
        salt.copy_from_slice(&decoded);
        Ok(Self::new(key, salt))
    }

    pub fn salt(&self) -> &[u8; SALT_SIZE] {
        &self.salt
    }

    pub fn salt_hex(&self) -> String {
        hex::encode(self.salt)
    }

    pub fn build_vault_header(
        &self,
        format_version: u32,
        source_os_summary: String,
    ) -> VaultHeader {
        self.build_vault_header_at(format_version, source_os_summary, Utc::now())
    }

    pub fn build_vault_header_at(
        &self,
        format_version: u32,
        source_os_summary: String,
        created_at: DateTime<Utc>,
    ) -> VaultHeader {
        VaultHeader {
            format_version,
            encrypted: true,
            kdf: Some(KDF_NAME.to_string()),
            cipher: Some(CIPHER_NAME.to_string()),
            salt: Some(self.salt_hex()),
            key_check_tag: Some(self.compute_check_tag()),
            created_at,
            source_os_summary,
        }
    }

    pub fn compute_check_tag(&self) -> String {
        hex::encode(self.derive_check_tag_bytes())
    }

    pub fn verify_check_tag(&self, tag: &str) -> bool {
        let Ok(provided) = hex::decode(tag) else {
            return false;
        };
        if provided.len() != KEY_SIZE {
            return false;
        }
        let expected = self.derive_check_tag_bytes();
        expected.ct_eq(&provided).into()
    }

    fn derive_check_tag_bytes(&self) -> [u8; KEY_SIZE] {
        let hk = Hkdf::<Sha256>::new(Some(&self.salt), &self.master_key);
        let mut out = [0u8; KEY_SIZE];
        hk.expand(KEY_CHECK_INFO, &mut out)
            .expect("32-byte HKDF-SHA256 output is always valid");
        out
    }

    fn derive_file_key(&self, file_id: &str) -> Result<[u8; KEY_SIZE], CryptoError> {
        if file_id.is_empty() {
            return Err(CryptoError::InvalidInput(
                "file_id must not be empty".to_string(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(&self.salt), &self.master_key);
        let info = format!("reclaim:v1:file:{file_id}");
        let mut out = [0u8; KEY_SIZE];
        hk.expand(info.as_bytes(), &mut out)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        Ok(out)
    }

    pub fn encrypt_bytes(&self, plaintext: &[u8], file_id: &str) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        let mut cursor = Cursor::new(plaintext);
        self.encrypt_stream(&mut cursor, &mut out, file_id)?;
        Ok(out)
    }

    pub fn decrypt_bytes(&self, ciphertext: &[u8], file_id: &str) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        let mut cursor = Cursor::new(ciphertext);
        self.decrypt_stream(&mut cursor, &mut out, file_id)?;
        Ok(out)
    }

    pub fn encrypt_file(
        &self,
        src: &Path,
        dst: &Path,
        file_id: &str,
    ) -> Result<String, CryptoError> {
        let long_src = windows_long_path(src);
        let long_dst = windows_long_path(dst);
        if let Some(parent) = long_dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut reader = BufReader::with_capacity(CHUNK_SIZE, File::open(&long_src)?);
        let mut writer = BufWriter::with_capacity(CHUNK_SIZE, File::create(&long_dst)?);
        let sha256 = self.encrypt_stream(&mut reader, &mut writer, file_id)?;
        writer.flush()?;
        Ok(sha256)
    }

    pub fn decrypt_file(&self, src: &Path, dst: &Path, file_id: &str) -> Result<(), CryptoError> {
        let long_src = windows_long_path(src);
        let long_dst = windows_long_path(dst);
        if let Some(parent) = long_dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let tmp_path = temp_sibling_path(dst);
        let long_tmp = windows_long_path(&tmp_path);
        let decrypt_res = (|| -> Result<(), CryptoError> {
            let mut reader = BufReader::with_capacity(CHUNK_SIZE, File::open(&long_src)?);
            let mut writer = BufWriter::with_capacity(CHUNK_SIZE, File::create(&long_tmp)?);
            self.decrypt_stream(&mut reader, &mut writer, file_id)?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            Ok(())
        })();

        if let Err(err) = decrypt_res {
            let _ = fs::remove_file(&long_tmp);
            return Err(err);
        }

        if let Err(err) = replace_file_atomically(&tmp_path, dst) {
            let _ = fs::remove_file(&long_tmp);
            return Err(CryptoError::Io(err));
        }

        Ok(())
    }

    pub fn decrypt_to_file_and_sha256(
        &self,
        src: &Path,
        dst: &Path,
        file_id: &str,
    ) -> Result<String, CryptoError> {
        let long_src = windows_long_path(src);
        let long_dst = windows_long_path(dst);
        if let Some(parent) = long_dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = temp_sibling_path(dst);
        let long_tmp = windows_long_path(&tmp_path);
        let decrypt_res = (|| -> Result<String, CryptoError> {
            let mut reader = BufReader::with_capacity(CHUNK_SIZE, File::open(&long_src)?);
            let tmp_file = File::create(&long_tmp)?;
            let mut writer = HashingWriter {
                inner: BufWriter::with_capacity(CHUNK_SIZE, tmp_file),
                hasher: Sha256::new(),
            };
            self.decrypt_stream(&mut reader, &mut writer, file_id)?;
            writer.flush()?;
            writer.inner.get_ref().sync_all()?;
            Ok(hex::encode(writer.hasher.finalize()))
        })();

        let sha256 = match decrypt_res {
            Ok(hash) => hash,
            Err(err) => {
                let _ = fs::remove_file(&long_tmp);
                return Err(err);
            }
        };

        if let Err(err) = replace_file_atomically(&tmp_path, dst) {
            let _ = fs::remove_file(&long_tmp);
            return Err(CryptoError::Io(err));
        }

        Ok(sha256)
    }

    pub(crate) fn decrypt_to_new_file_and_sha256(
        &self,
        src: &Path,
        dst: &Path,
        file_id: &str,
    ) -> Result<String, DecryptToNewFileError> {
        let long_src = windows_long_path(src);
        let long_dst = windows_long_path(dst);
        if let Some(parent) = long_dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(DecryptToNewFileError::DestIo)?;
            }
        }
        let src_file = File::open(&long_src).map_err(DecryptToNewFileError::SourceIo)?;
        let dst_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&long_dst)
            .map_err(DecryptToNewFileError::DestIo)?;
        let res = (|| -> Result<String, DecryptToNewFileError> {
            let mut reader = FlaggedReader {
                inner: BufReader::with_capacity(CHUNK_SIZE, src_file),
                source_failed: false,
            };
            let mut writer = HashingWriter {
                inner: BufWriter::with_capacity(CHUNK_SIZE, dst_file),
                hasher: Sha256::new(),
            };
            match self.decrypt_stream(&mut reader, &mut writer, file_id) {
                Ok(()) => {}
                Err(CryptoError::Io(err)) if reader.source_failed => {
                    return Err(DecryptToNewFileError::SourceIo(err));
                }
                Err(CryptoError::Io(err)) => return Err(DecryptToNewFileError::DestIo(err)),
                Err(err) => return Err(DecryptToNewFileError::Crypto(err)),
            }
            writer.flush().map_err(DecryptToNewFileError::DestIo)?;
            writer
                .inner
                .get_ref()
                .sync_all()
                .map_err(DecryptToNewFileError::DestIo)?;
            Ok(hex::encode(writer.hasher.finalize()))
        })();
        if res.is_err() {
            let _ = fs::remove_file(&long_dst);
        }
        res
    }

    pub fn decrypt_and_sha256_file(
        &self,
        src: &Path,
        file_id: &str,
    ) -> Result<String, CryptoError> {
        let long_src = windows_long_path(src);
        let mut reader = BufReader::with_capacity(CHUNK_SIZE, File::open(&long_src)?);
        let mut sink = Sha256Sink {
            hasher: Sha256::new(),
        };
        self.decrypt_stream(&mut reader, &mut sink, file_id)?;
        Ok(hex::encode(sink.hasher.finalize()))
    }

    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
        file_id: &str,
    ) -> Result<String, CryptoError> {
        let mut key_bytes = self.derive_file_key(file_id)?;
        let cipher =
            Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| CryptoError::KeyDerivationFailed)?;
        key_bytes.zeroize();

        let mut hasher = Sha256::new();
        let mut current = read_up_to(reader, CHUNK_SIZE)?;
        let mut chunk_index: u64 = 0;

        if current.is_empty() {
            encrypt_and_write_chunk(&cipher, writer, file_id, 0, true, &[])?;
            return Ok(hex::encode(hasher.finalize()));
        }

        loop {
            hasher.update(&current);

            let next = if current.len() == CHUNK_SIZE {
                read_up_to(reader, CHUNK_SIZE)?
            } else {
                Vec::new()
            };

            let is_final = next.is_empty();
            encrypt_and_write_chunk(&cipher, writer, file_id, chunk_index, is_final, &current)?;

            if is_final {
                break;
            }

            current = next;
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(CryptoError::ChunkIndexOverflow)?;
        }

        Ok(hex::encode(hasher.finalize()))
    }

    fn decrypt_stream<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
        file_id: &str,
    ) -> Result<(), CryptoError> {
        let mut key_bytes = self.derive_file_key(file_id)?;
        let cipher =
            Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| CryptoError::KeyDerivationFailed)?;
        key_bytes.zeroize();

        let mut len_buf = [0u8; 4];
        match read_exact_or_eof(reader, &mut len_buf)? {
            ReadHeaderStatus::Eof => return Err(CryptoError::TruncatedStream),
            ReadHeaderStatus::Partial => return Err(CryptoError::TruncatedStream),
            ReadHeaderStatus::Full => {}
        }

        let mut chunk_index: u64 = 0;

        loop {
            let ct_len = u32::from_le_bytes(len_buf) as usize;
            if !(TAG_SIZE..=CHUNK_SIZE + TAG_SIZE).contains(&ct_len) {
                return Err(CryptoError::InvalidChunkLength(ct_len));
            }

            let mut nonce_bytes = [0u8; NONCE_SIZE];
            read_exact_checked(reader, &mut nonce_bytes)?;

            let mut ct_buf = vec![0u8; ct_len];
            read_exact_checked(reader, &mut ct_buf)?;

            let mut next_len_buf = [0u8; 4];
            let has_next = match read_exact_or_eof(reader, &mut next_len_buf)? {
                ReadHeaderStatus::Eof => false,
                ReadHeaderStatus::Partial => return Err(CryptoError::TruncatedStream),
                ReadHeaderStatus::Full => true,
            };

            let is_final = !has_next;
            let aad = build_aad(file_id, chunk_index, is_final);
            let nonce = Nonce::from_slice(&nonce_bytes);

            let plaintext = cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ct_buf,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?;

            writer.write_all(&plaintext)?;

            if !has_next {
                break;
            }

            len_buf = next_len_buf;
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(CryptoError::ChunkIndexOverflow)?;
        }

        Ok(())
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct Sha256Sink {
    hasher: Sha256,
}

impl Write for Sha256Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum ReadHeaderStatus {
    Eof,
    Partial,
    Full,
}

fn read_up_to<R: Read>(reader: &mut R, limit: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; limit];
    let mut filled = 0usize;
    while filled < limit {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

fn read_exact_or_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<ReadHeaderStatus, CryptoError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return if filled == 0 {
                Ok(ReadHeaderStatus::Eof)
            } else {
                Ok(ReadHeaderStatus::Partial)
            };
        }
        filled += n;
    }
    Ok(ReadHeaderStatus::Full)
}

fn read_exact_checked<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    match read_exact_or_eof(reader, buf)? {
        ReadHeaderStatus::Full => Ok(()),
        ReadHeaderStatus::Eof | ReadHeaderStatus::Partial => Err(CryptoError::TruncatedStream),
    }
}

fn build_aad(file_id: &str, chunk_index: u64, is_final: bool) -> Vec<u8> {
    let id_bytes = file_id.as_bytes();
    let mut aad = Vec::with_capacity(id_bytes.len() + 9);
    aad.extend_from_slice(id_bytes);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

fn encrypt_and_write_chunk<W: Write>(
    cipher: &Aes256Gcm,
    writer: &mut W,
    file_id: &str,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<(), CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_aad(file_id, chunk_index, is_final);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let ct_len = u32::try_from(ciphertext.len())
        .map_err(|_| CryptoError::InvalidChunkLength(ciphertext.len()))?;
    writer.write_all(&ct_len.to_le_bytes())?;
    writer.write_all(&nonce_bytes)?;
    writer.write_all(&ciphertext)?;
    Ok(())
}

pub(crate) fn temp_sibling_path(dst: &Path) -> std::path::PathBuf {
    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let suffix = hex::encode(rand_suffix);
    let tmp_name = format!(".reclaim.{suffix}.tmp");
    match dst.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    }
}

#[cfg(windows)]
pub(crate) fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use crate::path_safety::{
        clear_blocking_overwrite_attributes, get_win32_file_attributes, restore_file_attributes,
        set_win32_file_attributes,
    };

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let existing_attrs = get_win32_file_attributes(dst);

    let long_src = windows_long_path(src);
    let long_dst = windows_long_path(dst);
    let src_wide: Vec<u16> = long_src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = long_dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let delays_ms = [25u64, 50, 100, 200];
    let mut cleared_attrs: Option<u32> = None;

    for attempt in 0..=delays_ms.len() {
        let ok = unsafe {
            MoveFileExW(
                src_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            if let Some(orig_attrs) = existing_attrs {
                set_win32_file_attributes(dst, orig_attrs);
            }
            return Ok(());
        }

        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();

        if raw == Some(ERROR_ACCESS_DENIED) && cleared_attrs.is_none() {
            if let Some(prev_attrs) = clear_blocking_overwrite_attributes(dst) {
                cleared_attrs = Some(prev_attrs);
                let retry_ok = unsafe {
                    MoveFileExW(
                        src_wide.as_ptr(),
                        dst_wide.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if retry_ok != 0 {
                    if let Some(orig_attrs) = existing_attrs {
                        set_win32_file_attributes(dst, orig_attrs);
                    }
                    return Ok(());
                }
                let retry_err = std::io::Error::last_os_error();
                let retry_transient = matches!(
                    retry_err.raw_os_error(),
                    Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                );
                if !retry_transient || attempt == delays_ms.len() {
                    restore_file_attributes(dst, prev_attrs);
                    return Err(retry_err);
                }
                std::thread::sleep(std::time::Duration::from_millis(delays_ms[attempt]));
                continue;
            }
        }

        let transient = matches!(
            raw,
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        );
        if !transient || attempt == delays_ms.len() {
            if let Some(prev_attrs) = cleared_attrs {
                restore_file_attributes(dst, prev_attrs);
            }
            return Err(err);
        }
        std::thread::sleep(std::time::Duration::from_millis(delays_ms[attempt]));
    }

    if let Some(prev_attrs) = cleared_attrs {
        restore_file_attributes(dst, prev_attrs);
    }
    Err(std::io::Error::last_os_error())
}

#[cfg(not(windows))]
pub(crate) fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn recovery_key_is_exact_54_char_crockford_base32_and_round_trips() {
        for _ in 0..16 {
            let key = RecoveryKey::generate();
            let raw = key.raw_encoded();
            let formatted = key.formatted();

            assert_eq!(raw.len(), 54);
            assert!(raw.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)));
            assert_eq!(formatted.len(), 67);
            let groups: Vec<&str> = formatted.split('-').collect();
            assert_eq!(groups.len(), 14);
            for g in &groups[..13] {
                assert_eq!(g.len(), 4);
            }
            assert_eq!(groups[13].len(), 2);

            let last4 = key.last_four();
            assert_eq!(last4.len(), 4);
            assert_eq!(last4, &raw[50..54]);

            let parsed_formatted = RecoveryKey::parse(&formatted).expect("parse formatted");
            assert_eq!(parsed_formatted, key);

            let parsed_raw = RecoveryKey::parse(&raw).expect("parse raw");
            assert_eq!(parsed_raw, key);
        }
    }

    #[test]
    fn recovery_key_normalizes_case_whitespace_and_crockford_lookalikes() {
        let key = RecoveryKey::from_bytes([0x10; 32]);
        let formatted = key.formatted();
        let mutated = formatted
            .to_ascii_lowercase()
            .replace('0', "o")
            .replace('1', "l")
            .replace('-', "  ");
        let parsed = RecoveryKey::parse(&mutated).expect("parse normalized");
        assert_eq!(parsed, key);

        let with_i = formatted.replace('1', "I");
        let parsed_i = RecoveryKey::parse(&with_i).expect("parse I lookalike");
        assert_eq!(parsed_i, key);
    }

    #[test]
    fn recovery_key_rejects_every_single_char_substitution() {
        let key = RecoveryKey::generate();
        let raw: Vec<u8> = key.raw_encoded().into_bytes();

        for pos in 0..raw.len() {
            let orig = raw[pos];
            for &alt in CROCKFORD_ALPHABET {
                if alt == orig {
                    continue;
                }
                let mut mutated = raw.clone();
                mutated[pos] = alt;
                let s = String::from_utf8(mutated).unwrap();
                let res = RecoveryKey::parse(&s);
                assert!(
                    res.is_err(),
                    "substitution at pos {pos} ({} -> {}) should fail",
                    orig as char,
                    alt as char
                );
            }
        }
    }

    #[test]
    fn recovery_key_rejects_every_adjacent_transposition() {
        let key = RecoveryKey::generate();
        let raw: Vec<u8> = key.raw_encoded().into_bytes();

        for pos in 0..(raw.len() - 1) {
            if raw[pos] == raw[pos + 1] {
                continue;
            }
            let mut mutated = raw.clone();
            mutated.swap(pos, pos + 1);
            let s = String::from_utf8(mutated).unwrap();
            let res = RecoveryKey::parse(&s);
            assert!(
                res.is_err(),
                "adjacent transposition at pos {pos} should fail"
            );
        }
    }

    #[test]
    fn recovery_key_rejects_invalid_length_char_and_padding() {
        let key = RecoveryKey::generate();
        let raw = key.raw_encoded();

        assert!(matches!(
            RecoveryKey::parse(&raw[..53]),
            Err(CryptoError::InvalidKeyLength {
                expected: 54,
                actual: 53
            })
        ));
        assert!(matches!(
            RecoveryKey::parse(&format!("{raw}0")),
            Err(CryptoError::InvalidKeyLength {
                expected: 54,
                actual: 55
            })
        ));

        let mut with_u = raw.clone().into_bytes();
        with_u[5] = b'U';
        assert!(matches!(
            RecoveryKey::parse(&String::from_utf8(with_u).unwrap()),
            Err(CryptoError::InvalidKeyChar('U'))
        ));

        let mut bad_pad = raw.into_bytes();
        bad_pad[0] = b'2';
        assert!(matches!(
            RecoveryKey::parse(&String::from_utf8(bad_pad).unwrap()),
            Err(CryptoError::InvalidKeyPadding)
        ));
    }

    #[test]
    fn key_check_tag_verifies_full_tag_and_rejects_wrong_or_tampered_keys() {
        let key1 = RecoveryKey::generate();
        let key2 = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();

        let crypto1 = VaultCrypto::new(&key1, salt);
        let crypto2 = VaultCrypto::new(&key2, salt);

        let tag = crypto1.compute_check_tag();
        assert_eq!(tag.len(), 64);
        assert!(crypto1.verify_check_tag(&tag));
        assert!(!crypto2.verify_check_tag(&tag));

        let mut flipped_first = tag.clone().into_bytes();
        flipped_first[0] = if flipped_first[0] == b'a' { b'b' } else { b'a' };
        assert!(!crypto1.verify_check_tag(&String::from_utf8(flipped_first).unwrap()));

        assert!(!crypto1.verify_check_tag(&tag[60..]));
        assert!(!crypto1.verify_check_tag("not-valid-hex"));
    }

    #[test]
    fn multi_chunk_bytes_round_trip_and_exact_boundaries() {
        let key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);

        for size in [
            0usize,
            1,
            1024,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            CHUNK_SIZE * 2,
            160_000,
        ] {
            let mut data = vec![0u8; size];
            for (i, b) in data.iter_mut().enumerate() {
                *b = ((i * 31 + 7) & 0xFF) as u8;
            }
            let enc = crypto
                .encrypt_bytes(&data, "file-boundary-test")
                .expect("encrypt bytes");
            let dec = crypto
                .decrypt_bytes(&enc, "file-boundary-test")
                .expect("decrypt bytes");
            assert_eq!(dec, data, "round-trip failed for size {size}");
        }
    }

    #[test]
    fn chunk_truncation_appending_and_reordering_fail_decryption() {
        let key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);

        let data: Vec<u8> = (0..160_000usize).map(|i| (i % 251) as u8).collect();
        let enc = crypto
            .encrypt_bytes(&data, "multi-chunk-id")
            .expect("encrypt");

        let mut chunk_slices: Vec<(usize, usize)> = Vec::new();
        let mut offset = 0usize;
        while offset < enc.len() {
            let ct_len = u32::from_le_bytes(enc[offset..offset + 4].try_into().unwrap()) as usize;
            let end = offset + 4 + NONCE_SIZE + ct_len;
            chunk_slices.push((offset, end));
            offset = end;
        }
        assert_eq!(chunk_slices.len(), 3);

        let truncated_last_chunk = &enc[..chunk_slices[1].1];
        assert!(matches!(
            crypto.decrypt_bytes(truncated_last_chunk, "multi-chunk-id"),
            Err(CryptoError::DecryptionFailed)
        ));

        let truncated_mid_chunk = &enc[..chunk_slices[1].1 - 10];
        assert!(matches!(
            crypto.decrypt_bytes(truncated_mid_chunk, "multi-chunk-id"),
            Err(CryptoError::TruncatedStream)
        ));

        assert!(matches!(
            crypto.decrypt_bytes(&[], "multi-chunk-id"),
            Err(CryptoError::TruncatedStream)
        ));

        let mut reordered = Vec::with_capacity(enc.len());
        reordered.extend_from_slice(&enc[chunk_slices[1].0..chunk_slices[1].1]);
        reordered.extend_from_slice(&enc[chunk_slices[0].0..chunk_slices[0].1]);
        reordered.extend_from_slice(&enc[chunk_slices[2].0..chunk_slices[2].1]);
        assert!(matches!(
            crypto.decrypt_bytes(&reordered, "multi-chunk-id"),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut appended = enc.clone();
        appended.extend_from_slice(&enc[chunk_slices[2].0..chunk_slices[2].1]);
        assert!(matches!(
            crypto.decrypt_bytes(&appended, "multi-chunk-id"),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut appended_short = enc.clone();
        appended_short.extend_from_slice(&[0xAA, 0xBB]);
        assert!(matches!(
            crypto.decrypt_bytes(&appended_short, "multi-chunk-id"),
            Err(CryptoError::TruncatedStream)
        ));
    }

    #[test]
    fn wrong_key_and_wrong_file_id_fail_decryption() {
        let key1 = RecoveryKey::generate();
        let key2 = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto1 = VaultCrypto::new(&key1, salt);
        let crypto2 = VaultCrypto::new(&key2, salt);

        let enc = crypto1
            .encrypt_bytes(b"secret payload", "file-a")
            .expect("encrypt");

        assert!(matches!(
            crypto2.decrypt_bytes(&enc, "file-a"),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            crypto1.decrypt_bytes(&enc, "file-b"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn encrypt_and_decrypt_file_multi_chunk_and_cleanup_on_failure() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("source.dat");
        let enc = dir.path().join("vault.enc");
        let dst = dir.path().join("restored.dat");

        let payload: Vec<u8> = (0..180_000usize).map(|i| ((i * 13) % 256) as u8).collect();
        fs::write(&src, &payload).expect("write src");

        let key = RecoveryKey::generate();
        let wrong_key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);
        let wrong_crypto = VaultCrypto::new(&wrong_key, salt);

        let expected_sha = hex::encode(Sha256::digest(&payload));
        let returned_sha = crypto
            .encrypt_file(&src, &enc, "uuid-file-1")
            .expect("encrypt file");
        assert_eq!(returned_sha, expected_sha);

        crypto
            .decrypt_file(&enc, &dst, "uuid-file-1")
            .expect("decrypt file");
        assert_eq!(fs::read(&dst).expect("read dst"), payload);

        let verified_sha = crypto
            .decrypt_and_sha256_file(&enc, "uuid-file-1")
            .expect("decrypt and hash");
        assert_eq!(verified_sha, expected_sha);

        let bad_dst = dir.path().join("should_not_exist.dat");
        assert!(wrong_crypto
            .decrypt_file(&enc, &bad_dst, "uuid-file-1")
            .is_err());
        assert!(!bad_dst.exists());
    }

    #[test]
    fn hkdf_domain_separation_and_empty_file_id_rejection() {
        let key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);

        let check_tag_bytes = hex::decode(crypto.compute_check_tag()).expect("hex check tag");
        let file_key_bytes = crypto
            .derive_file_key("key_check_tag")
            .expect("derive file key");
        assert_ne!(file_key_bytes.as_slice(), check_tag_bytes.as_slice());

        assert!(matches!(
            crypto.derive_file_key(""),
            Err(CryptoError::InvalidInput(_))
        ));
        assert!(matches!(
            crypto.encrypt_bytes(b"hello", ""),
            Err(CryptoError::InvalidInput(_))
        ));
        assert!(matches!(
            crypto.decrypt_bytes(b"hello", ""),
            Err(CryptoError::InvalidInput(_))
        ));
    }

    #[test]
    fn decrypt_file_atomically_overwrites_existing_and_preserves_on_failure() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("new_payload.txt");
        let enc = dir.path().join("vault.enc");
        let dst = dir.path().join("existing.txt");

        fs::write(&src, b"replacement contents").expect("write src");
        fs::write(&dst, b"original contents").expect("write existing dst");

        let key = RecoveryKey::generate();
        let wrong_key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);
        let wrong_crypto = VaultCrypto::new(&wrong_key, salt);

        crypto
            .encrypt_file(&src, &enc, "overwrite-id")
            .expect("encrypt");

        assert!(wrong_crypto
            .decrypt_file(&enc, &dst, "overwrite-id")
            .is_err());
        assert_eq!(
            fs::read(&dst).expect("read preserved dst"),
            b"original contents"
        );

        crypto
            .decrypt_file(&enc, &dst, "overwrite-id")
            .expect("atomic overwrite");
        assert_eq!(
            fs::read(&dst).expect("read replaced dst"),
            b"replacement contents"
        );
    }

    #[test]
    fn decrypt_to_file_and_sha256_streams_single_pass_across_multiple_chunks() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("multi.bin");
        let enc = dir.path().join("multi.enc");
        let dst = dir.path().join("multi_out.bin");
        let payload: Vec<u8> = (0..(CHUNK_SIZE * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(&src, &payload).expect("write src");

        let key = RecoveryKey::generate();
        let crypto = VaultCrypto::new(&key, VaultCrypto::generate_salt());
        let enc_sha = crypto
            .encrypt_file(&src, &enc, "stream-id")
            .expect("encrypt");
        let dec_sha = crypto
            .decrypt_to_file_and_sha256(&enc, &dst, "stream-id")
            .expect("decrypt and hash");

        assert_eq!(dec_sha, enc_sha);
        assert_eq!(fs::read(&dst).expect("read dst"), payload);
    }

    #[test]
    fn recovery_key_constant_time_eq_and_decrypt_to_file_unlinks_dst_on_error() {
        let k1 = RecoveryKey::from_bytes([0x42; KEY_SIZE]);
        let k2 = RecoveryKey::from_bytes([0x42; KEY_SIZE]);
        let k3 = RecoveryKey::from_bytes([0x43; KEY_SIZE]);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);

        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("plain.bin");
        let enc = dir.path().join("vault.enc");
        let dst = dir.path().join("partial.bin");
        let payload = vec![0xABu8; CHUNK_SIZE + 128];
        fs::write(&src, &payload).expect("write src");

        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&k1, salt);
        let wrong = VaultCrypto::new(&k3, salt);
        crypto.encrypt_file(&src, &enc, "id-1").expect("encrypt");

        assert!(wrong
            .decrypt_to_file_and_sha256(&enc, &dst, "id-1")
            .is_err());
        assert!(!dst.exists());

        let existing = dir.path().join("existing.bin");
        fs::write(&existing, b"must-survive").expect("write existing");
        assert!(wrong
            .decrypt_to_file_and_sha256(&enc, &existing, "id-1")
            .is_err());
        assert_eq!(
            fs::read(&existing).expect("read preserved existing"),
            b"must-survive"
        );
    }

    #[test]
    fn temp_sibling_path_and_atomic_replace_succeed_for_245_char_filename() {
        let dir = tempdir().expect("tempdir");
        let long_name = format!("{}.txt", "a".repeat(241));
        assert_eq!(long_name.len(), 245);
        let dst = dir.path().join(&long_name);
        let long_dst = windows_long_path(&dst);

        let tmp = temp_sibling_path(&dst);
        assert_eq!(tmp.parent(), dst.parent());
        let tmp_name = tmp
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 temp filename");
        assert!(tmp_name.starts_with(".reclaim."));
        assert!(tmp_name.ends_with(".tmp"));
        assert_eq!(tmp_name.len(), 29);

        fs::write(&long_dst, b"old-long-content").expect("write existing long dst");
        fs::write(windows_long_path(&tmp), b"new-long-content").expect("write temp sibling");
        replace_file_atomically(&tmp, &dst).expect("atomic replace on 245-char filename");

        assert!(!tmp.exists());
        assert_eq!(
            fs::read(&long_dst).expect("read replaced long dst"),
            b"new-long-content"
        );
    }
}
