use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::path_safety::{read_bounded_bytes, windows_long_path};

const SSTABLE_FOOTER_SIZE: usize = 48;
const SSTABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const BLOCK_TRAILER_SIZE: usize = 5;
const WAL_BLOCK_SIZE: usize = 32_768;
const WAL_HEADER_SIZE: usize = 7;
const MAX_SNAPPY_DECOMPRESSED_LEN: usize = 64 * 1024 * 1024;
const MAX_LEVELDB_FILE_BYTES: u64 = 64 * 1024 * 1024;
const CRC32C_POLY: u32 = 0x82F6_3B78;
const LEVELDB_CRC_MASK_DELTA: u32 = 0xa282_ead8;

#[derive(Debug, Error)]
pub enum LevelDbError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid snappy stream: {0}")]
    InvalidSnappy(String),
    #[error("invalid sstable format: {0}")]
    InvalidTable(String),
    #[error("invalid write-ahead log format: {0}")]
    InvalidWal(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelDbRecord {
    pub user_key: Vec<u8>,
    pub sequence: u64,
    pub value_type: u8,
    pub value: Vec<u8>,
}

pub fn snappy_decompress(input: &[u8]) -> Result<Vec<u8>, LevelDbError> {
    let (uncompressed_len_u64, mut pos) = decode_varint(input)
        .ok_or_else(|| LevelDbError::InvalidSnappy("missing uncompressed length".to_string()))?;
    let uncompressed_len = usize::try_from(uncompressed_len_u64)
        .map_err(|_| LevelDbError::InvalidSnappy("uncompressed length overflow".to_string()))?;
    if uncompressed_len > MAX_SNAPPY_DECOMPRESSED_LEN {
        return Err(LevelDbError::InvalidSnappy(format!(
            "uncompressed length {uncompressed_len} exceeds limit"
        )));
    }

    let mut out = Vec::with_capacity(uncompressed_len);

    while pos < input.len() {
        let tag = input[pos];
        pos += 1;

        match tag & 0x03 {
            0 => {
                let len_code = (tag >> 2) as usize;
                let literal_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra_bytes = len_code - 59;
                    if extra_bytes > input.len().saturating_sub(pos) {
                        return Err(LevelDbError::InvalidSnappy(
                            "truncated literal length".to_string(),
                        ));
                    }
                    let mut len: u64 = 0;
                    for i in 0..extra_bytes {
                        len |= (input[pos + i] as u64) << (i * 8);
                    }
                    pos += extra_bytes;
                    let plus_one = len.checked_add(1).ok_or_else(|| {
                        LevelDbError::InvalidSnappy("literal length overflow".to_string())
                    })?;
                    usize::try_from(plus_one).map_err(|_| {
                        LevelDbError::InvalidSnappy("literal length overflow".to_string())
                    })?
                };

                if literal_len > input.len().saturating_sub(pos) {
                    return Err(LevelDbError::InvalidSnappy(
                        "truncated literal payload".to_string(),
                    ));
                }
                if literal_len > uncompressed_len.saturating_sub(out.len()) {
                    return Err(LevelDbError::InvalidSnappy(
                        "literal exceeds declared uncompressed length".to_string(),
                    ));
                }
                out.extend_from_slice(&input[pos..pos + literal_len]);
                pos += literal_len;
            }
            1 => {
                if pos >= input.len() {
                    return Err(LevelDbError::InvalidSnappy(
                        "truncated 1-byte copy offset".to_string(),
                    ));
                }
                let length = (((tag >> 2) & 0x07) as usize) + 4;
                let offset = ((((tag >> 5) & 0x07) as usize) << 8) | (input[pos] as usize);
                pos += 1;
                snappy_copy(&mut out, offset, length, uncompressed_len)?;
            }
            2 => {
                if input.len().saturating_sub(pos) < 2 {
                    return Err(LevelDbError::InvalidSnappy(
                        "truncated 2-byte copy offset".to_string(),
                    ));
                }
                let length = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
                pos += 2;
                snappy_copy(&mut out, offset, length, uncompressed_len)?;
            }
            3 => {
                if input.len().saturating_sub(pos) < 4 {
                    return Err(LevelDbError::InvalidSnappy(
                        "truncated 4-byte copy offset".to_string(),
                    ));
                }
                let length = ((tag >> 2) as usize) + 1;
                let offset = u32::from_le_bytes([
                    input[pos],
                    input[pos + 1],
                    input[pos + 2],
                    input[pos + 3],
                ]) as usize;
                pos += 4;
                snappy_copy(&mut out, offset, length, uncompressed_len)?;
            }
            _ => unreachable!(),
        }
    }

    if out.len() != uncompressed_len {
        return Err(LevelDbError::InvalidSnappy(format!(
            "decompressed length mismatch: expected {uncompressed_len}, got {}",
            out.len()
        )));
    }

    Ok(out)
}

fn snappy_copy(
    out: &mut Vec<u8>,
    offset: usize,
    length: usize,
    max_len: usize,
) -> Result<(), LevelDbError> {
    if offset == 0 || offset > out.len() {
        return Err(LevelDbError::InvalidSnappy(format!(
            "invalid back-reference offset {offset} at output length {}",
            out.len()
        )));
    }
    if length > max_len.saturating_sub(out.len()) {
        return Err(LevelDbError::InvalidSnappy(
            "copy exceeds declared uncompressed length".to_string(),
        ));
    }
    for _ in 0..length {
        let b = out[out.len() - offset];
        out.push(b);
    }
    Ok(())
}

pub fn parse_sstable(data: &[u8]) -> Result<Vec<LevelDbRecord>, LevelDbError> {
    if data.len() < SSTABLE_FOOTER_SIZE {
        return Err(LevelDbError::InvalidTable(
            "file smaller than 48-byte footer".to_string(),
        ));
    }

    let footer = &data[data.len() - SSTABLE_FOOTER_SIZE..];
    let magic = u64::from_le_bytes(footer[40..48].try_into().expect("footer slice is 8 bytes"));
    if magic != SSTABLE_MAGIC {
        return Err(LevelDbError::InvalidTable(format!(
            "invalid sstable magic 0x{magic:016x}"
        )));
    }

    let (_, after_meta) = decode_block_handle(&footer[..40]).ok_or_else(|| {
        LevelDbError::InvalidTable("malformed metaindex block handle".to_string())
    })?;
    let (index_handle, _) = decode_block_handle(&footer[after_meta..40])
        .ok_or_else(|| LevelDbError::InvalidTable("malformed index block handle".to_string()))?;

    let index_block = read_table_block(data, index_handle)?;
    let index_entries = parse_block_entries(&index_block)?;

    let mut records = Vec::new();
    for (_, handle_bytes) in index_entries {
        let (data_handle, _) = decode_block_handle(&handle_bytes).ok_or_else(|| {
            LevelDbError::InvalidTable("malformed data block handle in index".to_string())
        })?;
        let data_block = read_table_block(data, data_handle)?;
        let entries = parse_block_entries(&data_block)?;

        for (internal_key, value) in entries {
            if internal_key.len() < 8 {
                return Err(LevelDbError::InvalidTable(
                    "internal key shorter than 8-byte trailer".to_string(),
                ));
            }
            let split = internal_key.len() - 8;
            let tag = u64::from_le_bytes(
                internal_key[split..]
                    .try_into()
                    .expect("trailer slice is 8 bytes"),
            );
            let value_type = (tag & 0xff) as u8;
            let sequence = tag >> 8;
            records.push(LevelDbRecord {
                user_key: internal_key[..split].to_vec(),
                sequence,
                value_type,
                value,
            });
        }
    }

    Ok(records)
}

fn read_table_block(data: &[u8], handle: (u64, u64)) -> Result<Vec<u8>, LevelDbError> {
    let offset = usize::try_from(handle.0)
        .map_err(|_| LevelDbError::InvalidTable("block offset overflow".to_string()))?;
    let size = usize::try_from(handle.1)
        .map_err(|_| LevelDbError::InvalidTable("block size overflow".to_string()))?;
    let end = offset
        .checked_add(size)
        .and_then(|v| v.checked_add(BLOCK_TRAILER_SIZE))
        .ok_or_else(|| LevelDbError::InvalidTable("block bounds overflow".to_string()))?;
    if end > data.len() {
        return Err(LevelDbError::InvalidTable(
            "block extends past end of file".to_string(),
        ));
    }

    let raw = &data[offset..offset + size];
    let compression_type = data[offset + size];
    match compression_type {
        0 => Ok(raw.to_vec()),
        1 => snappy_decompress(raw),
        other => Err(LevelDbError::InvalidTable(format!(
            "unsupported block compression type {other}"
        ))),
    }
}

type BlockEntry = (Vec<u8>, Vec<u8>);

fn parse_block_entries(block: &[u8]) -> Result<Vec<BlockEntry>, LevelDbError> {
    if block.len() < 4 {
        return Err(LevelDbError::InvalidTable(
            "block smaller than restart count".to_string(),
        ));
    }

    let num_restarts = u32::from_le_bytes(
        block[block.len() - 4..]
            .try_into()
            .expect("restart count is 4 bytes"),
    ) as usize;
    let restarts_bytes = num_restarts
        .checked_mul(4)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| LevelDbError::InvalidTable("restart array overflow".to_string()))?;
    if restarts_bytes > block.len() {
        return Err(LevelDbError::InvalidTable(
            "restart array larger than block".to_string(),
        ));
    }

    let limit = block.len() - restarts_bytes;
    let mut pos = 0usize;
    let mut prev_key: Vec<u8> = Vec::new();
    let mut entries = Vec::new();

    while pos < limit {
        let (shared, n1) = decode_varint(&block[pos..limit])
            .ok_or_else(|| LevelDbError::InvalidTable("malformed shared key length".to_string()))?;
        pos += n1;
        let (non_shared, n2) = decode_varint(&block[pos..limit]).ok_or_else(|| {
            LevelDbError::InvalidTable("malformed non-shared key length".to_string())
        })?;
        pos += n2;
        let (value_len, n3) = decode_varint(&block[pos..limit])
            .ok_or_else(|| LevelDbError::InvalidTable("malformed value length".to_string()))?;
        pos += n3;

        let shared = usize::try_from(shared)
            .map_err(|_| LevelDbError::InvalidTable("shared length overflow".to_string()))?;
        let non_shared = usize::try_from(non_shared)
            .map_err(|_| LevelDbError::InvalidTable("non-shared length overflow".to_string()))?;
        let value_len = usize::try_from(value_len)
            .map_err(|_| LevelDbError::InvalidTable("value length overflow".to_string()))?;

        if shared > prev_key.len() {
            return Err(LevelDbError::InvalidTable(
                "shared key prefix exceeds previous key".to_string(),
            ));
        }
        let payload_end = pos
            .checked_add(non_shared)
            .and_then(|v| v.checked_add(value_len))
            .ok_or_else(|| LevelDbError::InvalidTable("entry length overflow".to_string()))?;
        if payload_end > limit {
            return Err(LevelDbError::InvalidTable(
                "entry extends past restart boundary".to_string(),
            ));
        }

        let mut key = Vec::with_capacity(shared + non_shared);
        key.extend_from_slice(&prev_key[..shared]);
        key.extend_from_slice(&block[pos..pos + non_shared]);
        pos += non_shared;

        let value = block[pos..pos + value_len].to_vec();
        pos += value_len;

        prev_key.clone_from(&key);
        entries.push((key, value));
    }

    Ok(entries)
}

pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_extend(0, data)
}

pub fn crc32c_extend(init_crc: u32, data: &[u8]) -> u32 {
    let mut crc = !init_crc;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn crc32c_wal_record(rec_type: u8, payload: &[u8]) -> u32 {
    crc32c_extend(crc32c(&[rec_type]), payload)
}

pub fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(LEVELDB_CRC_MASK_DELTA)
}

pub fn unmask_crc32c(masked: u32) -> u32 {
    let rot = masked.wrapping_sub(LEVELDB_CRC_MASK_DELTA);
    rot.rotate_left(15)
}

pub fn parse_wal_log(data: &[u8]) -> Result<Vec<LevelDbRecord>, LevelDbError> {
    parse_wal_log_internal(data, false)
}

pub fn parse_wal_log_lossy(data: &[u8]) -> Vec<LevelDbRecord> {
    parse_wal_log_internal(data, true).unwrap_or_default()
}

fn parse_wal_log_internal(
    data: &[u8],
    tolerate_tail: bool,
) -> Result<Vec<LevelDbRecord>, LevelDbError> {
    let mut records = Vec::new();
    let mut fragment_buf: Vec<u8> = Vec::new();
    let mut in_fragment = false;
    let mut block_offset = 0usize;

    'outer: while block_offset < data.len() {
        let block_end = block_offset.saturating_add(WAL_BLOCK_SIZE).min(data.len());
        let mut pos = block_offset;

        while block_end.saturating_sub(pos) >= WAL_HEADER_SIZE {
            let stored_crc =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            let length = u16::from_le_bytes([data[pos + 4], data[pos + 5]]) as usize;
            let rec_type = data[pos + 6];
            pos += WAL_HEADER_SIZE;

            if rec_type == 0 && length == 0 && stored_crc == 0 {
                break;
            }

            if length > block_end.saturating_sub(pos) {
                if tolerate_tail {
                    break 'outer;
                }
                return Err(LevelDbError::InvalidWal(
                    "wal record extends past 32KB block boundary".to_string(),
                ));
            }

            let payload = &data[pos..pos + length];
            pos += length;

            let expected_crc = mask_crc32c(crc32c_wal_record(rec_type, payload));
            if stored_crc != expected_crc {
                if tolerate_tail {
                    break 'outer;
                }
                return Err(LevelDbError::InvalidWal(
                    "wal record crc32c mismatch".to_string(),
                ));
            }

            match rec_type {
                1 => {
                    in_fragment = false;
                    fragment_buf.clear();
                    let mut batch_records = Vec::new();
                    match parse_write_batch(payload, &mut batch_records) {
                        Ok(()) => records.extend(batch_records),
                        Err(_) if tolerate_tail => break 'outer,
                        Err(err) => return Err(err),
                    }
                }
                2 => {
                    fragment_buf.clear();
                    fragment_buf.extend_from_slice(payload);
                    in_fragment = true;
                }
                3 => {
                    if !in_fragment {
                        if tolerate_tail {
                            break 'outer;
                        }
                        return Err(LevelDbError::InvalidWal(
                            "unexpected middle wal fragment".to_string(),
                        ));
                    }
                    fragment_buf.extend_from_slice(payload);
                }
                4 => {
                    if !in_fragment {
                        if tolerate_tail {
                            break 'outer;
                        }
                        return Err(LevelDbError::InvalidWal(
                            "unexpected last wal fragment".to_string(),
                        ));
                    }
                    fragment_buf.extend_from_slice(payload);
                    in_fragment = false;
                    let mut batch_records = Vec::new();
                    match parse_write_batch(&fragment_buf, &mut batch_records) {
                        Ok(()) => records.extend(batch_records),
                        Err(_) if tolerate_tail => break 'outer,
                        Err(err) => return Err(err),
                    }
                    fragment_buf.clear();
                }
                other => {
                    if tolerate_tail {
                        break 'outer;
                    }
                    return Err(LevelDbError::InvalidWal(format!(
                        "unknown wal record type {other}"
                    )));
                }
            }
        }

        block_offset += WAL_BLOCK_SIZE;
    }

    Ok(records)
}

fn parse_write_batch(batch: &[u8], out: &mut Vec<LevelDbRecord>) -> Result<(), LevelDbError> {
    if batch.len() < 12 {
        return Err(LevelDbError::InvalidWal(
            "write batch shorter than 12-byte header".to_string(),
        ));
    }

    let base_seq = u64::from_le_bytes(batch[0..8].try_into().expect("8-byte sequence"));
    let count = u32::from_le_bytes(batch[8..12].try_into().expect("4-byte count"));
    let mut pos = 12usize;

    for idx in 0..count {
        if pos >= batch.len() {
            return Err(LevelDbError::InvalidWal(
                "truncated write batch entry".to_string(),
            ));
        }
        let vtype = batch[pos];
        pos += 1;

        let (key_len_u64, n1) = decode_varint(&batch[pos..])
            .ok_or_else(|| LevelDbError::InvalidWal("malformed batch key length".to_string()))?;
        pos += n1;
        let key_len = usize::try_from(key_len_u64)
            .map_err(|_| LevelDbError::InvalidWal("batch key length overflow".to_string()))?;
        if key_len > batch.len().saturating_sub(pos) {
            return Err(LevelDbError::InvalidWal(
                "truncated batch key bytes".to_string(),
            ));
        }
        let user_key = batch[pos..pos + key_len].to_vec();
        pos += key_len;

        let value = match vtype {
            1 => {
                let (val_len_u64, n2) = decode_varint(&batch[pos..]).ok_or_else(|| {
                    LevelDbError::InvalidWal("malformed batch value length".to_string())
                })?;
                pos += n2;
                let val_len = usize::try_from(val_len_u64).map_err(|_| {
                    LevelDbError::InvalidWal("batch value length overflow".to_string())
                })?;
                if val_len > batch.len().saturating_sub(pos) {
                    return Err(LevelDbError::InvalidWal(
                        "truncated batch value bytes".to_string(),
                    ));
                }
                let val = batch[pos..pos + val_len].to_vec();
                pos += val_len;
                val
            }
            0 => Vec::new(),
            other => {
                return Err(LevelDbError::InvalidWal(format!(
                    "unknown write batch value type {other}"
                )));
            }
        };

        out.push(LevelDbRecord {
            user_key,
            sequence: base_seq.saturating_add(idx as u64),
            value_type: vtype,
            value,
        });
    }

    Ok(())
}

pub fn extract_localstorage_leveldb(
    dir: &Path,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, LevelDbError> {
    let mut files = Vec::new();
    for entry in fs::read_dir(windows_long_path(dir))? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if windows_long_path(&path).is_file() {
            files.push(path);
        }
    }
    files.sort();

    let mut latest: HashMap<Vec<u8>, (u64, u8, Vec<u8>)> = HashMap::new();

    for path in files {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let ext_lower = ext.to_ascii_lowercase();
        let records = match ext_lower.as_str() {
            "ldb" | "sst" => {
                let Ok(bytes) = read_bounded_bytes(&path, MAX_LEVELDB_FILE_BYTES) else {
                    continue;
                };
                if bytes.is_empty() {
                    continue;
                }
                let Ok(parsed) = parse_sstable(&bytes) else {
                    continue;
                };
                parsed
            }
            "log" => {
                let Ok(bytes) = read_bounded_bytes(&path, MAX_LEVELDB_FILE_BYTES) else {
                    continue;
                };
                if bytes.is_empty() {
                    continue;
                }
                parse_wal_log_lossy(&bytes)
            }
            _ => continue,
        };

        for rec in records {
            let should_replace = match latest.get(&rec.user_key) {
                None => true,
                Some((existing_seq, _, _)) => rec.sequence >= *existing_seq,
            };
            if should_replace {
                latest.insert(rec.user_key, (rec.sequence, rec.value_type, rec.value));
            }
        }
    }

    let mut result: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut deleted_unpartitioned: HashSet<(String, String)> = HashSet::new();
    let mut partitioned_fallback: Vec<(String, String, u64, bool, String)> = Vec::new();

    for (raw_key, (seq, vtype, raw_value)) in latest {
        let Some((origin, script_key, is_partitioned)) = decode_chrome_localstorage_key(&raw_key)
        else {
            continue;
        };
        if !is_partitioned {
            if vtype == 1 {
                let decoded_value = decode_chrome_string(&raw_value);
                result
                    .entry(origin)
                    .or_default()
                    .insert(script_key, decoded_value);
            } else if vtype == 0 {
                deleted_unpartitioned.insert((origin, script_key));
            }
        } else if vtype == 1 {
            let decoded_value = decode_chrome_string(&raw_value);
            partitioned_fallback.push((origin, script_key, seq, true, decoded_value));
        } else if vtype == 0 {
            partitioned_fallback.push((origin, script_key, seq, false, String::new()));
        }
    }

    partitioned_fallback.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });

    let mut handled_partitioned: HashSet<(String, String)> = HashSet::new();
    for (origin, script_key, _seq, is_live, decoded_value) in partitioned_fallback {
        let pair = (origin, script_key);
        if !handled_partitioned.insert(pair.clone()) {
            continue;
        }
        if !is_live || deleted_unpartitioned.contains(&pair) {
            continue;
        }
        if result.get(&pair.0).is_some_and(|m| m.contains_key(&pair.1)) {
            continue;
        }
        result
            .entry(pair.0)
            .or_default()
            .insert(pair.1, decoded_value);
    }

    Ok(result)
}

pub fn filter_web_app_origins(
    data: &BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, BTreeMap<String, String>> {
    data.iter()
        .filter(|(origin, _)| is_web_app_origin(origin))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub fn is_web_app_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    if lower.starts_with("file://") {
        return true;
    }

    let Some(host) = extract_origin_host(&lower) else {
        return false;
    };

    host == "localhost"
        || host == "127.0.0.1"
        || host == "[::1]"
        || host.ends_with(".vercel.app")
        || host.ends_with(".netlify.app")
        || host.ends_with(".github.io")
        || host.ends_with(".pages.dev")
}

fn strip_storage_key_partition(origin: &str) -> &str {
    let base = origin.split('^').next().unwrap_or(origin);
    if base.eq_ignore_ascii_case("file://") {
        base
    } else {
        base.trim_end_matches('/')
    }
}

fn extract_origin_host(lower_origin: &str) -> Option<&str> {
    let base_origin = strip_storage_key_partition(lower_origin);
    let after_scheme = base_origin
        .strip_prefix("http://")
        .or_else(|| base_origin.strip_prefix("https://"))?;
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(&host_port[..=end])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

fn decode_chrome_localstorage_key(raw_key: &[u8]) -> Option<(String, String, bool)> {
    if raw_key.first().copied() != Some(b'_') {
        return None;
    }
    let rest = &raw_key[1..];
    let sep = rest.iter().position(|&b| b == 0)?;
    if sep == 0 {
        return None;
    }
    let raw_origin = String::from_utf8(rest[..sep].to_vec()).ok()?;
    let is_partitioned = raw_origin.contains('^');
    let origin = strip_storage_key_partition(&raw_origin).to_string();
    if origin.is_empty() {
        return None;
    }
    let script_key_bytes = &rest[sep + 1..];
    let script_key = decode_chrome_string(script_key_bytes);
    Some((origin, script_key, is_partitioned))
}

fn decode_chrome_string(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw[0] {
        0x00 => decode_utf16le(&raw[1..]),
        0x01 => decode_latin1(&raw[1..]),
        _ => decode_utf8_or_latin1(raw),
    }
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf8_or_latin1(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0u32;

    for (idx, &byte) in buf.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, idx + 1));
        }
        shift += 7;
    }
    None
}

fn decode_block_handle(buf: &[u8]) -> Option<((u64, u64), usize)> {
    let (offset, n1) = decode_varint(buf)?;
    let (size, n2) = decode_varint(&buf[n1..])?;
    Some(((offset, size), n1 + n2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn snappy_encode_literal_and_copy(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(data.len() as u64, &mut out);
        if data.is_empty() {
            return out;
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let chunk_len = (data.len() - pos).min(80);
            if chunk_len <= 60 {
                out.push(((chunk_len - 1) as u8) << 2);
            } else {
                out.push(60 << 2);
                out.push((chunk_len - 1) as u8);
            }
            out.extend_from_slice(&data[pos..pos + chunk_len]);
            pos += chunk_len;
        }
        out
    }

    fn build_leveldb_block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        let mut prev_key: Vec<u8> = Vec::new();

        for (key, value) in entries {
            let shared = prev_key
                .iter()
                .zip(key.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let non_shared = key.len() - shared;
            encode_varint(shared as u64, &mut block);
            encode_varint(non_shared as u64, &mut block);
            encode_varint(value.len() as u64, &mut block);
            block.extend_from_slice(&key[shared..]);
            block.extend_from_slice(value);
            prev_key.clone_from(key);
        }

        block.extend_from_slice(&0u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block
    }

    fn make_internal_key(user_key: &[u8], seq: u64, vtype: u8) -> Vec<u8> {
        let mut k = user_key.to_vec();
        let tag = (seq << 8) | (vtype as u64);
        k.extend_from_slice(&tag.to_le_bytes());
        k
    }

    fn make_chrome_key(origin: &str, script_key: &str, utf16: bool) -> Vec<u8> {
        let mut k = Vec::new();
        k.push(b'_');
        k.extend_from_slice(origin.as_bytes());
        k.push(0x00);
        if utf16 {
            k.push(0x00);
            for unit in script_key.encode_utf16() {
                k.extend_from_slice(&unit.to_le_bytes());
            }
        } else {
            k.push(0x01);
            k.extend_from_slice(script_key.as_bytes());
        }
        k
    }

    fn make_chrome_value(val: &str, utf16: bool) -> Vec<u8> {
        let mut v = Vec::new();
        if utf16 {
            v.push(0x00);
            for unit in val.encode_utf16() {
                v.extend_from_slice(&unit.to_le_bytes());
            }
        } else {
            v.push(0x01);
            v.extend_from_slice(val.as_bytes());
        }
        v
    }

    fn build_synthetic_sstable(entries: &[(Vec<u8>, Vec<u8>)], snappy: bool) -> Vec<u8> {
        let mut file = Vec::new();
        let raw_data_block = build_leveldb_block(entries);
        let (encoded_data, compression_byte) = if snappy {
            (snappy_encode_literal_and_copy(&raw_data_block), 1u8)
        } else {
            (raw_data_block, 0u8)
        };

        let data_offset = file.len() as u64;
        let data_size = encoded_data.len() as u64;
        file.extend_from_slice(&encoded_data);
        file.push(compression_byte);
        file.extend_from_slice(&0u32.to_le_bytes());

        let meta_block = build_leveldb_block(&[]);
        let meta_offset = file.len() as u64;
        let meta_size = meta_block.len() as u64;
        file.extend_from_slice(&meta_block);
        file.push(0u8);
        file.extend_from_slice(&0u32.to_le_bytes());

        let mut data_handle_bytes = Vec::new();
        encode_varint(data_offset, &mut data_handle_bytes);
        encode_varint(data_size, &mut data_handle_bytes);
        let last_key = entries
            .last()
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| b"z".to_vec());
        let index_block = build_leveldb_block(&[(last_key, data_handle_bytes)]);
        let index_offset = file.len() as u64;
        let index_size = index_block.len() as u64;
        file.extend_from_slice(&index_block);
        file.push(0u8);
        file.extend_from_slice(&0u32.to_le_bytes());

        let mut footer = Vec::new();
        encode_varint(meta_offset, &mut footer);
        encode_varint(meta_size, &mut footer);
        encode_varint(index_offset, &mut footer);
        encode_varint(index_size, &mut footer);
        footer.resize(40, 0);
        footer.extend_from_slice(&SSTABLE_MAGIC.to_le_bytes());
        file.extend_from_slice(&footer);
        file
    }

    fn build_write_batch(base_seq: u64, ops: &[(u8, &[u8], &[u8])]) -> Vec<u8> {
        let mut batch = Vec::new();
        batch.extend_from_slice(&base_seq.to_le_bytes());
        batch.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        for &(vtype, key, val) in ops {
            batch.push(vtype);
            encode_varint(key.len() as u64, &mut batch);
            batch.extend_from_slice(key);
            if vtype == 1 {
                encode_varint(val.len() as u64, &mut batch);
                batch.extend_from_slice(val);
            }
        }
        batch
    }

    fn build_wal_record(rec_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(WAL_HEADER_SIZE + payload.len());
        let masked_crc = mask_crc32c(crc32c_wal_record(rec_type, payload));
        rec.extend_from_slice(&masked_crc.to_le_bytes());
        rec.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        rec.push(rec_type);
        rec.extend_from_slice(payload);
        rec
    }

    #[test]
    fn snappy_decompress_handles_literals_copies_and_rle_overlap() {
        let mut encoded = Vec::new();
        encode_varint(24, &mut encoded);
        encoded.push((3u8) << 2);
        encoded.extend_from_slice(b"ABCD");
        encoded.push((1u8 << 2) | 0x01);
        encoded.push(4);
        encoded.push((1u8) << 2);
        encoded.extend_from_slice(b"XY");
        encoded.push((12u8 << 2) | 0x02);
        encoded.extend_from_slice(&2u16.to_le_bytes());

        let decoded = snappy_decompress(&encoded).expect("decompress");
        assert_eq!(decoded, b"ABCDABCDAXYXYXYXYXYXYXYX");
    }

    #[test]
    fn snappy_decompress_rejects_corrupt_streams() {
        let bad_offset = vec![4, 0x01, 0];
        assert!(snappy_decompress(&bad_offset).is_err());

        let truncated_lit = vec![10, (9 << 2), b'a', b'b'];
        assert!(snappy_decompress(&truncated_lit).is_err());

        let mut u64_max_uncompressed = Vec::new();
        encode_varint(u64::MAX, &mut u64_max_uncompressed);
        assert!(matches!(
            snappy_decompress(&u64_max_uncompressed),
            Err(LevelDbError::InvalidSnappy(_))
        ));

        let huge_literal = vec![16, 63 << 2, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            snappy_decompress(&huge_literal),
            Err(LevelDbError::InvalidSnappy(_))
        ));

        let trunc_copy2 = vec![4, 0x00, b'a', 0x02, 0x01];
        assert!(matches!(
            snappy_decompress(&trunc_copy2),
            Err(LevelDbError::InvalidSnappy(_))
        ));

        let trunc_copy4 = vec![4, 0x00, b'a', 0x03, 0x01, 0x00];
        assert!(matches!(
            snappy_decompress(&trunc_copy4),
            Err(LevelDbError::InvalidSnappy(_))
        ));
    }

    #[test]
    fn wal_and_sstable_reject_crafted_varint_overflow_and_truncated_inputs() {
        let mut crafted_key_batch = Vec::new();
        crafted_key_batch.extend_from_slice(&1u64.to_le_bytes());
        crafted_key_batch.extend_from_slice(&1u32.to_le_bytes());
        crafted_key_batch.push(1u8);
        encode_varint(u64::MAX, &mut crafted_key_batch);
        let wal_key = build_wal_record(1, &crafted_key_batch);
        assert!(matches!(
            parse_wal_log(&wal_key),
            Err(LevelDbError::InvalidWal(_))
        ));

        let mut crafted_val_batch = Vec::new();
        crafted_val_batch.extend_from_slice(&1u64.to_le_bytes());
        crafted_val_batch.extend_from_slice(&1u32.to_le_bytes());
        crafted_val_batch.push(1u8);
        encode_varint(1, &mut crafted_val_batch);
        crafted_val_batch.push(b'k');
        encode_varint(u64::MAX, &mut crafted_val_batch);
        let wal_val = build_wal_record(1, &crafted_val_batch);
        assert!(matches!(
            parse_wal_log(&wal_val),
            Err(LevelDbError::InvalidWal(_))
        ));

        let truncated_wal = vec![0, 0, 0, 0, 50, 0, 1, b'a', b'b'];
        assert!(matches!(
            parse_wal_log(&truncated_wal),
            Err(LevelDbError::InvalidWal(_))
        ));

        let bad_middle = build_wal_record(3, b"orphan");
        assert!(matches!(
            parse_wal_log(&bad_middle),
            Err(LevelDbError::InvalidWal(_))
        ));

        assert!(matches!(
            parse_sstable(&[0u8; 10]),
            Err(LevelDbError::InvalidTable(_))
        ));

        let mut bad_magic = vec![0u8; 48];
        bad_magic[40..48].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        assert!(matches!(
            parse_sstable(&bad_magic),
            Err(LevelDbError::InvalidTable(_))
        ));

        let mut overflow_footer = Vec::new();
        encode_varint(0, &mut overflow_footer);
        encode_varint(0, &mut overflow_footer);
        encode_varint(u64::MAX, &mut overflow_footer);
        encode_varint(16, &mut overflow_footer);
        overflow_footer.resize(40, 0);
        overflow_footer.extend_from_slice(&SSTABLE_MAGIC.to_le_bytes());
        assert!(matches!(
            parse_sstable(&overflow_footer),
            Err(LevelDbError::InvalidTable(_))
        ));
    }

    #[test]
    fn extracts_snappy_ldb_and_wal_with_tombstones_and_utf16() {
        let dir = tempdir().expect("tempdir");

        let k_keep = make_chrome_key("http://localhost:5173", "theme", false);
        let k_update = make_chrome_key("https://myapp.vercel.app", "token", false);
        let k_delete = make_chrome_key("http://localhost:5173", "stale_key", false);
        let k_utf16 = make_chrome_key("file://", "notlar_şğü", true);
        let k_meta = b"VERSION".to_vec();

        let mut sst_entries = vec![
            (make_internal_key(&k_meta, 1, 1), b"1".to_vec()),
            (
                make_internal_key(&k_keep, 2, 1),
                make_chrome_value("dark", false),
            ),
            (
                make_internal_key(&k_delete, 3, 1),
                make_chrome_value("should_be_deleted", false),
            ),
            (
                make_internal_key(&k_update, 4, 1),
                make_chrome_value("old_token", false),
            ),
            (
                make_internal_key(&k_utf16, 5, 1),
                make_chrome_value("Merhaba Dünya 🚀", true),
            ),
        ];
        sst_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let sst_bytes = build_synthetic_sstable(&sst_entries, true);
        fs::write(dir.path().join("000005.ldb"), sst_bytes).expect("write ldb");

        let k_new_site = make_chrome_key("https://example.com", "prefs", false);
        let new_val = make_chrome_value("new_token_v2", false);
        let site_val = make_chrome_value("compact", false);
        let batch = build_write_batch(
            10,
            &[
                (1, &k_update, &new_val),
                (0, &k_delete, &[]),
                (1, &k_new_site, &site_val),
            ],
        );

        let split_at = batch.len() / 2;
        let mut wal = Vec::new();
        wal.extend_from_slice(&build_wal_record(2, &batch[..split_at]));
        wal.extend_from_slice(&build_wal_record(4, &batch[split_at..]));
        fs::write(dir.path().join("000006.log"), wal).expect("write wal");
        fs::write(dir.path().join("CURRENT"), b"MANIFEST-000001\n").expect("write CURRENT");

        let extracted = extract_localstorage_leveldb(dir.path()).expect("extract leveldb");
        assert_eq!(extracted.len(), 4);

        let local = extracted.get("http://localhost:5173").expect("localhost");
        assert_eq!(local.get("theme").map(String::as_str), Some("dark"));
        assert!(!local.contains_key("stale_key"));

        let vercel = extracted.get("https://myapp.vercel.app").expect("vercel");
        assert_eq!(
            vercel.get("token").map(String::as_str),
            Some("new_token_v2")
        );

        let file_origin = extracted.get("file://").expect("file origin");
        assert_eq!(
            file_origin.get("notlar_şğü").map(String::as_str),
            Some("Merhaba Dünya 🚀")
        );

        let web_apps = filter_web_app_origins(&extracted);
        assert!(web_apps.contains_key("http://localhost:5173"));
        assert!(web_apps.contains_key("https://myapp.vercel.app"));
        assert!(web_apps.contains_key("file://"));
        assert!(!web_apps.contains_key("https://example.com"));
    }

    #[test]
    fn filter_web_app_origins_matches_all_supported_hosts_only() {
        let mut data = BTreeMap::new();
        for origin in [
            "http://localhost:3000",
            "http://127.0.0.1:8080",
            "file://",
            "https://demo.vercel.app",
            "https://site.netlify.app",
            "https://user.github.io",
            "https://app.pages.dev",
            "https://not-vercel.app",
            "https://github.io.evil.com",
            "https://google.com",
        ] {
            let mut inner = BTreeMap::new();
            inner.insert("k".to_string(), "v".to_string());
            data.insert(origin.to_string(), inner);
        }

        let filtered = filter_web_app_origins(&data);
        let keys: Vec<&str> = filtered.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "file://",
                "http://127.0.0.1:8080",
                "http://localhost:3000",
                "https://app.pages.dev",
                "https://demo.vercel.app",
                "https://site.netlify.app",
                "https://user.github.io",
            ]
        );
    }

    #[test]
    fn wal_truncated_tail_recovers_preceding_records_and_handles_partitioned_keys_ipv6_and_latin1()
    {
        let dir = tempdir().expect("tempdir");

        let k_ipv6 = make_chrome_key("http://[::1]:5173", "mode", false);
        let v_ipv6 = make_chrome_value("dark", false);

        let k_partitioned = make_chrome_key(
            "https://myapp.vercel.app^0https://embedder.example.com",
            "prefs",
            false,
        );
        let mut v_latin1 = vec![0x01u8];
        v_latin1.extend_from_slice(&[0xC3, 0xA9]);

        let valid_batch =
            build_write_batch(1, &[(1, &k_ipv6, &v_ipv6), (1, &k_partitioned, &v_latin1)]);
        let mut wal = build_wal_record(1, &valid_batch);
        wal.extend_from_slice(&[0, 0, 0, 0, 120, 0, 1, b't', b'r', b'u', b'n', b'c']);
        fs::write(dir.path().join("000009.log"), wal).expect("write truncated wal");

        let extracted =
            extract_localstorage_leveldb(dir.path()).expect("recover valid records before tail");
        assert!(extracted.contains_key("http://[::1]:5173"));
        assert!(extracted.contains_key("https://myapp.vercel.app"));
        assert_eq!(
            extracted["https://myapp.vercel.app"]
                .get("prefs")
                .map(String::as_str),
            Some("\u{00C3}\u{00A9}")
        );

        let web_apps = filter_web_app_origins(&extracted);
        assert!(web_apps.contains_key("http://[::1]:5173"));
        assert!(web_apps.contains_key("https://myapp.vercel.app"));
        assert!(is_web_app_origin("http://[::1]:3000"));
        assert!(is_web_app_origin(
            "https://demo.pages.dev^0https://parent.example.org"
        ));
    }

    #[test]
    fn extract_localstorage_skips_corrupt_sstable_and_preserves_first_party_key() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("000001.ldb"), b"corrupt-table-bytes").expect("write bad ldb");

        let k_first_party = make_chrome_key("https://myapp.vercel.app", "token", false);
        let sst_entries = vec![(
            make_internal_key(&k_first_party, 1, 1),
            make_chrome_value("first-party-secret", false),
        )];
        let good_sst = build_synthetic_sstable(&sst_entries, false);
        fs::write(dir.path().join("000002.ldb"), good_sst).expect("write good ldb");

        let k_partitioned = make_chrome_key(
            "https://myapp.vercel.app^0https://embedder.example.com",
            "token",
            false,
        );
        let v_iframe = make_chrome_value("iframe-overwrite", false);
        let batch = build_write_batch(99, &[(1, &k_partitioned, &v_iframe)]);
        let wal = build_wal_record(1, &batch);
        fs::write(dir.path().join("000003.log"), wal).expect("write wal");

        let extracted = extract_localstorage_leveldb(dir.path())
            .expect("corrupt ldb must not abort extraction");
        assert_eq!(
            extracted["https://myapp.vercel.app"]
                .get("token")
                .map(String::as_str),
            Some("first-party-secret")
        );
    }

    #[test]
    fn wal_crc32c_blocks_recycled_tail_in_lossy_and_rejects_in_strict_and_enforces_tombstones_and_partition_order(
    ) {
        // RFC 3720 standard Castagnoli CRC-32C vector
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let masked = mask_crc32c(0xe306_9283);
        assert_eq!(unmask_crc32c(masked), 0xe306_9283);

        let k_live = make_chrome_key("http://localhost:3000", "live", false);
        let v_live = make_chrome_value("good", false);
        let k_stale = make_chrome_key("http://localhost:3000", "recycled_ghost", false);
        let v_stale = make_chrome_value("bad_from_old_log", false);

        let valid_batch = build_write_batch(10, &[(1, &k_live, &v_live)]);
        let recycled_batch = build_write_batch(999, &[(1, &k_stale, &v_stale)]);

        let mut wal = build_wal_record(1, &valid_batch);
        let mut corrupt_tail = build_wal_record(1, &recycled_batch);
        // Flip a byte in the recycled/corrupt tail CRC
        corrupt_tail[0] ^= 0xFF;
        wal.extend_from_slice(&corrupt_tail);

        // Strict mode must reject CRC-32C mismatch!
        assert!(matches!(
            parse_wal_log(&wal),
            Err(LevelDbError::InvalidWal(_))
        ));

        // Lossy mode must stop cleanly before the recycled/corrupt tail!
        let lossy = parse_wal_log_lossy(&wal);
        assert_eq!(lossy.len(), 1);
        assert_eq!(lossy[0].user_key, k_live);

        // Tombstones + deterministic highest-sequence partitioned ordering
        let dir = tempdir().expect("tempdir");

        let k_unpart_del = make_chrome_key("https://app.vercel.app", "deleted_secret", false);
        let k_part_old = make_chrome_key(
            "https://app.vercel.app^0https://embed.a.com",
            "deleted_secret",
            false,
        );

        let k_part_seq1 =
            make_chrome_key("https://app.vercel.app^0https://embed.a.com", "pref", false);
        let k_part_seq2 =
            make_chrome_key("https://app.vercel.app^0https://embed.b.com", "pref", false);

        let k_part_tomb1 =
            make_chrome_key("https://app.vercel.app^0https://embed.a.com", "gone", false);
        let k_part_tomb2 =
            make_chrome_key("https://app.vercel.app^0https://embed.b.com", "gone", false);

        let v_old = make_chrome_value("resurrected_bug", false);
        let v_p1 = make_chrome_value("older_v1", false);
        let v_p2 = make_chrome_value("newer_v2", false);

        let batch = build_write_batch(
            1,
            &[
                (1, &k_part_old, &v_old),  // seq 1: old partitioned live
                (0, &k_unpart_del, &[]), // seq 2: unpartitioned tombstone -> must block k_part_old!
                (1, &k_part_seq1, &v_p1), // seq 3: partitioned older
                (1, &k_part_seq2, &v_p2), // seq 4: partitioned newer -> must deterministically win!
                (1, &k_part_tomb1, &v_p1), // seq 5: partitioned live
                (0, &k_part_tomb2, &[]), // seq 6: newer partitioned tombstone -> must suppress "gone"!
            ],
        );
        fs::write(dir.path().join("000010.log"), build_wal_record(1, &batch)).expect("write wal");

        let extracted = extract_localstorage_leveldb(dir.path()).expect("extract");
        let app_map = extracted.get("https://app.vercel.app").expect("app origin");
        assert!(
            !app_map.contains_key("deleted_secret"),
            "unpartitioned tombstone must prevent older partitioned record resurrection"
        );
        assert_eq!(app_map.get("pref").map(String::as_str), Some("newer_v2"));
        assert!(
            !app_map.contains_key("gone"),
            "newer partitioned tombstone must suppress older partitioned value"
        );
    }
}
