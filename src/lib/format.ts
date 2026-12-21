import type {
  IpcError,
  ItemCategory,
  RollbackModuleRecord,
  RollbackOperation,
} from "../types/reclaim";

export const ALL_CATEGORIES: readonly ItemCategory[] = [
  "personal_cloud",
  "browsers",
  "apps_toolchains",
  "windows_settings",
  "network_vpn",
  "app_settings_mods",
  "game_saves",
  "hardware_drivers",
  "dev_ai",
] as const;

export const RESTORE_PHASES: readonly number[] = [1, 2, 3, 4, 5, 6] as const;

export const MAX_RECOVERY_KEY_FILE_BYTES = 1024 * 1024;

function isTurkishLocale(locale: string): boolean {
  return locale.toLowerCase().startsWith("tr");
}

export function normalizePathForMatch(path: string): string {
  return path.trim().replace(/[\\/]+$/, "").toLowerCase();
}

export function formatSoftPathToken(
  raw: string,
  userFolderLabel: string,
  steamLibraryLabel: string,
): string {
  return raw
    .replace(/%APPDATA%|\{APPDATA\}/gi, "AppData\\Roaming")
    .replace(/%LOCALAPPDATA%|\{LOCALAPPDATA\}/gi, "AppData\\Local")
    .replace(/%PROGRAMDATA%|\{PROGRAMDATA\}/gi, "ProgramData")
    .replace(/%USERPROFILE%|\{USERPROFILE\}/gi, userFolderLabel)
    .replace(/\{STEAM_LIBRARY:[^}]+\}/gi, steamLibraryLabel);
}

export function formatBytes(bytes: number, locale = "en"): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0\u00A0B";
  }
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const decimals = unitIdx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  const formatted = new Intl.NumberFormat(isTurkishLocale(locale) ? "tr-TR" : "en-US", {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  }).format(value);
  return `${formatted}\u00A0${units[unitIdx]}`;
}

export function formatDuration(seconds: number, locale = "en"): string {
  const isTr = isTurkishLocale(locale);
  if (!Number.isFinite(seconds) || seconds < 0) {
    return isTr ? "0 sn" : "0s";
  }
  const total = Math.ceil(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (isTr) {
    if (hours > 0) {
      return `${hours} sa ${minutes} dk`;
    }
    if (minutes > 0) {
      return `${minutes} dk ${secs} sn`;
    }
    return `${secs} sn`;
  }
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${secs}s`;
  }
  return `${secs}s`;
}

export function formatLocalBackupStamp(date: Date = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  const yyyy = date.getFullYear();
  const mm = pad(date.getMonth() + 1);
  const dd = pad(date.getDate());
  const hh = pad(date.getHours());
  const min = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return `${yyyy}-${mm}-${dd}_${hh}${min}${ss}`;
}

export function formatDateTime(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const isTr = isTurkishLocale(locale);
  return new Intl.DateTimeFormat(isTr ? "tr-TR" : "en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: isTr ? false : undefined,
  }).format(date);
}

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_KEY_CHARS = 54;
const RECOVERY_KEY_BYTES = 32;
const CRC10_POLY = 0x233;
const CRC10_INIT = 0x3ff;

function decodeCrockfordChar(ch: string): number | null {
  let upper = ch.toUpperCase();
  if (upper === "O") {
    upper = "0";
  } else if (upper === "I" || upper === "L") {
    upper = "1";
  }
  const idx = CROCKFORD_ALPHABET.indexOf(upper);
  return idx >= 0 ? idx : null;
}

function computeCrc10(data: Uint8Array): number {
  let crc = CRC10_INIT;
  for (let i = 0; i < data.length; i += 1) {
    crc ^= data[i] << 2;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x200) !== 0) {
        crc = ((crc << 1) ^ CRC10_POLY) & 0x3ff;
      } else {
        crc = (crc << 1) & 0x3ff;
      }
    }
  }
  return crc & 0x3ff;
}

export function isValidRecoveryKey(raw: string): boolean {
  const values: number[] = [];
  for (const ch of raw) {
    if (ch === "-" || /\s/.test(ch)) {
      continue;
    }
    const decoded = decodeCrockfordChar(ch);
    if (decoded === null) {
      return false;
    }
    values.push(decoded);
  }
  if (values.length !== RECOVERY_KEY_CHARS) {
    return false;
  }
  if ((values[0] & 0x1e) !== 0) {
    return false;
  }
  const bytes = new Uint8Array(RECOVERY_KEY_BYTES);
  let byteIdx = 0;
  let acc = values[0] & 1;
  let bits = 1;
  for (let i = 1; i < 52; i += 1) {
    acc = ((acc << 5) | values[i]) >>> 0;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes[byteIdx] = (acc >>> bits) & 0xff;
      byteIdx += 1;
      acc = (acc & ((1 << bits) - 1)) >>> 0;
    }
  }
  const providedCrc = (values[52] << 5) | values[53];
  return providedCrc === computeCrc10(bytes);
}

export function normalizeRecoveryKey(raw: string): string {
  return raw.toUpperCase().replace(/[^0-9A-HJKMNP-TV-Z]/g, "");
}

export function maskRecoveryKey(formatted: string): string {
  return formatted.replace(/[0-9A-Z]/g, "•");
}

export function parseIpcError(err: unknown): IpcError {
  if (typeof err === "string") {
    try {
      const parsed = JSON.parse(err) as Partial<IpcError>;
      if (typeof parsed.code === "string" && typeof parsed.message === "string") {
        return {
          code: parsed.code,
          message: parsed.message,
          admin_items: Array.isArray(parsed.admin_items) ? parsed.admin_items : undefined,
        };
      }
    } catch {
      return { code: "unknown_error", message: err };
    }
    return { code: "unknown_error", message: err };
  }
  if (err instanceof Error) {
    return parseIpcError(err.message);
  }
  return { code: "unknown_error", message: String(err) };
}

export function describeRollbackOperation(op: RollbackOperation): {
  kind: RollbackOperation["kind"];
  target: string;
} {
  switch (op.kind) {
    case "delete_created_file":
      return { kind: op.kind, target: op.path };
    case "delete_created_dir":
      return { kind: op.kind, target: op.path };
    case "restore_overwritten_file":
      return { kind: op.kind, target: op.target_path };
    case "restore_registry_value":
      return { kind: op.kind, target: `${op.key_path}\\${op.value_name}` };
    case "delete_created_registry_key":
      return { kind: op.kind, target: op.key_path };
    case "delete_created_service":
      return { kind: op.kind, target: op.service_name };
    case "delete_created_scheduled_task":
      return { kind: op.kind, target: op.task_name };
    case "revert_dns_config":
      return { kind: op.kind, target: op.adapter_name };
    case "revert_wifi_profile":
      return { kind: op.kind, target: op.profile_name };
  }
}

const PROTECTED_ADMIN_PATH_ROOTS = [
  "\\windows",
  "\\program files",
  "\\program files (x86)",
  "\\programdata",
] as const;

function isProtectedAdminWindowsPath(rawPath: string): boolean {
  let normalized = rawPath
    .trim()
    .replace(/\//g, "\\")
    .replace(/^(?:\\\\\?\\|\\global\?\?\\|\\\?\?\\)/i, "")
    .toLowerCase();

  normalized = normalized
    .replace(/^(?:%programdata%|\{programdata\})(?=\\|$)/, "\\programdata")
    .replace(/^(?:%windir%|%systemroot%|\{windir\}|\{systemroot\})(?=\\|$)/, "\\windows")
    .replace(/^(?:%programfiles\(x86\)%|\{programfiles\(x86\)\})(?=\\|$)/, "\\program files (x86)")
    .replace(/^(?:%programfiles%|\{programfiles\})(?=\\|$)/, "\\program files")
    .replace(/^[a-z]:(?=[\\/]|$)/, "");

  return PROTECTED_ADMIN_PATH_ROOTS.some(
    (root) => normalized === root || normalized.startsWith(`${root}\\`),
  );
}

export function isAdminRollbackOp(op: RollbackOperation): boolean {
  switch (op.kind) {
    case "delete_created_service":
    case "delete_created_scheduled_task":
    case "revert_dns_config":
    case "revert_wifi_profile":
      return true;
    case "restore_registry_value":
    case "delete_created_registry_key": {
      const rootHive =
        op.key_path
          .trim()
          .split(/[\\/]/)[0]
          ?.replace(/:$/, "")
          .toUpperCase() ?? "";
      return (
        rootHive === "HKLM" ||
        rootHive === "HKEY_LOCAL_MACHINE" ||
        rootHive === "HKU" ||
        rootHive === "HKEY_USERS" ||
        rootHive === "HKCR" ||
        rootHive === "HKEY_CLASSES_ROOT" ||
        rootHive === "HKCC" ||
        rootHive === "HKEY_CURRENT_CONFIG"
      );
    }
    case "delete_created_file":
    case "delete_created_dir":
      return isProtectedAdminWindowsPath(op.path);
    case "restore_overwritten_file":
      return isProtectedAdminWindowsPath(op.target_path);
  }
}

export function doesRollbackModuleRequireAdmin(mod: RollbackModuleRecord): boolean {
  if (mod.operations.length === 0) {
    return mod.requires_admin;
  }
  return mod.operations.some(isAdminRollbackOp);
}

export function isItemOsMismatch(compat: "common" | "win10_only" | "win11_only", currentBuild: number): boolean {
  const isWin11 = currentBuild >= 22000;
  if (compat === "win10_only" && isWin11) {
    return true;
  }
  if (compat === "win11_only" && !isWin11) {
    return true;
  }
  return false;
}
