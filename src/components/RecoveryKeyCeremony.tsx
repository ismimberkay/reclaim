import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  Save,
  ShieldAlert,
  Unlock,
} from "lucide-react";
import { maskRecoveryKey, normalizeRecoveryKey, parseIpcError } from "../lib/format";
import {
  generateRecoveryKey,
  saveRecoveryCard,
  saveRecoveryCardDialog,
  validateRecoveryKeyCardPath,
} from "../lib/tauri";
import type { CardPathUnsafeReason } from "../types/reclaim";

export function extractRecoveryKeyFromText(content: string): string | null {
  const grouped = content.match(/[0-9A-HJKMNP-TV-Z]{4,6}(?:[\s-]+[0-9A-HJKMNP-TV-Z]{2,6}){6,15}/gi);
  if (grouped) {
    for (const candidate of grouped) {
      if (normalizeRecoveryKey(candidate).length === 54) {
        return candidate.trim().toUpperCase();
      }
    }
  }
  const continuous = content.match(/\b[0-9A-HJKMNP-TV-Z]{54}\b/i);
  if (continuous) {
    return continuous[0].toUpperCase();
  }
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }
    const afterColon = trimmed.includes(":")
      ? trimmed.slice(trimmed.indexOf(":") + 1).trim()
      : trimmed;
    if (
      normalizeRecoveryKey(afterColon).length === 54 &&
      /^[0-9A-HJKMNP-TV-Z\s-]+$/i.test(afterColon)
    ) {
      return afterColon.toUpperCase();
    }
  }
  return null;
}

const MAX_SENSITIVE_ITEMS_SHOWN = 5;
const CLIPBOARD_CLEAR_MS = 60_000;

export interface RecoveryKeyCeremonyProps {
  encrypt: boolean;
  onEncryptChange: (encrypt: boolean) => void;
  hasSensitiveSelected: boolean;
  sensitiveItemNames?: string[];
  unencryptedAcknowledged: boolean;
  onUnencryptedAcknowledgedChange: (ack: boolean) => void;
  backupDest: string;
  recoveryKey: string;
  keyLastFour: string;
  onKeyGenerated: (formatted: string, lastFour: string) => void;
  keyVerified: boolean;
  onKeyVerifiedChange: (verified: boolean) => void;
  copied?: boolean;
  onCopiedChange?: (copied: boolean) => void;
  savedPath?: string | null;
  onSavedPathChange?: (path: string | null) => void;
  externalSaved?: boolean;
  onExternalSavedChange?: (saved: boolean) => void;
  hasSecondSafeDrive?: boolean;
  safeDriveCount?: number;
  disabled?: boolean;
}

export function RecoveryKeyCeremony({
  encrypt,
  onEncryptChange,
  hasSensitiveSelected,
  sensitiveItemNames,
  unencryptedAcknowledged,
  onUnencryptedAcknowledgedChange,
  backupDest,
  recoveryKey,
  keyLastFour,
  onKeyGenerated,
  keyVerified,
  onKeyVerifiedChange,
  copied: controlledCopied,
  onCopiedChange,
  savedPath: controlledSavedPath,
  onSavedPathChange,
  externalSaved: controlledExternalSaved,
  onExternalSavedChange,
  hasSecondSafeDrive = true,
  safeDriveCount,
  disabled = false,
}: RecoveryKeyCeremonyProps) {
  const { t } = useTranslation();
  const verifyInputId = useId();
  const verifyPromptId = useId();
  const verifyErrorId = useId();
  const modeGroupName = useId();
  const standardModeId = useId();
  const encryptedModeId = useId();
  const riskAckId = useId();
  const wroteDownId = useId();
  const verifyInputRef = useRef<HTMLInputElement>(null);
  const genReqIdRef = useRef(0);
  const prevKeyRef = useRef(recoveryKey);
  const regeneratingRef = useRef(false);
  const savingCardRef = useRef(false);
  const lastValidatedPairRef = useRef<string | null>(null);
  const clipboardClearTimerRef = useRef<number | null>(null);
  const lastCopiedKeyRef = useRef<string | null>(null);
  const mountedRef = useRef(true);

  const [localCopied, setLocalCopied] = useState(false);
  const [localSavedPath, setLocalSavedPath] = useState<string | null>(null);
  const [localWrittenDown, setLocalWrittenDown] = useState(false);
  const copied = controlledCopied ?? localCopied;
  const savedPath = controlledSavedPath !== undefined ? controlledSavedPath : localSavedPath;
  const writtenDown = controlledExternalSaved ?? localWrittenDown;
  const setCopied = (next: boolean) => {
    if (onCopiedChange) {
      onCopiedChange(next);
    } else {
      setLocalCopied(next);
    }
  };
  const setSavedPath = (next: string | null) => {
    if (onSavedPathChange) {
      onSavedPathChange(next);
    } else {
      setLocalSavedPath(next);
    }
  };
  const setWrittenDown = (next: boolean) => {
    if (onExternalSavedChange) {
      onExternalSavedChange(next);
    } else {
      setLocalWrittenDown(next);
    }
  };
  const [cardError, setCardError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyInput, setVerifyInput] = useState("");
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [savingCard, setSavingCard] = useState(false);
  const [revealKey, setRevealKey] = useState(false);
  const [confirmRegen, setConfirmRegen] = useState(false);

  const hasSafeCopy = Boolean(savedPath) || writtenDown;
  const effectiveSafeDriveCount = safeDriveCount ?? (hasSecondSafeDrive ? 2 : 1);
  const canSaveCardToSecondDrive = effectiveSafeDriveCount >= 2;
  const modeLocked = disabled || savingCard;

  const cardReasonToMessage = (reason: CardPathUnsafeReason | string | null): string => {
    if (reason === "system_drive") {
      return t("recoveryKey.cardPathUnsafeSystem");
    }
    if (reason === "same_physical_disk_as_system") {
      return t("recoveryKey.cardPathUnsafeSameDisk");
    }
    if (reason === "inside_backup_destination") {
      return t("recoveryKey.cardPathUnsafeInsideDest");
    }
    if (reason === "invalid_extension") {
      return t("recoveryKey.cardPathUnsafeExtension", {
        defaultValue: "Recovery key card must be saved as a .txt file.",
      });
    }
    if (reason === "invalid_backup_destination") {
      return t("recoveryKey.cardPathUnsafeBackupDest", {
        defaultValue: "Select a valid backup destination drive before saving the recovery card.",
      });
    }
    if (reason === "unc_path") {
      return t("recoveryKey.cardPathUnsafeNetwork", {
        defaultValue: "Cannot save the recovery key card to a network or UNC path. Choose a local removable drive, or copy/photo/write down the key and check the box below.",
      });
    }
    return t("recoveryKey.cardPathUnsafeInvalid");
  };

  const clearClipboardTimer = () => {
    if (clipboardClearTimerRef.current !== null) {
      window.clearTimeout(clipboardClearTimerRef.current);
      clipboardClearTimerRef.current = null;
    }
  };

  const scrubCopiedKeyFromClipboard = (expectedKey: string | null) => {
    clearClipboardTimer();
    if (!expectedKey) {
      return;
    }
    if (lastCopiedKeyRef.current === expectedKey) {
      lastCopiedKeyRef.current = null;
    }
    if (
      !navigator.clipboard ||
      typeof navigator.clipboard.readText !== "function" ||
      typeof navigator.clipboard.writeText !== "function"
    ) {
      return;
    }
    void navigator.clipboard
      .readText()
      .then((current) => {
        if (current === expectedKey && typeof navigator.clipboard.writeText === "function") {
          return navigator.clipboard.writeText("");
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      scrubCopiedKeyFromClipboard(lastCopiedKeyRef.current);
    };
  }, []);

  useEffect(() => {
    if (prevKeyRef.current !== recoveryKey) {
      prevKeyRef.current = recoveryKey;
      genReqIdRef.current += 1;
      scrubCopiedKeyFromClipboard(lastCopiedKeyRef.current);
    }
  }, [recoveryKey]);

  useEffect(() => {
    if (disabled || !encrypt) {
      genReqIdRef.current += 1;
      setBusy(false);
      return;
    }
    if (recoveryKey) {
      return;
    }
    const reqId = ++genReqIdRef.current;
    setBusy(true);
    setCardError(null);
    setVerifyError(null);
    void generateRecoveryKey()
      .then((next) => {
        if (!mountedRef.current || reqId !== genReqIdRef.current) {
          return;
        }
        prevKeyRef.current = next.formatted;
        onKeyGenerated(next.formatted, next.last_four);
        setCopied(false);
        setSavedPath(null);
        setWrittenDown(false);
        setRevealKey(false);
        setConfirmRegen(false);
        setVerifying(false);
        setVerifyInput("");
        onKeyVerifiedChange(false);
      })
      .catch((err) => {
        if (mountedRef.current && reqId === genReqIdRef.current) {
          setCardError(parseIpcError(err).message);
        }
      })
      .finally(() => {
        if (mountedRef.current && reqId === genReqIdRef.current) {
          setBusy(false);
        }
      });
    return () => {
      if (genReqIdRef.current === reqId) {
        genReqIdRef.current += 1;
      }
      if (mountedRef.current) {
        setBusy(false);
      }
    };
  }, [disabled, encrypt, recoveryKey]);

  useEffect(() => {
    if (!savedPath) {
      lastValidatedPairRef.current = null;
      return;
    }
    const pairKey = `${savedPath}\0${backupDest}`;
    if (lastValidatedPairRef.current === pairKey) {
      return;
    }
    let cancelled = false;
    void validateRecoveryKeyCardPath(savedPath, backupDest)
      .then((validation) => {
        if (cancelled || !mountedRef.current) {
          return;
        }
        if (!validation.safe) {
          lastValidatedPairRef.current = null;
          setSavedPath(null);
          setCardError(cardReasonToMessage(validation.reason));
          if (!writtenDown) {
            setVerifying(false);
            onKeyVerifiedChange(false);
          }
        } else {
          lastValidatedPairRef.current = pairKey;
        }
      })
      .catch((err) => {
        if (!cancelled && mountedRef.current) {
          lastValidatedPairRef.current = null;
          setSavedPath(null);
          setCardError(parseIpcError(err).message);
          if (!writtenDown) {
            setVerifying(false);
            onKeyVerifiedChange(false);
          }
        }
      });
    return () => {
      cancelled = true;
    };
  }, [backupDest, savedPath, writtenDown]);

  useEffect(() => {
    if (verifying && !keyVerified && !disabled) {
      verifyInputRef.current?.focus();
    }
  }, [verifying, keyVerified, disabled]);

  const handleRegenerate = async () => {
    if (disabled || regeneratingRef.current || busy || savingCardRef.current) {
      return;
    }
    scrubCopiedKeyFromClipboard(lastCopiedKeyRef.current);
    regeneratingRef.current = true;
    const reqId = ++genReqIdRef.current;
    setBusy(true);
    setCardError(null);
    setVerifyError(null);
    try {
      const next = await generateRecoveryKey();
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      prevKeyRef.current = next.formatted;
      onKeyGenerated(next.formatted, next.last_four);
      setCopied(false);
      setSavedPath(null);
      setWrittenDown(false);
      setRevealKey(false);
      setConfirmRegen(false);
      setVerifying(false);
      setVerifyInput("");
      onKeyVerifiedChange(false);
    } catch (err) {
      if (mountedRef.current && reqId === genReqIdRef.current) {
        setCardError(parseIpcError(err).message);
      }
    } finally {
      regeneratingRef.current = false;
      if (mountedRef.current && reqId === genReqIdRef.current) {
        setBusy(false);
      }
    }
  };

  const handleCopy = async () => {
    if (disabled || !recoveryKey || savingCardRef.current || busy) {
      return;
    }
    const reqId = genReqIdRef.current;
    const keySnapshot = recoveryKey;
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      setCopied(false);
      setCardError(t("recoveryKey.copyFailed"));
      return;
    }
    try {
      await navigator.clipboard.writeText(keySnapshot);
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      setCopied(true);
      setCardError(null);
      lastCopiedKeyRef.current = keySnapshot;
      clearClipboardTimer();
      clipboardClearTimerRef.current = window.setTimeout(() => {
        clipboardClearTimerRef.current = null;
        if (lastCopiedKeyRef.current === keySnapshot) {
          lastCopiedKeyRef.current = null;
        }
        if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
          return;
        }
        void navigator.clipboard
          .readText()
          .then((current) => {
            if (current === keySnapshot && typeof navigator.clipboard.writeText === "function") {
              return navigator.clipboard.writeText("").then(() => {
                if (mountedRef.current && reqId === genReqIdRef.current) {
                  setCopied(false);
                }
              });
            }
          })
          .catch(() => {});
      }, CLIPBOARD_CLEAR_MS);
    } catch {
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      setCopied(false);
      setCardError(t("recoveryKey.copyFailed"));
    }
  };

  const handleSaveCard = async () => {
    if (disabled || !recoveryKey || !canSaveCardToSecondDrive || savingCardRef.current || busy) {
      return;
    }
    const reqId = genReqIdRef.current;
    const keySnapshot = recoveryKey;
    const destSnapshot = backupDest;
    savingCardRef.current = true;
    setSavingCard(true);
    setCardError(null);
    try {
      const picked = await saveRecoveryCardDialog(
        "Reclaim_Recovery_Key.txt",
        t("recoveryKey.textFileFilter"),
      );
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      if (!picked) {
        return;
      }
      const validation = await validateRecoveryKeyCardPath(picked, destSnapshot);
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      if (!validation.safe) {
        setCardError(cardReasonToMessage(validation.reason));
        return;
      }
      const saved = await saveRecoveryCard({
        cardPath: picked,
        backupDest: destSnapshot,
        recoveryKey: keySnapshot,
        allowSystemDisk: false,
      });
      if (!mountedRef.current || reqId !== genReqIdRef.current) {
        return;
      }
      lastValidatedPairRef.current = `${saved.saved_path}\0${destSnapshot}`;
      setSavedPath(saved.saved_path);
    } catch (err) {
      if (mountedRef.current && reqId === genReqIdRef.current) {
        setCardError(parseIpcError(err).message);
      }
    } finally {
      savingCardRef.current = false;
      if (mountedRef.current) {
        setSavingCard(false);
      }
    }
  };

  const handleBeginVerify = () => {
    if (disabled || savingCardRef.current || busy || !hasSafeCopy) {
      return;
    }
    setVerifying(true);
    setVerifyInput("");
    setVerifyError(null);
  };

  const handleSubmitVerify = () => {
    if (disabled || savingCardRef.current || busy) {
      return;
    }
    const normalizedAttempt = normalizeRecoveryKey(verifyInput);
    const normalizedExpected = normalizeRecoveryKey(keyLastFour);
    if (normalizedAttempt.length === 4 && normalizedAttempt === normalizedExpected) {
      setVerifyError(null);
      setVerifying(false);
      setRevealKey(false);
      onKeyVerifiedChange(true);
      return;
    }
    setVerifyError(t("recoveryKey.verifyMismatch"));
    onKeyVerifiedChange(false);
  };

  const handleRegenerateRequest = () => {
    if (disabled || busy || savingCardRef.current) {
      return;
    }
    if (keyVerified || Boolean(savedPath)) {
      setConfirmRegen(true);
      return;
    }
    void handleRegenerate();
  };

  const isMasked = verifying || (keyVerified && !revealKey);
  const displayKey = isMasked ? maskRecoveryKey(recoveryKey) : recoveryKey;

  return (
    <section className="rc-panel p-3.5" aria-label={t("recoveryKey.title")}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <KeyRound size={16} aria-hidden="true" style={{ color: "var(--acc-fg)" }} />
          <h3 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
            {t("recoveryKey.title")}
          </h3>
        </div>
        {encrypt && keyVerified && (
          <span className="rc-badge rc-badge-ok">
            <CheckCircle2 size={12} aria-hidden="true" />
            {t("recoveryKey.verifiedBadge")}
          </span>
        )}
      </div>

      <fieldset disabled={modeLocked} className="mt-2.5 border-0 p-0">
        <legend className="sr-only">{t("recoveryKey.modeGroupLabel")}</legend>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label
            htmlFor={standardModeId}
            className={`flex items-start gap-2.5 rounded-[8px] border p-3 transition-colors ${
              modeLocked ? "cursor-not-allowed opacity-60" : "cursor-pointer"
            }`}
            style={{
              backgroundColor: !encrypt ? "var(--acc-soft)" : "var(--bg-raised)",
              borderColor: !encrypt ? "var(--acc-border)" : "var(--line-1)",
            }}
          >
            <input
              id={standardModeId}
              name={modeGroupName}
              type="radio"
              disabled={modeLocked}
              checked={!encrypt}
              onChange={() => {
                if (disabled || savingCardRef.current) {
                  return;
                }
                scrubCopiedKeyFromClipboard(lastCopiedKeyRef.current);
                genReqIdRef.current += 1;
                onEncryptChange(false);
                setVerifying(false);
                setVerifyError(null);
                setRevealKey(false);
                setConfirmRegen(false);
              }}
              className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--acc-bg)]"
            />
            <span className="min-w-0 flex-1 space-y-0.5">
              <span className="flex flex-wrap items-center gap-1.5 text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                <Unlock
                  size={14}
                  aria-hidden="true"
                  className="shrink-0"
                  style={{ color: !encrypt ? "var(--acc-fg)" : "var(--ink-2)" }}
                />
                <span>{t("recoveryKey.modeStandardTitle")}</span>
              </span>
              <span className="block text-[12px] leading-snug" style={{ color: "var(--ink-2)" }}>
                {t("recoveryKey.modeStandardDesc")}
              </span>
            </span>
          </label>

          <label
            htmlFor={encryptedModeId}
            className={`flex items-start gap-2.5 rounded-[8px] border p-3 transition-colors ${
              modeLocked ? "cursor-not-allowed opacity-60" : "cursor-pointer"
            }`}
            style={{
              backgroundColor: encrypt ? "var(--acc-soft)" : "var(--bg-raised)",
              borderColor: encrypt ? "var(--acc-border)" : "var(--line-1)",
            }}
          >
            <input
              id={encryptedModeId}
              name={modeGroupName}
              type="radio"
              disabled={modeLocked}
              checked={encrypt}
              onChange={() => {
                if (disabled || savingCardRef.current) {
                  return;
                }
                onEncryptChange(true);
              }}
              className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--acc-bg)]"
            />
            <span className="min-w-0 flex-1 space-y-0.5">
              <span className="flex flex-wrap items-center gap-1.5 text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                <Lock
                  size={14}
                  aria-hidden="true"
                  className="shrink-0"
                  style={{ color: encrypt ? "var(--acc-fg)" : "var(--ink-2)" }}
                />
                <span>{t("recoveryKey.modeEncryptedTitle")}</span>
                {hasSensitiveSelected && (
                  <span className="rc-badge rc-badge-warn">
                    {t("recoveryKey.recommendedBadge")}
                  </span>
                )}
              </span>
              <span className="block text-[12px] leading-snug" style={{ color: "var(--ink-2)" }}>
                {t("recoveryKey.modeEncryptedDesc")}
              </span>
            </span>
          </label>
        </div>
      </fieldset>

      {!encrypt && hasSensitiveSelected && (
        <div
          role="alert"
          className="mt-3 rounded-[8px] border p-3"
          style={{
            backgroundColor: "var(--warn-soft)",
            borderColor: "var(--warn-border)",
          }}
        >
          <div className="flex items-start gap-2">
            <ShieldAlert
              size={16}
              aria-hidden="true"
              className="mt-0.5 shrink-0"
              style={{ color: "var(--warn-fg)" }}
            />
            <div className="min-w-0 flex-1 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[12.5px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                  {t("recoveryKey.sensitiveWarningTitle")}
                </div>
                <button
                  type="button"
                  disabled={modeLocked}
                  className="rc-btn rc-btn-soft-acc rc-btn-xs shrink-0"
                  onClick={() => {
                    if (disabled || savingCardRef.current) {
                      return;
                    }
                    onEncryptChange(true);
                  }}
                >
                  <Lock size={12} aria-hidden="true" />
                  {t("recoveryKey.switchToEncryptedBtn")}
                </button>
              </div>
              <p className="text-[12px]" style={{ color: "var(--ink-1)" }}>
                {t("recoveryKey.sensitiveWarningBody")}
              </p>
              {sensitiveItemNames && sensitiveItemNames.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[12px] font-medium" style={{ color: "var(--ink-1)" }}>
                    {t("recoveryKey.sensitiveItemsHeading")}
                  </div>
                  <ul
                    className="flex flex-wrap gap-1.5"
                    aria-label={t("recoveryKey.sensitiveItemsHeading")}
                  >
                    {sensitiveItemNames.slice(0, MAX_SENSITIVE_ITEMS_SHOWN).map((name) => (
                      <li key={name} className="rc-badge rc-badge-neutral">
                        {name}
                      </li>
                    ))}
                    {sensitiveItemNames.length > MAX_SENSITIVE_ITEMS_SHOWN && (
                      <li className="rc-badge rc-badge-warn">
                        {t("recoveryKey.sensitiveItemsMore", {
                          count: sensitiveItemNames.length - MAX_SENSITIVE_ITEMS_SHOWN,
                        })}
                      </li>
                    )}
                  </ul>
                </div>
              )}
              <label
                htmlFor={riskAckId}
                className={`flex items-center gap-2 pt-0.5 text-[12.5px] font-medium ${
                  modeLocked ? "cursor-not-allowed opacity-60" : "cursor-pointer"
                }`}
                style={{ color: "var(--ink-1)" }}
              >
                <input
                  id={riskAckId}
                  type="checkbox"
                  disabled={modeLocked}
                  checked={unencryptedAcknowledged}
                  onChange={(event) => {
                    if (disabled || savingCardRef.current) {
                      return;
                    }
                    onUnencryptedAcknowledgedChange(event.target.checked);
                  }}
                  className="h-4 w-4 accent-[var(--acc-bg)]"
                />
                <span>{t("recoveryKey.unencryptedAck")}</span>
              </label>
            </div>
          </div>
        </div>
      )}

      {encrypt && (
        <div className="mt-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
              {t("recoveryKey.keyLabel")}
            </span>
            <button
              type="button"
              className="rc-btn rc-btn-sm"
              disabled={disabled || busy || savingCard}
              onClick={handleRegenerateRequest}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {t("recoveryKey.generateBtn")}
            </button>
          </div>

          {confirmRegen && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 rounded-[7px] border px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--warn-soft)",
                borderColor: "var(--warn-border)",
                color: "var(--ink-1)",
              }}
            >
              <span>{t("recoveryKey.regenerateConfirm")}</span>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  className="rc-btn rc-btn-xs"
                  disabled={disabled || busy || savingCard}
                  onClick={() => setConfirmRegen(false)}
                >
                  {t("app.cancel")}
                </button>
                <button
                  type="button"
                  className="rc-btn rc-btn-err rc-btn-xs"
                  disabled={disabled || busy || savingCard}
                  onClick={() => void handleRegenerate()}
                >
                  {t("recoveryKey.regenerateConfirmCta")}
                </button>
              </div>
            </div>
          )}

          <div
            data-testid="recovery-key-display"
            className={`font-mono-code ${isMasked ? "select-none" : "select-all"} rounded-[7px] border px-3 py-2.5 text-[13px] tracking-[0.04em] break-all`}
            style={{
              backgroundColor: "var(--bg-input)",
              borderColor: "var(--line-2)",
              color: "var(--ink-1)",
            }}
          >
            {displayKey || "…"}
          </div>

          <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
            {t("recoveryKey.keyHint")}
          </p>

          {!canSaveCardToSecondDrive && !savedPath && !keyVerified && !verifying && (
            <div
              role="status"
              className="rounded-[7px] border px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg-raised)",
                borderColor: "var(--line-1)",
                color: "var(--ink-2)",
              }}
            >
              {effectiveSafeDriveCount === 0
                ? t("recoveryKey.noSafeDriveHint", {
                    defaultValue:
                      "No external drive is attached, so the recovery card cannot be saved to C:. Plug in a USB drive, or copy, photograph, or write down the key and check the box below.",
                  })
                : t("recoveryKey.singleUsbHint", {
                    defaultValue:
                      "Only one backup drive is attached, so the recovery card cannot be saved on it or on C:. Take a photo on your phone, write it down, or paste it into your cloud notes, then check the box below.",
                  })}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="rc-btn"
              disabled={disabled || busy || savingCard || !recoveryKey || verifying}
              onClick={() => void handleCopy()}
            >
              {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              {copied ? t("recoveryKey.copied") : t("recoveryKey.copyBtn")}
            </button>

            <button
              type="button"
              className="rc-btn"
              disabled={
                disabled ||
                busy ||
                savingCard ||
                !recoveryKey ||
                verifying ||
                !canSaveCardToSecondDrive
              }
              title={
                !canSaveCardToSecondDrive
                  ? t("recoveryKey.saveCardNeedsSecondDrive", {
                      defaultValue:
                        "Connect a second USB or external drive to save the recovery card as a file.",
                    })
                  : undefined
              }
              onClick={() => void handleSaveCard()}
            >
              <Save size={14} aria-hidden="true" />
              {t("recoveryKey.saveCardBtn")}
            </button>

            {(verifying || keyVerified) && (
              <button
                type="button"
                className="rc-btn ms-auto"
                disabled={disabled || busy || savingCard}
                aria-pressed={keyVerified ? revealKey : undefined}
                onClick={() => {
                  if (disabled || busy || savingCardRef.current) {
                    return;
                  }
                  if (verifying) {
                    setVerifying(false);
                    setVerifyError(null);
                  } else {
                    setRevealKey((prev) => !prev);
                  }
                }}
              >
                {keyVerified && revealKey ? (
                  <EyeOff size={14} aria-hidden="true" />
                ) : (
                  <Eye size={14} aria-hidden="true" />
                )}
                {keyVerified && revealKey ? t("recoveryKey.hideKey") : t("recoveryKey.revealAgain")}
              </button>
            )}
          </div>

          {copied && !savedPath && !keyVerified && !verifying && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-2 rounded-[7px] border px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--warn-soft)",
                borderColor: "var(--warn-border)",
                color: "var(--ink-1)",
              }}
            >
              <AlertTriangle
                size={15}
                aria-hidden="true"
                className="mt-0.5 shrink-0"
                style={{ color: "var(--warn-fg)" }}
              />
              <div className="space-y-0.5">
                <div className="font-semibold" style={{ color: "var(--warn-fg)" }}>
                  {t("recoveryKey.clipboardWarningTitle")}
                </div>
                <p>{t("recoveryKey.clipboardWarningBody")}</p>
              </div>
            </div>
          )}

          {savedPath && (
            <div className="text-[12px]" style={{ color: "var(--ok-fg)" }}>
              {t("recoveryKey.cardSaved", { path: savedPath })}
            </div>
          )}

          {cardError && (
            <div
              role="alert"
              className="flex items-center gap-2 rounded-[6px] border px-2.5 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--err-soft)",
                borderColor: "var(--err-border)",
                color: "var(--err-fg)",
              }}
            >
              <AlertTriangle size={14} aria-hidden="true" className="shrink-0" />
              <span>{cardError}</span>
            </div>
          )}

          {!keyVerified && !verifying && (
            <div className="flex flex-wrap items-center justify-between gap-2.5 pt-0.5">
              {!savedPath ? (
                <div className="min-w-0 flex-1 space-y-1">
                  {!hasSafeCopy && (
                    <p className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                      {t("recoveryKey.unlockVerifyHint")}
                    </p>
                  )}
                  <label
                    htmlFor={wroteDownId}
                    className={`inline-flex items-center gap-2 text-[12px] ${
                      disabled || busy || savingCard
                        ? "cursor-not-allowed opacity-60"
                        : "cursor-pointer"
                    }`}
                    style={{ color: "var(--ink-1)" }}
                  >
                    <input
                      id={wroteDownId}
                      type="checkbox"
                      disabled={disabled || busy || savingCard}
                      checked={writtenDown}
                      onChange={(event) => {
                        if (disabled || busy || savingCardRef.current) {
                          return;
                        }
                        setWrittenDown(event.target.checked);
                      }}
                      className="h-4 w-4 shrink-0 accent-[var(--acc-bg)]"
                    />
                    <span>{t("recoveryKey.wroteItDownLabel")}</span>
                  </label>
                </div>
              ) : (
                <span />
              )}

              <button
                type="button"
                className="rc-btn rc-btn-soft-acc shrink-0"
                disabled={disabled || busy || savingCard || !hasSafeCopy}
                onClick={handleBeginVerify}
              >
                {t("recoveryKey.beginVerifyBtn")}
              </button>
            </div>
          )}

          {verifying && !keyVerified && (
            <div
              className="rounded-[8px] border p-3 space-y-2"
              style={{
                backgroundColor: "var(--bg-raised)",
                borderColor: "var(--line-2)",
              }}
            >
              <p
                id={verifyPromptId}
                className="text-[12px]"
                style={{ color: "var(--ink-2)" }}
              >
                {t("recoveryKey.verifyPrompt")}
              </p>
              <label
                htmlFor={verifyInputId}
                className="block text-[12.5px] font-medium"
                style={{ color: "var(--ink-1)" }}
              >
                {t("recoveryKey.verifyInputLabel")}
              </label>
              <div className="flex items-center gap-2">
                <input
                  ref={verifyInputRef}
                  id={verifyInputId}
                  type="text"
                  disabled={disabled || busy || savingCard}
                  aria-describedby={
                    verifyError ? `${verifyPromptId} ${verifyErrorId}` : verifyPromptId
                  }
                  value={verifyInput}
                  onChange={(event) => {
                    if (disabled || busy || savingCardRef.current) {
                      return;
                    }
                    setVerifyInput(event.target.value);
                    setVerifyError(null);
                  }}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") {
                      event.preventDefault();
                      handleSubmitVerify();
                    }
                  }}
                  maxLength={6}
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={Boolean(verifyError)}
                  className="rc-input font-mono-code max-w-[160px] uppercase tracking-[0.12em]"
                />
                <button
                  type="button"
                  className="rc-btn rc-btn-primary"
                  disabled={disabled || busy || savingCard}
                  onClick={handleSubmitVerify}
                >
                  {t("recoveryKey.verifySubmit")}
                </button>
              </div>
              {verifyError && (
                <div
                  id={verifyErrorId}
                  role="alert"
                  className="text-[12px] font-medium"
                  style={{ color: "var(--err-fg)" }}
                >
                  {verifyError}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
