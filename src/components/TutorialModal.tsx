import { Fragment, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Archive, Download, Monitor, Usb } from "lucide-react";
import { Modal } from "./Modal";

export interface TutorialModalProps {
  open: boolean;
  onClose: () => void;
}

export function TutorialModal({ open, onClose }: TutorialModalProps) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);
  const prevBtnRef = useRef<HTMLButtonElement>(null);
  const primaryBtnRef = useRef<HTMLButtonElement>(null);
  const focusRafRef = useRef<number | null>(null);

  useEffect(() => {
    if (!open) {
      setStep(0);
    }
    return () => {
      if (focusRafRef.current !== null) {
        window.cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, [open]);

  const steps = [
    {
      icon: Usb,
      stage: t("tutorial.stageBefore"),
      stageBadgeClass: "rc-badge rc-badge-acc",
      shortLabel: t("tutorial.step1Short"),
      title: t("tutorial.step1Title"),
      body: t("tutorial.step1Body"),
    },
    {
      icon: Archive,
      stage: t("tutorial.stageBefore"),
      stageBadgeClass: "rc-badge rc-badge-acc",
      shortLabel: t("tutorial.step2Short"),
      title: t("tutorial.step2Title"),
      body: t("tutorial.step2Body"),
    },
    {
      icon: Monitor,
      stage: t("tutorial.stageDuring"),
      stageBadgeClass: "rc-badge rc-badge-neutral",
      shortLabel: t("tutorial.step3Short"),
      title: t("tutorial.step3Title"),
      body: t("tutorial.step3Body"),
    },
    {
      icon: Download,
      stage: t("tutorial.stageAfter"),
      stageBadgeClass: "rc-badge rc-badge-ok",
      shortLabel: t("tutorial.step4Short"),
      title: t("tutorial.step4Title"),
      body: t("tutorial.step4Body"),
    },
  ];

  const current = steps[step];
  const Icon = current.icon;

  const handleClose = () => {
    setStep(0);
    onClose();
  };

  const handlePrev = () => {
    if (step === 0) {
      return;
    }
    const wasPrevFocused = document.activeElement === prevBtnRef.current;
    const nextStep = Math.max(0, step - 1);
    setStep(nextStep);
    if (nextStep === 0 && (wasPrevFocused || document.activeElement === document.body)) {
      if (focusRafRef.current !== null) {
        window.cancelAnimationFrame(focusRafRef.current);
      }
      focusRafRef.current = window.requestAnimationFrame(() => {
        focusRafRef.current = null;
        primaryBtnRef.current?.focus();
      });
    }
  };

  return (
    <Modal
      open={open}
      title={t("tutorial.title")}
      subtitle={t("tutorial.stepCount", { current: step + 1, total: steps.length })}
      onClose={handleClose}
      widthClass="max-w-[540px]"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <div className="flex items-center gap-1.5" aria-hidden="true">
            {steps.map((_, idx) => (
              <span
                key={idx}
                className="h-1.5 rounded-full transition-[width,background-color] duration-200"
                style={{
                  width: idx === step ? "20px" : "8px",
                  backgroundColor: idx === step ? "var(--acc-bg)" : "var(--line-control)",
                }}
              />
            ))}
          </div>
          <div className="flex items-center gap-2">
            <button
              ref={prevBtnRef}
              type="button"
              className="rc-btn"
              disabled={step === 0}
              onClick={handlePrev}
            >
              {t("tutorial.prev")}
            </button>
            {step < steps.length - 1 ? (
              <button
                ref={primaryBtnRef}
                type="button"
                className="rc-btn rc-btn-primary"
                onClick={() => setStep((prev) => Math.min(steps.length - 1, prev + 1))}
              >
                {t("tutorial.next")}
              </button>
            ) : (
              <button
                ref={primaryBtnRef}
                type="button"
                className="rc-btn rc-btn-primary"
                onClick={handleClose}
              >
                {t("tutorial.done")}
              </button>
            )}
          </div>
        </div>
      }
    >
      <div className="space-y-4 py-1">
        <nav
          className="flex items-start justify-between gap-1 rounded-[8px] border px-3 py-2.5"
          style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)" }}
          aria-label={t("tutorial.title")}
        >
          {steps.map((item, idx) => {
            const StepIcon = item.icon;
            const isActive = idx === step;
            const isCompleted = idx < step;
            return (
              <Fragment key={idx}>
                <button
                  type="button"
                  aria-current={isActive ? "step" : undefined}
                  title={item.title}
                  onClick={() => setStep(idx)}
                  className="flex min-w-0 max-w-[96px] shrink-0 cursor-pointer touch-manipulation flex-col items-center gap-1.5 rounded-[8px] px-1.5 py-1 transition-colors duration-200 hover:bg-[var(--bg-hover)]"
                >
                  <span
                    className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[8px] border transition-colors duration-200"
                    style={{
                      backgroundColor: isActive
                        ? "var(--acc-bg)"
                        : isCompleted
                          ? "var(--acc-soft)"
                          : "var(--bg-panel)",
                      borderColor: isActive
                        ? "var(--acc-bg)"
                        : isCompleted
                          ? "var(--acc-border)"
                          : "var(--line-control)",
                      color: isActive
                        ? "var(--acc-on-bg)"
                        : isCompleted
                          ? "var(--acc-fg)"
                          : "var(--ink-3)",
                    }}
                  >
                    <StepIcon size={16} aria-hidden="true" />
                  </span>
                  <span
                    className="w-full truncate text-center text-[11px] font-medium leading-tight"
                    style={{ color: isActive ? "var(--ink-1)" : "var(--ink-2)" }}
                  >
                    {item.shortLabel}
                  </span>
                </button>
                {idx < steps.length - 1 && (
                  <div
                    aria-hidden="true"
                    className="mt-[21px] h-[2px] flex-1 rounded-full transition-colors duration-200"
                    style={{
                      backgroundColor: idx < step ? "var(--acc-bg)" : "var(--line-control)",
                    }}
                  />
                )}
              </Fragment>
            );
          })}
        </nav>

        <div className="flex items-start gap-3">
          <div
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[8px]"
            style={{ backgroundColor: "var(--acc-soft)", color: "var(--acc-fg)" }}
          >
            <Icon size={20} aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1 space-y-1.5">
            <span className={current.stageBadgeClass}>{current.stage}</span>
            <h3 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
              {current.title}
            </h3>
            <p className="text-[13px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
              {current.body}
            </p>
          </div>
        </div>
      </div>
    </Modal>
  );
}
