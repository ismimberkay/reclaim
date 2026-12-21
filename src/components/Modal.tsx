import { useEffect, useId, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface ModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  preventEscape?: boolean;
  widthClass?: string;
  variant?: "dialog" | "drawer";
  children: ReactNode;
  footer?: ReactNode;
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const hasLayout = container.getClientRects().length > 0;
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
    if (el.closest('[inert], [aria-hidden="true"], [hidden]')) {
      return false;
    }
    if (hasLayout && el.getClientRects().length === 0) {
      return false;
    }
    let node: HTMLElement | null = el;
    while (node) {
      const style = window.getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden") {
        return false;
      }
      if (node === container) {
        break;
      }
      node = node.parentElement;
    }
    return true;
  });
}

const openModalStack: string[] = [];
const modalPortalMap = new Map<string, HTMLElement>();
const backgroundStateMap = new Map<
  HTMLElement,
  { hadInert: boolean; prevAriaHidden: string | null }
>();

function lockBackgroundElements(): void {
  if (typeof document === "undefined") {
    return;
  }
  for (const child of Array.from(document.body.children)) {
    if (
      !(child instanceof HTMLElement) ||
      child.hasAttribute("data-reclaim-modal-portal") ||
      backgroundStateMap.has(child)
    ) {
      continue;
    }
    backgroundStateMap.set(child, {
      hadInert: child.hasAttribute("inert"),
      prevAriaHidden: child.getAttribute("aria-hidden"),
    });
    child.setAttribute("inert", "");
    child.setAttribute("aria-hidden", "true");
  }
}

function unlockBackgroundElements(): void {
  for (const [el, prev] of backgroundStateMap.entries()) {
    if (!prev.hadInert) {
      el.removeAttribute("inert");
    }
    if (prev.prevAriaHidden === null) {
      el.removeAttribute("aria-hidden");
    } else {
      el.setAttribute("aria-hidden", prev.prevAriaHidden);
    }
  }
  backgroundStateMap.clear();
}

function syncModalStackDOM(): void {
  if (typeof document === "undefined") {
    return;
  }
  if (openModalStack.length === 0) {
    unlockBackgroundElements();
    for (const portal of Array.from(
      document.body.querySelectorAll<HTMLElement>('[data-reclaim-modal-portal="true"]'),
    )) {
      portal.removeAttribute("inert");
      portal.removeAttribute("aria-hidden");
    }
    return;
  }

  lockBackgroundElements();
  const topModalId = openModalStack[openModalStack.length - 1];
  openModalStack.forEach((id, idx) => {
    const portal = modalPortalMap.get(id);
    if (portal) {
      portal.style.zIndex = String(100 + idx * 10);
    }
  });

  for (const portal of Array.from(
    document.body.querySelectorAll<HTMLElement>('[data-reclaim-modal-portal="true"]'),
  )) {
    if (portal.getAttribute("data-modal-id") === topModalId) {
      portal.removeAttribute("inert");
      portal.removeAttribute("aria-hidden");
    } else {
      portal.setAttribute("inert", "");
      portal.setAttribute("aria-hidden", "true");
    }
  }
}

export function Modal({
  open,
  title,
  subtitle,
  onClose,
  preventEscape = false,
  widthClass = "max-w-[540px]",
  variant = "dialog",
  children,
  footer,
}: ModalProps) {
  const { t } = useTranslation();
  const modalId = useId();
  const titleId = useId();
  const portalRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const preventEscapeRef = useRef(preventEscape);
  preventEscapeRef.current = preventEscape;

  useEffect(() => {
    if (!open) {
      return;
    }
    previousFocusRef.current = document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;

    if (!openModalStack.includes(modalId)) {
      openModalStack.push(modalId);
    }
    if (portalRef.current) {
      modalPortalMap.set(modalId, portalRef.current);
    }
    syncModalStackDOM();

    const timer = window.requestAnimationFrame(() => {
      const container = dialogRef.current;
      if (!container) {
        return;
      }
      const body = bodyRef.current;
      const bodyFocusables = body ? getFocusableElements(body) : [];
      if (bodyFocusables.length > 0) {
        bodyFocusables[0].focus();
      } else {
        (body ?? container).focus();
      }
    });

    const handleKeyDown = (event: KeyboardEvent) => {
      if (openModalStack[openModalStack.length - 1] !== modalId) {
        return;
      }
      if (event.key === "Escape" && !preventEscapeRef.current) {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (event.key === "Tab") {
        const container = dialogRef.current;
        if (!container) {
          return;
        }
        const focusables = getFocusableElements(container);
        if (focusables.length === 0) {
          event.preventDefault();
          (bodyRef.current ?? container).focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (event.shiftKey) {
          if (!active || active === container || active === first || !container.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !container.contains(active)) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.cancelAnimationFrame(timer);
      window.removeEventListener("keydown", handleKeyDown);
      const stackIdx = openModalStack.lastIndexOf(modalId);
      if (stackIdx !== -1) {
        openModalStack.splice(stackIdx, 1);
      }
      modalPortalMap.delete(modalId);
      syncModalStackDOM();
      if (
        previousFocusRef.current?.isConnected &&
        !previousFocusRef.current.closest('[inert], [aria-hidden="true"]')
      ) {
        previousFocusRef.current.focus();
      }
    };
  }, [open, modalId]);

  if (!open) {
    return null;
  }

  const isDrawer = variant === "drawer";
  const existingStackIndex = openModalStack.indexOf(modalId);
  const stackOrder = existingStackIndex !== -1 ? existingStackIndex : openModalStack.length;

  const overlay = (
    <div
      ref={portalRef}
      data-reclaim-modal-portal="true"
      data-modal-id={modalId}
      className={`rc-animate-fade fixed inset-0 flex ${
        isDrawer ? "justify-end" : "items-center justify-center p-4"
      }`}
      style={{ backgroundColor: "var(--bg-overlay)", zIndex: 100 + stackOrder * 10 }}
      onMouseDown={(event) => {
        if (
          event.target === event.currentTarget &&
          !preventEscapeRef.current &&
          openModalStack[openModalStack.length - 1] === modalId
        ) {
          onCloseRef.current();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`flex flex-col overflow-hidden ${
          isDrawer
            ? `rc-animate-drawer h-full w-full ${widthClass} border-l`
            : `rc-animate-dialog max-h-[86dvh] w-full ${widthClass} rounded-[10px] border`
        }`}
        style={{
          backgroundColor: "var(--bg-panel)",
          borderColor: "var(--line-2)",
          boxShadow: "var(--shadow-modal)",
        }}
      >
        <div
          className="flex items-start justify-between gap-3 border-b px-4 py-3"
          style={{ borderColor: "var(--line-1)" }}
        >
          <div className="min-w-0">
            <h2 id={titleId} className="text-[15px] font-semibold" style={{ color: "var(--ink-1)" }}>
              {title}
            </h2>
            {subtitle && (
              <p className="mt-0.5 text-[12px]" style={{ color: "var(--ink-2)" }}>
                {subtitle}
              </p>
            )}
          </div>
          {!preventEscape && (
            <button
              type="button"
              onClick={onClose}
              aria-label={t("app.close")}
              className="rc-btn rc-btn-ghost h-8 w-8 min-h-8 shrink-0 p-0"
            >
              <X size={16} aria-hidden="true" />
            </button>
          )}
        </div>
        <div
          ref={bodyRef}
          tabIndex={0}
          role="region"
          aria-labelledby={titleId}
          className="rc-scroll overscroll-contain flex-1 px-4 py-3"
        >
          {children}
        </div>
        {footer && (
          <div
            className="flex items-center justify-end gap-2 border-t px-4 py-2.5"
            style={{ borderColor: "var(--line-1)", backgroundColor: "var(--bg-raised)" }}
          >
            {footer}
          </div>
        )}
      </div>
    </div>
  );

  if (typeof document === "undefined") {
    return overlay;
  }

  return createPortal(overlay, document.body);
}
