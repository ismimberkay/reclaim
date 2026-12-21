import type { MouseEvent } from "react";

export type TriState = "checked" | "indeterminate" | "unchecked";

export interface TriStateCheckboxProps {
  state: TriState;
  onChange: () => void;
  ariaLabel: string;
  disabled?: boolean;
  id?: string;
  tabIndex?: number;
}

export function TriStateCheckbox({
  state,
  onChange,
  ariaLabel,
  disabled = false,
  id,
  tabIndex,
}: TriStateCheckboxProps) {
  const ariaChecked: boolean | "mixed" =
    state === "checked" ? true : state === "indeterminate" ? "mixed" : false;

  const handleClick = (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    if (!disabled) {
      onChange();
    }
  };

  return (
    <button
      id={id}
      type="button"
      role="checkbox"
      aria-checked={ariaChecked}
      aria-label={ariaLabel}
      disabled={disabled}
      tabIndex={tabIndex}
      onClick={handleClick}
      className="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-[5px] border-0 bg-transparent p-0 transition-opacity disabled:cursor-not-allowed disabled:opacity-45"
    >
      <svg
        width="18"
        height="18"
        viewBox="0 0 18 18"
        fill="none"
        aria-hidden="true"
        className="block"
      >
        <rect
          x="1.25"
          y="1.25"
          width="15.5"
          height="15.5"
          rx="4"
          fill={state === "unchecked" ? "var(--bg-input)" : "var(--acc-bg)"}
          stroke={state === "unchecked" ? "var(--line-control)" : "var(--acc-bg)"}
          strokeWidth="1.5"
        />
        {state === "checked" && (
          <path
            d="M4.8 9.2L7.7 12L13.2 6.2"
            stroke="var(--acc-on-bg)"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}
        {state === "indeterminate" && (
          <line
            x1="5"
            y1="9"
            x2="13"
            y2="9"
            stroke="var(--acc-on-bg)"
            strokeWidth="2"
            strokeLinecap="round"
          />
        )}
      </svg>
    </button>
  );
}
