import { useState, useRef, useEffect, useId } from "react";
import { ChevronDownIcon, CheckIcon } from "./Icons";

export interface SelectOption<T extends string | number = string> {
  value: T;
  label: string;
  sublabel?: string;
}

interface CustomSelectProps<T extends string | number> {
  value: T;
  options: SelectOption<T>[];
  onChange: (value: T) => void;
  ariaLabel?: string;
  id?: string;
  prefixLabel?: string;
  align?: "left" | "right";
  fullWidth?: boolean;
  compact?: boolean;
  disabled?: boolean;
}

export default function CustomSelect<T extends string | number>({
  value,
  options,
  onChange,
  ariaLabel,
  id,
  prefixLabel,
  align = "left",
  fullWidth = false,
  compact = false,
  disabled = false,
}: CustomSelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [openUp, setOpenUp] = useState(false);
  const [highlightIdx, setHighlightIdx] = useState(-1);
  const wrapRef = useRef<HTMLDivElement>(null);
  const generatedId = useId();
  const listboxId = `${id || generatedId}-listbox`;

  const selected = options.find((o) => o.value === value) || options[0];

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const computePlacement = () => {
    const el = wrapRef.current;
    if (!el || typeof window === "undefined") return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    setOpenUp(spaceBelow < 265 && spaceAbove > spaceBelow);
  };

  const handleToggle = () => {
    if (disabled) return;
    setOpen((prev) => {
      const next = !prev;
      if (next) {
        computePlacement();
        const curIdx = options.findIndex((o) => o.value === value);
        setHighlightIdx(curIdx >= 0 ? curIdx : 0);
      }
      return next;
    });
  };

  const handleTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        computePlacement();
        setOpen(true);
        const curIdx = options.findIndex((o) => o.value === value);
        setHighlightIdx(curIdx >= 0 ? curIdx : 0);
      } else {
        setHighlightIdx((idx) => {
          const delta = e.key === "ArrowDown" ? 1 : -1;
          return (idx + delta + options.length) % options.length;
        });
      }
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (open && highlightIdx >= 0 && options[highlightIdx]) {
        onChange(options[highlightIdx].value);
        setOpen(false);
      } else {
        handleToggle();
      }
    } else if (e.key === "Escape" && open) {
      e.preventDefault();
      setOpen(false);
    }
  };

  return (
    <div
      ref={wrapRef}
      className={`cselect ${fullWidth ? "cselect--full" : ""} ${open ? "cselect--open" : ""}`}
    >
      <button
        id={id}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-controls={listboxId}
        aria-label={ariaLabel}
        disabled={disabled}
        className={`cselect-trigger ${compact ? "cselect-trigger--compact" : ""}`}
        onClick={handleToggle}
        onKeyDown={handleTriggerKeyDown}
      >
        <span className="cselect-value">
          {prefixLabel && <span className="cselect-prefix">{prefixLabel}: </span>}
          {selected ? selected.label : ""}
        </span>
        <span className={`cselect-arrow ${open ? "cselect-arrow--rotated" : ""}`}>
          <ChevronDownIcon size={13} />
        </span>
      </button>

      {open && (
        <div
          id={listboxId}
          role="listbox"
          className={`cselect-menu ${align === "right" ? "cselect-menu--right" : ""} ${openUp ? "cselect-menu--up" : ""}`}
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isHighlighted = idx === highlightIdx;
            return (
              <button
                key={String(opt.value)}
                type="button"
                role="option"
                aria-selected={isSelected}
                className={`cselect-option ${isSelected ? "cselect-option--selected" : ""} ${
                  isHighlighted ? "cselect-option--active" : ""
                }`}
                onMouseEnter={() => setHighlightIdx(idx)}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                }}
              >
                <span className="cselect-option-main">
                  <span className="cselect-option-label">{opt.label}</span>
                  {opt.sublabel && <span className="cselect-option-sub">{opt.sublabel}</span>}
                </span>
                {isSelected && (
                  <span className="cselect-check">
                    <CheckIcon size={13} />
                  </span>
                )}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
