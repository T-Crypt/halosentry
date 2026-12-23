import { useEffect, useState, type ReactNode } from "react";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "../lib/constants";
import type { Severity } from "@shared/types";

// --- severity ---

export function SeverityPill({ severity, size = "sm" }: { severity: Severity; size?: "sm" | "xs" }) {
  const color = SEVERITY_COLOR[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium uppercase tracking-wider ${
        size === "xs" ? "px-1.5 py-px text-[9px]" : "px-2 py-0.5 text-[10px]"
      }`}
      style={{ color, borderColor: `${color}44`, backgroundColor: `${color}14` }}
    >
      <span className="size-1.5 rounded-full" style={{ backgroundColor: color }} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

export function Dot({ color, pulse = false }: { color: string; pulse?: boolean }) {
  return (
    <span className="relative inline-flex size-2">
      {pulse && <span className="pulse-ring absolute inset-0 rounded-full" style={{ backgroundColor: color, opacity: 0.5 }} />}
      <span className="relative inline-flex size-2 rounded-full" style={{ backgroundColor: color }} />
    </span>
  );
}

// --- layout primitives ---

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = "",
  bodyClassName = "",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`panel flex min-w-0 flex-col ${className}`}>
      {(title || actions) && (
        <header className="hairline flex items-center justify-between gap-3 px-4 py-3">
          <div className="min-w-0">
            {title && <h2 className="font-display truncate text-[13px] font-semibold tracking-wide text-snow">{title}</h2>}
            {subtitle && <p className="mt-0.5 truncate text-[11px] text-faint">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={`min-h-0 flex-1 ${bodyClassName || "p-4"}`}>{children}</div>
    </section>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="mono rounded border border-edge2 bg-panel2 px-1.5 py-0.5 text-[10px] text-mist">{children}</kbd>
  );
}

// --- form controls ---

export function Button({
  children,
  onClick,
  variant = "ghost",
  disabled,
  type = "button",
  className = "",
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  variant?: "primary" | "ghost" | "danger";
  disabled?: boolean;
  type?: "button" | "submit";
  className?: string;
  title?: string;
}) {
  const base =
    "inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-[12px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45";
  const styles = {
    primary: "bg-glow-cyan/15 text-glow-cyan border border-glow-cyan/30 hover:bg-glow-cyan/25",
    ghost: "border border-edge text-mist hover:border-edge2 hover:text-snow",
    danger: "border border-crit/40 text-crit hover:bg-crit/10",
  };
  return (
    <button type={type} title={title} disabled={disabled} onClick={onClick} className={`${base} ${styles[variant]} ${className}`}>
      {children}
    </button>
  );
}

export function TextInput({
  value,
  onChange,
  placeholder,
  onKeyDown,
  autoFocus,
  type = "text",
  ariaLabel,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  onKeyDown?: (e: React.KeyboardEvent) => void;
  autoFocus?: boolean;
  type?: string;
  ariaLabel?: string;
}) {
  return (
    <input
      type={type}
      value={value}
      aria-label={ariaLabel ?? placeholder}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={onKeyDown}
      placeholder={placeholder}
      autoFocus={autoFocus}
      className="w-full rounded-lg border border-edge bg-carbon px-3 py-2 text-[13px] text-snow placeholder:text-faint focus:border-glow-cyan/50 focus:outline-none"
    />
  );
}

export function Select<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
  disabled,
}: {
  value: T;
  onChange: (v: T) => void;
  options: { value: T; label: string }[];
  ariaLabel?: string;
  disabled?: boolean;
}) {
  return (
    <select
      value={value}
      aria-label={ariaLabel}
      disabled={disabled}
      onChange={(e) => onChange(e.target.value as T)}
      className="min-w-0 max-w-full rounded-lg border border-edge bg-carbon px-2.5 py-1.5 text-[12px] text-snow focus:border-glow-cyan/50 focus:outline-none disabled:opacity-50"
    >
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

// --- states ---

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`skeleton ${className}`} aria-hidden="true" />;
}

export function PanelSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-3 p-4" aria-busy="true" aria-label="Loading">
      <Skeleton className="h-4 w-1/3" />
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-3 w-full" />
      ))}
    </div>
  );
}

export function EmptyState({ title, hint, icon }: { title: string; hint?: string; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-10 text-center">
      <div className="text-faint">{icon ?? <EmptyIcon />}</div>
      <p className="text-[13px] font-medium text-mist">{title}</p>
      {hint && <p className="max-w-60 text-[11px] leading-relaxed text-faint">{hint}</p>}
    </div>
  );
}

function EmptyIcon() {
  return (
    <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round">
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
      <path d="M8 11h6" />
    </svg>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center justify-center gap-3 px-6 py-10 text-center">
      <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#ff4d6d" strokeWidth="1.4" strokeLinecap="round">
        <path d="M12 3 2.5 20h19L12 3z" />
        <path d="M12 10v4" />
        <path d="M12 17.5v.01" />
      </svg>
      <p className="max-w-72 text-[12px] text-mist">{message}</p>
      {onRetry && (
        <Button variant="ghost" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Spinner({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" className="animate-spin text-glow-cyan" aria-label="Loading">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="2.5" opacity="0.2" fill="none" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" fill="none" />
    </svg>
  );
}

// --- drawer ---

export function Drawer({
  open,
  onClose,
  title,
  children,
  width = 400,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40" role="dialog" aria-modal="true">
      <div className="absolute inset-0 bg-abyss/60 backdrop-blur-[2px]" onClick={onClose} />
      <aside
        className="absolute top-0 right-0 flex h-full w-full flex-col border-l border-edge bg-carbon shadow-2xl"
        style={{ maxWidth: width }}
      >
        <header className="hairline flex items-center justify-between gap-3 px-4 py-3">
          <div className="min-w-0 font-display text-[13px] font-semibold text-snow">{title}</div>
          <button
            onClick={onClose}
            aria-label="Close panel"
            className="rounded-md p-1 text-faint transition-colors hover:bg-panel2 hover:text-snow"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <path d="M18 6 6 18M6 6l12 12" />
            </svg>
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </aside>
    </div>
  );
}

// --- toasts ---

interface Toast {
  id: number;
  message: string;
  kind: "ok" | "err";
}

let toastSeq = 0;
const listeners = new Set<(t: Toast[]) => void>();
let toasts: Toast[] = [];

function emit() {
  for (const l of listeners) l([...toasts]);
}

export function toast(message: string, kind: "ok" | "err" = "ok") {
  const t: Toast = { id: ++toastSeq, message, kind };
  toasts = [...toasts, t];
  emit();
  setTimeout(() => {
    toasts = toasts.filter((x) => x.id !== t.id);
    emit();
  }, 3800);
}

export function ToastHost() {
  const [items, setItems] = useState<Toast[]>([]);
  useEffect(() => {
    listeners.add(setItems);
    return () => {
      listeners.delete(setItems);
    };
  }, []);
  if (items.length === 0) return null;
  return (
    <div className="fixed right-4 bottom-4 z-50 flex flex-col gap-2" aria-live="polite">
      {items.map((t) => (
        <div
          key={t.id}
          className="fade-up panel flex items-center gap-2 px-3.5 py-2.5 text-[12px]"
          style={{ borderColor: t.kind === "ok" ? "#34d39944" : "#ff4d6d44" }}
        >
          <Dot color={t.kind === "ok" ? "#34d399" : "#ff4d6d"} />
          <span className="text-snow">{t.message}</span>
        </div>
      ))}
    </div>
  );
}

// --- misc ---

export function Delta({ value, invert = false }: { value: number; invert?: boolean }) {
  if (value === 0) return <span className="mono text-[11px] text-faint">±0</span>;
  const good = invert ? value < 0 : value > 0;
  const color = good ? "#34d399" : "#ff4d6d";
  return (
    <span className="mono inline-flex items-center gap-0.5 text-[11px]" style={{ color }}>
      <svg width="10" height="10" viewBox="0 0 10 10" fill="currentColor" aria-hidden="true">
        {value > 0 ? <path d="M5 1.5 9 8H1z" /> : <path d="M5 8.5 1 2h8z" />}
      </svg>
      {Math.abs(value) > 99 ? `${Math.round(Math.abs(value))}` : value.toFixed(1).replace(/\.0$/, "")}
    </span>
  );
}

export function useDebounced<T>(value: T, delay = 250): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

/** Page controls for list endpoints that page with limit/offset. */
export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (nextOffset: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / limit));
  const page = Math.floor(offset / limit) + 1;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  return (
    <div className="flex items-center justify-between gap-3 border-t border-edge px-4 py-2.5">
      <span className="mono text-[11px] text-faint">
        {total === 0 ? "No records" : `Showing ${from}–${to} of ${total}`}
      </span>
      <div className="flex items-center gap-2">
        <Button disabled={page <= 1} onClick={() => onChange(Math.max(0, offset - limit))}>
          Previous
        </Button>
        <span className="mono text-[11px] text-mist">
          {page} / {pages}
        </span>
        <Button disabled={page >= pages} onClick={() => onChange(offset + limit)}>
          Next
        </Button>
      </div>
    </div>
  );
}