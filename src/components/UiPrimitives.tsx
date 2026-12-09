import React, { useId } from 'react';
import { AlertCircle, ChevronDown, X } from 'lucide-react';

export function VzLogo({ size = 44 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect width="64" height="64" rx="16" fill="#0B0D11" />
      <path d="M16 20L27 44L38 20H32.5L27 33.2L21.5 20H16Z" fill="#FFFFFF" />
      <path
        d="M36 24H48L36 44H48"
        stroke="#3B82F6"
        strokeWidth="4.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

interface FloatingInputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label: string;
  error?: string;
  helperText?: string;
  suffix?: string;
}

export function FloatingInput({
  label,
  error,
  helperText,
  suffix,
  className = '',
  id,
  ...props
}: FloatingInputProps) {
  const autoId = useId();
  const inputId = id || autoId;

  return (
    <div className="w-full">
      <div className="vz-field">
        <input
          id={inputId}
          placeholder=" "
          aria-invalid={error ? 'true' : 'false'}
          className={`vz-field-input ${suffix ? 'pr-24' : ''} ${className}`}
          {...props}
        />
        <label htmlFor={inputId} className="vz-field-label">
          {label}
        </label>
        {suffix && (
          <span className="pointer-events-none absolute right-4 top-1/2 -translate-y-1/2 text-sm font-medium text-[#444746]">
            {suffix}
          </span>
        )}
      </div>
      {error && (
        <p role="alert" className="mt-1.5 flex items-start gap-1.5 text-xs text-[#B3261E]">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </p>
      )}
      {!error && helperText && (
        <p className="mt-1.5 text-xs text-[#444746]">{helperText}</p>
      )}
    </div>
  );
}

interface FloatingSelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  error?: string;
  options: Array<{ value: string; label: string }>;
}

export function FloatingSelect({
  label,
  error,
  options,
  value,
  id,
  className = '',
  ...props
}: FloatingSelectProps) {
  const autoId = useId();
  const selectId = id || autoId;
  const hasValue = Boolean(value);

  return (
    <div className="w-full">
      <div className="vz-field">
        <select
          id={selectId}
          value={value}
          aria-invalid={error ? 'true' : 'false'}
          className={`vz-field-input appearance-none pr-10 ${!hasValue ? 'text-transparent' : ''} ${className}`}
          {...props}
        >
          <option value="" disabled hidden />
          {options.map((opt) => (
            <option key={opt.value} value={opt.value} className="text-[#1F1F1F]">
              {opt.label}
            </option>
          ))}
        </select>
        <label
          htmlFor={selectId}
          data-floated={hasValue ? 'true' : 'false'}
          className="vz-field-label"
        >
          {label}
        </label>
        <ChevronDown
          aria-hidden="true"
          className="pointer-events-none absolute right-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#444746]"
        />
      </div>
      {error && (
        <p role="alert" className="mt-1.5 flex items-start gap-1.5 text-xs text-[#B3261E]">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </p>
      )}
    </div>
  );
}

export function PrimaryButton({
  children,
  className = '',
  disabled,
  loading,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { loading?: boolean }) {
  return (
    <button
      disabled={disabled || loading}
      className={`inline-flex min-h-[40px] items-center justify-center rounded-full bg-[#0B57D0] px-6 py-2.5 text-sm font-medium text-white whitespace-nowrap shrink-0 transition-colors hover:bg-[#0842A0] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0B57D0] disabled:cursor-not-allowed disabled:opacity-60 ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function TextButton({
  children,
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-[40px] items-center justify-center rounded-full px-4 py-2 text-sm font-medium text-[#0B57D0] whitespace-nowrap shrink-0 transition-colors hover:bg-[#E8F0FE] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0B57D0] disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function AccountChip({
  label,
  initials,
  onClick,
  ariaLabel,
}: {
  label: string;
  initials: string;
  onClick?: () => void;
  ariaLabel?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={ariaLabel || label}
      className="mt-4 inline-flex max-w-full items-center gap-2 rounded-full border border-[#C4C7C5] bg-white py-1 pl-1.5 pr-3 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0B57D0]"
    >
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[#0B57D0] text-xs font-semibold text-white">
        {initials}
      </span>
      <span className="truncate">{label}</span>
      {onClick && <ChevronDown className="h-4 w-4 shrink-0 text-[#444746]" />}
    </button>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex items-start gap-2.5 rounded-xl border border-[#F2B8B5] bg-[#FCEEEE] px-3.5 py-2.5 text-sm text-[#8C1D18]"
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

export function ModalDialog({
  open,
  title,
  onClose,
  children,
  maxWidth = 'max-w-[500px]',
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  maxWidth?: string;
}) {
  if (!open) return null;
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="vz-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-[1px]"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`w-full ${maxWidth} max-h-[88vh] overflow-y-auto rounded-[28px] bg-white p-6 shadow-xl sm:p-7`}
      >
        <div className="mb-4 flex items-start justify-between gap-4">
          <h2 id="vz-modal-title" className="font-display text-[22px] font-medium text-[#1F1F1F]">
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup dialog"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-[#444746] transition-colors hover:bg-[#F0F4F9]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
