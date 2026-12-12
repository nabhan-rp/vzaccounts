import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AlertCircle, Check, ChevronDown, Search } from 'lucide-react';
import {
  DEFAULT_PHONE_COUNTRY_ISO2,
  filterPhoneCountries,
  getPhoneCountryByIso2,
  parsePhoneNumber,
  type PhoneCountry,
} from '../lib/phoneCountries';
import type { Locale } from '../lib/i18n';

export interface PhoneInputMeta {
  valid: boolean;
  country: PhoneCountry;
  e164: string;
  formattedNational: string;
  formattedInternational: string;
}

interface PhoneNumberInputProps {
  label: string;
  value: string;
  onChange: (e164OrRaw: string, meta: PhoneInputMeta) => void;
  locale: Locale;
  defaultCountryIso2?: string;
  helperText?: string;
  error?: string;
  disabled?: boolean;
  required?: boolean;
  autoFocus?: boolean;
  id?: string;
}

export function PhoneNumberInput({
  label,
  value,
  onChange,
  locale,
  defaultCountryIso2 = DEFAULT_PHONE_COUNTRY_ISO2,
  helperText,
  error,
  disabled = false,
  required = false,
  autoFocus = false,
  id,
}: PhoneNumberInputProps) {
  const autoId = useId();
  const inputId = id || autoId;
  const listboxId = `${inputId}-country-listbox`;

  const [selectedIso2, setSelectedIso2] = useState<string>(() => {
    if (value.trim()) {
      const parsed = parsePhoneNumber(value, defaultCountryIso2, { interactive: true });
      return parsed.country.iso2;
    }
    return getPhoneCountryByIso2(defaultCountryIso2).iso2;
  });

  const [displayValue, setDisplayValue] = useState<string>(() => {
    if (!value.trim()) return '';
    const parsed = parsePhoneNumber(value, defaultCountryIso2, { interactive: true });
    return parsed.formattedNational;
  });

  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [focused, setFocused] = useState(false);
  const [popoverRect, setPopoverRect] = useState<{
    top: number;
    left: number;
    width: number;
    openUpward: boolean;
  } | null>(null);

  const containerRef = useRef<HTMLDivElement>(null);
  const fieldBoxRef = useRef<HTMLDivElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const lastEmittedRef = useRef<string>(value);

  const selectedCountry = useMemo(() => getPhoneCountryByIso2(selectedIso2), [selectedIso2]);
  const filteredCountries = useMemo(
    () => filterPhoneCountries(searchQuery, locale),
    [searchQuery, locale]
  );

  // Sync external value changes (e.g. parent clearing value or setting normalized E.164 from server)
  useEffect(() => {
    if (value === lastEmittedRef.current) return;
    lastEmittedRef.current = value;
    if (!value.trim()) {
      setDisplayValue('');
      return;
    }
    const parsed = parsePhoneNumber(value, selectedIso2, { interactive: true });
    if (parsed.countryDetected && parsed.country.iso2 !== selectedIso2) {
      setSelectedIso2(parsed.country.iso2);
    }
    setDisplayValue(parsed.formattedNational);
  }, [value, selectedIso2]);

  // Measure anchor rect and close country popover on outside click or Escape key
  useEffect(() => {
    if (!dropdownOpen) {
      setPopoverRect(null);
      return;
    }
    const updatePosition = () => {
      const box = fieldBoxRef.current;
      if (!box) return;
      const rect = box.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      const openUpward = spaceBelow < 280 && rect.top > 280;
      setPopoverRect({
        top: openUpward ? rect.top - 6 : rect.bottom + 6,
        left: rect.left,
        width: rect.width,
        openUpward,
      });
    };

    updatePosition();
    const handlePointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node;
      const insideTrigger = containerRef.current?.contains(target);
      const insideDropdown = dropdownRef.current?.contains(target);
      if (!insideTrigger && !insideDropdown) {
        setDropdownOpen(false);
      }
    };
    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setDropdownOpen(false);
        inputRef.current?.focus();
      }
    };
    window.addEventListener('resize', updatePosition);
    window.addEventListener('scroll', updatePosition, true);
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('resize', updatePosition);
      window.removeEventListener('scroll', updatePosition, true);
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [dropdownOpen]);

  // Focus search input when opening country list
  useEffect(() => {
    if (dropdownOpen) {
      setSearchQuery('');
      window.setTimeout(() => {
        searchInputRef.current?.focus();
      }, 20);
    }
  }, [dropdownOpen]);

  const parsedCurrent = useMemo(
    () => parsePhoneNumber(displayValue, selectedIso2, { interactive: true }),
    [displayValue, selectedIso2]
  );

  function emitParsed(rawNext: string, iso2ToUse: string) {
    const parsed = parsePhoneNumber(rawNext, iso2ToUse, { interactive: true });
    if (parsed.countryDetected && parsed.country.iso2 !== iso2ToUse) {
      setSelectedIso2(parsed.country.iso2);
    }
    setDisplayValue(parsed.formattedNational);
    const nextValue = parsed.e164 || parsed.nationalDigits;
    lastEmittedRef.current = nextValue;
    onChange(nextValue, {
      valid: parsed.valid,
      country: parsed.country,
      e164: parsed.e164,
      formattedNational: parsed.formattedNational,
      formattedInternational: parsed.formattedInternational,
    });
  }

  function handleTextChange(e: React.ChangeEvent<HTMLInputElement>) {
    const raw = e.target.value;
    if (!raw.trim()) {
      setDisplayValue('');
      lastEmittedRef.current = '';
      onChange('', {
        valid: false,
        country: selectedCountry,
        e164: '',
        formattedNational: '',
        formattedInternational: '',
      });
      return;
    }

    // Allow user to type leading '+' directly inside the field to auto-switch country
    const trimmed = raw.trim();
    if (trimmed === '+') {
      setDisplayValue('+');
      return;
    }
    if (trimmed.startsWith('+') && trimmed.replace(/[^0-9]/g, '').length <= 3) {
      // Wait briefly while user types dial code digits like '+1' or '+62' before stripping prefix
      const digitsOnly = trimmed.replace(/[^0-9]/g, '');
      const parsed = parsePhoneNumber(trimmed, selectedIso2, { interactive: true });
      if (parsed.countryDetected && digitsOnly.length > parsed.country.dialCode.length) {
        emitParsed(trimmed, selectedIso2);
        return;
      }
      setDisplayValue(trimmed);
      return;
    }

    emitParsed(raw, selectedIso2);
  }

  function handleSelectCountry(country: PhoneCountry) {
    setSelectedIso2(country.iso2);
    setDropdownOpen(false);
    // Re-parse existing national digits under the newly selected country
    const existingDigits = displayValue.replace(/[^0-9]/g, '');
    if (existingDigits) {
      emitParsed(existingDigits, country.iso2);
    } else {
      lastEmittedRef.current = '';
      onChange('', {
        valid: false,
        country,
        e164: '',
        formattedNational: '',
        formattedInternational: '',
      });
    }
    inputRef.current?.focus();
  }

  const showInlineInvalid =
    !error &&
    displayValue.trim().length > 0 &&
    !displayValue.trim().startsWith('+') &&
    !parsedCurrent.valid &&
    parsedCurrent.reason === 'INVALID_FORMAT';

  const hasErrorState = Boolean(error) || showInlineInvalid;

  return (
    <div ref={containerRef} className="relative w-full">
      <div
        ref={fieldBoxRef}
        className={`relative flex h-[54px] w-full items-stretch rounded-[6px] border transition-colors ${
          hasErrorState
            ? 'border-[#B3261E] dark:border-[#F2B8B5]'
            : focused || dropdownOpen
              ? 'border-[#0B57D0] ring-1 ring-[#0B57D0] dark:border-[#8AB4F8] dark:ring-[#8AB4F8]'
              : 'border-[#747775] hover:border-[#1F1F1F] dark:border-[#525B6B] dark:hover:border-[#E6E9EF]'
        } bg-white dark:bg-[#1B1F27] ${disabled ? 'opacity-60' : ''}`}
      >
        {/* Floating label above top border */}
        <label
          htmlFor={inputId}
          className={`pointer-events-none absolute -top-2.5 left-3 z-10 bg-white px-1 text-xs font-medium transition-colors dark:bg-[#1B1F27] ${
            hasErrorState
              ? 'text-[#B3261E] dark:text-[#F2B8B5]'
              : focused || dropdownOpen
                ? 'text-[#0B57D0] dark:text-[#8AB4F8]'
                : 'text-[#444746] dark:text-[#A8B0BC]'
          }`}
        >
          {label}
        </label>

        {/* Country Selector Trigger (Emoji Flag + Dial Code) */}
        <button
          type="button"
          disabled={disabled}
          aria-haspopup="listbox"
          aria-expanded={dropdownOpen}
          aria-controls={listboxId}
          aria-label={
            locale === 'id'
              ? `Pilih kode negara (${selectedCountry.name.id} +${selectedCountry.dialCode})`
              : `Select country code (${selectedCountry.name.en} +${selectedCountry.dialCode})`
          }
          onClick={() => setDropdownOpen((open) => !open)}
          className="flex shrink-0 items-center gap-1.5 rounded-l-[5px] border-r border-[#E0E2E0] px-3 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F8FAFD] focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-[#0B57D0] dark:border-[#2F3643] dark:text-[#E6E9EF] dark:hover:bg-[#242A35]"
        >
          <span className="text-lg leading-none" aria-hidden="true">
            {selectedCountry.flag}
          </span>
          <span className="font-mono text-sm tabular-nums text-[#1F1F1F] dark:text-[#E6E9EF]">
            +{selectedCountry.dialCode}
          </span>
          <ChevronDown
            className={`h-3.5 w-3.5 text-[#444746] transition-transform dark:text-[#A8B0BC] ${
              dropdownOpen ? 'rotate-180' : ''
            }`}
            aria-hidden="true"
          />
        </button>

        {/* National Phone Input */}
        <input
          ref={inputRef}
          id={inputId}
          type="tel"
          inputMode="tel"
          autoComplete="tel-national"
          value={displayValue}
          onChange={handleTextChange}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          placeholder={selectedCountry.example}
          disabled={disabled}
          required={required}
          autoFocus={autoFocus}
          aria-invalid={hasErrorState ? 'true' : 'false'}
          className="min-w-0 flex-1 rounded-r-[5px] bg-transparent px-3.5 text-[16px] text-[#1F1F1F] placeholder:text-[#747775]/75 focus:outline-none dark:text-[#E6E9EF] dark:placeholder:text-[#A8B0BC]/55"
        />

        {/* Subtle inline checkmark when valid */}
        {parsedCurrent.valid && (
          <span
            aria-hidden="true"
            className="flex shrink-0 items-center pr-3 text-[#146C2E] dark:text-[#81C995]"
          >
            <Check className="h-4 w-4" />
          </span>
        )}
      </div>

      {/* Searchable Country Dropdown Popover (portaled so never clipped by card/modal overflow) */}
      {dropdownOpen &&
        popoverRect &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={dropdownRef}
            id={listboxId}
            role="listbox"
            aria-label={locale === 'id' ? 'Daftar kode negara' : 'Country dialing codes'}
            style={{
              position: 'fixed',
              top: popoverRect.top,
              left: popoverRect.left,
              width: popoverRect.width,
              transform: popoverRect.openUpward ? 'translateY(-100%)' : undefined,
            }}
            className="z-[60] overflow-hidden rounded-2xl border border-[#E0E2E0] bg-white shadow-xl dark:border-[#2F3643] dark:bg-[#1B1F27]"
          >
            <div className="border-b border-[#E0E2E0] p-2.5 dark:border-[#2F3643]">
              <div className="relative flex items-center">
                <Search
                  className="pointer-events-none absolute left-3 h-4 w-4 text-[#444746] dark:text-[#A8B0BC]"
                  aria-hidden="true"
                />
                <input
                  ref={searchInputRef}
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={
                    locale === 'id'
                      ? 'Cari negara atau kode (+62, US, +1)...'
                      : 'Search country or code (+62, US, +1)...'
                  }
                  aria-label={locale === 'id' ? 'Cari negara' : 'Search country'}
                  className="h-9 w-full rounded-lg border border-[#E0E2E0] bg-[#F8FAFD] pl-9 pr-3 text-sm text-[#1F1F1F] placeholder:text-[#747775] focus:border-[#0B57D0] focus:outline-none dark:border-[#363D4A] dark:bg-[#222833] dark:text-[#E6E9EF]"
                />
              </div>
            </div>

            <div className="max-h-60 overflow-y-auto py-1">
              {filteredCountries.length === 0 ? (
                <p className="px-4 py-3 text-center text-xs text-[#444746] dark:text-[#A8B0BC]">
                  {locale === 'id' ? 'Negara tidak ditemukan' : 'No matching country found'}
                </p>
              ) : (
                filteredCountries.map((country) => {
                  const isSelected = country.iso2 === selectedCountry.iso2;
                  return (
                    <button
                      key={country.iso2}
                      type="button"
                      role="option"
                      aria-selected={isSelected}
                      onClick={() => handleSelectCountry(country)}
                      className={`flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left text-sm transition-colors ${
                        isSelected
                          ? 'bg-[#E8F0FE] text-[#0B57D0] dark:bg-[#1A2D4A] dark:text-[#A8C7FA]'
                          : 'text-[#1F1F1F] hover:bg-[#F8FAFD] dark:text-[#E6E9EF] dark:hover:bg-[#242A35]'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2.5">
                        <span className="text-lg leading-none" aria-hidden="true">
                          {country.flag}
                        </span>
                        <span className="truncate font-medium">{country.name[locale]}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-2">
                        <span className="font-mono text-xs text-[#444746] tabular-nums dark:text-[#A8B0BC]">
                          +{country.dialCode}
                        </span>
                        {isSelected && <Check className="h-4 w-4 shrink-0" aria-hidden="true" />}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>,
          document.body
        )}

      {/* Feedback / Helper / Valid E.164 preview */}
      {error ? (
        <p role="alert" className="mt-1.5 flex items-start gap-1.5 text-xs text-[#B3261E] dark:text-[#F2B8B5]">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </p>
      ) : showInlineInvalid ? (
        <p role="alert" className="mt-1.5 flex items-start gap-1.5 text-xs text-[#B3261E] dark:text-[#F2B8B5]">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>
            {locale === 'id'
              ? `Format nomor ${selectedCountry.name.id} tidak valid. Contoh: +${selectedCountry.dialCode} ${selectedCountry.example}`
              : `Invalid ${selectedCountry.name.en} phone format. Example: +${selectedCountry.dialCode} ${selectedCountry.example}`}
          </span>
        </p>
      ) : parsedCurrent.valid ? (
        <p className="mt-1.5 flex items-center gap-1.5 text-xs text-[#146C2E] dark:text-[#81C995]">
          <span aria-hidden="true">{selectedCountry.flag}</span>
          <span className="font-mono tabular-nums">{parsedCurrent.formattedInternational}</span>
          <span className="text-[#444746] dark:text-[#A8B0BC]">
            · {selectedCountry.name[locale]}
          </span>
        </p>
      ) : helperText ? (
        <p className="mt-1.5 text-xs text-[#444746] dark:text-[#A8B0BC]">{helperText}</p>
      ) : null}
    </div>
  );
}
