import React, { useState } from 'react';
import { ChevronDown, ExternalLink, Monitor, Moon, Sun } from 'lucide-react';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { useTheme } from '../lib/ThemeContext';
import type { ThemeMode } from '../lib/theme';
import { ModalDialog, TextButton, VzLogo } from './UiPrimitives';

interface AuthShellProps {
  locale: Locale;
  onLocaleChange: (next: Locale) => void;
  title: string;
  subtitle?: string;
  leftExtra?: React.ReactNode;
  loading?: boolean;
  children: React.ReactNode;
}

export function AuthShell({
  locale,
  onLocaleChange,
  title,
  subtitle,
  leftExtra,
  loading = false,
  children,
}: AuthShellProps) {
  const t = DICTIONARY[locale];
  const { themeMode, setThemeMode } = useTheme();
  const [legalModal, setLegalModal] = useState<'privacy' | 'terms' | null>(null);

  const themeOptions: Array<{ mode: ThemeMode; label: string; icon: React.ReactNode }> = [
    { mode: 'light', label: t.themeLight, icon: <Sun className="h-3.5 w-3.5" aria-hidden="true" /> },
    { mode: 'dark', label: t.themeDark, icon: <Moon className="h-3.5 w-3.5" aria-hidden="true" /> },
    { mode: 'system', label: t.themeSystem, icon: <Monitor className="h-3.5 w-3.5" aria-hidden="true" /> },
  ];

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#F0F4F9] px-4 py-6 sm:px-6 sm:py-10">
      <div className="w-full max-w-[1040px]">
        <main className="relative overflow-hidden rounded-[28px] bg-white px-6 py-8 sm:px-10 sm:py-10">
          {loading && (
            <div
              aria-hidden="true"
              className="absolute inset-x-0 top-0 h-1 overflow-hidden bg-[#D3E3FD]"
            >
              <div className="h-full w-1/3 animate-pulse bg-[#0B57D0]" />
            </div>
          )}

          <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:gap-12">
            {/* Left column: VZ brand mark, display heading, subtitle, optional account chip */}
            <div className="lg:col-span-5">
              <VzLogo size={46} />
              <h1 className="mt-6 font-display text-[30px] leading-[1.2] font-medium tracking-[-0.015em] text-[#1F1F1F] sm:text-[36px] [text-wrap:balance]">
                {title}
              </h1>
              {subtitle && (
                <p className="mt-3 text-[15px] leading-relaxed text-[#444746]">
                  {subtitle}
                </p>
              )}
              {leftExtra}
            </div>

            {/* Right column: Active form / interaction step */}
            <div className="flex flex-col justify-between lg:col-span-7 lg:pt-10">
              {children}
            </div>
          </div>
        </main>

        {/* Bottom footer matching Google Accounts rhythm + Light/Dark/System toggle */}
        <footer className="mt-4 flex flex-col items-start justify-between gap-3 px-2 text-xs text-[#444746] sm:flex-row sm:items-center">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative inline-flex items-center">
              <label htmlFor="vz-locale-select" className="sr-only">
                Bahasa / Language
              </label>
              <select
                id="vz-locale-select"
                value={locale}
                onChange={(e) => onLocaleChange(e.target.value as Locale)}
                className="appearance-none rounded-lg bg-transparent py-1.5 pl-2.5 pr-8 text-xs font-medium text-[#1F1F1F] transition-colors hover:bg-[#E1E5EA] focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
              >
                <option value="id">Indonesia</option>
                <option value="en">English</option>
              </select>
              <ChevronDown
                aria-hidden="true"
                className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[#444746]"
              />
            </div>

            <div
              role="radiogroup"
              aria-label={t.themeLabel}
              className="inline-flex items-center gap-0.5 rounded-full border border-[#D4D8DD] bg-white/80 p-0.5 dark:border-[#2F3643] dark:bg-[#1B1F27]"
            >
              {themeOptions.map((opt) => {
                const active = themeMode === opt.mode;
                return (
                  <button
                    key={opt.mode}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    aria-label={`${t.themeLabel}: ${opt.label}`}
                    title={opt.label}
                    onClick={() => setThemeMode(opt.mode)}
                    className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition-colors focus-visible:outline-2 focus-visible:outline-[#0B57D0] ${
                      active
                        ? 'bg-[#E8F0FE] text-[#0B57D0] dark:bg-[#1A2D4A] dark:text-[#A8C7FA]'
                        : 'text-[#444746] hover:bg-[#F0F4F9] hover:text-[#1F1F1F] dark:text-[#A8B0BC] dark:hover:bg-[#242A35] dark:hover:text-[#E6E9EF]'
                    }`}
                  >
                    {opt.icon}
                    <span>{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <nav aria-label="Footer links" className="flex items-center gap-1 sm:gap-2">
            <a
              href="https://support.vz.gay"
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-lg px-2.5 py-1.5 font-medium text-[#444746] transition-colors hover:bg-[#E1E5EA] hover:text-[#1F1F1F]"
            >
              {t.footerHelp}
            </a>
            <button
              type="button"
              onClick={() => setLegalModal('privacy')}
              className="rounded-lg px-2.5 py-1.5 font-medium text-[#444746] transition-colors hover:bg-[#E1E5EA] hover:text-[#1F1F1F]"
            >
              {t.footerPrivacy}
            </button>
            <button
              type="button"
              onClick={() => setLegalModal('terms')}
              className="rounded-lg px-2.5 py-1.5 font-medium text-[#444746] transition-colors hover:bg-[#E1E5EA] hover:text-[#1F1F1F]"
            >
              {t.footerTerms}
            </button>
          </nav>
        </footer>
      </div>

      {/* Privacy & Terms clean consumer modal */}
      <ModalDialog
        open={legalModal !== null}
        title={
          legalModal === 'privacy'
            ? locale === 'id'
              ? 'Privasi Akun VZ'
              : 'VZ Account Privacy'
            : locale === 'id'
              ? 'Persyaratan Layanan Akun VZ'
              : 'VZ Account Terms of Service'
        }
        onClose={() => setLegalModal(null)}
      >
        {legalModal === 'privacy' ? (
          <div className="space-y-3 text-sm leading-relaxed text-[#444746]">
            <p>
              {locale === 'id'
                ? 'Akun VZ dirancang dengan prinsip privasi sejak awal. Kami hanya menyimpan informasi identitas dasar yang diperlukan agar Anda dapat masuk dengan aman ke layanan di ekosistem VZ.'
                : 'VZ Account is built with privacy by default. We only store the core identity details required to sign you safely into VZ ecosystem services.'}
            </p>
            <p>
              {locale === 'id'
                ? 'Tanggal lahir, tempat lahir, gender, email pemulihan, dan nomor telepon Anda bersifat pribadi dan tidak ditampilkan di profil publik kecuali Anda mengizinkannya.'
                : 'Your date of birth, place of birth, gender, recovery email, and phone number remain private and are never shown on public profiles unless you explicitly allow it.'}
            </p>
            <p>
              {locale === 'id'
                ? 'Anda memiliki kendali penuh untuk mengubah metode masuk, mengelola verifikasi 2 langkah, atau menonaktifkan akun kapan saja.'
                : 'You stay in full control to change sign-in methods, manage 2-step verification, or deactivate your account at any time.'}
            </p>
            <p className="pt-1">
              <a
                href="https://vz.gay/legal/privacy"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-medium text-[#0B57D0] hover:underline focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
              >
                <span>
                  {locale === 'id'
                    ? 'Baca Kebijakan Privasi selengkapnya'
                    : 'Read the full Privacy Policy'}
                </span>
                <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </a>
            </p>
          </div>
        ) : (
          <div className="space-y-3 text-sm leading-relaxed text-[#444746]">
            <p>
              {locale === 'id'
                ? 'Dengan membuat dan menggunakan Akun VZ, Anda setuju untuk menjaga kerahasiaan kata sandi, kode verifikasi, serta 12 kata pemulihan Anda.'
                : 'By creating and using a VZ Account, you agree to safeguard your password, verification codes, and 12-word recovery phrase.'}
            </p>
            <p>
              {locale === 'id'
                ? 'Penggunaan nama pengguna dan alamat email @imy.li tunduk pada kebijakan anti-penyalahgunaan, perlindungan komunitas, serta keamanan ekosistem VZ.'
                : 'Usernames and @imy.li email addresses are subject to VZ anti-abuse, community safety, and ecosystem protection policies.'}
            </p>
            <p className="pt-1">
              <a
                href="https://vz.gay/legal/terms"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-medium text-[#0B57D0] hover:underline focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
              >
                <span>
                  {locale === 'id'
                    ? 'Baca Persyaratan Layanan selengkapnya'
                    : 'Read the full Terms of Service'}
                </span>
                <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </a>
            </p>
          </div>
        )}
        <div className="mt-6 flex justify-end">
          <TextButton onClick={() => setLegalModal(null)}>{t.close}</TextButton>
        </div>
      </ModalDialog>
    </div>
  );
}
