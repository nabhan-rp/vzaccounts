import React, { useState } from 'react';
import {
  ArrowUpRight,
  Globe,
  LogOut,
  Mail,
  ShieldCheck,
  UserCircle2,
} from 'lucide-react';
import type { PublicUser } from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { AuthShell } from './AuthShell';
import { SecurityOptionsModal } from './SecurityOptionsModal';
import { TextButton } from './UiPrimitives';

interface AccountHubProps {
  locale: Locale;
  onLocaleChange: (l: Locale) => void;
  user: PublicUser;
  onUserUpdated: (user: PublicUser) => void;
  onSignOut: () => void;
}

export function AccountHub({
  locale,
  onLocaleChange,
  user,
  onUserUpdated,
  onSignOut,
}: AccountHubProps) {
  const t = DICTIONARY[locale];
  const [securityOpen, setSecurityOpen] = useState(false);

  const initials = (user.firstName?.[0] || user.username[0] || 'V').toUpperCase();

  return (
    <AuthShell
      locale={locale}
      onLocaleChange={onLocaleChange}
      title={t.accountHubTitle}
      subtitle={t.accountHubSubtitle}
      leftExtra={
        <div className="mt-6 flex items-center gap-3.5">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-[#0B57D0] text-lg font-semibold text-white">
            {initials}
          </div>
          <div className="min-w-0">
            <p className="truncate font-display text-base font-semibold text-[#1F1F1F]">
              {user.fullName}
            </p>
            <p className="truncate text-sm text-[#444746]">@{user.username}</p>
            <p className="truncate text-xs text-[#444746]">
              {user.vzMail} · {user.primaryEmail}
            </p>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="divide-y divide-[#E0E2E0] border-y border-[#E0E2E0]">
          {/* Sign-In Options & 2FA */}
          <button
            type="button"
            onClick={() => setSecurityOpen(true)}
            className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
          >
            <div className="flex items-start gap-3.5">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.securityOptionsBtn}</p>
                <p className="mt-0.5 text-xs text-[#444746]">
                  {user.enabled2faMethods.length > 0
                    ? locale === 'id'
                      ? `${user.enabled2faMethods.length} metode verifikasi aktif`
                      : `${user.enabled2faMethods.length} verification methods active`
                    : locale === 'id'
                      ? 'Atur Authenticator, 12 kata, kunci sandi, atau nomor telepon'
                      : 'Set up Authenticator, 12 words, passkeys, or phone'}
                </p>
              </div>
            </div>
            <span className="text-xs font-medium text-[#0B57D0] whitespace-nowrap">
              {t.setup}
            </span>
          </button>

          {/* Manage VZ Account (myaccount.vz.gay) */}
          <a
            href="https://myaccount.vz.gay"
            target="_blank"
            rel="noopener noreferrer"
            className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
          >
            <div className="flex items-start gap-3.5">
              <UserCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.manageAccountBtn}</p>
                <p className="mt-0.5 text-xs text-[#444746]">{t.manageAccountSoon}</p>
              </div>
            </div>
            <ArrowUpRight className="h-4 w-4 shrink-0 text-[#444746]" />
          </a>

          {/* VZ Mail (@imy.li) */}
          <a
            href="https://mail.vz.gay"
            target="_blank"
            rel="noopener noreferrer"
            className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
          >
            <div className="flex items-start gap-3.5">
              <Mail className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.openVzMailBtn}</p>
                <p className="mt-0.5 text-xs text-[#444746]">{user.vzMail}</p>
              </div>
            </div>
            <ArrowUpRight className="h-4 w-4 shrink-0 text-[#444746]" />
          </a>

          {/* Public Profile (profile.vz.gay/$username) */}
          <a
            href={`https://profile.vz.gay/${encodeURIComponent(user.username)}`}
            target="_blank"
            rel="noopener noreferrer"
            className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
          >
            <div className="flex items-start gap-3.5">
              <Globe className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.publicProfileBtn}</p>
                <p className="mt-0.5 text-xs text-[#444746]">
                  profile.vz.gay/{user.username}
                </p>
              </div>
            </div>
            <ArrowUpRight className="h-4 w-4 shrink-0 text-[#444746]" />
          </a>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
          <TextButton onClick={onSignOut} className="gap-1.5 text-[#444746] hover:text-[#1F1F1F]">
            <LogOut className="h-4 w-4" />
            <span>{t.signOutBtn}</span>
          </TextButton>

          <a
            href="https://www.vz.gay"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-[40px] items-center justify-center rounded-full bg-[#0B57D0] px-6 py-2 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0842A0]"
          >
            {t.openVzPortalBtn}
          </a>
        </div>
      </div>

      <SecurityOptionsModal
        open={securityOpen}
        locale={locale}
        user={user}
        onClose={() => setSecurityOpen(false)}
        onUserUpdated={onUserUpdated}
      />
    </AuthShell>
  );
}
