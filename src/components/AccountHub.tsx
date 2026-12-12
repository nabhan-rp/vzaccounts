import React, { useState } from 'react';
import {
  ArrowUpRight,
  Globe,
  LogOut,
  Mail,
  ShieldCheck,
  UserCircle2,
} from 'lucide-react';
import { apiRequest, translateError, type PublicUser } from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import type { OriginServiceContext } from '../lib/oauthFlowContext';
import { AuthShell } from './AuthShell';
import { SecurityOptionsModal } from './SecurityOptionsModal';
import { ErrorBanner, ModalDialog, PrimaryButton, TextButton } from './UiPrimitives';

interface AccountHubProps {
  locale: Locale;
  onLocaleChange: (l: Locale) => void;
  user: PublicUser;
  originService?: OriginServiceContext | null;
  onResumeConsent?: (() => void) | null;
  onUserUpdated: (user: PublicUser) => void;
  onSignOut: () => void;
}

export function AccountHub({
  locale,
  onLocaleChange,
  user,
  originService = null,
  onResumeConsent = null,
  onUserUpdated,
  onSignOut,
}: AccountHubProps) {
  const t = DICTIONARY[locale];
  const [securityOpen, setSecurityOpen] = useState(false);
  const [vzMailModalOpen, setVzMailModalOpen] = useState(false);
  const [vzMailConsent, setVzMailConsent] = useState(false);
  const [activatingMail, setActivatingMail] = useState(false);
  const [mailError, setMailError] = useState('');

  const initials = (user.firstName?.[0] || user.username[0] || 'V').toUpperCase();

  async function handleActivateVzMail(e: React.FormEvent) {
    e.preventDefault();
    setMailError('');
    if (!vzMailConsent) {
      setMailError(translateError('VZMAIL_CONSENT_REQUIRED', locale));
      return;
    }
    setActivatingMail(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>('/api/account/vzmail/activate', {
      method: 'POST',
      body: { acceptTerms: true },
    });
    setActivatingMail(false);
    if (!res.ok || !res.data.user) {
      setMailError(translateError(res.data.error, locale));
      return;
    }
    onUserUpdated(res.data.user);
    setVzMailModalOpen(false);
    setVzMailConsent(false);
  }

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
              {user.vzMailActivated && user.primaryEmail !== user.vzMail ? `${user.vzMail} · ` : ''}
              {!user.primaryEmailVerified && user.phoneVerified && user.phoneNumber
                ? user.phoneNumber
                : user.primaryEmail}
            </p>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="divide-y divide-[#E0E2E0] border-y border-[#E0E2E0]">
          {/* Optional 1-click resume if user stepped back from an active service consent prompt */}
          {originService && onResumeConsent && (
            <button
              type="button"
              onClick={onResumeConsent}
              className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <div className="flex items-start gap-3.5">
                <ArrowUpRight className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
                <div>
                  <p className="text-sm font-medium text-[#1F1F1F]">
                    {t.resumeServiceConsentBtn(originService.name)}
                  </p>
                  <p className="mt-0.5 text-xs text-[#444746]">
                    <span>{t.resumeServiceConsentDesc(originService.name)}</span>
                    <span aria-hidden="true" className="mx-1.5">
                      ·
                    </span>
                    <span>{originService.domain}</span>
                  </p>
                </div>
              </div>
              <span className="text-xs font-medium text-[#0B57D0] whitespace-nowrap shrink-0">
                {t.continue}
              </span>
            </button>
          )}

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

          {/* VZ Mail (@imy.li) — Active link or Reserved opt-in trigger */}
          {user.vzMailActivated ? (
            <a
              href="https://mail.vz.gay"
              target="_blank"
              rel="noopener noreferrer"
              className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <div className="flex items-start gap-3.5">
                <Mail className="mt-0.5 h-5 w-5 shrink-0 text-[#146C2E]" />
                <div>
                  <p className="text-sm font-medium text-[#1F1F1F]">{t.openVzMailBtn}</p>
                  <p className="mt-0.5 text-xs text-[#444746]">
                    <span>{user.vzMail}</span>
                    <span aria-hidden="true" className="mx-1.5">
                      ·
                    </span>
                    <span className="text-[#146C2E]">{t.vzMailStatusActive}</span>
                  </p>
                </div>
              </div>
              <ArrowUpRight className="h-4 w-4 shrink-0 text-[#444746]" />
            </a>
          ) : (
            <button
              type="button"
              onClick={() => {
                setMailError('');
                setVzMailConsent(false);
                setVzMailModalOpen(true);
              }}
              className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <div className="flex items-start gap-3.5">
                <Mail className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
                <div>
                  <p className="text-sm font-medium text-[#1F1F1F]">{t.openVzMailBtn}</p>
                  <p className="mt-0.5 text-xs text-[#444746]">
                    <span>{user.vzMail}</span>
                    <span aria-hidden="true" className="mx-1.5">
                      ·
                    </span>
                    <span>{t.vzMailStatusReserved}</span>
                  </p>
                </div>
              </div>
              <span className="text-xs font-medium text-[#0B57D0] whitespace-nowrap">
                {t.vzMailActivateAction}
              </span>
            </button>
          )}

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

          {originService ? (
            <a
              href={originService.launchUrl}
              target={
                typeof window !== 'undefined' && window.location.hostname === 'accounts.vz.gay'
                  ? '_self'
                  : '_blank'
              }
              rel="noopener noreferrer"
              className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-full bg-[#0B57D0] px-6 py-2 text-sm font-medium text-white whitespace-nowrap shrink-0 transition-colors hover:bg-[#0842A0] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0B57D0]"
            >
              <span>{t.openServiceBtn(originService.name)}</span>
              <ArrowUpRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            </a>
          ) : (
            <a
              href="https://www.vz.gay"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-[40px] items-center justify-center rounded-full bg-[#0B57D0] px-6 py-2 text-sm font-medium text-white whitespace-nowrap shrink-0 transition-colors hover:bg-[#0842A0] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0B57D0]"
            >
              {t.openVzPortalBtn}
            </a>
          )}
        </div>
      </div>

      <SecurityOptionsModal
        open={securityOpen}
        locale={locale}
        user={user}
        onClose={() => setSecurityOpen(false)}
        onUserUpdated={onUserUpdated}
      />

      <ModalDialog
        open={vzMailModalOpen}
        title={t.vzMailModalTitle}
        onClose={() => setVzMailModalOpen(false)}
      >
        <form onSubmit={handleActivateVzMail} className="space-y-4">
          <ErrorBanner message={mailError} />
          <p className="text-sm leading-relaxed text-[#444746]">
            {t.vzMailModalSubtitle(user.vzMail)}
          </p>

          {user.oneTimeUsernameEligible && (
            <p className="rounded-xl border border-[#E0E2E0] bg-[#F8FAFD] px-3.5 py-2.5 text-xs leading-relaxed text-[#444746]">
              {t.vzMailModalUsernameHint}{' '}
              <a
                href="https://myaccount.vz.gay"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-[#0B57D0] hover:underline"
              >
                myaccount.vz.gay
              </a>
              .
            </p>
          )}

          <label className="flex cursor-pointer items-start gap-2.5 text-sm leading-relaxed text-[#1F1F1F]">
            <input
              type="checkbox"
              checked={vzMailConsent}
              onChange={(e) => setVzMailConsent(e.target.checked)}
              className="mt-1 h-4 w-4 shrink-0 rounded accent-[#0B57D0]"
            />
            <span>
              {t.vzMailModalConsentLabel}{' '}
              <a
                href="https://vz.gay/legal/terms"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-[#0B57D0] hover:underline"
              >
                {t.footerTerms}
              </a>{' '}
              &amp;{' '}
              <a
                href="https://vz.gay/legal/privacy"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-[#0B57D0] hover:underline"
              >
                {t.footerPrivacy}
              </a>
              .
            </span>
          </label>

          <div className="flex items-center justify-end gap-2 pt-2">
            <TextButton onClick={() => setVzMailModalOpen(false)} disabled={activatingMail}>
              {t.cancel}
            </TextButton>
            <PrimaryButton type="submit" loading={activatingMail}>
              {t.vzMailActivateConfirmBtn}
            </PrimaryButton>
          </div>
        </form>
      </ModalDialog>
    </AuthShell>
  );
}
