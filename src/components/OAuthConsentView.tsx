import React, { useState } from 'react';
import { Check, ExternalLink, ShieldCheck } from 'lucide-react';
import { apiRequest, translateError, type OAuthClientInfo, type PublicUser } from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { AuthShell } from './AuthShell';
import { AccountChip, ErrorBanner, PrimaryButton, TextButton } from './UiPrimitives';

export interface OAuthRequestParams {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  codeChallenge: string;
  nonce: string;
}

interface OAuthConsentViewProps {
  locale: Locale;
  onLocaleChange: (l: Locale) => void;
  user: PublicUser;
  client: OAuthClientInfo;
  params: OAuthRequestParams;
  onSwitchAccount: () => void;
  onApproved?: () => void;
  onCancelLocal: (alreadyApproved?: boolean) => void;
}

const SCOPE_LABELS: Record<Locale, Record<string, string>> = {
  id: {
    openid: 'Mengonfirmasi identitas Akun VZ Anda',
    profile: 'Melihat nama lengkap dan nama pengguna (@username) Anda',
    email: 'Melihat alamat email utama dan alamat VZ Mail (@imy.li) Anda',
    'vz.mail': 'Menghubungkan kotak masuk @imy.li milik Anda',
    'vz.security': 'Mengelola opsi masuk dan pengaturan keamanan Akun VZ Anda',
  },
  en: {
    openid: 'Confirm your VZ Account identity',
    profile: 'View your full name and username (@username)',
    email: 'View your primary email address and VZ Mail (@imy.li) address',
    'vz.mail': 'Connect your @imy.li mailbox',
    'vz.security': 'Manage your VZ Account sign-in and security preferences',
  },
};

export function OAuthConsentView({
  locale,
  onLocaleChange,
  user,
  client,
  params,
  onSwitchAccount,
  onApproved,
  onCancelLocal,
}: OAuthConsentViewProps) {
  const t = DICTIONARY[locale];
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [redirectResult, setRedirectResult] = useState<string | null>(null);

  const scopes = params.scope
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const initials = (user.firstName?.[0] || user.username[0] || 'V').toUpperCase();

  async function handleDecision(approve: boolean) {
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; redirectUrl?: string }>('/api/oauth/consent', {
      method: 'POST',
      body: {
        clientId: params.clientId,
        redirectUri: params.redirectUri,
        scope: params.scope,
        state: params.state,
        codeChallenge: params.codeChallenge,
        nonce: params.nonce,
        approve,
      },
    });
    setLoading(false);

    if (!res.ok || !res.data.redirectUrl) {
      setError(translateError(res.data.error, locale));
      return;
    }

    if (!approve) {
      onCancelLocal();
      return;
    }

    onApproved?.();

    // In embedded preview, show clean confirmation with direct redirect link;
    // on production domain, navigate directly to the target VZ service.
    const isProductionDomain = window.location.hostname === 'accounts.vz.gay';
    if (isProductionDomain) {
      window.location.assign(res.data.redirectUrl);
    } else {
      setRedirectResult(res.data.redirectUrl);
    }
  }

  return (
    <AuthShell
      locale={locale}
      onLocaleChange={onLocaleChange}
      title={t.consentTitle(client.name)}
      subtitle={client.description[locale]}
      loading={loading}
      leftExtra={
        <div className="mt-4 space-y-3">
          <AccountChip
            label={user.vzMail}
            initials={initials}
            onClick={onSwitchAccount}
            ariaLabel={t.switchAccountBtn}
          />
          <div className="flex items-center gap-2 text-xs text-[#444746]">
            <ShieldCheck className="h-4 w-4 text-[#146C2E]" />
            <span>{client.domain}</span>
          </div>
        </div>
      }
    >
      <div className="space-y-6">
        <ErrorBanner message={error} />

        {redirectResult ? (
          <div className="space-y-4 rounded-2xl border border-[#C4EED0] bg-[#F2FBF5] p-5">
            <div className="flex items-center gap-2.5 text-sm font-medium text-[#146C2E]">
              <Check className="h-4 w-4" />
              <span>
                {locale === 'id'
                  ? `Akses ke ${client.name} telah disetujui.`
                  : `Access to ${client.name} has been granted.`}
              </span>
            </div>
            <p className="text-sm text-[#444746]">
              {locale === 'id'
                ? `Anda sekarang siap dialihkan kembali ke ${client.domain}.`
                : `You are ready to continue back to ${client.domain}.`}
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <a
                href={redirectResult}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-[40px] items-center gap-2 rounded-full bg-[#0B57D0] px-5 py-2 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0842A0]"
              >
                <span>{t.openServiceBtn(client.name)}</span>
                <ExternalLink className="h-4 w-4 shrink-0" aria-hidden="true" />
              </a>
              <TextButton onClick={() => onCancelLocal(true)}>{t.back}</TextButton>
            </div>
          </div>
        ) : (
          <>
            <div>
              <p className="text-sm font-medium text-[#1F1F1F]">
                {t.consentWillAccess(client.name)}
              </p>
              <ul className="mt-3 divide-y divide-[#E0E2E0] border-y border-[#E0E2E0]">
                {scopes.map((scope) => (
                  <li key={scope} className="flex items-start gap-3 py-3 text-sm text-[#444746]">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                    <span>{SCOPE_LABELS[locale][scope] ?? scope}</span>
                  </li>
                ))}
              </ul>
            </div>

            <p className="text-xs leading-relaxed text-[#444746]">
              {t.consentSubtitle(client.name)}
            </p>

            <div className="flex items-center justify-end gap-3 pt-2">
              <TextButton onClick={() => handleDecision(false)} disabled={loading}>
                {t.cancel}
              </TextButton>
              <PrimaryButton onClick={() => handleDecision(true)} loading={loading}>
                {t.consentAllow}
              </PrimaryButton>
            </div>
          </>
        )}
      </div>
    </AuthShell>
  );
}
