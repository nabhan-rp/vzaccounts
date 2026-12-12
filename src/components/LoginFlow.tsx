import React, { useEffect, useRef, useState } from 'react';
import { useAuth0 } from '@auth0/auth0-react';
import {
  ChevronRight,
  KeyRound,
  Mail,
  MessageSquare,
  Shield,
  Smartphone,
  Sparkles,
  UserRoundCheck,
} from 'lucide-react';
import type { AccountType, PhoneChannel, TwoFactorMethodType } from '../lib/authCore';
import {
  apiRequest,
  setSessionToken,
  translateError,
  type AccountLookupInfo,
  type OAuthClientInfo,
  type OAuthSocialProvider,
  type PublicUser,
  type SocialConfigResponse,
} from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { getActivePhoneChannels } from '../lib/socialOAuth';
import { getBrowserPasskeyAssertion } from '../lib/webauthn';
import { AuthShell } from './AuthShell';
import { PhoneRecoverySection } from './PhoneRecoverySection';
import {
  PRIMARY_SOCIAL_PROVIDERS,
  SOCIAL_PROVIDER_LABELS,
  SocialProviderIcon,
  getVisibleExtendedSocialProviders,
} from './SocialBrandIcons';
import {
  AccountChip,
  ErrorBanner,
  FloatingInput,
  ModalDialog,
  PrimaryButton,
  TextButton,
} from './UiPrimitives';

interface LoginFlowProps {
  locale: Locale;
  onLocaleChange: (l: Locale) => void;
  oauthClient?: OAuthClientInfo | null;
  targetServiceName?: string | null;
  onBeforeExternalRedirect?: () => void;
  onStartRegister: (type: AccountType) => void;
  onAuthenticated: (user: PublicUser) => void;
}

type LoginStep =
  | 'identifier'
  | 'password'
  | 'try_another_way'
  | 'passwordless'
  | 'two_factor'
  | 'recover';

export function LoginFlow({
  locale,
  onLocaleChange,
  oauthClient,
  targetServiceName,
  onBeforeExternalRedirect,
  onStartRegister,
  onAuthenticated,
}: LoginFlowProps) {
  const t = DICTIONARY[locale];
  const [step, setStep] = useState<LoginStep>('identifier');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // Identifier & resolved account
  const [identifier, setIdentifier] = useState('');
  const [account, setAccount] = useState<AccountLookupInfo | null>(null);

  // Create Account dropdown menu (matching Google screenshot #1)
  const [createMenuOpen, setCreateMenuOpen] = useState(false);
  const createMenuRef = useRef<HTMLDivElement>(null);

  // Password step
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Passwordless step (ALWAYS skips 2FA!)
  const [pwdlessChannel, setPwdlessChannel] = useState<'email' | PhoneChannel>('email');
  const [pwdlessSent, setPwdlessSent] = useState(false);
  const [pwdlessDest, setPwdlessDest] = useState('');
  const [pwdlessCode, setPwdlessCode] = useState('');
  const [pwdlessPreviewCode, setPwdlessPreviewCode] = useState<string | null>(null);

  // 2FA Challenge step (Password + 2FA)
  const [challengeToken, setChallengeToken] = useState('');
  const [available2fa, setAvailable2fa] = useState<TwoFactorMethodType[]>([]);
  const [active2faMethod, setActive2faMethod] = useState<TwoFactorMethodType>('totp');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaPreviewCode, setMfaPreviewCode] = useState<string | null>(null);
  const [mfaOtpSent, setMfaOtpSent] = useState(false);
  const [mfaPhoneChannel, setMfaPhoneChannel] = useState<PhoneChannel>('telegram');
  const [phraseIndices, setPhraseIndices] = useState<number[]>([0, 4, 10]);
  const [phraseAnswers, setPhraseAnswers] = useState<Record<number, string>>({});
  const [maskedRecoveryEmail, setMaskedRecoveryEmail] = useState<string | null>(null);
  const [maskedMfaPhone, setMaskedMfaPhone] = useState<string | null>(null);

  const { loginWithRedirect: auth0LoginWithRedirect } = useAuth0();

  // Social Login state (13 external providers + Legacy VZ Account via Auth0 React SDK)
  const [moreProvidersOpen, setMoreProvidersOpen] = useState(false);
  const [socialModal, setSocialModal] = useState<OAuthSocialProvider | null>(null);
  const [socialEmail, setSocialEmail] = useState('');
  const [socialName, setSocialName] = useState('');
  const [socialConfigLoaded, setSocialConfigLoaded] = useState(false);
  const [socialConfig, setSocialConfig] = useState<SocialConfigResponse>({
    google: false,
    facebook: false,
    x: false,
    github: false,
    apple: false,
    microsoft: false,
    tiktok: false,
    amazon: false,
    yahoo: false,
    linkedin: false,
    line: false,
    vk: false,
    yandex: false,
    legacyAuthUrl: 'https://legacy.accounts.vz.gay',
    legacyOAuthReady: true,
    isLocalDev: false,
    phoneChannels: {
      whatsapp: false,
      telegram: false,
      sms: false,
      anyEnabled: false,
      simulationMode: false,
    },
  });

  useEffect(() => {
    let active = true;
    (async () => {
      const res = await apiRequest<SocialConfigResponse>('/api/auth/social/config');
      if (!active) return;
      if (res.ok) {
        setSocialConfig((prev) => ({
          google: Boolean(res.data.google),
          facebook: Boolean(res.data.facebook),
          x: Boolean(res.data.x),
          github: Boolean(res.data.github),
          apple: Boolean(res.data.apple),
          microsoft: Boolean(res.data.microsoft),
          tiktok: Boolean(res.data.tiktok),
          amazon: Boolean(res.data.amazon),
          yahoo: Boolean(res.data.yahoo),
          linkedin: Boolean(res.data.linkedin),
          line: Boolean(res.data.line),
          vk: Boolean(res.data.vk),
          yandex: Boolean(res.data.yandex),
          legacyAuthUrl: res.data.legacyAuthUrl || prev.legacyAuthUrl,
          legacyOAuthReady: res.data.legacyOAuthReady ?? prev.legacyOAuthReady,
          isLocalDev: Boolean(res.data.isLocalDev),
          turnstileSiteKey: res.data.turnstileSiteKey,
          turnstileRequired: res.data.turnstileRequired,
          phoneChannels: res.data.phoneChannels ?? prev.phoneChannels,
        }));
      }
      setSocialConfigLoaded(true);
    })();
    return () => {
      active = false;
    };
  }, []);

  // Listen for postMessage completion from OAuth popup callbacks
  useEffect(() => {
    const handleMessage = async (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const payload = event.data as { type?: string; error?: string } | null;
      if (!payload || typeof payload !== 'object') return;
      if (payload.type === 'VZ_OAUTH_SUCCESS') {
        setLoading(true);
        const sessionRes = await apiRequest<{ authenticated: boolean; user: PublicUser | null }>(
          '/api/auth/session'
        );
        setLoading(false);
        if (sessionRes.ok && sessionRes.data.authenticated && sessionRes.data.user) {
          onAuthenticated(sessionRes.data.user);
        }
      } else if (payload.type === 'VZ_OAUTH_ERROR') {
        setError(translateError(payload.error || 'SOCIAL_LOGIN_FAILED', locale));
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [locale, onAuthenticated]);

  async function handleOAuthProviderClick(provider: OAuthSocialProvider) {
    setError('');
    setMoreProvidersOpen(false);
    if (socialConfig[provider]) {
      setLoading(true);
      const res = await apiRequest<{ ok: boolean; url?: string }>(
        `/api/auth/social/${provider}/url`
      );
      setLoading(false);
      if (!res.ok || !res.data.url) {
        setError(translateError(res.data.error || 'SOCIAL_LOGIN_FAILED', locale));
        return;
      }
      const popup = window.open(
        res.data.url,
        'vz_oauth_popup',
        'width=560,height=680,noopener=no'
      );
      if (!popup) {
        setError(translateError('POPUP_BLOCKED', locale));
      }
      return;
    }
    if (!socialConfig.isLocalDev) {
      setError(translateError('PROVIDER_NOT_CONFIGURED', locale));
      return;
    }
    // Interactive preview fallback ONLY in local development
    setSocialEmail('');
    setSocialName('');
    setSocialModal(provider);
  }

  async function handleLegacyAccountLogin() {
    setError('');
    onBeforeExternalRedirect?.();
    try {
      await auth0LoginWithRedirect({
        authorizationParams: {
          redirect_uri: window.location.origin,
        },
      });
    } catch {
      window.location.assign(socialConfig.legacyAuthUrl || 'https://legacy.accounts.vz.gay');
    }
  }

  // Recovery step
  const [recoverTab, setRecoverTab] = useState<'email' | 'phone' | 'phrase'>('email');
  const [recoverEmail, setRecoverEmail] = useState('');
  const [recoverPhrase, setRecoverPhrase] = useState('');
  const [recoveredHandle, setRecoveredHandle] = useState<{
    username: string;
    vzMail: string;
  } | null>(null);
  const phoneRecoveryEnabled = Boolean(socialConfig.phoneChannels?.anyEnabled);
  const activePhoneChannels = getActivePhoneChannels(socialConfig.phoneChannels);
  const effectiveRecoverTab =
    recoverTab === 'phone' && !phoneRecoveryEnabled ? 'email' : recoverTab;

  useEffect(() => {
    function handleOutsideClick(e: MouseEvent) {
      if (createMenuRef.current && !createMenuRef.current.contains(e.target as Node)) {
        setCreateMenuOpen(false);
      }
    }
    if (createMenuOpen) {
      document.addEventListener('mousedown', handleOutsideClick);
      return () => document.removeEventListener('mousedown', handleOutsideClick);
    }
  }, [createMenuOpen]);

  function resetToIdentifier() {
    setError('');
    setPassword('');
    setPwdlessSent(false);
    setPwdlessCode('');
    setPwdlessPreviewCode(null);
    setChallengeToken('');
    setMfaCode('');
    setMfaOtpSent(false);
    setMfaPreviewCode(null);
    setStep('identifier');
  }

  async function handleIdentifierSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!identifier.trim()) {
      setError(translateError('IDENTIFIER_REQUIRED', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; account?: AccountLookupInfo }>(
      '/api/auth/identifier',
      {
        method: 'POST',
        body: { identifier: identifier.trim() },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.account) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setAccount(res.data.account);
    if (res.data.account.passwordEnabled) {
      setStep('password');
    } else {
      setPwdlessChannel('email');
      setStep('passwordless');
    }
  }

  async function handlePasswordSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!account) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      requires2fa?: boolean;
      challengeToken?: string;
      availableMethods?: TwoFactorMethodType[];
      phraseIndices?: number[];
      maskedRecoveryEmail?: string | null;
      maskedPhone?: string | null;
      phoneChannel?: PhoneChannel;
      token?: string;
      user?: PublicUser;
    }>('/api/auth/login/password', {
      method: 'POST',
      body: { identifier: account.username, password },
    });
    setLoading(false);

    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }

    if (res.data.requires2fa && res.data.challengeToken && res.data.availableMethods?.length) {
      setChallengeToken(res.data.challengeToken);
      setAvailable2fa(res.data.availableMethods);
      setActive2faMethod(res.data.availableMethods[0]);
      setPhraseIndices(res.data.phraseIndices ?? [0, 4, 10]);
      setPhraseAnswers({});
      setMaskedRecoveryEmail(res.data.maskedRecoveryEmail ?? null);
      setMaskedMfaPhone(res.data.maskedPhone ?? null);
      setMfaPhoneChannel(res.data.phoneChannel ?? 'telegram');
      setMfaCode('');
      setMfaOtpSent(false);
      setMfaPreviewCode(null);
      setStep('two_factor');
      return;
    }

    if (res.data.user) {
      if (res.data.token) setSessionToken(res.data.token);
      onAuthenticated(res.data.user);
    }
  }

  async function handleSendPasswordlessCode(channel: 'email' | PhoneChannel = pwdlessChannel) {
    if (!account) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      destination?: string;
      previewCode?: string;
    }>('/api/auth/login/passwordless/send', {
      method: 'POST',
      body: { identifier: account.username, channel },
    });
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setPwdlessChannel(channel);
    setPwdlessSent(true);
    setPwdlessDest(res.data.destination || account.maskedEmail);
    setPwdlessPreviewCode(res.data.previewCode ?? null);
  }

  async function handleVerifyPasswordless(e: React.FormEvent) {
    e.preventDefault();
    if (!account) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/login/passwordless/verify',
      {
        method: 'POST',
        body: { identifier: account.username, code: pwdlessCode.trim() },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.token) setSessionToken(res.data.token);
    onAuthenticated(res.data.user);
  }

  async function handlePasskeySignIn(targetIdentifier?: string) {
    setError('');
    setLoading(true);
    const optRes = await apiRequest<{
      ok: boolean;
      challengeId?: string;
      challenge?: string;
      rpId?: string;
      allowCredentialIds?: string[];
    }>('/api/auth/passkey/login/options', {
      method: 'POST',
      body: targetIdentifier ? { identifier: targetIdentifier } : {},
    });
    if (!optRes.ok || !optRes.data.challengeId || !optRes.data.challenge || !optRes.data.rpId) {
      setLoading(false);
      setError(translateError(optRes.data.error, locale));
      return;
    }

    const assertionRes = await getBrowserPasskeyAssertion({
      challenge: optRes.data.challenge,
      rpId: optRes.data.rpId,
      allowCredentialIds: optRes.data.allowCredentialIds,
    });
    if (!assertionRes.ok) {
      setLoading(false);
      setError(translateError(assertionRes.error, locale));
      return;
    }

    const verifyRes = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/passkey/login/verify',
      {
        method: 'POST',
        body: {
          challengeId: optRes.data.challengeId,
          assertion: assertionRes.assertion,
        },
      }
    );
    setLoading(false);
    if (!verifyRes.ok || !verifyRes.data.user) {
      setError(translateError(verifyRes.data.error, locale));
      return;
    }
    if (verifyRes.data.token) setSessionToken(verifyRes.data.token);
    onAuthenticated(verifyRes.data.user);
  }

  async function handleSend2faOtp(method: 'recovery_email' | 'phone_otp', channel?: PhoneChannel) {
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; previewCode?: string }>('/api/auth/2fa/send-otp', {
      method: 'POST',
      body: {
        challengeToken,
        method,
        phoneChannel: channel || mfaPhoneChannel,
      },
    });
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setMfaOtpSent(true);
    setMfaPreviewCode(res.data.previewCode ?? null);
  }

  async function handleVerify2fa(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);

    const payload: Record<string, unknown> = {
      challengeToken,
      method: active2faMethod,
    };

    if (active2faMethod === 'passkey') {
      const optRes = await apiRequest<{
        ok: boolean;
        challengeId?: string;
        challenge?: string;
        rpId?: string;
        allowCredentialIds?: string[];
      }>('/api/auth/2fa/passkey/options', {
        method: 'POST',
        body: { challengeToken },
      });
      if (!optRes.ok || !optRes.data.challengeId || !optRes.data.challenge || !optRes.data.rpId) {
        setLoading(false);
        setError(translateError(optRes.data.error, locale));
        return;
      }
      const assertionRes = await getBrowserPasskeyAssertion({
        challenge: optRes.data.challenge,
        rpId: optRes.data.rpId,
        allowCredentialIds: optRes.data.allowCredentialIds,
      });
      if (!assertionRes.ok) {
        setLoading(false);
        setError(translateError(assertionRes.error, locale));
        return;
      }
      payload.passkeyChallengeId = optRes.data.challengeId;
      payload.passkeyAssertion = assertionRes.assertion;
    } else if (active2faMethod === 'recovery_phrase') {
      payload.phraseAnswers = phraseIndices.map((idx) => ({
        index: idx,
        word: (phraseAnswers[idx] || '').trim(),
      }));
    } else {
      payload.code = mfaCode.trim();
    }

    const res = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/2fa/verify',
      {
        method: 'POST',
        body: payload,
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.token) setSessionToken(res.data.token);
    onAuthenticated(res.data.user);
  }

  async function handleSocialSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!socialModal) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/login/social',
      {
        method: 'POST',
        body: {
          provider: socialModal,
          email: socialEmail.trim(),
          fullName: socialName.trim(),
        },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setSocialModal(null);
    if (res.data.token) setSessionToken(res.data.token);
    onAuthenticated(res.data.user);
  }

  async function handleRecoverSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setRecoveredHandle(null);
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      username?: string;
      vzMail?: string;
      recovered?: boolean;
      token?: string;
      user?: PublicUser;
    }>('/api/auth/recover', {
      method: 'POST',
      body:
        recoverTab === 'email'
          ? { recoveryEmail: recoverEmail.trim() }
          : { phrase: recoverPhrase.trim() },
    });
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.recovered && res.data.user) {
      if (res.data.token) setSessionToken(res.data.token);
      onAuthenticated(res.data.user);
      return;
    }
    if (res.data.username && res.data.vzMail) {
      setRecoveredHandle({ username: res.data.username, vzMail: res.data.vzMail });
    }
  }

  const initials = account
    ? (account.fullName?.[0] || account.username[0] || 'V').toUpperCase()
    : 'V';

  const activeAppName = oauthClient?.name || targetServiceName || null;
  let title = t.loginTitle;
  let subtitle = activeAppName
    ? t.loginSubtitleWithApp(activeAppName)
    : t.loginSubtitle;

  if (step === 'password' && account) {
    title = t.welcome;
    subtitle = account.fullName;
  } else if (step === 'try_another_way' && account) {
    title = t.tryAnotherWay;
    subtitle =
      locale === 'id'
        ? 'Pilih metode masuk yang paling nyaman untuk Anda.'
        : 'Choose how you want to sign in to your account.';
  } else if (step === 'passwordless' && account) {
    title = t.passwordlessTitle;
    subtitle = t.passwordlessSubtitle;
  } else if (step === 'two_factor' && account) {
    title = t.twoFactorTitle;
    subtitle = t.twoFactorSubtitle;
  } else if (step === 'recover') {
    title = t.recoverTitle;
    subtitle = phoneRecoveryEnabled ? t.recoverSubtitleWithPhone : t.recoverSubtitle;
  }

  return (
    <AuthShell
      locale={locale}
      onLocaleChange={onLocaleChange}
      title={title}
      subtitle={subtitle}
      loading={loading}
      leftExtra={
        account && step !== 'identifier' && step !== 'recover' ? (
          <AccountChip
            label={account.vzMail}
            initials={initials}
            onClick={resetToIdentifier}
            ariaLabel={t.switchAccountBtn}
          />
        ) : undefined
      }
    >
      {/* STEP 1: Identifier + Social Login + Create Account 3-item menu */}
      {step === 'identifier' && (
        <form onSubmit={handleIdentifierSubmit} className="space-y-5">
          <ErrorBanner message={error} />

          <div className="space-y-2">
            <FloatingInput
              label={phoneRecoveryEnabled ? t.identifierLabelWithPhone : t.identifierLabel}
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              autoComplete="username"
              autoFocus
            />
            <button
              type="button"
              onClick={() => {
                setError('');
                setRecoveredHandle(null);
                setStep('recover');
              }}
              className="text-sm font-medium text-[#0B57D0] hover:underline focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
            >
              {t.forgotEmail}
            </button>
          </div>

          <p className="text-xs leading-relaxed text-[#444746]">{t.guestNoticePrefix}</p>

          {/* Clean Social, Legacy VZ Account, & Passkey options */}
          <div className="space-y-2.5 pt-1">
            <div className="relative flex items-center py-1">
              <div className="flex-grow border-t border-[#E0E2E0]" />
              <span className="mx-3 shrink-0 text-xs text-[#444746]">{t.orContinueWith}</span>
              <div className="flex-grow border-t border-[#E0E2E0]" />
            </div>

            {(() => {
              const visiblePrimary =
                socialConfigLoaded && !socialConfig.isLocalDev
                  ? PRIMARY_SOCIAL_PROVIDERS.filter((p) => socialConfig[p])
                  : PRIMARY_SOCIAL_PROVIDERS;
              const visibleExtended =
                socialConfigLoaded && !socialConfig.isLocalDev
                  ? getVisibleExtendedSocialProviders(socialConfig).filter((p) => socialConfig[p])
                  : getVisibleExtendedSocialProviders(socialConfig);
              return (
                <>
                  {visiblePrimary.length > 0 && (
                    <div
                      className={`grid gap-2 ${
                        visiblePrimary.length === 1 ? 'grid-cols-1' : 'grid-cols-2'
                      }`}
                    >
                      {visiblePrimary.map((provider) => {
                        const label = SOCIAL_PROVIDER_LABELS[provider];
                        return (
                          <button
                            key={provider}
                            type="button"
                            aria-label={t.continueWithProvider(label)}
                            onClick={() => handleOAuthProviderClick(provider)}
                            disabled={loading}
                            className="flex min-h-[42px] items-center justify-center gap-2 rounded-full border border-[#C4C7C5] bg-white px-3.5 py-2 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F8FAFD] focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
                          >
                            <SocialProviderIcon provider={provider} />
                            <span className="truncate">{label}</span>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {visibleExtended.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setMoreProvidersOpen(true)}
                      disabled={loading}
                      className="flex min-h-[40px] w-full items-center justify-between rounded-full border border-[#E0E2E0] bg-white px-4 py-2 text-xs font-medium text-[#444746] transition-colors hover:border-[#C4C7C5] hover:bg-[#F8FAFD] hover:text-[#1F1F1F] focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
                    >
                      <span className="truncate">{t.moreSocialProviders}</span>
                      <ChevronRight className="h-4 w-4 shrink-0 text-[#444746]" />
                    </button>
                  )}
                </>
              );
            })()}

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <button
                type="button"
                onClick={handleLegacyAccountLogin}
                disabled={loading}
                className="flex min-h-[42px] items-center justify-center gap-2 rounded-full border border-[#C4C7C5] bg-white px-4 py-2 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F8FAFD] focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
              >
                <UserRoundCheck className="h-4 w-4 shrink-0 text-[#444746]" />
                <span className="truncate">{t.continueLegacy}</span>
              </button>

              <button
                type="button"
                onClick={() => handlePasskeySignIn(identifier.trim() || undefined)}
                disabled={loading}
                className="flex min-h-[42px] items-center justify-center gap-2 rounded-full border border-[#E0E2E0] bg-[#F8FAFD] px-4 py-2 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#EEF3FA] focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
              >
                <KeyRound className="h-4 w-4 shrink-0 text-[#0B57D0]" />
                <span className="truncate">{t.continuePasskey}</span>
              </button>
            </div>
          </div>

          {/* Bottom actions: Create Account dropdown + Next */}
          <div className="flex items-center justify-between pt-4">
            <div ref={createMenuRef} className="relative">
              <TextButton
                aria-expanded={createMenuOpen}
                aria-haspopup="menu"
                onClick={() => setCreateMenuOpen((prev) => !prev)}
              >
                {t.createAccount}
              </TextButton>

              {createMenuOpen && (
                <div
                  role="menu"
                  className="absolute bottom-full left-0 z-30 mb-2 w-64 rounded-2xl border border-[#E0E2E0] bg-white py-2 shadow-lg"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setCreateMenuOpen(false);
                      onStartRegister('personal');
                    }}
                    className="flex w-full items-center px-4 py-2.5 text-left text-sm text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9]"
                  >
                    {t.accountTypePersonal}
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setCreateMenuOpen(false);
                      onStartRegister('organization');
                    }}
                    className="flex w-full items-center px-4 py-2.5 text-left text-sm text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9]"
                  >
                    {t.accountTypeOrg}
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setCreateMenuOpen(false);
                      onStartRegister('business');
                    }}
                    className="flex w-full items-center px-4 py-2.5 text-left text-sm text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9]"
                  >
                    {t.accountTypeBusiness}
                  </button>
                </div>
              )}
            </div>

            <PrimaryButton type="submit" loading={loading}>
              {t.next}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 2: Password */}
      {step === 'password' && account && (
        <form onSubmit={handlePasswordSubmit} className="space-y-4">
          <ErrorBanner message={error} />

          <FloatingInput
            label={t.passwordLabel}
            type={showPassword ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            autoFocus
            required
          />

          <label className="inline-flex cursor-pointer items-center gap-2.5 text-sm text-[#1F1F1F]">
            <input
              type="checkbox"
              checked={showPassword}
              onChange={(e) => setShowPassword(e.target.checked)}
              className="h-4 w-4 rounded accent-[#0B57D0]"
            />
            <span>{t.showPassword}</span>
          </label>

          <div className="flex items-center justify-between pt-6">
            <TextButton
              onClick={() => {
                setError('');
                setStep('try_another_way');
              }}
            >
              {t.tryAnotherWay}
            </TextButton>
            <PrimaryButton type="submit" loading={loading}>
              {t.next}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 2B: Try Another Way (Switch between Passwordless / Passkey / Password) */}
      {step === 'try_another_way' && account && (
        <div className="space-y-3">
          <ErrorBanner message={error} />

          <button
            type="button"
            onClick={() => {
              setError('');
              setPwdlessChannel('email');
              setPwdlessSent(false);
              setPwdlessCode('');
              setStep('passwordless');
            }}
            className="flex w-full items-start gap-3.5 rounded-2xl border border-[#E0E2E0] p-4 text-left transition-colors hover:bg-[#F8FAFD]"
          >
            <Mail className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
            <div>
              <p className="text-sm font-medium text-[#1F1F1F]">
                {locale === 'id'
                  ? `Masuk tanpa sandi via email (${account.maskedEmail})`
                  : `Passwordless code via email (${account.maskedEmail})`}
              </p>
              <p className="mt-0.5 text-xs text-[#444746]">
                {locale === 'id'
                  ? 'Langsung masuk tanpa langkah verifikasi tambahan.'
                  : 'Sign in directly without an additional 2-step check.'}
              </p>
            </div>
          </button>

          {account.hasPasskey && (
            <button
              type="button"
              onClick={() => handlePasskeySignIn(account.username)}
              className="flex w-full items-start gap-3.5 rounded-2xl border border-[#E0E2E0] p-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodPasskey}</p>
                <p className="mt-0.5 text-xs text-[#444746]">{t.methodPasskeyDesc}</p>
              </div>
            </button>
          )}

          {account.hasPhone && account.maskedPhone && (
            <button
              type="button"
              onClick={() => {
                setError('');
                setPwdlessChannel(account.phoneChannel);
                setPwdlessSent(false);
                setPwdlessCode('');
                setStep('passwordless');
              }}
              className="flex w-full items-start gap-3.5 rounded-2xl border border-[#E0E2E0] p-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <MessageSquare className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">
                  {locale === 'id'
                    ? `Masuk tanpa sandi via ${account.phoneChannel.toUpperCase()} (${account.maskedPhone})`
                    : `Passwordless code via ${account.phoneChannel.toUpperCase()} (${account.maskedPhone})`}
                </p>
                <p className="mt-0.5 text-xs text-[#444746]">{t.passwordlessSubtitle}</p>
              </div>
            </button>
          )}

          {account.passwordEnabled && (
            <button
              type="button"
              onClick={() => {
                setError('');
                setStep('password');
              }}
              className="flex w-full items-start gap-3.5 rounded-2xl border border-[#E0E2E0] p-4 text-left transition-colors hover:bg-[#F8FAFD]"
            >
              <Shield className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">
                  {locale === 'id' ? 'Masukkan kata sandi Anda' : 'Enter your password'}
                </p>
              </div>
            </button>
          )}

          <div className="pt-3">
            <TextButton onClick={resetToIdentifier}>{t.back}</TextButton>
          </div>
        </div>
      )}

      {/* STEP 2C: Passwordless Verification (Skips 2FA automatically!) */}
      {step === 'passwordless' && account && (
        <form onSubmit={handleVerifyPasswordless} className="space-y-4">
          <ErrorBanner message={error} />

          {!account.passwordEnabled && (
            <p className="rounded-xl bg-[#F8FAFD] px-3.5 py-2.5 text-xs leading-relaxed text-[#444746]">
              {t.passwordDisabledNotice}
            </p>
          )}

          {!pwdlessSent ? (
            <div className="space-y-4">
              <p className="text-sm text-[#444746]">
                {locale === 'id'
                  ? `Kami akan mengirimkan kode masuk sekali pakai ke ${
                      pwdlessChannel === 'email'
                        ? account.maskedEmail
                        : `${account.maskedPhone} (${pwdlessChannel.toUpperCase()})`
                    }.`
                  : `We will send a one-time sign-in code to ${
                      pwdlessChannel === 'email'
                        ? account.maskedEmail
                        : `${account.maskedPhone} (${pwdlessChannel.toUpperCase()})`
                    }.`}
              </p>

              <div className="flex items-center justify-between pt-2">
                <TextButton onClick={() => setStep('try_another_way')}>{t.back}</TextButton>
                <PrimaryButton
                  type="button"
                  onClick={() => handleSendPasswordlessCode(pwdlessChannel)}
                  loading={loading}
                >
                  {t.sendCode}
                </PrimaryButton>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-3.5 py-3 text-sm text-[#1F1F1F]">
                <p>
                  {locale === 'id'
                    ? `Kode masuk telah dikirim ke ${pwdlessDest}.`
                    : `A sign-in code was sent to ${pwdlessDest}.`}
                </p>
                {pwdlessPreviewCode && (
                  <p className="mt-1 text-xs text-[#444746]">
                    {locale === 'id' ? 'Kode masuk Anda: ' : 'Your sign-in code: '}
                    <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                      {pwdlessPreviewCode}
                    </strong>
                  </p>
                )}
              </div>

              <FloatingInput
                label={t.enterCodeLabel}
                inputMode="numeric"
                maxLength={6}
                value={pwdlessCode}
                onChange={(e) => setPwdlessCode(e.target.value.replace(/[^0-9]/g, ''))}
                className="font-mono tracking-[0.2em] tabular-nums"
                autoFocus
                required
              />

              <div className="flex items-center justify-between pt-2">
                <TextButton onClick={() => handleSendPasswordlessCode(pwdlessChannel)}>
                  {t.resendCode}
                </TextButton>
                <PrimaryButton type="submit" loading={loading}>
                  {t.verifyAndSignIn}
                </PrimaryButton>
              </div>
            </div>
          )}
        </form>
      )}

      {/* STEP 3: 2-Step Verification (All 5 Methods!) */}
      {step === 'two_factor' && account && (
        <form onSubmit={handleVerify2fa} className="space-y-4">
          <ErrorBanner message={error} />

          {/* Method selector when multiple 2FA methods are enabled */}
          {available2fa.length > 1 && (
            <div className="flex flex-wrap gap-1.5 rounded-xl bg-[#F0F4F9] p-1">
              {available2fa.map((m) => {
                const label =
                  m === 'totp'
                    ? 'Authenticator'
                    : m === 'recovery_email'
                      ? locale === 'id'
                        ? 'Email'
                        : 'Email'
                      : m === 'recovery_phrase'
                        ? locale === 'id'
                          ? '12 Kata'
                          : '12 Words'
                        : m === 'passkey'
                          ? 'Passkey'
                          : locale === 'id'
                            ? 'Telepon'
                            : 'Phone';
                return (
                  <button
                    key={m}
                    type="button"
                    onClick={() => {
                      setActive2faMethod(m);
                      setError('');
                      setMfaCode('');
                      setMfaOtpSent(false);
                      setMfaPreviewCode(null);
                    }}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                      active2faMethod === m
                        ? 'bg-white text-[#1F1F1F] shadow-xs'
                        : 'text-[#444746] hover:text-[#1F1F1F]'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          )}

          {/* 1. Authenticator App (TOTP) */}
          {active2faMethod === 'totp' && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-[#1F1F1F]">
                <Smartphone className="h-4 w-4 text-[#0B57D0]" />
                <span>{t.methodTotp}</span>
              </div>
              <p className="text-xs text-[#444746]">{t.methodTotpDesc}</p>
              <FloatingInput
                label={t.enterCodeLabel}
                inputMode="numeric"
                maxLength={6}
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value.replace(/[^0-9]/g, ''))}
                className="font-mono tracking-[0.2em] tabular-nums"
                autoFocus
                required
              />
            </div>
          )}

          {/* 2. Recovery Email */}
          {active2faMethod === 'recovery_email' && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-[#1F1F1F]">
                <Mail className="h-4 w-4 text-[#0B57D0]" />
                <span>
                  {t.methodRecoveryEmail} ({maskedRecoveryEmail || account.maskedEmail})
                </span>
              </div>
              {!mfaOtpSent ? (
                <PrimaryButton
                  type="button"
                  onClick={() => handleSend2faOtp('recovery_email')}
                  loading={loading}
                >
                  {t.sendCode}
                </PrimaryButton>
              ) : (
                <div className="space-y-3">
                  {mfaPreviewCode && (
                    <p className="rounded-xl bg-[#F5F9FF] px-3.5 py-2.5 text-xs text-[#444746]">
                      {locale === 'id' ? 'Kode verifikasi Anda: ' : 'Your verification code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {mfaPreviewCode}
                      </strong>
                    </p>
                  )}
                  <FloatingInput
                    label={t.enterCodeLabel}
                    inputMode="numeric"
                    maxLength={6}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="font-mono tracking-[0.2em] tabular-nums"
                    required
                  />
                </div>
              )}
            </div>
          )}

          {/* 3. 12-Word Recovery Phrase Challenge */}
          {active2faMethod === 'recovery_phrase' && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-[#1F1F1F]">
                <Sparkles className="h-4 w-4 text-[#0B57D0]" />
                <span>{t.methodRecoveryPhrase}</span>
              </div>
              <p className="text-xs text-[#444746]">{t.methodRecoveryPhraseDesc}</p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {phraseIndices.map((wordIdx) => (
                  <FloatingInput
                    key={wordIdx}
                    label={locale === 'id' ? `Kata #${wordIdx + 1}` : `Word #${wordIdx + 1}`}
                    value={phraseAnswers[wordIdx] || ''}
                    onChange={(e) =>
                      setPhraseAnswers((prev) => ({ ...prev, [wordIdx]: e.target.value }))
                    }
                    className="font-mono"
                    required
                  />
                ))}
              </div>
            </div>
          )}

          {/* 4. Passkey */}
          {active2faMethod === 'passkey' && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-[#1F1F1F]">
                <KeyRound className="h-4 w-4 text-[#0B57D0]" />
                <span>{t.methodPasskey}</span>
              </div>
              <p className="text-xs text-[#444746]">{t.methodPasskeyDesc}</p>
            </div>
          )}

          {/* 5. Phone OTP (Telegram / WhatsApp / SMS) */}
          {active2faMethod === 'phone_otp' && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium text-[#1F1F1F]">
                <MessageSquare className="h-4 w-4 text-[#0B57D0]" />
                <span>
                  {t.methodPhone} {maskedMfaPhone ? `(${maskedMfaPhone})` : ''}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {(activePhoneChannels.length > 0
                  ? activePhoneChannels
                  : (['telegram', 'whatsapp', 'sms'] as PhoneChannel[])
                ).map((ch) => (
                  <button
                    key={ch}
                    type="button"
                    onClick={() => {
                      setMfaPhoneChannel(ch);
                      setMfaOtpSent(false);
                    }}
                    className={`rounded-full border px-3 py-1 text-xs font-medium capitalize transition-colors ${
                      mfaPhoneChannel === ch
                        ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0]'
                        : 'border-[#C4C7C5] text-[#444746] hover:bg-[#F0F4F9]'
                    }`}
                  >
                    {ch === 'sms' ? 'SMS' : ch === 'whatsapp' ? 'WhatsApp' : 'Telegram'}
                  </button>
                ))}
              </div>
              {!mfaOtpSent ? (
                <PrimaryButton
                  type="button"
                  onClick={() => handleSend2faOtp('phone_otp', mfaPhoneChannel)}
                  loading={loading}
                >
                  {t.sendCode}
                </PrimaryButton>
              ) : (
                <div className="space-y-3">
                  {mfaPreviewCode && (
                    <p className="rounded-xl bg-[#F5F9FF] px-3.5 py-2.5 text-xs text-[#444746]">
                      {locale === 'id' ? 'Kode verifikasi Anda: ' : 'Your verification code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {mfaPreviewCode}
                      </strong>
                    </p>
                  )}
                  <FloatingInput
                    label={t.enterCodeLabel}
                    inputMode="numeric"
                    maxLength={6}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="font-mono tracking-[0.2em] tabular-nums"
                    required
                  />
                </div>
              )}
            </div>
          )}

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('try_another_way')}>{t.tryAnotherWay}</TextButton>
            {(active2faMethod === 'totp' ||
              active2faMethod === 'recovery_phrase' ||
              active2faMethod === 'passkey' ||
              mfaOtpSent) && (
              <PrimaryButton type="submit" loading={loading}>
                {t.verifyAndSignIn}
              </PrimaryButton>
            )}
          </div>
        </form>
      )}

      {/* ACCOUNT RECOVERY VIEW */}
      {step === 'recover' && (
        <div className="space-y-4">
          <div
            role="tablist"
            aria-label={locale === 'id' ? 'Metode pemulihan akun' : 'Account recovery methods'}
            className="flex gap-1 rounded-xl bg-[#F0F4F9] p-1 dark:bg-[#13171E]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={effectiveRecoverTab === 'email'}
              onClick={() => {
                setRecoverTab('email');
                setError('');
              }}
              className={`flex-1 rounded-lg py-2 text-xs font-medium transition-colors ${
                effectiveRecoverTab === 'email'
                  ? 'bg-white text-[#1F1F1F] shadow-xs dark:bg-[#242A35] dark:text-[#E6E9EF]'
                  : 'text-[#444746] hover:text-[#1F1F1F] dark:text-[#A8B0BC] dark:hover:text-[#E6E9EF]'
              }`}
            >
              {locale === 'id' ? 'Email pemulihan' : 'Recovery email'}
            </button>

            {phoneRecoveryEnabled && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveRecoverTab === 'phone'}
                onClick={() => {
                  setRecoverTab('phone');
                  setError('');
                }}
                className={`flex-1 rounded-lg py-2 text-xs font-medium transition-colors ${
                  effectiveRecoverTab === 'phone'
                    ? 'bg-white text-[#1F1F1F] shadow-xs dark:bg-[#242A35] dark:text-[#E6E9EF]'
                    : 'text-[#444746] hover:text-[#1F1F1F] dark:text-[#A8B0BC] dark:hover:text-[#E6E9EF]'
                }`}
              >
                {locale === 'id' ? 'Nomor Telepon' : 'Phone Number'}
              </button>
            )}

            <button
              type="button"
              role="tab"
              aria-selected={effectiveRecoverTab === 'phrase'}
              onClick={() => {
                setRecoverTab('phrase');
                setError('');
              }}
              className={`flex-1 rounded-lg py-2 text-xs font-medium transition-colors ${
                effectiveRecoverTab === 'phrase'
                  ? 'bg-white text-[#1F1F1F] shadow-xs dark:bg-[#242A35] dark:text-[#E6E9EF]'
                  : 'text-[#444746] hover:text-[#1F1F1F] dark:text-[#A8B0BC] dark:hover:text-[#E6E9EF]'
              }`}
            >
              {locale === 'id' ? '12 Kata Pemulihan' : '12-Word Phrase'}
            </button>
          </div>

          {effectiveRecoverTab === 'phone' ? (
            <PhoneRecoverySection
              locale={locale}
              phoneChannels={socialConfig.phoneChannels}
              onBack={resetToIdentifier}
              onAuthenticated={onAuthenticated}
            />
          ) : (
            <form onSubmit={handleRecoverSubmit} className="space-y-4">
              <ErrorBanner message={error} />

              {effectiveRecoverTab === 'email' ? (
                <FloatingInput
                  label={t.existingEmailLabel}
                  type="email"
                  value={recoverEmail}
                  onChange={(e) => setRecoverEmail(e.target.value)}
                  autoFocus
                  required
                />
              ) : (
                <div>
                  <label
                    htmlFor="vz-recover-phrase"
                    className="mb-1.5 block text-xs font-medium text-[#444746]"
                  >
                    {locale === 'id'
                      ? 'Masukkan 12 kata pemulihan Anda dipisahkan spasi'
                      : 'Enter your 12 recovery words separated by spaces'}
                  </label>
                  <textarea
                    id="vz-recover-phrase"
                    rows={3}
                    value={recoverPhrase}
                    onChange={(e) => setRecoverPhrase(e.target.value)}
                    className="w-full rounded-lg border border-[#747775] bg-white p-3 font-mono text-sm text-[#1F1F1F] focus:border-[#0B57D0] focus:outline-none dark:border-[#4B5563] dark:bg-[#1B1F27] dark:text-[#E6E9EF] dark:focus:border-[#8AB4F8]"
                    required
                  />
                </div>
              )}

              {recoveredHandle && (
                <div className="rounded-xl border border-[#C4EED0] bg-[#F2FBF5] p-4 text-sm text-[#146C2E]">
                  <p className="font-medium">
                    {locale === 'id' ? 'Akun ditemukan:' : 'Account found:'}
                  </p>
                  <p className="mt-1 text-[#1F1F1F]">
                    @{recoveredHandle.username} · {recoveredHandle.vzMail}
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setIdentifier(recoveredHandle.username);
                      setStep('identifier');
                    }}
                    className="mt-2 text-xs font-medium text-[#0B57D0] hover:underline"
                  >
                    {locale === 'id' ? 'Gunakan akun ini untuk masuk' : 'Use this account to sign in'}
                  </button>
                </div>
              )}

              <div className="flex items-center justify-between pt-4">
                <TextButton onClick={resetToIdentifier}>{t.back}</TextButton>
                <PrimaryButton type="submit" loading={loading}>
                  {t.next}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>
      )}

      {/* MORE SOCIAL PROVIDERS PICKER MODAL (X, GitHub, TikTok, Amazon, Yahoo, LinkedIn, LINE + secret-gated Apple/VK) */}
      <ModalDialog
        open={moreProvidersOpen}
        title={t.moreSocialModalTitle}
        onClose={() => setMoreProvidersOpen(false)}
      >
        <div className="space-y-4">
          <p className="text-sm leading-relaxed text-[#444746]">{t.moreSocialModalSubtitle}</p>
          <div className="flex flex-wrap justify-center gap-2.5">
            {(socialConfigLoaded && !socialConfig.isLocalDev
              ? getVisibleExtendedSocialProviders(socialConfig).filter((p) => socialConfig[p])
              : getVisibleExtendedSocialProviders(socialConfig)
            ).map((provider) => {
              const label = SOCIAL_PROVIDER_LABELS[provider];
              return (
                <button
                  key={provider}
                  type="button"
                  aria-label={t.continueWithProvider(label)}
                  onClick={() => handleOAuthProviderClick(provider)}
                  disabled={loading}
                  className="flex min-h-[44px] w-[calc((100%-0.625rem)/2)] items-center justify-center gap-2 rounded-full border border-[#C4C7C5] bg-white px-3.5 py-2 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F8FAFD] focus-visible:outline-2 focus-visible:outline-[#0B57D0] sm:w-[calc((100%-1.25rem)/3)]"
                >
                  <SocialProviderIcon provider={provider} />
                  <span className="truncate">{label}</span>
                </button>
              );
            })}
          </div>
          <div className="flex justify-end pt-1">
            <TextButton onClick={() => setMoreProvidersOpen(false)}>{t.close}</TextButton>
          </div>
        </div>
      </ModalDialog>

      {/* SOCIAL LOGIN MODAL (STRICTLY local development only — never rendered in production) */}
      {socialConfig.isLocalDev && (
        <ModalDialog
          open={socialModal !== null}
          title={
            socialModal
              ? t.continueWithProvider(SOCIAL_PROVIDER_LABELS[socialModal])
              : t.continueGoogle
          }
          onClose={() => setSocialModal(null)}
        >
          <form onSubmit={handleSocialSubmit} className="space-y-4">
            <p className="text-sm leading-relaxed text-[#444746]">
              {locale === 'id'
                ? `Masuk menggunakan akun ${
                    socialModal ? SOCIAL_PROVIDER_LABELS[socialModal] : 'Google'
                  } Anda untuk terhubung otomatis ke ekosistem VZ.`
                : `Sign in with your ${
                    socialModal ? SOCIAL_PROVIDER_LABELS[socialModal] : 'Google'
                  } account to connect seamlessly to the VZ ecosystem.`}
            </p>
            <ErrorBanner message={error} />
            <FloatingInput
              label={locale === 'id' ? 'Alamat email akun' : 'Account email address'}
              type="email"
              value={socialEmail}
              onChange={(e) => setSocialEmail(e.target.value)}
              autoFocus
              required
            />
            <FloatingInput
              label={locale === 'id' ? 'Nama lengkap (opsional)' : 'Full name (optional)'}
              value={socialName}
              onChange={(e) => setSocialName(e.target.value)}
            />
            <div className="flex items-center justify-end gap-2 pt-2">
              <TextButton onClick={() => setSocialModal(null)}>{t.cancel}</TextButton>
              <PrimaryButton type="submit" loading={loading}>
                {t.continue}
              </PrimaryButton>
            </div>
          </form>
        </ModalDialog>
      )}
    </AuthShell>
  );
}
