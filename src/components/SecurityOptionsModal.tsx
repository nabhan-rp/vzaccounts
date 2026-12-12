import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  Check,
  Copy,
  KeyRound,
  Lock,
  Mail,
  MessageSquare,
  Smartphone,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { PhoneChannel } from '../lib/authCore';
import { apiRequest, translateError, type PublicUser } from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { createBrowserPasskey } from '../lib/webauthn';
import { PhoneNumberInput } from './PhoneNumberInput';
import {
  ErrorBanner,
  FloatingInput,
  ModalDialog,
  PrimaryButton,
  TextButton,
} from './UiPrimitives';

interface SecurityOptionsModalProps {
  open: boolean;
  locale: Locale;
  user: PublicUser;
  onClose: () => void;
  onUserUpdated: (user: PublicUser) => void;
}

/**
 * Real RFC-compliant scannable TOTP QR code rendered as a PNG data URL (no raw HTML injection).
 */
function RealTotpQrCode({ otpauthUri }: { otpauthUri: string }) {
  const [dataUrl, setDataUrl] = useState<string>('');

  useEffect(() => {
    let active = true;
    QRCode.toDataURL(otpauthUri, {
      width: 144,
      margin: 1,
      errorCorrectionLevel: 'M',
      color: { dark: '#1F1F1F', light: '#FFFFFF' },
    })
      .then((url) => {
        if (active) setDataUrl(url);
      })
      .catch(() => {
        if (active) setDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [otpauthUri]);

  if (!dataUrl) {
    return (
      <div
        aria-label="Memuat Kode QR Aplikasi Authenticator"
        className="flex h-[136px] w-[136px] shrink-0 items-center justify-center rounded-lg border border-[#E0E2E0] bg-white text-xs text-[#444746]"
      >
        QR...
      </div>
    );
  }

  return (
    <img
      src={dataUrl}
      alt="Kode QR Aplikasi Authenticator"
      width={136}
      height={136}
      className="h-[136px] w-[136px] shrink-0 rounded-lg border border-[#E0E2E0] bg-white p-1.5"
    />
  );
}

export function SecurityOptionsModal({
  open,
  locale,
  user,
  onClose,
  onUserUpdated,
}: SecurityOptionsModalProps) {
  const t = DICTIONARY[locale];
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // TOTP enrollment state
  const [totpSetup, setTotpSetup] = useState<{
    secret: string;
    otpauthUri: string;
    previewCode?: string;
  } | null>(null);
  const [totpCode, setTotpCode] = useState('');

  // Recovery email state (with OTP verification when changing to a new address)
  const [editingRecEmail, setEditingRecEmail] = useState(false);
  const [recEmailInput, setRecEmailInput] = useState(user.recoveryEmail || user.primaryEmail);
  const [recEmailOtpSent, setRecEmailOtpSent] = useState(false);
  const [recEmailCode, setRecEmailCode] = useState('');
  const [recEmailPreviewCode, setRecEmailPreviewCode] = useState<string | null>(null);

  // 12-word phrase 2-step verified enrollment state
  const [pendingPhrase, setPendingPhrase] = useState<{
    words: string[];
    challengeIndices: number[];
  } | null>(null);
  const [phraseAnswers, setPhraseAnswers] = useState<Record<number, string>>({});
  const [copiedPhrase, setCopiedPhrase] = useState(false);

  // Passkey state
  const [addingPasskey, setAddingPasskey] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState('');

  // Phone verification state (Telegram / WhatsApp / SMS)
  const [editingPhone, setEditingPhone] = useState(false);
  const [phoneInput, setPhoneInput] = useState(user.phoneNumber || '');
  const [phoneChannel, setPhoneChannel] = useState<PhoneChannel>(user.phoneChannel || 'telegram');
  const [phoneOtpSent, setPhoneOtpSent] = useState(false);
  const [phoneCode, setPhoneCode] = useState('');
  const [phonePreviewCode, setPhonePreviewCode] = useState<string | null>(null);

  async function handleTogglePassword() {
    setError('');
    setNotice('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/password-toggle',
      {
        method: 'POST',
        body: { enabled: !user.passwordEnabled },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    onUserUpdated(res.data.user);
    setNotice(
      res.data.user.passwordEnabled
        ? locale === 'id'
          ? 'Login dengan kata sandi diaktifkan.'
          : 'Password sign-in enabled.'
        : locale === 'id'
          ? 'Login dengan kata sandi dinonaktifkan. Anda dapat masuk tanpa sandi.'
          : 'Password sign-in turned off. You can sign in passwordless.'
    );
  }

  async function handleStartTotp() {
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      secret?: string;
      otpauthUri?: string;
      previewCode?: string;
    }>('/api/account/security/totp/setup', { method: 'POST' });
    setLoading(false);
    if (!res.ok || !res.data.secret || !res.data.otpauthUri) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setTotpSetup({
      secret: res.data.secret,
      otpauthUri: res.data.otpauthUri,
      previewCode: res.data.previewCode,
    });
    setTotpCode('');
  }

  async function handleConfirmTotp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/totp/confirm',
      {
        method: 'POST',
        body: { code: totpCode.trim() },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setTotpSetup(null);
    onUserUpdated(res.data.user);
    setNotice(
      locale === 'id' ? 'Aplikasi Authenticator berhasil diaktifkan.' : 'Authenticator app enabled.'
    );
  }

  async function handleDisableTotp() {
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/totp',
      { method: 'DELETE' }
    );
    setLoading(false);
    if (res.ok && res.data.user) {
      onUserUpdated(res.data.user);
    }
  }

  async function handleSaveRecoveryEmail(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    setLoading(true);
    if (recEmailOtpSent) {
      const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
        '/api/account/security/recovery-email',
        {
          method: 'POST',
          body: { action: 'confirm', code: recEmailCode.trim() },
        }
      );
      setLoading(false);
      if (!res.ok || !res.data.user) {
        setError(translateError(res.data.error, locale));
        return;
      }
      setEditingRecEmail(false);
      setRecEmailOtpSent(false);
      setRecEmailCode('');
      setRecEmailPreviewCode(null);
      onUserUpdated(res.data.user);
      setNotice(
        locale === 'id' ? 'Email pemulihan berhasil diverifikasi.' : 'Recovery email verified.'
      );
      return;
    }

    const res = await apiRequest<{
      ok: boolean;
      user?: PublicUser;
      requiresVerification?: boolean;
      previewCode?: string;
    }>('/api/account/security/recovery-email', {
      method: 'POST',
      body: { email: recEmailInput.trim(), enabled: true },
    });
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.requiresVerification) {
      setRecEmailOtpSent(true);
      setRecEmailCode('');
      setRecEmailPreviewCode(res.data.previewCode ?? null);
      return;
    }
    if (res.data.user) {
      setEditingRecEmail(false);
      onUserUpdated(res.data.user);
      setNotice(
        locale === 'id' ? 'Email pemulihan berhasil diaktifkan.' : 'Recovery email enabled.'
      );
    }
  }

  async function handleDisableRecoveryEmail() {
    setError('');
    setNotice('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/recovery-email',
      { method: 'POST', body: { enabled: false } }
    );
    setLoading(false);
    if (res.ok && res.data.user) {
      setRecEmailOtpSent(false);
      onUserUpdated(res.data.user);
    }
  }

  async function handleBeginPhrase() {
    setError('');
    setNotice('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      words?: string[];
      challengeIndices?: number[];
    }>('/api/account/security/recovery-phrase', {
      method: 'POST',
      body: { action: 'begin' },
    });
    setLoading(false);
    if (!res.ok || !res.data.words || !res.data.challengeIndices) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setPendingPhrase({
      words: res.data.words,
      challengeIndices: res.data.challengeIndices,
    });
    setPhraseAnswers({});
  }

  async function handleConfirmPhrase(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingPhrase) return;
    setError('');
    setNotice('');
    const answers = pendingPhrase.challengeIndices.map((idx) => ({
      index: idx,
      word: (phraseAnswers[idx] || '').trim().toLowerCase(),
    }));
    if (answers.some((a) => !a.word)) {
      setError(
        locale === 'id'
          ? 'Isi ketiga kata verifikasi terlebih dahulu.'
          : 'Please enter all three verification words.'
      );
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/recovery-phrase',
      {
        method: 'POST',
        body: { action: 'confirm', answers },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setPendingPhrase(null);
    setPhraseAnswers({});
    onUserUpdated(res.data.user);
    setNotice(
      locale === 'id'
        ? 'Frasa 12 kata pemulihan berhasil diverifikasi dan diaktifkan.'
        : '12-word recovery phrase verified and enabled.'
    );
  }

  async function handleDisablePhrase() {
    setError('');
    setNotice('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/recovery-phrase',
      { method: 'POST', body: { action: 'disable' } }
    );
    setLoading(false);
    if (res.ok && res.data.user) {
      setPendingPhrase(null);
      onUserUpdated(res.data.user);
    }
  }

  async function handleAddPasskey(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    setLoading(true);

    const optRes = await apiRequest<{
      ok: boolean;
      challengeId?: string;
      challenge?: string;
      rp?: { id: string; name: string };
      user?: { id: string; name: string; displayName: string };
      excludeCredentialIds?: string[];
    }>('/api/account/security/passkey/options', {
      method: 'POST',
    });
    if (
      !optRes.ok ||
      !optRes.data.challengeId ||
      !optRes.data.challenge ||
      !optRes.data.rp ||
      !optRes.data.user
    ) {
      setLoading(false);
      setError(translateError(optRes.data.error, locale));
      return;
    }

    const credRes = await createBrowserPasskey({
      challenge: optRes.data.challenge,
      rp: optRes.data.rp,
      user: optRes.data.user,
      excludeCredentialIds: optRes.data.excludeCredentialIds,
    });
    if (!credRes.ok) {
      setLoading(false);
      setError(translateError(credRes.error, locale));
      return;
    }

    const verifyRes = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/passkey/verify',
      {
        method: 'POST',
        body: {
          challengeId: optRes.data.challengeId,
          label: passkeyLabel.trim() || 'Perangkat Ini',
          credential: credRes.credential,
        },
      }
    );
    setLoading(false);
    if (!verifyRes.ok || !verifyRes.data.user) {
      setError(translateError(verifyRes.data.error, locale));
      return;
    }
    setPasskeyLabel('');
    setAddingPasskey(false);
    onUserUpdated(verifyRes.data.user);
    setNotice(
      locale === 'id' ? 'Kunci Sandi berhasil didaftarkan pada perangkat ini.' : 'Passkey registered.'
    );
  }

  async function handleDeletePasskey(id: string) {
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      `/api/account/security/passkey/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    );
    setLoading(false);
    if (res.ok && res.data.user) onUserUpdated(res.data.user);
  }

  async function handleSendPhoneOtp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; previewCode?: string }>(
      '/api/account/security/phone/send',
      {
        method: 'POST',
        body: { phone: phoneInput.trim(), channel: phoneChannel },
      }
    );
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setPhoneOtpSent(true);
    setPhonePreviewCode(res.data.previewCode ?? null);
  }

  async function handleConfirmPhoneOtp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/phone/confirm',
      {
        method: 'POST',
        body: { code: phoneCode.trim() },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setEditingPhone(false);
    setPhoneOtpSent(false);
    setPhoneCode('');
    onUserUpdated(res.data.user);
  }

  async function handleDisablePhone() {
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/account/security/phone',
      { method: 'DELETE' }
    );
    setLoading(false);
    if (res.ok && res.data.user) onUserUpdated(res.data.user);
  }

  return (
    <ModalDialog open={open} title={t.securityTitle} onClose={onClose} maxWidth="max-w-[620px]">
      <div className="space-y-5">
        <p className="text-sm text-[#444746]">{t.securitySubtitle}</p>
        <ErrorBanner message={error} />
        {notice && (
          <div className="flex items-center gap-2 rounded-xl border border-[#C4EED0] bg-[#F2FBF5] px-3.5 py-2.5 text-sm text-[#146C2E]">
            <Check className="h-4 w-4 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        {/* Password Sign-in Toggle */}
        <div className="flex items-start justify-between gap-4 border-b border-[#E0E2E0] pb-4">
          <div className="flex items-start gap-3">
            <Lock className="mt-0.5 h-5 w-5 shrink-0 text-[#444746]" />
            <div>
              <p className="text-sm font-medium text-[#1F1F1F]">{t.passwordSignInToggle}</p>
              <p className="mt-0.5 text-xs text-[#444746]">{t.passwordSignInToggleDesc}</p>
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={user.passwordEnabled}
            aria-label={t.passwordSignInToggle}
            disabled={loading}
            onClick={handleTogglePassword}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
              user.passwordEnabled ? 'bg-[#0B57D0]' : 'bg-[#C4C7C5]'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 rounded-full bg-white transition-transform ${
                user.passwordEnabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        {/* 1. Authenticator App (TOTP) */}
        <div className="space-y-3 border-b border-[#E0E2E0] pb-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <Smartphone className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodTotp}</p>
                <p className="text-xs text-[#444746]">
                  {user.totpEnabled ? t.enabled : t.notSet}
                </p>
              </div>
            </div>
            {user.totpEnabled ? (
              <TextButton onClick={handleDisableTotp} className="text-[#B3261E] hover:bg-[#FCEEEE]">
                {t.remove}
              </TextButton>
            ) : (
              <TextButton onClick={handleStartTotp}>{t.setup}</TextButton>
            )}
          </div>

          {totpSetup && (
            <form
              onSubmit={handleConfirmTotp}
              className="space-y-3 rounded-2xl border border-[#E0E2E0] bg-[#F8FAFD] p-4"
            >
              <div className="flex flex-col items-start gap-4 sm:flex-row">
                <RealTotpQrCode otpauthUri={totpSetup.otpauthUri} />
                <div className="space-y-2 text-xs text-[#444746]">
                  <p className="font-medium text-[#1F1F1F]">
                    {locale === 'id'
                      ? 'Pindai QR atau salin kunci manual ke aplikasi autentikator Anda:'
                      : 'Scan the QR code or enter this key in your authenticator app:'}
                  </p>
                  <p className="break-all rounded-lg bg-white px-2.5 py-1.5 font-mono text-xs text-[#1F1F1F] border border-[#E0E2E0]">
                    {totpSetup.secret}
                  </p>
                  {totpSetup.previewCode && (
                    <p>
                      {locale === 'id' ? 'Kode saat ini: ' : 'Current code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {totpSetup.previewCode}
                      </strong>
                    </p>
                  )}
                </div>
              </div>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <FloatingInput
                  label={t.enterCodeLabel}
                  inputMode="numeric"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/[^0-9]/g, ''))}
                  className="font-mono tracking-[0.2em] tabular-nums"
                  required
                />
                <PrimaryButton type="submit" loading={loading}>
                  {t.saveChanges}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>

        {/* 2. Recovery Email */}
        <div className="space-y-3 border-b border-[#E0E2E0] pb-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <Mail className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodRecoveryEmail}</p>
                <p className="text-xs text-[#444746]">
                  {user.recoveryEmailVerified && user.recoveryEmail
                    ? `${t.enabled} · ${user.recoveryEmail}`
                    : t.notSet}
                </p>
              </div>
            </div>
            {user.recoveryEmailVerified ? (
              <TextButton
                onClick={handleDisableRecoveryEmail}
                className="text-[#B3261E] hover:bg-[#FCEEEE]"
              >
                {t.remove}
              </TextButton>
            ) : (
              <TextButton onClick={() => setEditingRecEmail((p) => !p)}>{t.setup}</TextButton>
            )}
          </div>

          {editingRecEmail && (
            <form
              onSubmit={handleSaveRecoveryEmail}
              className="space-y-3 rounded-2xl border border-[#E0E2E0] bg-[#F8FAFD] p-4"
            >
              <FloatingInput
                label={t.methodRecoveryEmail}
                type="email"
                value={recEmailInput}
                onChange={(e) => {
                  setRecEmailInput(e.target.value);
                  if (recEmailOtpSent) {
                    setRecEmailOtpSent(false);
                    setRecEmailCode('');
                    setRecEmailPreviewCode(null);
                  }
                }}
                required
              />
              {recEmailOtpSent && (
                <div className="space-y-2">
                  <p className="text-xs text-[#444746]">
                    {locale === 'id'
                      ? `Masukkan kode 6 digit yang dikirim ke ${recEmailInput.trim()}.`
                      : `Enter the 6-digit verification code sent to ${recEmailInput.trim()}.`}
                  </p>
                  {recEmailPreviewCode && (
                    <p className="text-xs text-[#444746]">
                      {locale === 'id' ? 'Kode verifikasi Anda: ' : 'Your verification code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {recEmailPreviewCode}
                      </strong>
                    </p>
                  )}
                  <FloatingInput
                    label={t.enterCodeLabel}
                    inputMode="numeric"
                    maxLength={6}
                    value={recEmailCode}
                    onChange={(e) => setRecEmailCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="font-mono tracking-[0.2em] tabular-nums"
                    required
                  />
                </div>
              )}
              <div className="flex justify-end">
                <PrimaryButton type="submit" loading={loading}>
                  {recEmailOtpSent ? t.saveChanges : t.next}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>

        {/* 3. 12-Word Recovery Phrase (Strict 2-step verified enrollment) */}
        <div className="space-y-3 border-b border-[#E0E2E0] pb-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <Sparkles className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodRecoveryPhrase}</p>
                <p className="text-xs text-[#444746]">
                  {user.recoveryPhraseEnabled ? t.enabled : t.notSet}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1">
              {user.recoveryPhraseEnabled && (
                <TextButton
                  onClick={handleDisablePhrase}
                  disabled={loading}
                  className="text-[#B3261E] hover:bg-[#FCEEEE]"
                >
                  {t.remove}
                </TextButton>
              )}
              <TextButton onClick={handleBeginPhrase} disabled={loading}>
                {user.recoveryPhraseEnabled
                  ? locale === 'id'
                    ? 'Buat Ulang'
                    : 'Regenerate'
                  : t.setup}
              </TextButton>
            </div>
          </div>

          {pendingPhrase && (
            <form
              onSubmit={handleConfirmPhrase}
              className="space-y-3.5 rounded-2xl border border-[#E0E2E0] bg-[#F8FAFD] p-4"
            >
              <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                {pendingPhrase.words.map((w, i) => (
                  <div key={`${i}-${w}`} className="rounded bg-white px-2.5 py-1.5 text-xs">
                    <span className="mr-1.5 text-[#444746] tabular-nums">{i + 1}.</span>
                    <span className="font-mono font-medium text-[#1F1F1F]">{w}</span>
                  </div>
                ))}
              </div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(pendingPhrase.words.join(' '));
                  } catch {
                    // ignore
                  }
                  setCopiedPhrase(true);
                  window.setTimeout(() => setCopiedPhrase(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#0B57D0] hover:underline"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copiedPhrase ? t.copiedWords : t.copyWords}</span>
              </button>

              <div className="space-y-2 border-t border-[#E0E2E0] pt-3">
                <p className="text-xs font-medium text-[#1F1F1F]">
                  {locale === 'id'
                    ? 'Verifikasi 3 kata berikut sebelum menyimpan frasa pemulihan Anda:'
                    : 'Verify these 3 words before saving your recovery phrase:'}
                </p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  {pendingPhrase.challengeIndices.map((wordIdx) => (
                    <FloatingInput
                      key={wordIdx}
                      label={locale === 'id' ? `Kata #${wordIdx + 1}` : `Word #${wordIdx + 1}`}
                      value={phraseAnswers[wordIdx] || ''}
                      onChange={(e) =>
                        setPhraseAnswers((prev) => ({
                          ...prev,
                          [wordIdx]: e.target.value.toLowerCase().replace(/\s+/g, ''),
                        }))
                      }
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono"
                      required
                    />
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-end gap-2">
                <TextButton
                  onClick={() => {
                    setPendingPhrase(null);
                    setPhraseAnswers({});
                  }}
                >
                  {t.cancel}
                </TextButton>
                <PrimaryButton type="submit" loading={loading}>
                  {t.saveChanges}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>

        {/* 4. Passkeys */}
        <div className="space-y-3 border-b border-[#E0E2E0] pb-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodPasskey}</p>
                <p className="text-xs text-[#444746]">
                  {user.passkeys.length > 0
                    ? `${user.passkeys.length} ${locale === 'id' ? 'perangkat terdaftar' : 'registered'}`
                    : t.notSet}
                </p>
              </div>
            </div>
            <TextButton onClick={() => setAddingPasskey((p) => !p)}>{t.setup}</TextButton>
          </div>

          {user.passkeys.length > 0 && (
            <ul className="space-y-1.5 pl-8">
              {user.passkeys.map((pk) => (
                <li
                  key={pk.id}
                  className="flex items-center justify-between rounded-lg bg-[#F8FAFD] px-3 py-2 text-xs text-[#1F1F1F]"
                >
                  <span>{pk.label}</span>
                  <button
                    type="button"
                    aria-label={`Hapus ${pk.label}`}
                    onClick={() => handleDeletePasskey(pk.id)}
                    className="text-[#444746] hover:text-[#B3261E]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </li>
              ))}
            </ul>
          )}

          {addingPasskey && (
            <form onSubmit={handleAddPasskey} className="flex flex-col gap-2 sm:flex-row">
              <FloatingInput
                label={locale === 'id' ? 'Nama perangkat (contoh: Laptop Kerja)' : 'Device label'}
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
                required
              />
              <PrimaryButton type="submit" loading={loading}>
                {t.saveChanges}
              </PrimaryButton>
            </form>
          )}
        </div>

        {/* 5. Phone Number (Telegram / WhatsApp / SMS) */}
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <MessageSquare className="mt-0.5 h-5 w-5 shrink-0 text-[#0B57D0]" />
              <div>
                <p className="text-sm font-medium text-[#1F1F1F]">{t.methodPhone}</p>
                <p className="text-xs text-[#444746]">
                  {user.phoneVerified && user.phoneNumber
                    ? `${user.phoneNumber} · ${user.phoneChannel.toUpperCase()}`
                    : t.notSet}
                </p>
              </div>
            </div>
            {user.phoneVerified ? (
              <TextButton
                onClick={handleDisablePhone}
                className="text-[#B3261E] hover:bg-[#FCEEEE]"
              >
                {t.remove}
              </TextButton>
            ) : (
              <TextButton onClick={() => setEditingPhone((p) => !p)}>{t.setup}</TextButton>
            )}
          </div>

          {editingPhone && (
            <form
              onSubmit={phoneOtpSent ? handleConfirmPhoneOtp : handleSendPhoneOtp}
              className="space-y-3 rounded-2xl border border-[#E0E2E0] bg-[#F8FAFD] p-4"
            >
              <div className="flex items-center gap-1.5">
                {(['telegram', 'whatsapp', 'sms'] as PhoneChannel[]).map((ch) => (
                  <button
                    key={ch}
                    type="button"
                    onClick={() => setPhoneChannel(ch)}
                    className={`rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                      phoneChannel === ch
                        ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0]'
                        : 'border-[#C4C7C5] bg-white text-[#444746]'
                    }`}
                  >
                    {ch === 'sms' ? 'SMS' : ch === 'whatsapp' ? 'WhatsApp' : 'Telegram'}
                  </button>
                ))}
              </div>
              <PhoneNumberInput
                label={locale === 'id' ? 'Nomor telepon aktif' : 'Phone number'}
                locale={locale}
                value={phoneInput}
                onChange={(nextPhone) => setPhoneInput(nextPhone)}
                disabled={loading}
                required
              />
              {phoneOtpSent && (
                <>
                  {phonePreviewCode && (
                    <p className="text-xs text-[#444746]">
                      {locale === 'id' ? 'Kode verifikasi Anda: ' : 'Your verification code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {phonePreviewCode}
                      </strong>
                    </p>
                  )}
                  <FloatingInput
                    label={t.enterCodeLabel}
                    inputMode="numeric"
                    maxLength={6}
                    value={phoneCode}
                    onChange={(e) => setPhoneCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="font-mono tracking-[0.2em] tabular-nums"
                    required
                  />
                </>
              )}
              <div className="flex justify-end">
                <PrimaryButton type="submit" loading={loading}>
                  {phoneOtpSent ? t.saveChanges : t.sendCode}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>

        <div className="flex justify-end pt-2">
          <PrimaryButton type="button" onClick={onClose}>
            {t.close}
          </PrimaryButton>
        </div>
      </div>
    </ModalDialog>
  );
}
