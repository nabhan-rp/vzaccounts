import React, { useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  LogIn,
  MessageCircle,
  MessageSquare,
  Send,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { evaluatePasswordStrength, type PhoneChannel } from '../lib/authCore';
import {
  apiRequest,
  setSessionToken,
  translateError,
  type PhoneChannelsConfig,
  type PublicUser,
} from '../lib/apiClient';
import { DICTIONARY, type Locale } from '../lib/i18n';
import { getActivePhoneChannels } from '../lib/socialOAuth';
import { PhoneNumberInput } from './PhoneNumberInput';
import { ErrorBanner, FloatingInput, PrimaryButton, TextButton } from './UiPrimitives';

interface PhoneRecoverySectionProps {
  locale: Locale;
  phoneChannels: PhoneChannelsConfig;
  onBack: () => void;
  onAuthenticated: (user: PublicUser) => void;
}

type PhoneRecoveryStage = 'input' | 'channel' | 'otp' | 'verified';

interface LookupResult {
  normalizedPhone: string;
  maskedPhone: string;
  verifiedChannel: PhoneChannel;
  recommendedChannel: PhoneChannel | null;
  matchedVerifiedChannel: boolean;
  activeChannels: PhoneChannel[];
}

function getChannelDisplayName(channel: PhoneChannel): string {
  if (channel === 'whatsapp') return 'WhatsApp';
  if (channel === 'telegram') return 'Telegram';
  return 'SMS';
}

function ChannelIcon({ channel }: { channel: PhoneChannel }) {
  if (channel === 'whatsapp') return <MessageCircle className="h-4 w-4 shrink-0" aria-hidden="true" />;
  if (channel === 'telegram') return <Send className="h-4 w-4 shrink-0" aria-hidden="true" />;
  return <MessageSquare className="h-4 w-4 shrink-0" aria-hidden="true" />;
}

export function PhoneRecoverySection({
  locale,
  phoneChannels,
  onBack,
  onAuthenticated,
}: PhoneRecoverySectionProps) {
  const t = DICTIONARY[locale];
  const [stage, setStage] = useState<PhoneRecoveryStage>('input');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // Stage 1 & 2: Phone lookup & channel auto-detection
  const [phoneInput, setPhoneInput] = useState('');
  const [lookup, setLookup] = useState<LookupResult | null>(null);
  const [selectedChannel, setSelectedChannel] = useState<PhoneChannel>(
    () => getActivePhoneChannels(phoneChannels)[0] ?? 'whatsapp'
  );

  // Stage 3: OTP verification
  const [otpCode, setOtpCode] = useState('');
  const [otpDestination, setOtpDestination] = useState('');
  const [previewCode, setPreviewCode] = useState<string | null>(null);

  // Stage 4: Verified account + Sign in OR Reset Password
  const [recoveredUser, setRecoveredUser] = useState<PublicUser | null>(null);
  const [resetToken, setResetToken] = useState('');
  const [showResetForm, setShowResetForm] = useState(false);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const activeChannels =
    lookup?.activeChannels && lookup.activeChannels.length > 0
      ? lookup.activeChannels
      : getActivePhoneChannels(phoneChannels);

  async function handleLookupPhone(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      normalizedPhone?: string;
      maskedPhone?: string;
      verifiedChannel?: PhoneChannel;
      recommendedChannel?: PhoneChannel | null;
      matchedVerifiedChannel?: boolean;
      activeChannels?: PhoneChannel[];
    }>('/api/auth/recover/phone/lookup', {
      method: 'POST',
      body: { phone: phoneInput.trim() },
    });
    setLoading(false);

    if (!res.ok || !res.data.normalizedPhone || !res.data.verifiedChannel) {
      setError(translateError(res.data.error, locale));
      return;
    }

    const nextLookup: LookupResult = {
      normalizedPhone: res.data.normalizedPhone,
      maskedPhone: res.data.maskedPhone || res.data.normalizedPhone,
      verifiedChannel: res.data.verifiedChannel,
      recommendedChannel: res.data.recommendedChannel ?? null,
      matchedVerifiedChannel: Boolean(res.data.matchedVerifiedChannel),
      activeChannels:
        res.data.activeChannels && res.data.activeChannels.length > 0
          ? res.data.activeChannels
          : getActivePhoneChannels(phoneChannels),
    };
    setLookup(nextLookup);
    if (nextLookup.recommendedChannel) {
      setSelectedChannel(nextLookup.recommendedChannel);
    } else if (nextLookup.activeChannels[0]) {
      setSelectedChannel(nextLookup.activeChannels[0]);
    }
    setOtpCode('');
    setPreviewCode(null);
    setStage('channel');
  }

  async function handleSendOtp(channelOverride?: PhoneChannel) {
    if (!lookup) return;
    const channelToUse = channelOverride ?? selectedChannel;
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      channel?: PhoneChannel;
      destination?: string;
      previewCode?: string;
    }>('/api/auth/recover/phone/send', {
      method: 'POST',
      body: {
        phone: lookup.normalizedPhone,
        channel: channelToUse,
      },
    });
    setLoading(false);

    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }

    setSelectedChannel(res.data.channel ?? channelToUse);
    setOtpDestination(res.data.destination || lookup.maskedPhone);
    setPreviewCode(res.data.previewCode ?? null);
    setOtpCode('');
    setStage('otp');
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    if (!lookup) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      token?: string;
      resetToken?: string;
      user?: PublicUser;
    }>('/api/auth/recover/phone/verify', {
      method: 'POST',
      body: {
        phone: lookup.normalizedPhone,
        code: otpCode.trim(),
      },
    });
    setLoading(false);

    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }

    if (res.data.token) {
      setSessionToken(res.data.token);
    }
    setRecoveredUser(res.data.user);
    setResetToken(res.data.resetToken || '');
    setShowResetForm(false);
    setNewPassword('');
    setConfirmPassword('');
    setStage('verified');
  }

  async function handleResetPassword(e: React.FormEvent) {
    e.preventDefault();
    if (!recoveredUser) return;
    setError('');

    const strength = evaluatePasswordStrength(newPassword);
    if (!strength.valid) {
      setError(translateError('WEAK_PASSWORD', locale));
      return;
    }
    if (newPassword !== confirmPassword) {
      setError(
        locale === 'id'
          ? 'Konfirmasi kata sandi tidak cocok.'
          : 'Password confirmation does not match.'
      );
      return;
    }

    setLoading(true);
    const res = await apiRequest<{ ok: boolean; user?: PublicUser }>(
      '/api/auth/recover/phone/reset-password',
      {
        method: 'POST',
        body: {
          resetToken,
          newPassword,
        },
      }
    );
    setLoading(false);

    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }

    onAuthenticated(res.data.user);
  }

  const strength = evaluatePasswordStrength(newPassword);

  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />

      {/* STAGE 1: Enter phone number */}
      {stage === 'input' && (
        <form onSubmit={handleLookupPhone} className="space-y-4">
          <PhoneNumberInput
            label={locale === 'id' ? 'Nomor telepon terdaftar' : 'Registered phone number'}
            locale={locale}
            value={phoneInput}
            onChange={(nextPhone) => setPhoneInput(nextPhone)}
            helperText={
              locale === 'id'
                ? 'Ketik nomor lokal (08...) atau tempel format internasional (+1, +62, dll.). Aplikasi verifikasi Anda akan terdeteksi otomatis.'
                : 'Enter a local number or paste an international number (+1, +62, etc.). Your verified messaging app will be detected automatically.'
            }
            disabled={loading}
            autoFocus
            required
          />

          <div className="flex items-center justify-between pt-3">
            <TextButton onClick={onBack}>{t.back}</TextButton>
            <PrimaryButton type="submit" loading={loading}>
              {locale === 'id' ? 'Periksa Nomor' : 'Check Number'}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STAGE 2: Auto-detected verified channel + switchable active channel picker */}
      {stage === 'channel' && lookup && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-[#D3E3FD] bg-[#F5F9FF] p-4 dark:border-[#2C3E5F] dark:bg-[#162235]">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <Smartphone className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0] dark:text-[#8AB4F8]" />
                <div>
                  <p className="text-sm font-medium text-[#1F1F1F] dark:text-[#E6E9EF]">
                    {lookup.maskedPhone}
                  </p>
                  <p className="mt-1 flex items-center gap-1.5 text-xs text-[#146C2E] dark:text-[#81C995]">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>
                      {lookup.matchedVerifiedChannel
                        ? locale === 'id'
                          ? `Terdeteksi pernah diverifikasi via ${getChannelDisplayName(lookup.verifiedChannel)}`
                          : `Detected as previously verified via ${getChannelDisplayName(lookup.verifiedChannel)}`
                        : locale === 'id'
                          ? `Sebelumnya diverifikasi via ${getChannelDisplayName(lookup.verifiedChannel)} · pilih kanal aktif di bawah`
                          : `Previously verified via ${getChannelDisplayName(lookup.verifiedChannel)} · choose an active channel below`}
                    </span>
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setStage('input');
                }}
                className="shrink-0 text-xs font-medium text-[#0B57D0] hover:underline dark:text-[#8AB4F8]"
              >
                {locale === 'id' ? 'Ubah' : 'Edit'}
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-medium text-[#444746] dark:text-[#A8B0BC]">
              {locale === 'id'
                ? 'Pilih kanal untuk menerima kode OTP 6 digit:'
                : 'Choose where to receive your 6-digit OTP code:'}
            </p>
            <div
              role="radiogroup"
              aria-label={locale === 'id' ? 'Kanal verifikasi OTP' : 'OTP verification channel'}
              className="grid grid-cols-1 gap-2 sm:grid-cols-3"
            >
              {activeChannels.map((ch) => {
                const isSelected = selectedChannel === ch;
                const isVerified = lookup.verifiedChannel === ch;
                return (
                  <button
                    key={ch}
                    type="button"
                    role="radio"
                    aria-checked={isSelected}
                    onClick={() => {
                      setError('');
                      setSelectedChannel(ch);
                    }}
                    className={`flex flex-col items-start gap-1 rounded-xl border px-3.5 py-3 text-left transition-colors focus-visible:outline-2 focus-visible:outline-[#0B57D0] ${
                      isSelected
                        ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0] dark:border-[#8AB4F8] dark:bg-[#1A2D4A] dark:text-[#A8C7FA]'
                        : 'border-[#C4C7C5] bg-white text-[#1F1F1F] hover:bg-[#F8FAFD] dark:border-[#363D4A] dark:bg-[#1B1F27] dark:text-[#E6E9EF] dark:hover:bg-[#242A35]'
                    }`}
                  >
                    <div className="flex w-full items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-sm font-medium">
                        <ChannelIcon channel={ch} />
                        <span>{getChannelDisplayName(ch)}</span>
                      </span>
                    </div>
                    {isVerified && (
                      <span className="text-[11px] font-medium text-[#146C2E] dark:text-[#81C995]">
                        {locale === 'id' ? 'Pernah diverifikasi' : 'Previously verified'}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center justify-between pt-3">
            <TextButton onClick={() => setStage('input')}>{t.back}</TextButton>
            <PrimaryButton type="button" onClick={() => handleSendOtp()} loading={loading}>
              {locale === 'id'
                ? `Kirim via ${getChannelDisplayName(selectedChannel)}`
                : `Send via ${getChannelDisplayName(selectedChannel)}`}
            </PrimaryButton>
          </div>
        </div>
      )}

      {/* STAGE 3: Enter 6-digit OTP */}
      {stage === 'otp' && lookup && (
        <form onSubmit={handleVerifyOtp} className="space-y-4">
          <div className="rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-3.5 py-3 text-sm text-[#1F1F1F] dark:border-[#2C3E5F] dark:bg-[#162235] dark:text-[#E6E9EF]">
            <p>
              {locale === 'id'
                ? `Kode OTP 6 digit telah dikirim ke ${otpDestination} melalui ${getChannelDisplayName(selectedChannel)}.`
                : `A 6-digit OTP code was sent to ${otpDestination} via ${getChannelDisplayName(selectedChannel)}.`}
            </p>
            {previewCode && (
              <p className="mt-1.5 text-xs text-[#444746] dark:text-[#A8B0BC]">
                {locale === 'id' ? 'Kode pratinjau lokal Anda: ' : 'Your local preview code: '}
                <strong
                  data-testid="phone-recovery-preview-otp"
                  className="font-mono font-semibold text-[#0B57D0] tabular-nums dark:text-[#8AB4F8]"
                >
                  {previewCode}
                </strong>
              </p>
            )}
          </div>

          <FloatingInput
            label={t.enterCodeLabel}
            inputMode="numeric"
            maxLength={6}
            value={otpCode}
            onChange={(e) => setOtpCode(e.target.value.replace(/[^0-9]/g, ''))}
            className="font-mono tracking-[0.2em] tabular-nums"
            autoFocus
            required
          />

          {activeChannels.length > 1 && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#444746] dark:text-[#A8B0BC]">
              <span>{locale === 'id' ? 'Kirim ulang lewat:' : 'Resend via:'}</span>
              {activeChannels.map((ch) => (
                <button
                  key={ch}
                  type="button"
                  disabled={loading}
                  onClick={() => handleSendOtp(ch)}
                  className={`rounded-full border px-2.5 py-1 text-xs font-medium transition-colors ${
                    selectedChannel === ch
                      ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0] dark:border-[#8AB4F8] dark:bg-[#1A2D4A] dark:text-[#A8C7FA]'
                      : 'border-[#C4C7C5] text-[#444746] hover:bg-[#F0F4F9] dark:border-[#363D4A] dark:text-[#A8B0BC] dark:hover:bg-[#242A35]'
                  }`}
                >
                  {getChannelDisplayName(ch)}
                </button>
              ))}
            </div>
          )}

          <div className="flex items-center justify-between pt-3">
            <TextButton onClick={() => setStage('channel')}>
              {locale === 'id' ? 'Ganti kanal' : 'Change channel'}
            </TextButton>
            <PrimaryButton type="submit" loading={loading} disabled={otpCode.length < 6}>
              {locale === 'id' ? 'Verifikasi Kode' : 'Verify Code'}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STAGE 4: Verified Account Card -> Sign In directly OR Change Password */}
      {stage === 'verified' && recoveredUser && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-[#C4EED0] bg-[#F2FBF5] p-4 dark:border-[#245736] dark:bg-[#12291C]">
            <div className="flex items-start gap-3">
              <CheckCircle2
                className="mt-0.5 h-5 w-5 shrink-0 text-[#146C2E] dark:text-[#81C995]"
                aria-hidden="true"
              />
              <div className="min-w-0">
                <p className="text-sm font-medium text-[#146C2E] dark:text-[#81C995]">
                  {locale === 'id'
                    ? 'Nomor telepon berhasil diverifikasi'
                    : 'Phone number verified successfully'}
                </p>
                <p className="mt-1 truncate font-display text-base font-semibold text-[#1F1F1F] dark:text-[#E6E9EF]">
                  {recoveredUser.fullName}
                </p>
                <p className="truncate text-sm text-[#444746] dark:text-[#C4C7C5]">
                  @{recoveredUser.username} · {recoveredUser.vzMail}
                </p>
              </div>
            </div>
          </div>

          {!showResetForm ? (
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between pt-1">
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setShowResetForm(true);
                }}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-full border border-[#C4C7C5] bg-white px-5 py-2 text-sm font-medium text-[#1F1F1F] transition-colors hover:bg-[#F8FAFD] focus-visible:outline-2 focus-visible:outline-[#0B57D0] dark:border-[#363D4A] dark:bg-[#242A35] dark:text-[#E6E9EF] dark:hover:bg-[#2E3544]"
              >
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                <span>{locale === 'id' ? 'Ganti Kata Sandi' : 'Change Password'}</span>
              </button>

              <PrimaryButton
                type="button"
                onClick={() => onAuthenticated(recoveredUser)}
                className="gap-2"
              >
                <LogIn className="h-4 w-4" aria-hidden="true" />
                <span>{locale === 'id' ? 'Masuk Sekarang' : 'Sign In Now'}</span>
              </PrimaryButton>
            </div>
          ) : (
            <form onSubmit={handleResetPassword} className="space-y-3.5 pt-1">
              <FloatingInput
                label={locale === 'id' ? 'Kata sandi baru' : 'New password'}
                type={showPassword ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                autoFocus
                required
              />

              {newPassword && (
                <div className="space-y-1">
                  <div className="flex gap-1">
                    {[1, 2, 3, 4].map((idx) => (
                      <div
                        key={idx}
                        className={`h-1.5 flex-1 rounded-full transition-colors ${
                          strength.score >= idx
                            ? strength.level === 'strong'
                              ? 'bg-[#146C2E] dark:bg-[#81C995]'
                              : strength.level === 'good'
                                ? 'bg-[#0B57D0] dark:bg-[#8AB4F8]'
                                : 'bg-[#D97706]'
                            : 'bg-[#E0E2E0] dark:bg-[#363D4A]'
                        }`}
                      />
                    ))}
                  </div>
                  <p className="text-xs text-[#444746] dark:text-[#A8B0BC]">
                    {locale === 'id' ? 'Kekuatan sandi: ' : 'Password strength: '}
                    <span className="font-medium text-[#1F1F1F] dark:text-[#E6E9EF]">
                      {t.passwordStrengthLabel[strength.level]}
                    </span>
                  </p>
                </div>
              )}

              <FloatingInput
                label={locale === 'id' ? 'Konfirmasi kata sandi baru' : 'Confirm new password'}
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                required
              />

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[#1F1F1F] dark:text-[#E6E9EF]">
                <input
                  type="checkbox"
                  checked={showPassword}
                  onChange={(e) => setShowPassword(e.target.checked)}
                  className="h-4 w-4 rounded accent-[#0B57D0]"
                />
                <span>{t.showPassword}</span>
              </label>

              <div className="flex items-center justify-between pt-2">
                <TextButton onClick={() => setShowResetForm(false)}>{t.cancel}</TextButton>
                <PrimaryButton type="submit" loading={loading}>
                  {locale === 'id' ? 'Simpan Sandi & Masuk' : 'Save Password & Sign In'}
                </PrimaryButton>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
