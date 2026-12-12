import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Mail,
  MailCheck,
  MessageCircle,
  MessageSquare,
  Phone,
  PhoneCall,
  PhoneIncoming,
  RefreshCw,
  Send,
} from 'lucide-react';
import {
  VZ_MAIL_DOMAIN,
  evaluatePasswordStrength,
  isValidExternalEmail,
  validateBirthDate,
  validatePhoneNumber,
  validateUsername,
  type AccountType,
  type GenderOption,
} from '../lib/authCore';
import {
  apiRequest,
  setSessionToken,
  translateError,
  type PhoneOtpDeliveryChannel,
  type PhoneVerificationCategory,
  type PhoneVerificationMethodsConfig,
  type PublicUser,
  type ReverseOtpChannel,
  type SocialConfigResponse,
} from '../lib/apiClient';
import { DICTIONARY, type Locale, MONTHS } from '../lib/i18n';
import {
  getActiveOtpDeliveryChannels,
  getActivePhoneVerificationCategories,
  getActiveReverseOtpChannels,
} from '../lib/socialOAuth';
import { AuthShell } from './AuthShell';
import { PhoneNumberInput } from './PhoneNumberInput';
import { TurnstileWidget } from './TurnstileWidget';
import {
  ErrorBanner,
  FloatingInput,
  FloatingSelect,
  ModalDialog,
  PrimaryButton,
  TextButton,
} from './UiPrimitives';

interface RegisterFlowProps {
  locale: Locale;
  onLocaleChange: (l: Locale) => void;
  accountType: AccountType;
  targetServiceName?: string | null;
  onBackToLogin: () => void;
  onSuccess: (user: PublicUser) => void;
}

type RegStep = 'name' | 'basic' | 'verify_email' | 'username' | 'password' | 'recovery';

export function RegisterFlow({
  locale,
  onLocaleChange,
  accountType,
  targetServiceName = null,
  onBackToLogin,
  onSuccess,
}: RegisterFlowProps) {
  const t = DICTIONARY[locale];
  const [step, setStep] = useState<RegStep>('name');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // Step 1: Name
  const [firstName, setFirstName] = useState('');
  const [middleName, setMiddleName] = useState('');
  const [lastName, setLastName] = useState('');

  // Step 2: Basic info (TTL + Gender)
  const [birthPlace, setBirthPlace] = useState('');
  const [birthDay, setBirthDay] = useState('');
  const [birthMonth, setBirthMonth] = useState('');
  const [birthYear, setBirthYear] = useState('');
  const [gender, setGender] = useState<GenderOption | ''>('');
  const [customGender, setCustomGender] = useState('');
  const [whyModalOpen, setWhyModalOpen] = useState(false);

  // Step 3: VK-style dual contact verification (External Email OR Secret-Gated 3-Category Phone Verification) + Turnstile
  const [phoneVerifConfig, setPhoneVerifConfig] = useState<PhoneVerificationMethodsConfig>({
    otp: { whatsapp: false, telegram: false, sms: false, voiceCall: false, anyEnabled: false },
    missedCall: { enabled: false },
    reverseOtp: { whatsapp: false, telegram: false, sms: false, anyEnabled: false },
    anyEnabled: false,
    simulationMode: false,
  });
  const [verifyMethod, setVerifyMethod] = useState<'email' | 'phone'>('email');
  const [existingEmail, setExistingEmail] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [phoneCategory, setPhoneCategory] = useState<PhoneVerificationCategory>('otp');
  const [phoneOtpChannel, setPhoneOtpChannel] = useState<PhoneOtpDeliveryChannel>('whatsapp');
  const [reverseChannel, setReverseChannel] = useState<ReverseOtpChannel>('whatsapp');
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [previewCode, setPreviewCode] = useState<string | null>(null);
  const [missedCallSent, setMissedCallSent] = useState(false);
  const [missedCallMeta, setMissedCallMeta] = useState<{
    digitsLength: number;
    maskedCallerPrefix: string;
    previewCallerId?: string;
  } | null>(null);
  const [reverseSession, setReverseSession] = useState<{
    sessionId: string;
    code: string;
    channel: ReverseOtpChannel;
    destination: string;
    deepLink: string;
    simulationMode?: boolean;
  } | null>(null);
  const [copiedReverseCode, setCopiedReverseCode] = useState(false);
  const [emailVerificationToken, setEmailVerificationToken] = useState('');
  const [turnstileSiteKey, setTurnstileSiteKey] = useState<string>(
    () => (import.meta.env.VITE_TURNSTILE_SITE_KEY || '').trim()
  );
  const [turnstileRequired, setTurnstileRequired] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);

  const activePhoneCategories = getActivePhoneVerificationCategories(phoneVerifConfig);
  const phoneRegEnabled = activePhoneCategories.length > 0;
  const activeOtpChannels = getActiveOtpDeliveryChannels(phoneVerifConfig);
  const activeReverseChannels = getActiveReverseOtpChannels(phoneVerifConfig);

  const effectiveVerifyMethod: 'email' | 'phone' =
    verifyMethod === 'phone' && phoneRegEnabled ? 'phone' : 'email';
  const effectivePhoneCategory: PhoneVerificationCategory = activePhoneCategories.includes(
    phoneCategory
  )
    ? phoneCategory
    : activePhoneCategories[0] ?? 'otp';
  const effectiveOtpChannel: PhoneOtpDeliveryChannel = activeOtpChannels.includes(phoneOtpChannel)
    ? phoneOtpChannel
    : activeOtpChannels[0] ?? 'whatsapp';
  const effectiveReverseChannel: ReverseOtpChannel = activeReverseChannels.includes(reverseChannel)
    ? reverseChannel
    : activeReverseChannels[0] ?? 'whatsapp';

  // Step 4: Username & reserved @imy.li (optional VZ Mail opt-in)
  const [suggestions, setSuggestions] = useState<Array<{ username: string; vzMail: string }>>([]);
  const [selectedMode, setSelectedMode] = useState<string>('custom');
  const [customUsername, setCustomUsername] = useState('');
  const [activateVzMail, setActivateVzMail] = useState(false);
  const [usernameStatus, setUsernameStatus] = useState<{
    checked: boolean;
    available: boolean;
    message: string;
    vzMail: string;
  }>({ checked: false, available: false, message: '', vzMail: '' });

  // Step 5: Password
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Step 6: 12-word recovery phrase + mandatory 3-word verification challenge
  const [recoveryWords, setRecoveryWords] = useState<string[]>([]);
  const [recoveryChallengeIndices, setRecoveryChallengeIndices] = useState<number[]>([0, 4, 10]);
  const [recoveryAnswers, setRecoveryAnswers] = useState<Record<number, string>>({});
  const [copiedPhrase, setCopiedPhrase] = useState(false);
  const [phraseConfirmed, setPhraseConfirmed] = useState(false);

  const chosenUsername = selectedMode === 'custom' ? customUsername : selectedMode;

  useEffect(() => {
    let active = true;
    (async () => {
      const res = await apiRequest<SocialConfigResponse>('/api/auth/social/config');
      if (!active || !res.ok) return;
      const serverSiteKey = (res.data.turnstileSiteKey || '').trim();
      if (serverSiteKey) {
        setTurnstileSiteKey(serverSiteKey);
      }
      setTurnstileRequired(Boolean(res.data.turnstileRequired));
      const nextPhoneConfig: PhoneVerificationMethodsConfig | null = res.data.phoneVerification
        ? res.data.phoneVerification
        : res.data.phoneChannels
          ? {
              otp: {
                whatsapp: res.data.phoneChannels.whatsapp,
                telegram: res.data.phoneChannels.telegram,
                sms: res.data.phoneChannels.sms,
                voiceCall: false,
                anyEnabled: res.data.phoneChannels.anyEnabled,
              },
              missedCall: { enabled: false },
              reverseOtp: { whatsapp: false, telegram: false, sms: false, anyEnabled: false },
              anyEnabled: res.data.phoneChannels.anyEnabled,
              simulationMode: res.data.phoneChannels.simulationMode,
            }
          : null;

      if (nextPhoneConfig) {
        setPhoneVerifConfig(nextPhoneConfig);
        const cats = getActivePhoneVerificationCategories(nextPhoneConfig);
        if (cats.length > 0) {
          setPhoneCategory((prev) => (cats.includes(prev) ? prev : cats[0]));
        }
        const otpChs = getActiveOtpDeliveryChannels(nextPhoneConfig);
        if (otpChs.length > 0) {
          setPhoneOtpChannel((prev) => (otpChs.includes(prev) ? prev : otpChs[0]));
        }
        const revChs = getActiveReverseOtpChannels(nextPhoneConfig);
        if (revChs.length > 0) {
          setReverseChannel((prev) => (revChs.includes(prev) ? prev : revChs[0]));
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  // Automatic quiet polling while waiting for an inbound Reverse OTP webhook confirmation
  useEffect(() => {
    if (
      step !== 'verify_email' ||
      effectiveVerifyMethod !== 'phone' ||
      effectivePhoneCategory !== 'reverse_otp' ||
      !reverseSession?.sessionId
    ) {
      return;
    }
    let cancelled = false;
    const poll = async () => {
      if (cancelled) return;
      const res = await apiRequest<{
        ok: boolean;
        status?: 'pending' | 'verified';
        verificationToken?: string;
        emailVerificationToken?: string;
        recoveryPhrasePreview?: string[];
        recoveryChallengeIndices?: number[];
      }>('/api/auth/register/phone-reverse/status', {
        method: 'POST',
        body: { sessionId: reverseSession.sessionId },
      });
      if (cancelled || !res.ok || res.data.status !== 'verified') return;
      const tok = res.data.verificationToken || res.data.emailVerificationToken;
      if (!tok) return;
      setEmailVerificationToken(tok);
      if (res.data.recoveryPhrasePreview) {
        setRecoveryWords(res.data.recoveryPhrasePreview);
      }
      if (res.data.recoveryChallengeIndices?.length) {
        setRecoveryChallengeIndices(res.data.recoveryChallengeIndices);
      }
      setRecoveryAnswers({});
      setStep('username');
    };
    const timer = window.setInterval(poll, 3500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [step, effectiveVerifyMethod, effectivePhoneCategory, reverseSession?.sessionId]);

  useEffect(() => {
    if (step !== 'username') return;
    let active = true;
    (async () => {
      const res = await apiRequest<{
        suggestions: Array<{ username: string; vzMail: string }>;
      }>('/api/auth/username/suggestions', {
        method: 'POST',
        body: { firstName, middleName, lastName },
      });
      if (active && res.ok && res.data.suggestions?.length) {
        setSuggestions(res.data.suggestions);
        if (selectedMode === 'custom' && !customUsername) {
          setSelectedMode(res.data.suggestions[0].username);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [step, firstName, middleName, lastName]);

  useEffect(() => {
    if (step !== 'username' || selectedMode !== 'custom') return;
    const raw = customUsername.trim();
    if (!raw) {
      setUsernameStatus({ checked: false, available: false, message: '', vzMail: '' });
      return;
    }
    const localCheck = validateUsername(raw);
    if (!localCheck.valid) {
      setUsernameStatus({
        checked: true,
        available: false,
        message: translateError(localCheck.reason, locale),
        vzMail: localCheck.vzMail,
      });
      return;
    }

    const timer = window.setTimeout(async () => {
      const res = await apiRequest<{
        available: boolean;
        reason?: string;
        vzMail: string;
      }>(`/api/auth/username/check?username=${encodeURIComponent(localCheck.normalized)}`);
      if (res.ok) {
        setUsernameStatus({
          checked: true,
          available: res.data.available,
          message: res.data.available
            ? locale === 'id'
              ? `Tersedia — ${res.data.vzMail}`
              : `Available — ${res.data.vzMail}`
            : translateError(res.data.reason, locale),
          vzMail: res.data.vzMail,
        });
      }
    }, 240);

    return () => window.clearTimeout(timer);
  }, [customUsername, selectedMode, step, locale]);

  function handleNameNext(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!firstName.trim()) {
      setError(translateError('FIRST_NAME_REQUIRED', locale));
      return;
    }
    setStep('basic');
  }

  function handleBasicNext(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    const dob = validateBirthDate(Number(birthDay), Number(birthMonth), Number(birthYear));
    if (!dob.valid) {
      setError(translateError(dob.reason, locale));
      return;
    }
    if (!gender) {
      setError(locale === 'id' ? 'Pilih opsi gender Anda.' : 'Please select your gender option.');
      return;
    }
    if (gender === 'custom' && !customGender.trim()) {
      setError(
        locale === 'id' ? 'Masukkan keterangan gender Anda.' : 'Please specify your gender.'
      );
      return;
    }
    setStep('verify_email');
  }

  function resetPhoneChallengeState() {
    setError('');
    setOtpSent(false);
    setOtpCode('');
    setPreviewCode(null);
    setMissedCallSent(false);
    setMissedCallMeta(null);
    setReverseSession(null);
    setCopiedReverseCode(false);
  }

  function handleSwitchVerifyMethod(next: 'email' | 'phone') {
    if (next === effectiveVerifyMethod) return;
    setVerifyMethod(next);
    resetPhoneChallengeState();
    setTurnstileToken('');
    setTurnstileResetKey((k) => k + 1);
  }

  async function handleSendEmailOtp(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError('');
    const check = isValidExternalEmail(existingEmail);
    if (!check.valid) {
      setError(translateError(check.reason, locale));
      return;
    }
    if ((turnstileRequired || Boolean(turnstileSiteKey)) && !turnstileToken) {
      setError(translateError('TURNSTILE_REQUIRED', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; email?: string; previewCode?: string }>(
      '/api/auth/register/email-otp/send',
      {
        method: 'POST',
        body: {
          email: check.normalized,
          ...(turnstileToken ? { turnstileToken } : {}),
        },
      }
    );
    setLoading(false);
    if (!res.ok) {
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
      setError(translateError(res.data.error, locale));
      return;
    }
    setExistingEmail(check.normalized);
    setOtpSent(true);
    setPreviewCode(res.data.previewCode ?? null);
    setTurnstileToken('');
    setTurnstileResetKey((k) => k + 1);
  }

  async function handleVerifyEmailOtp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!otpCode.trim()) {
      setError(translateError('INVALID_CODE', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      verificationToken?: string;
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
      recoveryChallengeIndices?: number[];
    }>('/api/auth/register/email-otp/verify', {
      method: 'POST',
      body: { email: existingEmail, code: otpCode.trim() },
    });
    setLoading(false);
    const tok = res.data.verificationToken || res.data.emailVerificationToken;
    if (!res.ok || !tok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setEmailVerificationToken(tok);
    if (res.data.recoveryPhrasePreview) {
      setRecoveryWords(res.data.recoveryPhrasePreview);
    }
    if (res.data.recoveryChallengeIndices?.length) {
      setRecoveryChallengeIndices(res.data.recoveryChallengeIndices);
    }
    setRecoveryAnswers({});
    setStep('username');
  }

  function applyPhoneVerificationSuccess(data: {
    verificationToken?: string;
    emailVerificationToken?: string;
    recoveryPhrasePreview?: string[];
    recoveryChallengeIndices?: number[];
  }): boolean {
    const tok = data.verificationToken || data.emailVerificationToken;
    if (!tok) return false;
    setEmailVerificationToken(tok);
    if (data.recoveryPhrasePreview) {
      setRecoveryWords(data.recoveryPhrasePreview);
    }
    if (data.recoveryChallengeIndices?.length) {
      setRecoveryChallengeIndices(data.recoveryChallengeIndices);
    }
    setRecoveryAnswers({});
    setStep('username');
    return true;
  }

  async function handleSendPhoneOtp(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError('');
    const check = validatePhoneNumber(phoneNumber);
    if (!check.valid) {
      setError(translateError('INVALID_PHONE', locale));
      return;
    }
    if ((turnstileRequired || Boolean(turnstileSiteKey)) && !turnstileToken) {
      setError(translateError('TURNSTILE_REQUIRED', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      phone?: string;
      channel?: PhoneOtpDeliveryChannel;
      previewCode?: string;
    }>('/api/auth/register/phone-otp/send', {
      method: 'POST',
      body: {
        phone: check.normalized,
        channel: effectiveOtpChannel,
        ...(turnstileToken ? { turnstileToken } : {}),
      },
    });
    setLoading(false);
    if (!res.ok) {
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
      setError(translateError(res.data.error, locale));
      return;
    }
    setPhoneNumber(res.data.phone || check.normalized);
    if (res.data.channel) {
      setPhoneOtpChannel(res.data.channel);
    }
    setOtpSent(true);
    setPreviewCode(res.data.previewCode ?? null);
    setTurnstileToken('');
    setTurnstileResetKey((k) => k + 1);
  }

  async function handleVerifyPhoneOtp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!otpCode.trim()) {
      setError(translateError('INVALID_CODE', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      verificationToken?: string;
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
      recoveryChallengeIndices?: number[];
    }>('/api/auth/register/phone-otp/verify', {
      method: 'POST',
      body: { phone: phoneNumber, code: otpCode.trim() },
    });
    setLoading(false);
    if (!res.ok || !applyPhoneVerificationSuccess(res.data)) {
      setError(translateError(res.data.error, locale));
      return;
    }
  }

  async function handleSendMissedCall(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError('');
    const check = validatePhoneNumber(phoneNumber);
    if (!check.valid) {
      setError(translateError('INVALID_PHONE', locale));
      return;
    }
    if ((turnstileRequired || Boolean(turnstileSiteKey)) && !turnstileToken) {
      setError(translateError('TURNSTILE_REQUIRED', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      phone?: string;
      digitsLength?: number;
      maskedCallerPrefix?: string;
      previewCallerId?: string;
      previewCode?: string;
    }>('/api/auth/register/phone-missed-call/send', {
      method: 'POST',
      body: {
        phone: check.normalized,
        ...(turnstileToken ? { turnstileToken } : {}),
      },
    });
    setLoading(false);
    if (!res.ok) {
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
      setError(translateError(res.data.error, locale));
      return;
    }
    setPhoneNumber(res.data.phone || check.normalized);
    setMissedCallSent(true);
    setMissedCallMeta({
      digitsLength: res.data.digitsLength || 4,
      maskedCallerPrefix: res.data.maskedCallerPrefix || '+6221••••••',
      previewCallerId: res.data.previewCallerId,
    });
    setPreviewCode(res.data.previewCode ?? null);
    setOtpCode('');
    setTurnstileToken('');
    setTurnstileResetKey((k) => k + 1);
  }

  async function handleVerifyMissedCall(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    const cleanDigits = otpCode.replace(/[^0-9]/g, '');
    if (cleanDigits.length < 4 || cleanDigits.length > 6) {
      setError(translateError('INVALID_CODE', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      verificationToken?: string;
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
      recoveryChallengeIndices?: number[];
    }>('/api/auth/register/phone-missed-call/verify', {
      method: 'POST',
      body: { phone: phoneNumber, code: cleanDigits },
    });
    setLoading(false);
    if (!res.ok || !applyPhoneVerificationSuccess(res.data)) {
      setError(translateError(res.data.error, locale));
      return;
    }
  }

  async function handleStartReverseOtp(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError('');
    const check = validatePhoneNumber(phoneNumber);
    if (!check.valid) {
      setError(translateError('INVALID_PHONE', locale));
      return;
    }
    if ((turnstileRequired || Boolean(turnstileSiteKey)) && !turnstileToken) {
      setError(translateError('TURNSTILE_REQUIRED', locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      sessionId?: string;
      code?: string;
      channel?: ReverseOtpChannel;
      destination?: string;
      deepLink?: string;
      simulationMode?: boolean;
    }>('/api/auth/register/phone-reverse/start', {
      method: 'POST',
      body: {
        phone: check.normalized,
        channel: effectiveReverseChannel,
        ...(turnstileToken ? { turnstileToken } : {}),
      },
    });
    setLoading(false);
    if (!res.ok || !res.data.sessionId || !res.data.code || !res.data.deepLink) {
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
      setError(translateError(res.data.error, locale));
      return;
    }
    setPhoneNumber(check.normalized);
    if (res.data.channel) {
      setReverseChannel(res.data.channel);
    }
    setReverseSession({
      sessionId: res.data.sessionId,
      code: res.data.code,
      channel: res.data.channel || effectiveReverseChannel,
      destination: res.data.destination || '',
      deepLink: res.data.deepLink,
      simulationMode: Boolean(res.data.simulationMode),
    });
    setCopiedReverseCode(false);
    setTurnstileToken('');
    setTurnstileResetKey((k) => k + 1);
  }

  async function handleCheckReverseOtpStatus(e?: React.FormEvent) {
    if (e) e.preventDefault();
    if (!reverseSession?.sessionId) return;
    setError('');
    setLoading(true);
    const res = await apiRequest<{
      ok: boolean;
      status?: 'pending' | 'verified';
      verificationToken?: string;
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
      recoveryChallengeIndices?: number[];
    }>('/api/auth/register/phone-reverse/status', {
      method: 'POST',
      body: { sessionId: reverseSession.sessionId },
    });
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.status !== 'verified') {
      setError(translateError('REVERSE_OTP_PENDING', locale));
      return;
    }
    if (!applyPhoneVerificationSuccess(res.data)) {
      setError(translateError(res.data.error, locale));
    }
  }

  async function handleSimulateReverseOtpLocal() {
    if (!reverseSession?.sessionId || !reverseSession.simulationMode) return;
    setError('');
    setLoading(true);
    const simRes = await apiRequest<{ ok: boolean }>('/api/auth/register/phone-reverse/simulate', {
      method: 'POST',
      body: { sessionId: reverseSession.sessionId },
    });
    if (!simRes.ok) {
      setLoading(false);
      setError(translateError(simRes.data.error, locale));
      return;
    }
    const statusRes = await apiRequest<{
      ok: boolean;
      status?: 'pending' | 'verified';
      verificationToken?: string;
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
      recoveryChallengeIndices?: number[];
    }>('/api/auth/register/phone-reverse/status', {
      method: 'POST',
      body: { sessionId: reverseSession.sessionId },
    });
    setLoading(false);
    if (!statusRes.ok || !applyPhoneVerificationSuccess(statusRes.data)) {
      setError(translateError(statusRes.data.error, locale));
    }
  }

  async function handleUsernameNext(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    const check = validateUsername(chosenUsername);
    if (!check.valid) {
      setError(translateError(check.reason, locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ available: boolean; reason?: string }>(
      `/api/auth/username/check?username=${encodeURIComponent(check.normalized)}`
    );
    setLoading(false);
    if (!res.ok || !res.data.available) {
      setError(translateError(res.data.reason || 'TAKEN', locale));
      return;
    }
    setStep('password');
  }

  function handlePasswordNext(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    const strength = evaluatePasswordStrength(password);
    if (!strength.valid) {
      setError(translateError('WEAK_PASSWORD', locale));
      return;
    }
    if (password !== confirmPassword) {
      setError(
        locale === 'id'
          ? 'Konfirmasi kata sandi tidak cocok. Coba lagi.'
          : 'Passwords did not match. Try again.'
      );
      return;
    }
    setStep('recovery');
  }

  async function handleCompleteRegistration(enableRecoveryPhrase: boolean) {
    setError('');
    const phraseAnswerPayload = recoveryChallengeIndices.map((idx) => ({
      index: idx,
      word: (recoveryAnswers[idx] || '').trim().toLowerCase(),
    }));

    if (enableRecoveryPhrase) {
      if (phraseAnswerPayload.some((a) => !a.word)) {
        setError(
          locale === 'id'
            ? 'Isi ketiga kata verifikasi terlebih dahulu untuk memastikan frasa 12 kata sudah Anda catat.'
            : 'Fill in all three verification words to confirm you saved your 12-word phrase.'
        );
        return;
      }
      if (!phraseConfirmed) {
        setError(
          locale === 'id'
            ? 'Centang kotak konfirmasi setelah Anda menyimpan 12 kata pemulihan.'
            : 'Confirm that you have saved your 12 recovery words first.'
        );
        return;
      }
    }

    setLoading(true);
    const res = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/register/complete',
      {
        method: 'POST',
        body: {
          verificationToken: emailVerificationToken,
          emailVerificationToken,
          firstName: firstName.trim(),
          middleName: middleName.trim(),
          lastName: lastName.trim(),
          birthPlace: birthPlace.trim(),
          birthDay: Number(birthDay),
          birthMonth: Number(birthMonth),
          birthYear: Number(birthYear),
          gender: gender || 'prefer_not_to_say',
          customGender: gender === 'custom' ? customGender.trim() : '',
          accountType,
          username: chosenUsername,
          password,
          enableRecoveryPhrase,
          recoveryPhraseAnswers: enableRecoveryPhrase ? phraseAnswerPayload : undefined,
          activateVzMail,
          vzMailConsentAccepted: activateVzMail,
        },
      }
    );
    setLoading(false);
    if (!res.ok || !res.data.user) {
      setError(translateError(res.data.error, locale));
      return;
    }
    if (res.data.token) {
      setSessionToken(res.data.token);
    }
    onSuccess(res.data.user);
  }

  const strength = evaluatePasswordStrength(password);

  const stepMeta: Record<RegStep, { title: string; subtitle: string }> = {
    name: { title: t.signupNameTitle, subtitle: t.signupNameSubtitle },
    basic: { title: t.signupBasicTitle, subtitle: t.signupBasicSubtitle },
    verify_email: {
      title: phoneRegEnabled ? t.signupVerifyContactTitle : t.signupVerifyEmailTitle,
      subtitle: phoneRegEnabled ? t.signupVerifyContactSubtitle : t.signupVerifyEmailSubtitle,
    },
    username: { title: t.signupUsernameTitle, subtitle: t.signupUsernameSubtitle },
    password: { title: t.signupPasswordTitle, subtitle: t.signupPasswordSubtitle },
    recovery: { title: t.signupRecoveryTitle, subtitle: t.signupRecoverySubtitle },
  };

  const otpChannelLabels: Record<PhoneOtpDeliveryChannel, string> = {
    whatsapp: 'WhatsApp',
    telegram: 'Telegram',
    sms: 'SMS',
    voice_call: t.phoneChannelVoiceCall,
  };

  const reverseChannelLabels: Record<ReverseOtpChannel, string> = {
    whatsapp: 'WhatsApp',
    telegram: 'Telegram',
    sms: 'SMS',
  };

  const phoneCategoryLabels: Record<PhoneVerificationCategory, string> = {
    otp: t.phoneCatOtp,
    missed_call: t.phoneCatMissedCall,
    reverse_otp: t.phoneCatReverseOtp,
  };

  const isPhoneChallengeActive =
    effectiveVerifyMethod === 'phone' &&
    ((effectivePhoneCategory === 'otp' && otpSent) ||
      (effectivePhoneCategory === 'missed_call' && missedCallSent) ||
      (effectivePhoneCategory === 'reverse_otp' && Boolean(reverseSession)));

  const safeReverseDeepLink =
    reverseSession?.deepLink &&
    (reverseSession.deepLink.startsWith('https://') ||
      reverseSession.deepLink.startsWith('sms:'))
      ? reverseSession.deepLink
      : null;

  const stepNumber: Record<RegStep, number> = {
    name: 1,
    basic: 2,
    verify_email: 3,
    username: 4,
    password: 5,
    recovery: 6,
  };

  const accountTypeBadge =
    accountType === 'business'
      ? t.accountTypeBusiness
      : accountType === 'organization'
        ? t.accountTypeOrg
        : t.accountTypePersonal;

  return (
    <AuthShell
      locale={locale}
      onLocaleChange={onLocaleChange}
      title={stepMeta[step].title}
      subtitle={stepMeta[step].subtitle}
      loading={loading}
      leftExtra={
        <p className="mt-4 text-xs text-[#444746]">
          {targetServiceName && (
            <>
              <span className="font-medium text-[#0B57D0]">
                {t.loginSubtitleWithApp(targetServiceName)}
              </span>
              <span aria-hidden="true" className="mx-1.5">
                ·
              </span>
            </>
          )}
          <span>{accountTypeBadge}</span>
          <span aria-hidden="true" className="mx-1.5">
            ·
          </span>
          <span className="tabular-nums">
            {locale === 'id'
              ? `Langkah ${stepNumber[step]} dari 6`
              : `Step ${stepNumber[step]} of 6`}
          </span>
        </p>
      }
    >
      {/* STEP 1: Name (First, Middle optional, Last optional) */}
      {step === 'name' && (
        <form onSubmit={handleNameNext} className="space-y-4">
          <ErrorBanner message={error} />
          <FloatingInput
            label={t.firstNameLabel}
            value={firstName}
            onChange={(e) => setFirstName(e.target.value)}
            autoComplete="given-name"
            autoFocus
            required
          />
          <FloatingInput
            label={t.middleNameLabel}
            value={middleName}
            onChange={(e) => setMiddleName(e.target.value)}
            autoComplete="additional-name"
          />
          <FloatingInput
            label={t.lastNameLabel}
            value={lastName}
            onChange={(e) => setLastName(e.target.value)}
            autoComplete="family-name"
          />
          <div className="flex items-center justify-between pt-6">
            <TextButton onClick={onBackToLogin}>{t.back}</TextButton>
            <PrimaryButton type="submit">{t.next}</PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 2: TTL (Place & Date of Birth) + Gender + Why modal */}
      {step === 'basic' && (
        <form onSubmit={handleBasicNext} className="space-y-4">
          <ErrorBanner message={error} />
          <FloatingInput
            label={t.birthPlaceLabel}
            value={birthPlace}
            onChange={(e) => setBirthPlace(e.target.value)}
            autoFocus
          />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <FloatingInput
              label={t.dayLabel}
              inputMode="numeric"
              maxLength={2}
              value={birthDay}
              onChange={(e) => setBirthDay(e.target.value.replace(/[^0-9]/g, ''))}
              required
            />
            <FloatingSelect
              label={t.monthLabel}
              value={birthMonth}
              onChange={(e) => setBirthMonth(e.target.value)}
              options={MONTHS[locale].map((name, idx) => ({
                value: String(idx + 1),
                label: name,
              }))}
              required
            />
            <FloatingInput
              label={t.yearLabel}
              inputMode="numeric"
              maxLength={4}
              value={birthYear}
              onChange={(e) => setBirthYear(e.target.value.replace(/[^0-9]/g, ''))}
              required
            />
          </div>

          <FloatingSelect
            label={t.genderLabel}
            value={gender}
            onChange={(e) => setGender(e.target.value as GenderOption)}
            options={[
              { value: 'female', label: t.genderFemale },
              { value: 'male', label: t.genderMale },
              { value: 'prefer_not_to_say', label: t.genderPreferNot },
              { value: 'custom', label: t.genderCustom },
            ]}
            required
          />

          {gender === 'custom' && (
            <FloatingInput
              label={t.customGenderLabel}
              value={customGender}
              onChange={(e) => setCustomGender(e.target.value)}
              required
            />
          )}

          <div>
            <button
              type="button"
              onClick={() => setWhyModalOpen(true)}
              className="text-sm font-medium text-[#0B57D0] hover:underline focus-visible:outline-2 focus-visible:outline-[#0B57D0]"
            >
              {t.whyAskBirthdayLink}
            </button>
          </div>

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('name')}>{t.back}</TextButton>
            <PrimaryButton type="submit">{t.next}</PrimaryButton>
          </div>

          <ModalDialog
            open={whyModalOpen}
            title={t.whyAskBirthdayTitle}
            onClose={() => setWhyModalOpen(false)}
          >
            <div className="space-y-3 text-sm leading-relaxed text-[#444746]">
              <p>{t.whyAskBirthdayP1}</p>
              <p>{t.whyAskBirthdayP2}</p>
              <p>
                <strong className="font-semibold text-[#1F1F1F]">
                  {t.whyAskBirthdayPrivacyTitle}{' '}
                </strong>
                {t.whyAskBirthdayPrivacyBody}
              </p>
            </div>
            <div className="mt-6 flex justify-end">
              <TextButton onClick={() => setWhyModalOpen(false)}>{t.back}</TextButton>
            </div>
          </ModalDialog>
        </form>
      )}

      {/* STEP 3: VK-style Contact Verification (External Email OR Secret-Gated 3-Category Phone Verification) */}
      {step === 'verify_email' && (
        <form
          onSubmit={
            effectiveVerifyMethod === 'email'
              ? otpSent
                ? handleVerifyEmailOtp
                : handleSendEmailOtp
              : effectivePhoneCategory === 'missed_call'
                ? missedCallSent
                  ? handleVerifyMissedCall
                  : handleSendMissedCall
                : effectivePhoneCategory === 'reverse_otp'
                  ? reverseSession
                    ? handleCheckReverseOtpStatus
                    : handleStartReverseOtp
                  : otpSent
                    ? handleVerifyPhoneOtp
                    : handleSendPhoneOtp
          }
          className="space-y-4"
        >
          <ErrorBanner message={error} />

          {/* VK-style dual method switcher — ONLY rendered when at least one phone verification method is configured */}
          {phoneRegEnabled && (
            <div
              role="tablist"
              aria-label={
                locale === 'id'
                  ? 'Metode verifikasi pendaftaran'
                  : 'Registration verification method'
              }
              className="grid grid-cols-2 gap-1 rounded-xl border border-[#E0E2E0] bg-[#F8FAFD] p-1"
            >
              <button
                type="button"
                role="tab"
                aria-selected={effectiveVerifyMethod === 'email'}
                onClick={() => handleSwitchVerifyMethod('email')}
                disabled={loading}
                className={`flex min-h-[40px] items-center justify-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  effectiveVerifyMethod === 'email'
                    ? 'bg-white text-[#0B57D0] shadow-xs'
                    : 'text-[#444746] hover:text-[#1F1F1F]'
                }`}
              >
                <Mail className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t.verifyTabEmail}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={effectiveVerifyMethod === 'phone'}
                onClick={() => handleSwitchVerifyMethod('phone')}
                disabled={loading}
                className={`flex min-h-[40px] items-center justify-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  effectiveVerifyMethod === 'phone'
                    ? 'bg-white text-[#0B57D0] shadow-xs'
                    : 'text-[#444746] hover:text-[#1F1F1F]'
                }`}
              >
                <Phone className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t.verifyTabPhone}</span>
              </button>
            </div>
          )}

          {effectiveVerifyMethod === 'email' ? (
            <FloatingInput
              label={t.existingEmailLabel}
              type="email"
              value={existingEmail}
              onChange={(e) => {
                setExistingEmail(e.target.value);
                if (otpSent) {
                  setOtpSent(false);
                  setOtpCode('');
                  setPreviewCode(null);
                }
              }}
              helperText={!otpSent ? t.existingEmailHint : undefined}
              autoComplete="email"
              autoFocus
              required
            />
          ) : (
            <div className="space-y-3.5">
              {/* 3-Category Phone Verification Selector (secret-gated: only active categories appear) */}
              {activePhoneCategories.length > 1 && (
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-[#444746]">{t.phoneCategoryLabel}</p>
                  <div
                    role="tablist"
                    aria-label={t.phoneCategoryLabel}
                    className={`grid gap-1 rounded-xl border border-[#E0E2E0] bg-[#F8FAFD] p-1 ${
                      activePhoneCategories.length === 3 ? 'grid-cols-3' : 'grid-cols-2'
                    }`}
                  >
                    {activePhoneCategories.map((cat) => {
                      const active = effectivePhoneCategory === cat;
                      const CatIcon =
                        cat === 'otp'
                          ? MessageSquare
                          : cat === 'missed_call'
                            ? PhoneIncoming
                            : Send;
                      return (
                        <button
                          key={cat}
                          type="button"
                          role="tab"
                          aria-selected={active}
                          onClick={() => {
                            if (cat === effectivePhoneCategory) return;
                            setPhoneCategory(cat);
                            resetPhoneChallengeState();
                            setTurnstileToken('');
                            setTurnstileResetKey((k) => k + 1);
                          }}
                          disabled={loading}
                          className={`flex min-h-[36px] items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium transition-colors ${
                            active
                              ? 'bg-white text-[#0B57D0] shadow-xs'
                              : 'text-[#444746] hover:text-[#1F1F1F]'
                          }`}
                        >
                          <CatIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span className="truncate">{phoneCategoryLabels[cat]}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Category 1 (OTP): Channel chips (WA / Telegram / SMS / Voice Call) */}
              {effectivePhoneCategory === 'otp' && activeOtpChannels.length > 1 && (
                <div className="space-y-2">
                  <p className="text-xs font-medium text-[#444746]">{t.phoneChannelSelectLabel}</p>
                  <div className="flex flex-wrap gap-2">
                    {activeOtpChannels.map((ch) => {
                      const active = effectiveOtpChannel === ch;
                      const Icon =
                        ch === 'whatsapp'
                          ? MessageCircle
                          : ch === 'telegram'
                            ? Send
                            : ch === 'voice_call'
                              ? PhoneCall
                              : MessageSquare;
                      return (
                        <button
                          key={ch}
                          type="button"
                          onClick={() => {
                            setPhoneOtpChannel(ch);
                            resetPhoneChallengeState();
                          }}
                          disabled={loading}
                          className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors ${
                            active
                              ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0]'
                              : 'border-[#C4C7C5] bg-white text-[#444746] hover:bg-[#F8FAFD]'
                          }`}
                        >
                          <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{otpChannelLabels[ch]}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Category 3 (Reverse OTP / Kirim Teks): Channel chips (WA / Telegram / SMS) */}
              {effectivePhoneCategory === 'reverse_otp' && activeReverseChannels.length > 1 && (
                <div className="space-y-2">
                  <p className="text-xs font-medium text-[#444746]">{t.reverseOtpChannelLabel}</p>
                  <div className="flex flex-wrap gap-2">
                    {activeReverseChannels.map((ch) => {
                      const active = effectiveReverseChannel === ch;
                      const Icon =
                        ch === 'whatsapp'
                          ? MessageCircle
                          : ch === 'telegram'
                            ? Send
                            : MessageSquare;
                      return (
                        <button
                          key={ch}
                          type="button"
                          onClick={() => {
                            setReverseChannel(ch);
                            resetPhoneChallengeState();
                          }}
                          disabled={loading}
                          className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors ${
                            active
                              ? 'border-[#0B57D0] bg-[#E8F0FE] text-[#0B57D0]'
                              : 'border-[#C4C7C5] bg-white text-[#444746] hover:bg-[#F8FAFD]'
                          }`}
                        >
                          <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{reverseChannelLabels[ch]}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <PhoneNumberInput
                label={t.existingPhoneLabel}
                locale={locale}
                value={phoneNumber}
                onChange={(nextPhone) => {
                  setPhoneNumber(nextPhone);
                  if (otpSent || missedCallSent || reverseSession) {
                    resetPhoneChallengeState();
                  }
                }}
                helperText={
                  !isPhoneChallengeActive
                    ? effectivePhoneCategory === 'otp' && activeOtpChannels.length === 1
                      ? `${t.existingPhoneHint} · ${otpChannelLabels[effectiveOtpChannel]}`
                      : effectivePhoneCategory === 'reverse_otp' &&
                          activeReverseChannels.length === 1
                        ? `${t.existingPhoneHint} · ${t.phoneCatReverseOtp} (${reverseChannelLabels[effectiveReverseChannel]})`
                        : effectivePhoneCategory === 'missed_call'
                          ? `${t.existingPhoneHint} · ${t.phoneCatMissedCall}`
                          : t.existingPhoneHint
                    : undefined
                }
                disabled={loading}
                autoFocus
                required
              />
            </div>
          )}

          {/* Turnstile before sending challenge */}
          {!(effectiveVerifyMethod === 'email' ? otpSent : isPhoneChallengeActive) &&
            turnstileSiteKey && (
              <TurnstileWidget
                siteKey={turnstileSiteKey}
                locale={locale}
                resetKey={turnstileResetKey}
                onToken={(tok) => {
                  setTurnstileToken(tok);
                  if (tok) setError('');
                }}
                onExpire={() => setTurnstileToken('')}
                onError={() => setTurnstileToken('')}
              />
            )}

          {/* Active challenge: Email OTP or Phone Category 1 (OTP / Voice Call) */}
          {((effectiveVerifyMethod === 'email' && otpSent) ||
            (effectiveVerifyMethod === 'phone' && effectivePhoneCategory === 'otp' && otpSent)) && (
            <div className="space-y-4 pt-1">
              <div className="flex items-start gap-2.5 rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-3.5 py-3 text-sm text-[#1F1F1F]">
                {effectiveVerifyMethod === 'phone' ? (
                  effectiveOtpChannel === 'voice_call' ? (
                    <PhoneCall className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                  ) : (
                    <Phone className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                  )
                ) : (
                  <MailCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                )}
                <div className="space-y-1">
                  <p>
                    {effectiveVerifyMethod === 'phone'
                      ? t.verifyPhoneCodeSent(phoneNumber, otpChannelLabels[effectiveOtpChannel])
                      : t.verifyEmailCodeSent(existingEmail)}
                  </p>
                  {previewCode && (
                    <p className="text-xs text-[#444746]">
                      {locale === 'id' ? 'Kode verifikasi Anda: ' : 'Your verification code: '}
                      <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                        {previewCode}
                      </strong>
                    </p>
                  )}
                </div>
              </div>

              <FloatingInput
                label={t.enterCodeLabel}
                inputMode="numeric"
                maxLength={6}
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value.replace(/[^0-9]/g, ''))}
                className="font-mono tracking-[0.2em] tabular-nums"
                required
              />

              {turnstileSiteKey && (
                <TurnstileWidget
                  siteKey={turnstileSiteKey}
                  locale={locale}
                  resetKey={turnstileResetKey}
                  onToken={(tok) => {
                    setTurnstileToken(tok);
                    if (tok) setError('');
                  }}
                  onExpire={() => setTurnstileToken('')}
                  onError={() => setTurnstileToken('')}
                />
              )}

              <div className="flex justify-start">
                <button
                  type="button"
                  onClick={() =>
                    effectiveVerifyMethod === 'phone'
                      ? handleSendPhoneOtp()
                      : handleSendEmailOtp()
                  }
                  disabled={loading}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#0B57D0] hover:underline"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>{t.resendCode}</span>
                </button>
              </div>
            </div>
          )}

          {/* Active challenge: Phone Category 2 (Missed Call / Flash Call) */}
          {effectiveVerifyMethod === 'phone' &&
            effectivePhoneCategory === 'missed_call' &&
            missedCallSent &&
            missedCallMeta && (
              <div className="space-y-4 pt-1">
                <div className="flex items-start gap-2.5 rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-3.5 py-3 text-sm text-[#1F1F1F]">
                  <PhoneIncoming className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                  <div className="space-y-1">
                    <p>
                      {t.missedCallSentBanner(
                        phoneNumber,
                        missedCallMeta.digitsLength,
                        missedCallMeta.maskedCallerPrefix
                      )}
                    </p>
                    {previewCode && (
                      <p className="text-xs text-[#444746]">
                        {locale === 'id' ? 'Simulasi pemanggil: ' : 'Simulated caller ID: '}
                        <strong className="font-mono font-semibold text-[#0B57D0] tabular-nums">
                          {missedCallMeta.previewCallerId || previewCode}
                        </strong>
                        <span className="ml-1.5 text-[#5F6368]">
                          ({locale === 'id' ? 'digit terakhir' : 'last digits'}:{' '}
                          <span className="font-mono font-semibold text-[#1F1F1F]">
                            {previewCode}
                          </span>
                          )
                        </span>
                      </p>
                    )}
                  </div>
                </div>

                <FloatingInput
                  label={t.missedCallDigitsLabel(missedCallMeta.digitsLength)}
                  inputMode="numeric"
                  maxLength={6}
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value.replace(/[^0-9]/g, ''))}
                  className="font-mono tracking-[0.2em] tabular-nums"
                  required
                />

                {turnstileSiteKey && (
                  <TurnstileWidget
                    siteKey={turnstileSiteKey}
                    locale={locale}
                    resetKey={turnstileResetKey}
                    onToken={(tok) => {
                      setTurnstileToken(tok);
                      if (tok) setError('');
                    }}
                    onExpire={() => setTurnstileToken('')}
                    onError={() => setTurnstileToken('')}
                  />
                )}

                <div className="flex justify-start">
                  <button
                    type="button"
                    onClick={() => handleSendMissedCall()}
                    disabled={loading}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#0B57D0] hover:underline"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{t.sendMissedCallBtn}</span>
                  </button>
                </div>
              </div>
            )}

          {/* Active challenge: Phone Category 3 (Reverse OTP / Kirim Teks via WA, Telegram Bot, SMS) */}
          {effectiveVerifyMethod === 'phone' &&
            effectivePhoneCategory === 'reverse_otp' &&
            reverseSession && (
              <div className="space-y-3.5 pt-1">
                <div className="space-y-3 rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-4 py-3.5 text-sm text-[#1F1F1F]">
                  <p className="leading-relaxed">
                    {t.reverseOtpInstructions(
                      reverseSession.code,
                      reverseSession.destination,
                      reverseChannelLabels[reverseSession.channel]
                    )}
                  </p>

                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#C4D7FA] bg-white px-3.5 py-2.5">
                    <span className="font-mono text-base font-semibold tracking-[0.14em] text-[#0B57D0] tabular-nums">
                      {reverseSession.code}
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(reverseSession.code);
                        } catch {
                          // fallback silent
                        }
                        setCopiedReverseCode(true);
                        window.setTimeout(() => setCopiedReverseCode(false), 2000);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-full border border-[#C4C7C5] px-3 py-1 text-xs font-medium text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9]"
                    >
                      {copiedReverseCode ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[#146C2E]" />
                          <span>{t.copiedWords}</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          <span>{locale === 'id' ? 'Salin kode' : 'Copy code'}</span>
                        </>
                      )}
                    </button>
                  </div>

                  {safeReverseDeepLink && (
                    <a
                      href={safeReverseDeepLink}
                      target={safeReverseDeepLink.startsWith('https://') ? '_blank' : undefined}
                      rel={
                        safeReverseDeepLink.startsWith('https://')
                          ? 'noopener noreferrer'
                          : undefined
                      }
                      className="inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-full border border-[#0B57D0] bg-white px-4 py-2 text-sm font-medium text-[#0B57D0] transition-colors hover:bg-[#E8F0FE]"
                    >
                      <ExternalLink className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>
                        {t.reverseOtpOpenAppBtn(reverseChannelLabels[reverseSession.channel])}
                      </span>
                    </a>
                  )}

                  {reverseSession.simulationMode && (
                    <div className="flex justify-end pt-1">
                      <button
                        type="button"
                        onClick={handleSimulateReverseOtpLocal}
                        disabled={loading}
                        className="text-xs font-medium text-[#0B57D0] hover:underline"
                      >
                        {locale === 'id'
                          ? 'Simulasikan pesan diterima (Pratinjau lokal)'
                          : 'Simulate inbound message (Local preview)'}
                      </button>
                    </div>
                  )}
                </div>

                <div className="flex justify-start">
                  <button
                    type="button"
                    onClick={() => handleStartReverseOtp()}
                    disabled={loading}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#0B57D0] hover:underline"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{t.reverseOtpStartBtn}</span>
                  </button>
                </div>
              </div>
            )}

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('basic')} disabled={loading}>
              {t.back}
            </TextButton>
            <PrimaryButton type="submit" loading={loading}>
              {effectiveVerifyMethod === 'email'
                ? otpSent
                  ? t.next
                  : t.sendCode
                : effectivePhoneCategory === 'missed_call'
                  ? missedCallSent
                    ? t.next
                    : t.sendMissedCallBtn
                  : effectivePhoneCategory === 'reverse_otp'
                    ? reverseSession
                      ? t.reverseOtpCheckStatusBtn
                      : t.reverseOtpStartBtn
                    : otpSent
                      ? t.next
                      : t.sendCode}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 4: Choose Username & paired @imy.li VZ Mail address */}
      {step === 'username' && (
        <form onSubmit={handleUsernameNext} className="space-y-4">
          <ErrorBanner message={error} />

          <fieldset className="divide-y divide-[#E0E2E0] border-y border-[#E0E2E0]">
            <legend className="sr-only">{t.signupUsernameTitle}</legend>
            {suggestions.map((item) => (
              <label
                key={item.username}
                className="flex cursor-pointer items-center gap-3.5 py-3.5 transition-colors hover:bg-[#F8FAFD]"
              >
                <input
                  type="radio"
                  name="vz-username-choice"
                  value={item.username}
                  checked={selectedMode === item.username}
                  onChange={() => {
                    setSelectedMode(item.username);
                    setError('');
                  }}
                  className="h-4 w-4 accent-[#0B57D0]"
                />
                <span className="text-[15px] text-[#1F1F1F]">{item.vzMail}</span>
              </label>
            ))}

            <label className="flex cursor-pointer items-center gap-3.5 py-3.5 transition-colors hover:bg-[#F8FAFD]">
              <input
                type="radio"
                name="vz-username-choice"
                value="custom"
                checked={selectedMode === 'custom'}
                onChange={() => {
                  setSelectedMode('custom');
                  setError('');
                }}
                className="h-4 w-4 accent-[#0B57D0]"
              />
              <span className="text-[15px] text-[#1F1F1F]">{t.chooseOwnUsername}</span>
            </label>
          </fieldset>

          {selectedMode === 'custom' && (
            <div className="space-y-2 pt-1">
              <FloatingInput
                label={t.usernameLabel}
                value={customUsername}
                onChange={(e) =>
                  setCustomUsername(e.target.value.toLowerCase().replace(/\s+/g, ''))
                }
                suffix={`@${VZ_MAIL_DOMAIN}`}
                helperText={!usernameStatus.checked ? t.usernameHelper : undefined}
                error={
                  usernameStatus.checked && !usernameStatus.available
                    ? usernameStatus.message
                    : undefined
                }
                autoFocus
                required
              />
              {usernameStatus.checked && usernameStatus.available && (
                <p className="flex items-center gap-1.5 text-xs font-medium text-[#146C2E]">
                  <Check className="h-3.5 w-3.5" />
                  <span>{usernameStatus.message}</span>
                </p>
              )}
            </div>
          )}

          {chosenUsername && validateUsername(chosenUsername).valid && (
            <div className="space-y-3 pt-1">
              <p className="text-xs text-[#444746]">
                <span className="font-medium text-[#1F1F1F]">{t.vzMailPreviewLabel}: </span>
                <span className="font-mono">{validateUsername(chosenUsername).vzMail}</span>
                <span aria-hidden="true" className="mx-1.5">
                  ·
                </span>
                <span className="font-mono">@{validateUsername(chosenUsername).normalized}</span>
              </p>

              <div className="rounded-xl border border-[#E0E2E0] bg-[#F8FAFD] px-3.5 py-3 space-y-2">
                <p className="text-xs leading-relaxed text-[#444746]">{t.vzMailReserveNotice}</p>
                <label className="flex cursor-pointer items-start gap-2.5 text-xs leading-relaxed text-[#1F1F1F]">
                  <input
                    type="checkbox"
                    checked={activateVzMail}
                    onChange={(e) => setActivateVzMail(e.target.checked)}
                    className="mt-0.5 h-4 w-4 shrink-0 rounded accent-[#0B57D0]"
                  />
                  <span>
                    {t.vzMailOptInCheckboxPrefix}{' '}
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
                <p className="text-[11px] leading-relaxed text-[#5F6368]">
                  {t.vzMailOptInLaterNote}
                </p>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('verify_email')} disabled={loading}>
              {t.back}
            </TextButton>
            <PrimaryButton type="submit" loading={loading}>
              {t.next}
            </PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 5: Strong Password */}
      {step === 'password' && (
        <form onSubmit={handlePasswordNext} className="space-y-4">
          <ErrorBanner message={error} />
          <FloatingInput
            label={t.createPasswordLabel}
            type={showPassword ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            autoFocus
            required
          />
          <FloatingInput
            label={t.confirmPasswordLabel}
            type={showPassword ? 'text' : 'password'}
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            autoComplete="new-password"
            required
          />

          {password.length > 0 && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs text-[#444746]">
                <span>
                  {locale === 'id' ? 'Kekuatan sandi' : 'Password strength'}:{' '}
                  <strong className="font-medium text-[#1F1F1F]">
                    {t.passwordStrengthLabel[strength.level]}
                  </strong>
                </span>
              </div>
              <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
                {[1, 2, 3, 4].map((idx) => (
                  <div
                    key={idx}
                    className={`h-1.5 rounded-full transition-colors ${
                      strength.score >= idx
                        ? strength.score <= 1
                          ? 'bg-[#B3261E]'
                          : strength.score === 2
                            ? 'bg-[#D97706]'
                            : 'bg-[#146C2E]'
                        : 'bg-[#E0E2E0]'
                    }`}
                  />
                ))}
              </div>
            </div>
          )}

          <label className="inline-flex cursor-pointer items-center gap-2.5 text-sm text-[#1F1F1F]">
            <input
              type="checkbox"
              checked={showPassword}
              onChange={(e) => setShowPassword(e.target.checked)}
              className="h-4 w-4 rounded accent-[#0B57D0]"
            />
            <span>{t.showPassword}</span>
          </label>

          <p className="text-xs leading-relaxed text-[#444746]">{t.passwordCanDisableNote}</p>

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('username')}>{t.back}</TextButton>
            <PrimaryButton type="submit">{t.next}</PrimaryButton>
          </div>
        </form>
      )}

      {/* STEP 6: 12-Word Recovery Phrase */}
      {step === 'recovery' && (
        <div className="space-y-5">
          <ErrorBanner message={error} />

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {recoveryWords.map((word, idx) => (
              <div
                key={`${idx}-${word}`}
                className="flex items-center gap-2 rounded-lg border border-[#E0E2E0] bg-[#F8FAFD] px-3 py-2 text-sm"
              >
                <span className="w-5 text-xs text-[#444746] tabular-nums">{idx + 1}.</span>
                <span className="font-mono font-medium text-[#1F1F1F]">{word}</span>
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between gap-3">
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(recoveryWords.join(' '));
                  setCopiedPhrase(true);
                  window.setTimeout(() => setCopiedPhrase(false), 2000);
                } catch {
                  setCopiedPhrase(true);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-full border border-[#C4C7C5] px-3.5 py-1.5 text-xs font-medium text-[#1F1F1F] transition-colors hover:bg-[#F0F4F9]"
            >
              {copiedPhrase ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#146C2E]" />
                  <span>{t.copiedWords}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>{t.copyWords}</span>
                </>
              )}
            </button>
          </div>

          {/* Mandatory 3-word verification check */}
          <div className="space-y-3 rounded-xl border border-[#E0E2E0] bg-[#F8FAFD] p-3.5">
            <p className="text-xs font-medium text-[#1F1F1F]">
              {locale === 'id'
                ? 'Verifikasi 3 kata berikut untuk memastikan Anda telah mencatat frasa pemulihan:'
                : 'Verify these 3 words to confirm you have saved your recovery phrase:'}
            </p>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {recoveryChallengeIndices.map((wordIdx) => (
                <FloatingInput
                  key={wordIdx}
                  label={locale === 'id' ? `Kata #${wordIdx + 1}` : `Word #${wordIdx + 1}`}
                  value={recoveryAnswers[wordIdx] || ''}
                  onChange={(e) =>
                    setRecoveryAnswers((prev) => ({
                      ...prev,
                      [wordIdx]: e.target.value.toLowerCase().replace(/\s+/g, ''),
                    }))
                  }
                  autoComplete="off"
                  spellCheck={false}
                  className="font-mono"
                />
              ))}
            </div>
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 text-sm text-[#1F1F1F]">
            <input
              type="checkbox"
              checked={phraseConfirmed}
              onChange={(e) => setPhraseConfirmed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded accent-[#0B57D0]"
            />
            <span>{t.savedPhraseCheckbox}</span>
          </label>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <TextButton onClick={() => handleCompleteRegistration(false)} disabled={loading}>
              {t.skipForNow}
            </TextButton>
            <PrimaryButton
              type="button"
              onClick={() => handleCompleteRegistration(true)}
              loading={loading}
            >
              {t.finishCreateAccount}
            </PrimaryButton>
          </div>
        </div>
      )}
    </AuthShell>
  );
}
