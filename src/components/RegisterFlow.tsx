import React, { useEffect, useState } from 'react';
import { Check, Copy, MailCheck, RefreshCw } from 'lucide-react';
import {
  VZ_MAIL_DOMAIN,
  evaluatePasswordStrength,
  isValidExternalEmail,
  validateBirthDate,
  validateUsername,
  type AccountType,
  type GenderOption,
} from '../lib/authCore';
import { apiRequest, setSessionToken, translateError, type PublicUser } from '../lib/apiClient';
import { DICTIONARY, MONTHS, type Locale } from '../lib/i18n';
import { AuthShell } from './AuthShell';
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

  // Step 3: Existing external email verification (REQUIRED before @imy.li)
  const [existingEmail, setExistingEmail] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [previewCode, setPreviewCode] = useState<string | null>(null);
  const [emailVerificationToken, setEmailVerificationToken] = useState('');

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

  // Step 6: 12-word recovery phrase
  const [recoveryWords, setRecoveryWords] = useState<string[]>([]);
  const [copiedPhrase, setCopiedPhrase] = useState(false);
  const [phraseConfirmed, setPhraseConfirmed] = useState(false);

  const chosenUsername = selectedMode === 'custom' ? customUsername : selectedMode;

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

  async function handleSendEmailOtp(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError('');
    const check = isValidExternalEmail(existingEmail);
    if (!check.valid) {
      setError(translateError(check.reason, locale));
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; email?: string; previewCode?: string }>(
      '/api/auth/register/email-otp/send',
      {
        method: 'POST',
        body: { email: check.normalized },
      }
    );
    setLoading(false);
    if (!res.ok) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setExistingEmail(check.normalized);
    setOtpSent(true);
    setPreviewCode(res.data.previewCode ?? null);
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
      emailVerificationToken?: string;
      recoveryPhrasePreview?: string[];
    }>('/api/auth/register/email-otp/verify', {
      method: 'POST',
      body: { email: existingEmail, code: otpCode.trim() },
    });
    setLoading(false);
    if (!res.ok || !res.data.emailVerificationToken) {
      setError(translateError(res.data.error, locale));
      return;
    }
    setEmailVerificationToken(res.data.emailVerificationToken);
    if (res.data.recoveryPhrasePreview) {
      setRecoveryWords(res.data.recoveryPhrasePreview);
    }
    setStep('username');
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
    if (enableRecoveryPhrase && !phraseConfirmed) {
      setError(
        locale === 'id'
          ? 'Centang kotak konfirmasi setelah Anda menyimpan 12 kata pemulihan.'
          : 'Confirm that you have saved your 12 recovery words first.'
      );
      return;
    }
    setLoading(true);
    const res = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
      '/api/auth/register/complete',
      {
        method: 'POST',
        body: {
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
          recoveryPhraseWords: enableRecoveryPhrase ? recoveryWords : undefined,
          enableRecoveryPhrase,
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
      title: t.signupVerifyEmailTitle,
      subtitle: t.signupVerifyEmailSubtitle,
    },
    username: { title: t.signupUsernameTitle, subtitle: t.signupUsernameSubtitle },
    password: { title: t.signupPasswordTitle, subtitle: t.signupPasswordSubtitle },
    recovery: { title: t.signupRecoveryTitle, subtitle: t.signupRecoverySubtitle },
  };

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

      {/* STEP 3: Mandatory Existing External Email Verification BEFORE @imy.li */}
      {step === 'verify_email' && (
        <form
          onSubmit={otpSent ? handleVerifyEmailOtp : handleSendEmailOtp}
          className="space-y-4"
        >
          <ErrorBanner message={error} />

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

          {otpSent && (
            <div className="space-y-4 pt-1">
              <div className="flex items-start gap-2.5 rounded-xl border border-[#D3E3FD] bg-[#F5F9FF] px-3.5 py-3 text-sm text-[#1F1F1F]">
                <MailCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#0B57D0]" />
                <div className="space-y-1">
                  <p>{t.verifyEmailCodeSent(existingEmail)}</p>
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

              <div className="flex justify-start">
                <button
                  type="button"
                  onClick={() => handleSendEmailOtp()}
                  disabled={loading}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#0B57D0] hover:underline"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>{t.resendCode}</span>
                </button>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between pt-4">
            <TextButton onClick={() => setStep('basic')} disabled={loading}>
              {t.back}
            </TextButton>
            <PrimaryButton type="submit" loading={loading}>
              {otpSent ? t.next : t.sendCode}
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
