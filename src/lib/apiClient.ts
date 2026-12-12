import type {
  AccountType,
  GenderOption,
  PhoneChannel,
  TwoFactorMethodType,
} from './authCore';
import type { Locale } from './i18n';
import type {
  OAuthSocialProvider,
  PhoneChannelsConfig,
  PhoneOtpDeliveryChannel,
  PhoneVerificationCategory,
  PhoneVerificationMethodsConfig,
  ReverseOtpChannel,
  SocialProvider,
} from './socialOAuth';

export type {
  OAuthSocialProvider,
  PhoneChannelsConfig,
  PhoneOtpDeliveryChannel,
  PhoneVerificationCategory,
  PhoneVerificationMethodsConfig,
  ReverseOtpChannel,
  SocialProvider,
};

export type SocialConfigResponse = Record<OAuthSocialProvider, boolean> & {
  legacyAuthUrl: string;
  legacyOAuthReady: boolean;
  phoneChannels: PhoneChannelsConfig;
  phoneVerification?: PhoneVerificationMethodsConfig;
  isLocalDev?: boolean;
  turnstileSiteKey?: string;
  turnstileRequired?: boolean;
};

export interface PublicUser {
  id: string;
  username: string;
  vzMail: string;
  vzMailActivated: boolean;
  vzMailActivatedAt: string | null;
  oneTimeUsernameEligible: boolean;
  oneTimeUsernameClaimedAt: string | null;
  primaryEmail: string;
  primaryEmailVerified: boolean;
  firstName: string;
  middleName: string;
  lastName: string;
  fullName: string;
  birthPlace: string;
  birthDate: string;
  gender: GenderOption;
  customGender: string;
  accountType: AccountType;
  passwordEnabled: boolean;
  recoveryEmail: string | null;
  recoveryEmailVerified: boolean;
  phoneNumber: string | null;
  phoneChannel: PhoneChannel;
  phoneVerified: boolean;
  totpEnabled: boolean;
  recoveryPhraseEnabled: boolean;
  passkeys: Array<{ id: string; label: string; credentialId: string; createdAt: string }>;
  enabled2faMethods: TwoFactorMethodType[];
  socialProviders: Array<{ provider: SocialProvider; email: string; linkedAt: string }>;
  createdAt: string;
}

export interface AccountLookupInfo {
  username: string;
  vzMail: string;
  maskedEmail: string;
  maskedPhone: string | null;
  phoneChannel: PhoneChannel;
  fullName: string;
  passwordEnabled: boolean;
  hasPasskey: boolean;
  hasPhone: boolean;
  hasRecoveryPhrase: boolean;
  enabled2faMethods: TwoFactorMethodType[];
}

export interface OAuthClientInfo {
  clientId: string;
  name: string;
  domain: string;
  description: { id: string; en: string };
  firstParty: boolean;
}

// Keep session Bearer token strictly in memory (never localStorage or sessionStorage)
let inMemoryToken: string | null = null;

export function setSessionToken(token: string | null): void {
  inMemoryToken = token;
}

export function clearSessionToken(): void {
  inMemoryToken = null;
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    body?: Record<string, unknown>;
  } = {}
): Promise<{ ok: boolean; status: number; data: T & { error?: string } }> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'VZAccounts',
  };
  if (options.body) {
    headers['Content-Type'] = 'application/json';
  }
  if (inMemoryToken) {
    headers['Authorization'] = `Bearer ${inMemoryToken}`;
  }

  const resp = await fetch(path, {
    method: options.method ?? 'GET',
    headers,
    credentials: 'include',
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
  });

  const data = (await resp.json().catch(() => ({}))) as T & { error?: string };
  return { ok: resp.ok, status: resp.status, data };
}

const ERROR_MESSAGES: Record<Locale, Record<string, string>> = {
  id: {
    IDENTIFIER_REQUIRED: 'Masukkan alamat email atau nama pengguna Anda.',
    ACCOUNT_NOT_FOUND: 'Kami tidak dapat menemukan Akun VZ Anda.',
    INVALID_CREDENTIALS: 'Kata sandi yang Anda masukkan salah. Coba lagi atau pilih cara lain.',
    PASSWORD_DISABLED: 'Login dengan kata sandi dinonaktifkan pada akun ini.',
    INVALID_CODE: 'Kode verifikasi tidak valid. Periksa kembali dan coba lagi.',
    CODE_EXPIRED: 'Kode verifikasi telah kedaluwarsa. Silakan kirim ulang kode baru.',
    TOO_MANY_ATTEMPTS: 'Terlalu banyak percobaan gagal. Silakan minta kode baru.',
    RATE_LIMITED: 'Terlalu banyak permintaan. Tunggu beberapa saat lalu coba lagi.',
    EMAIL_ALREADY_REGISTERED: 'Alamat email ini sudah terdaftar pada Akun VZ lain.',
    VZ_MAIL_NOT_ALLOWED: 'Gunakan alamat email aktif yang sudah Anda miliki (bukan @imy.li).',
    INVALID_FORMAT: 'Format alamat email tidak valid.',
    INVALID_EMAIL: 'Masukkan alamat email yang valid.',
    EMAIL_NOT_VERIFIED: 'Verifikasi alamat email Anda terlebih dahulu.',
    EMAIL_VERIFICATION_EXPIRED: 'Sesi verifikasi email berakhir. Silakan verifikasi ulang email Anda.',
    FIRST_NAME_REQUIRED: 'Masukkan nama depan Anda.',
    INVALID_DATE: 'Masukkan tanggal lahir yang valid.',
    FUTURE_DATE: 'Tanggal lahir tidak boleh di masa depan.',
    TOO_YOUNG: 'Usia minimum untuk membuat Akun VZ adalah 13 tahun.',
    TOO_OLD: 'Periksa kembali tahun lahir Anda.',
    EMPTY: 'Nama pengguna wajib diisi.',
    TOO_SHORT: 'Nama pengguna minimal 3 karakter.',
    TOO_LONG: 'Nama pengguna maksimal 32 karakter.',
    INVALID_CHARS: 'Gunakan hanya huruf kecil, angka, titik, garis bawah, atau tanda hubung.',
    EDGE_SEPARATOR: 'Nama pengguna tidak boleh diawali atau diakhiri dengan tanda baca.',
    CONSECUTIVE_SEPARATOR: 'Hindari penggunaan dua tanda baca berurutan.',
    RESERVED: 'Nama pengguna ini tidak tersedia atau dicadangkan oleh sistem.',
    TAKEN: 'Nama pengguna ini sudah digunakan. Pilih nama lain.',
    USERNAME_RETIRED: 'Nama pengguna ini telah dipensiunkan secara permanen dan tidak dapat digunakan lagi.',
    SLUG_RETIRED: 'Nama pengguna ini telah dipensiunkan secara permanen dan tidak dapat digunakan lagi.',
    USERNAME_CLAIM_NOT_ELIGIBLE: 'Hak ganti nama pengguna 1× untuk akun ini sudah digunakan atau tidak tersedia.',
    VZMAIL_CONSENT_REQUIRED: 'Centang persetujuan Persyaratan Layanan dan Kebijakan Privasi untuk mengaktifkan VZ Mail.',
    USERNAME_OR_EMAIL_TAKEN: 'Nama pengguna atau email tersebut sudah terdaftar.',
    WEAK_PASSWORD: 'Gunakan minimal 8 karakter yang mencakup huruf dan angka.',
    CHALLENGE_EXPIRED: 'Sesi verifikasi telah berakhir. Silakan masuk kembali.',
    PASSKEY_NOT_FOUND: 'Belum ada kunci sandi yang terdaftar untuk akun ini.',
    PHRASE_NOT_FOUND: 'Frasa 12 kata pemulihan tidak cocok dengan akun mana pun.',
    INVALID_PHONE: 'Masukkan nomor telepon yang valid (contoh: 08123456789).',
    PHONE_ALREADY_REGISTERED: 'Nomor telepon ini sudah terdaftar pada Akun VZ lain.',
    PHONE_NOT_FOUND: 'Nomor telepon ini belum terdaftar atau belum terverifikasi pada Akun VZ mana pun.',
    CONTACT_NOT_VERIFIED: 'Verifikasi alamat email atau nomor telepon Anda terlebih dahulu.',
    CONTACT_VERIFICATION_EXPIRED: 'Sesi verifikasi berakhir. Silakan verifikasi ulang email atau nomor telepon Anda.',
    CHANNEL_NOT_CONFIGURED: 'Kanal verifikasi ini belum diaktifkan. Pilih kanal aktif lain yang tersedia.',
    PHONE_DELIVERY_FAILED: 'Kode verifikasi belum dapat dikirim melalui kanal ini. Coba kanal lain atau ulangi sebentar lagi.',
    MISSED_CALL_FAILED: 'Panggilan missed call belum dapat dilakukan saat ini. Coba metode verifikasi lain atau ulangi sebentar lagi.',
    REVERSE_OTP_EXPIRED: 'Sesi verifikasi kirim teks telah kedaluwarsa. Buat kode baru untuk mencoba lagi.',
    REVERSE_OTP_PENDING: 'Kami belum menerima pesan kode dari nomor Anda. Pastikan Anda mengirim dari nomor yang sama lalu coba cek lagi.',
    RESET_TOKEN_EXPIRED: 'Sesi penggantian kata sandi telah berakhir. Silakan verifikasi ulang kode OTP Anda.',
    NEED_ALTERNATIVE_SIGNIN: 'Pastikan email terverifikasi atau kunci sandi aktif sebelum menonaktifkan sandi.',
    SETUP_EXPIRED: 'Sesi pengaturan kedaluwarsa. Silakan ulangi proses pengaturan.',
    EMAIL_DELIVERY_FAILED: 'Email verifikasi belum dapat dikirim saat ini. Silakan coba lagi sebentar lagi.',
    POPUP_BLOCKED: 'Jendela masuk diblokir oleh peramban. Izinkan popup untuk melanjutkan.',
    SOCIAL_LOGIN_FAILED: 'Gagal menyelesaikan proses masuk dengan akun pihak ketiga. Silakan coba lagi.',
    SOCIAL_EMAIL_UNVERIFIED: 'Pastikan alamat email pada akun pihak ketiga Anda sudah terverifikasi.',
    PROVIDER_NOT_CONFIGURED: 'Metode masuk ini belum tersedia sementara waktu. Gunakan metode masuk lain.',
    BOT_CHECK_FAILED: 'Verifikasi keamanan anti-bot gagal atau kedaluwarsa. Selesaikan verifikasi Turnstile lalu coba lagi.',
    TURNSTILE_REQUIRED: 'Selesaikan verifikasi keamanan Cloudflare Turnstile terlebih dahulu.',
    PHRASE_VERIFICATION_FAILED: 'Kata verifikasi yang Anda masukkan tidak cocok dengan 12 kata pemulihan Anda. Periksa kembali ejaan dan urutan katanya.',
    WEBAUTHN_NOT_SUPPORTED: 'Peramban atau perangkat Anda belum mendukung Kunci Sandi (WebAuthn).',
    WEBAUTHN_CANCELLED: 'Verifikasi Kunci Sandi dibatalkan atau waktu habis.',
    WEBAUTHN_FAILED: 'Gagal memproses Kunci Sandi pada perangkat ini. Pastikan kunci layar/biometrik perangkat aktif.',
    INVALID_WEBAUTHN_PAYLOAD: 'Data Kunci Sandi tidak valid. Silakan ulangi proses verifikasi.',
    WEBAUTHN_CHALLENGE_MISMATCH: 'Tantangan Kunci Sandi tidak cocok atau sudah kedaluwarsa. Coba lagi.',
    WEBAUTHN_ORIGIN_MISMATCH: 'Domain Kunci Sandi tidak sesuai dengan halaman ini.',
    WEBAUTHN_RP_MISMATCH: 'Identitas domain Kunci Sandi tidak cocok.',
    WEBAUTHN_USER_PRESENCE_REQUIRED: 'Konfirmasi kehadiran pengguna (sidik jari/PIN/kunci layar) diperlukan.',
    WEBAUTHN_UNSUPPORTED_ALGORITHM: 'Algoritma Kunci Sandi perangkat ini belum didukung.',
    WEBAUTHN_SIGNATURE_INVALID: 'Tanda tangan Kunci Sandi tidak valid. Coba lagi.',
    WEBAUTHN_REPLAY_DETECTED: 'Kunci Sandi ditolak karena terdeteksi duplikasi perangkat keras.',
    PASSKEY_ALREADY_REGISTERED: 'Kunci Sandi ini sudah terdaftar sebelumnya.',
    DEFAULT: 'Terjadi kendala saat memproses permintaan Anda. Silakan coba lagi.',
  },
  en: {
    IDENTIFIER_REQUIRED: 'Enter your email address or username.',
    ACCOUNT_NOT_FOUND: 'We could not find your VZ Account.',
    INVALID_CREDENTIALS: 'Wrong password. Try again or choose another way to sign in.',
    PASSWORD_DISABLED: 'Password sign-in is turned off for this account.',
    INVALID_CODE: 'Invalid verification code. Please check and try again.',
    CODE_EXPIRED: 'Your verification code has expired. Please request a new one.',
    TOO_MANY_ATTEMPTS: 'Too many failed attempts. Please request a new code.',
    RATE_LIMITED: 'Too many requests. Please wait a moment and try again.',
    EMAIL_ALREADY_REGISTERED: 'This email address is already linked to another VZ Account.',
    VZ_MAIL_NOT_ALLOWED: 'Please use an existing email address you already own (not @imy.li).',
    INVALID_FORMAT: 'Enter a valid email address.',
    INVALID_EMAIL: 'Enter a valid email address.',
    EMAIL_NOT_VERIFIED: 'Please verify your email address first.',
    EMAIL_VERIFICATION_EXPIRED: 'Email verification expired. Please verify your email again.',
    FIRST_NAME_REQUIRED: 'Enter your first name.',
    INVALID_DATE: 'Enter a valid date of birth.',
    FUTURE_DATE: 'Date of birth cannot be in the future.',
    TOO_YOUNG: 'You must be at least 13 years old to create a VZ Account.',
    TOO_OLD: 'Please check your birth year.',
    EMPTY: 'Choose a username.',
    TOO_SHORT: 'Username must be at least 3 characters.',
    TOO_LONG: 'Username must be 32 characters or fewer.',
    INVALID_CHARS: 'Use only lowercase letters, numbers, dots, underscores, or hyphens.',
    EDGE_SEPARATOR: 'Username cannot start or end with punctuation.',
    CONSECUTIVE_SEPARATOR: 'Avoid consecutive punctuation characters.',
    RESERVED: 'This username is unavailable or reserved by the system.',
    TAKEN: 'That username is already taken. Try another.',
    USERNAME_RETIRED: 'This username has been permanently retired and cannot be reused.',
    SLUG_RETIRED: 'This username has been permanently retired and cannot be reused.',
    USERNAME_CLAIM_NOT_ELIGIBLE: 'The one-time username change has already been used or is unavailable.',
    VZMAIL_CONSENT_REQUIRED: 'Please accept the Terms of Service and Privacy Policy to activate VZ Mail.',
    USERNAME_OR_EMAIL_TAKEN: 'That username or email is already registered.',
    WEAK_PASSWORD: 'Use at least 8 characters with letters and numbers.',
    CHALLENGE_EXPIRED: 'Your verification session expired. Please sign in again.',
    PASSKEY_NOT_FOUND: 'No passkey is registered for this account yet.',
    PHRASE_NOT_FOUND: 'That 12-word recovery phrase did not match any account.',
    INVALID_PHONE: 'Enter a valid phone number (e.g. +628123456789).',
    PHONE_ALREADY_REGISTERED: 'This phone number is already linked to another VZ Account.',
    PHONE_NOT_FOUND: 'This phone number is not linked or verified on any VZ Account.',
    CONTACT_NOT_VERIFIED: 'Please verify your email address or phone number first.',
    CONTACT_VERIFICATION_EXPIRED: 'Verification session expired. Please verify your email or phone number again.',
    CHANNEL_NOT_CONFIGURED: 'This verification channel is not currently active. Please choose another available channel.',
    PHONE_DELIVERY_FAILED: 'Unable to send the verification code on this channel right now. Try another channel or retry shortly.',
    MISSED_CALL_FAILED: 'Unable to place the missed call right now. Try another verification method or retry shortly.',
    REVERSE_OTP_EXPIRED: 'Your reverse-text verification session has expired. Generate a new code to try again.',
    REVERSE_OTP_PENDING: 'We have not received your verification message yet. Make sure you send it from the same phone number and check again.',
    RESET_TOKEN_EXPIRED: 'Your password reset session has expired. Please verify a new OTP code.',
    NEED_ALTERNATIVE_SIGNIN: 'Keep a verified email or passkey active before disabling password sign-in.',
    SETUP_EXPIRED: 'Setup session expired. Please start again.',
    EMAIL_DELIVERY_FAILED: 'Unable to send the verification email right now. Please try again shortly.',
    POPUP_BLOCKED: 'Sign-in window was blocked by your browser. Please allow popups to continue.',
    SOCIAL_LOGIN_FAILED: 'Could not complete third-party sign-in. Please try again.',
    SOCIAL_EMAIL_UNVERIFIED: 'Please make sure the email address on your connected account is verified.',
    PROVIDER_NOT_CONFIGURED: 'This sign-in option is temporarily unavailable. Please choose another method.',
    BOT_CHECK_FAILED: 'Anti-bot security check failed or expired. Complete the Turnstile challenge and try again.',
    TURNSTILE_REQUIRED: 'Please complete the Cloudflare Turnstile security check first.',
    PHRASE_VERIFICATION_FAILED: 'The words you entered do not match your 12-word recovery phrase. Check spelling and positions.',
    WEBAUTHN_NOT_SUPPORTED: 'Your browser or device does not support Passkeys (WebAuthn).',
    WEBAUTHN_CANCELLED: 'Passkey verification was cancelled or timed out.',
    WEBAUTHN_FAILED: 'Could not complete Passkey operation on this device. Ensure device unlock/biometrics is enabled.',
    INVALID_WEBAUTHN_PAYLOAD: 'Invalid Passkey payload. Please try again.',
    WEBAUTHN_CHALLENGE_MISMATCH: 'Passkey challenge mismatch or expired. Please try again.',
    WEBAUTHN_ORIGIN_MISMATCH: 'Passkey origin mismatch.',
    WEBAUTHN_RP_MISMATCH: 'Passkey domain mismatch.',
    WEBAUTHN_USER_PRESENCE_REQUIRED: 'User presence confirmation (biometrics/PIN/screen lock) is required.',
    WEBAUTHN_UNSUPPORTED_ALGORITHM: 'This authenticator algorithm is not supported.',
    WEBAUTHN_SIGNATURE_INVALID: 'Passkey signature verification failed. Please try again.',
    WEBAUTHN_REPLAY_DETECTED: 'Passkey rejected due to a detected cloned authenticator.',
    PASSKEY_ALREADY_REGISTERED: 'This Passkey is already registered.',
    DEFAULT: 'Something went wrong while processing your request. Please try again.',
  },
};

export function translateError(code: string | undefined, locale: Locale): string {
  if (!code) return ERROR_MESSAGES[locale].DEFAULT;
  return ERROR_MESSAGES[locale][code] ?? ERROR_MESSAGES[locale].DEFAULT;
}
