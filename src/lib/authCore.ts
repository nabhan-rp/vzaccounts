import { checkReservedUsername } from './reservedUsernames';
import { DEFAULT_PHONE_COUNTRY_ISO2, parsePhoneNumber } from './phoneCountries';

export const VZ_MAIL_DOMAIN = 'imy.li';

export type AccountType = 'personal' | 'organization' | 'business';
export type GenderOption = 'female' | 'male' | 'prefer_not_to_say' | 'custom';
export type PhoneChannel = 'telegram' | 'whatsapp' | 'sms';
export type TwoFactorMethodType =
  | 'totp'
  | 'recovery_email'
  | 'recovery_phrase'
  | 'passkey'
  | 'phone_otp';

export type LoginAuthMethod =
  | 'password'
  | 'passwordless_email'
  | 'passwordless_passkey'
  | 'passwordless_phone'
  | 'social_google'
  | 'social_auth0';

export interface UsernameValidationResult {
  valid: boolean;
  normalized: string;
  vzMail: string;
  reason?:
    | 'EMPTY'
    | 'TOO_SHORT'
    | 'TOO_LONG'
    | 'INVALID_CHARS'
    | 'EDGE_SEPARATOR'
    | 'CONSECUTIVE_SEPARATOR'
    | 'RESERVED';
}

export function sanitizeUsername(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/^@+/, '').toLowerCase();
}

export function validateUsername(raw: unknown): UsernameValidationResult {
  const normalized = sanitizeUsername(raw);
  const vzMail = normalized ? `${normalized}@${VZ_MAIL_DOMAIN}` : '';

  if (!normalized) {
    return { valid: false, normalized: '', vzMail: '', reason: 'EMPTY' };
  }
  if (normalized.length < 3) {
    return { valid: false, normalized, vzMail, reason: 'TOO_SHORT' };
  }
  if (normalized.length > 32) {
    return { valid: false, normalized, vzMail, reason: 'TOO_LONG' };
  }
  if (!/^[a-z0-9._-]+$/.test(normalized) || !/[a-z0-9]/.test(normalized)) {
    return { valid: false, normalized, vzMail, reason: 'INVALID_CHARS' };
  }
  if (/^[._-]|[._-]$/.test(normalized)) {
    return { valid: false, normalized, vzMail, reason: 'EDGE_SEPARATOR' };
  }
  if (/[._-]{2,}/.test(normalized)) {
    return { valid: false, normalized, vzMail, reason: 'CONSECUTIVE_SEPARATOR' };
  }
  const reserved = checkReservedUsername(normalized);
  if (reserved.isReserved) {
    return { valid: false, normalized, vzMail, reason: 'RESERVED' };
  }
  return { valid: true, normalized, vzMail };
}

export function isValidExternalEmail(raw: unknown): {
  valid: boolean;
  normalized: string;
  reason?: 'EMPTY' | 'INVALID_FORMAT' | 'VZ_MAIL_NOT_ALLOWED';
} {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { valid: false, normalized: '', reason: 'EMPTY' };
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(normalized)) {
    return { valid: false, normalized, reason: 'INVALID_FORMAT' };
  }
  const domain = normalized.split('@')[1];
  if (domain === VZ_MAIL_DOMAIN || domain === 'mail.vz.gay') {
    return { valid: false, normalized, reason: 'VZ_MAIL_NOT_ALLOWED' };
  }
  return { valid: true, normalized };
}

export function generateUsernameSuggestions(
  firstName: string,
  middleName = '',
  lastName = ''
): string[] {
  const clean = (s: string) =>
    s
      .toLowerCase()
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]/g, '');

  const f = clean(firstName);
  const m = clean(middleName);
  const l = clean(lastName);

  const candidates: string[] = [];
  if (f && l) {
    candidates.push(`${f}.${l}`);
    candidates.push(`${f}${l}`);
    if (m) candidates.push(`${f}.${m[0]}.${l}`);
    candidates.push(`${f}_${l}26`);
  } else if (f && m) {
    candidates.push(`${f}.${m}`);
    candidates.push(`${f}${m}`);
    candidates.push(`${f}_${m}26`);
  } else if (f) {
    candidates.push(`${f}.vz`);
    candidates.push(`${f}26`);
    candidates.push(`${f}_id`);
  } else {
    candidates.push('pengguna.vz', 'akun.baru26');
  }

  const unique: string[] = [];
  for (const cand of candidates) {
    const res = validateUsername(cand);
    if (res.valid && !unique.includes(res.normalized)) {
      unique.push(res.normalized);
    }
    if (unique.length >= 3) break;
  }
  return unique;
}

export interface BirthDateValidation {
  valid: boolean;
  isoDate: string;
  ageYears: number;
  reason?: 'INVALID_DATE' | 'FUTURE_DATE' | 'TOO_YOUNG' | 'TOO_OLD';
}

export function validateBirthDate(
  day: number,
  month: number,
  year: number,
  referenceDate = new Date()
): BirthDateValidation {
  if (
    !Number.isInteger(day) ||
    !Number.isInteger(month) ||
    !Number.isInteger(year) ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    year < 1900
  ) {
    return { valid: false, isoDate: '', ageYears: 0, reason: 'INVALID_DATE' };
  }

  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return { valid: false, isoDate: '', ageYears: 0, reason: 'INVALID_DATE' };
  }

  if (dt.getTime() > referenceDate.getTime()) {
    return { valid: false, isoDate: '', ageYears: 0, reason: 'FUTURE_DATE' };
  }

  let age = referenceDate.getUTCFullYear() - year;
  const mDiff = referenceDate.getUTCMonth() - (month - 1);
  if (mDiff < 0 || (mDiff === 0 && referenceDate.getUTCDate() < day)) {
    age -= 1;
  }

  if (age < 13) {
    return { valid: false, isoDate: '', ageYears: age, reason: 'TOO_YOUNG' };
  }
  if (age > 125) {
    return { valid: false, isoDate: '', ageYears: age, reason: 'TOO_OLD' };
  }

  const isoDate = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  return { valid: true, isoDate, ageYears: age };
}

export interface PasswordStrengthResult {
  valid: boolean;
  score: 0 | 1 | 2 | 3 | 4;
  level: 'weak' | 'fair' | 'good' | 'strong';
  checks: {
    minLength: boolean;
    hasUpper: boolean;
    hasLower: boolean;
    hasNumber: boolean;
    hasSymbol: boolean;
  };
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  const checks = {
    minLength: password.length >= 8,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasNumber: /[0-9]/.test(password),
    hasSymbol: /[^A-Za-z0-9]/.test(password),
  };

  let raw = 0;
  if (checks.minLength) raw += 1;
  if (checks.hasUpper && checks.hasLower) raw += 1;
  if (checks.hasNumber) raw += 1;
  if (checks.hasSymbol || password.length >= 12) raw += 1;

  const score = Math.min(4, raw) as 0 | 1 | 2 | 3 | 4;
  const level: PasswordStrengthResult['level'] =
    score <= 1 ? 'weak' : score === 2 ? 'fair' : score === 3 ? 'good' : 'strong';

  const valid = checks.minLength && (checks.hasLower || checks.hasUpper) && checks.hasNumber;
  return { valid, score, level, checks };
}

/**
 * Determines whether 2FA challenge is required after primary authentication.
 * Rule per user specification:
 * - Passwordless login ALWAYS skips 2FA (even when 2FA is enabled on the account).
 * - Password login requires 2FA ONLY when the user has at least one active 2FA method.
 */
export function evaluateLogin2faPolicy(params: {
  authMethod: LoginAuthMethod;
  enabled2faMethods: TwoFactorMethodType[];
}): {
  requires2fa: boolean;
  availableMethods: TwoFactorMethodType[];
  reason: 'PASSWORDLESS_SKIPS_2FA' | 'SOCIAL_SKIPS_2FA' | 'NO_2FA_ENABLED' | 'PASSWORD_REQUIRES_2FA';
} {
  if (
    params.authMethod === 'passwordless_email' ||
    params.authMethod === 'passwordless_passkey' ||
    params.authMethod === 'passwordless_phone'
  ) {
    return {
      requires2fa: false,
      availableMethods: [],
      reason: 'PASSWORDLESS_SKIPS_2FA',
    };
  }
  if (params.authMethod === 'social_google' || params.authMethod === 'social_auth0') {
    return {
      requires2fa: false,
      availableMethods: [],
      reason: 'SOCIAL_SKIPS_2FA',
    };
  }
  const uniqueMethods = Array.from(new Set(params.enabled2faMethods));
  if (uniqueMethods.length === 0) {
    return {
      requires2fa: false,
      availableMethods: [],
      reason: 'NO_2FA_ENABLED',
    };
  }
  return {
    requires2fa: true,
    availableMethods: uniqueMethods,
    reason: 'PASSWORD_REQUIRES_2FA',
  };
}

// ============================================================================
// 12-Word Recovery Phrase (BIP-39 Inspired Wordlist — 128 distinct clean words)
// ============================================================================
export const RECOVERY_WORDLIST: readonly string[] = [
  'akasia', 'alam', 'alun', 'aman', 'angin', 'angkas', 'apung', 'arah',
  'arus', 'asam', 'awan', 'ayun', 'badai', 'bahari', 'baja', 'bakau',
  'bambu', 'bangun', 'barat', 'batu', 'bayang', 'bebas', 'bening', 'bentang',
  'berkas', 'biduk', 'bintang', 'biru', 'buah', 'buih', 'bukit', 'bulan',
  'bunga', 'cahaya', 'cakrawala', 'cemara', 'cerah', 'cipta', 'citra', 'corak',
  'damai', 'danau', 'darat', 'daun', 'daya', 'debur', 'deras', 'dharma',
  'elok', 'embun', 'fajar', 'gading', 'galaksi', 'gema', 'gerak', 'gugus',
  'gunung', 'halimun', 'hampa', 'hangat', 'harum', 'hening', 'hijau', 'hujan',
  'hutan', 'iklim', 'indah', 'intan', 'irama', 'jagat', 'jalan', 'jati',
  'jelita', 'jernih', 'jingga', 'kabut', 'karsa', 'karya', 'kayu', 'kelana',
  'kembang', 'kemilau', 'kenanga', 'kencana', 'kerikil', 'kesuma', 'kidung', 'kilau',
  'kirana', 'komet', 'kristal', 'kubah', 'laju', 'langit', 'lazuardi', 'lembah',
  'lentera', 'lestari', 'lintang', 'loka', 'lumut', 'makna', 'malam', 'marina',
  'matahari', 'mega', 'melati', 'mentari', 'merak', 'merdu', 'mutiara', 'nadi',
  'narasi', 'nirwana', 'nusa', 'ombak', 'padang', 'pagi', 'pantai', 'pelangi',
  'pelita', 'perahu', 'permata', 'pesona', 'pijar', 'puncak', 'purnama', 'puspa',
];

export function generateRecoveryPhrase(randomBytesFn?: (size: number) => Uint8Array): string[] {
  const bytes = randomBytesFn
    ? randomBytesFn(24)
    : crypto.getRandomValues(new Uint8Array(24));
  const picked: string[] = [];
  const used = new Set<number>();
  let cursor = 0;

  while (picked.length < 12) {
    const b = bytes[cursor % bytes.length] ^ (cursor * 31);
    const idx = b % RECOVERY_WORDLIST.length;
    cursor += 1;
    if (!used.has(idx)) {
      used.add(idx);
      picked.push(RECOVERY_WORDLIST[idx]);
    }
  }
  return picked;
}

export function normalizeRecoveryPhrase(input: string | string[]): string {
  const words = Array.isArray(input)
    ? input
    : input
        .trim()
        .toLowerCase()
        .split(/[\s,;]+/)
        .filter(Boolean);
  return words.map((w) => w.trim().toLowerCase()).join(' ');
}

export function verifyRecoveryPhraseWords(
  storedWords: string[],
  answers: Array<{ index: number; word: string }>
): boolean {
  if (storedWords.length !== 12 || answers.length === 0) return false;
  return answers.every(({ index, word }) => {
    if (index < 0 || index >= 12) return false;
    return storedWords[index].toLowerCase() === word.trim().toLowerCase();
  });
}

// ============================================================================
// Pure WebCrypto RFC 6238 TOTP (works identically in Node.js 20+ & CF Workers)
// ============================================================================
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateBase32Secret(byteLength = 20): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(secret: string): Uint8Array {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function generateTotpCode(
  base32Secret: string,
  timestampMs = Date.now(),
  stepSeconds = 30,
  digits = 6
): Promise<string> {
  const keyBytes = decodeBase32(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes.buffer as ArrayBuffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

export async function verifyTotpCode(
  base32Secret: string,
  candidateCode: string,
  timestampMs = Date.now(),
  windowSteps = 1
): Promise<boolean> {
  const clean = candidateCode.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;

  for (let offset = -windowSteps; offset <= windowSteps; offset += 1) {
    const expected = await generateTotpCode(base32Secret, timestampMs + offset * 30_000);
    if (constantTimeEqualString(expected, clean)) {
      return true;
    }
  }
  return false;
}

export function buildTotpOtpauthUri(params: {
  accountLabel: string;
  secret: string;
  issuer?: string;
}): string {
  const issuer = params.issuer ?? 'VZ Accounts';
  const label = encodeURIComponent(`${issuer}:${params.accountLabel}`);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(params.secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ============================================================================
// PKCE S256 & OIDC Redirect URI Validation (RFC 7636)
// ============================================================================
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 =
    typeof btoa === 'function'
      ? btoa(binary)
      : Buffer.from(bytes).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function derivePkceChallengeS256(codeVerifier: string): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  return base64UrlEncode(digest);
}

export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string
): Promise<boolean> {
  if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
    return false;
  }
  const computed = await derivePkceChallengeS256(codeVerifier);
  return constantTimeEqualString(computed, expectedChallenge);
}

export interface VzOAuthClient {
  clientId: string;
  name: string;
  domain: string;
  description: { id: string; en: string };
  clientType: 'public' | 'confidential';
  redirectUris: string[];
  allowedScopes: string[];
  firstParty: boolean;
}

export const VZ_ECOSYSTEM_OAUTH_CLIENTS: readonly VzOAuthClient[] = [
  {
    clientId: 'vzportal',
    name: 'VZ Portal',
    domain: 'www.vz.gay',
    description: {
      id: 'Portal utama layanan ekosistem VZ',
      en: 'Main portal for VZ ecosystem services',
    },
    clientType: 'public',
    redirectUris: ['https://www.vz.gay/auth/callback', 'https://vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzmyaccount',
    name: 'Kelola Akun VZ',
    domain: 'myaccount.vz.gay',
    description: {
      id: 'Dasbor pengaturan profil, keamanan, dan privasi akun Anda',
      en: 'Dashboard for managing your profile, security, and privacy',
    },
    clientType: 'public',
    redirectUris: ['https://myaccount.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email', 'vz.security'],
    firstParty: true,
  },
  {
    clientId: 'vzprofile',
    name: 'VZ Profile',
    domain: 'profile.vz.gay',
    description: {
      id: 'Halaman profil publik akun VZ Anda',
      en: 'Your public VZ profile page',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://profile.vz.gay/api/auth/callback/vz',
      'https://profile.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile'],
    firstParty: true,
  },
  {
    clientId: 'vzmail',
    name: 'VZ Mail',
    domain: 'mail.vz.gay',
    description: {
      id: 'Layanan email @imy.li dan tautan pendek VZ',
      en: '@imy.li email and VZ shortlink service',
    },
    clientType: 'public',
    redirectUris: [
      'https://mail.vz.gay/auth/callback',
      'https://links.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email', 'vz.mail'],
    firstParty: true,
  },
  {
    clientId: 'vzpay',
    name: 'VZ Pay',
    domain: 'pay.vz.gay',
    description: {
      id: 'Gerbang pembayaran dan transaksi ekosistem VZ',
      en: 'VZ ecosystem payment gateway and billing transactions',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://pay.vz.gay/auth/callback',
      'https://pay.vz.gay/api/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzdev',
    name: 'VZ Developer Console',
    domain: 'dev.vz.gay',
    description: {
      id: 'Konsol pengembang aplikasi OIDC dan API ekosistem VZ',
      en: 'Developer console for VZ OIDC apps and APIs',
    },
    clientType: 'public',
    redirectUris: ['https://dev.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzplatform',
    name: 'VZ Platform',
    domain: 'platform.vz.gay',
    description: {
      id: 'Portal platform, katalog layanan, dan integrasi ekosistem VZ',
      en: 'Platform portal, service catalog, and VZ ecosystem integrations',
    },
    clientType: 'public',
    redirectUris: ['https://platform.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzforum',
    name: 'VZ Forum',
    domain: 'forum.vz.gay',
    description: {
      id: 'Forum diskusi komunitas dan bantuan resmi VZ',
      en: 'Official VZ community and support forum',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://forum.vz.gay/auth/oidc',
      'https://forum.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzmenfess',
    name: 'VZ Menfess',
    domain: 'menfess.vz.gay',
    description: {
      id: 'Pesan anonim dan kotak tanya-jawab VZ',
      en: 'Anonymous messaging and Q&A inbox',
    },
    clientType: 'public',
    redirectUris: ['https://menfess.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzrtc',
    name: 'VZ RTC (Talk, Room & Cast)',
    domain: 'rtc.vz.gay',
    description: {
      id: 'Panggilan suara, konferensi video, dan siaran podcast',
      en: 'Voice calls, video rooms, and live podcasts',
    },
    clientType: 'public',
    redirectUris: [
      'https://rtc.vz.gay/auth/callback',
      'https://talk.vz.gay/auth/callback',
      'https://room.vz.gay/auth/callback',
      'https://cast.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzdesk',
    name: 'VZ Desk',
    domain: 'desk.vz.gay',
    description: {
      id: 'Ruang kerja dokumen, tabel, presentasi, formulir, dan produktivitas VZ',
      en: 'Documents, spreadsheets, presentations, forms, and office suite',
    },
    clientType: 'public',
    redirectUris: [
      'https://desk.vz.gay/auth/callback',
      'https://docs.vz.gay/auth/callback',
      'https://sheets.vz.gay/auth/callback',
      'https://presentations.vz.gay/auth/callback',
      'https://forms.vz.gay/auth/callback',
      'https://diary.vz.gay/auth/callback',
      'https://press.vz.gay/auth/callback',
      'https://flowcharts.vz.gay/auth/callback',
      'https://draw.vz.gay/auth/callback',
      'https://craft.vz.gay/auth/callback',
      'https://design.vz.gay/auth/callback',
      'https://motion.vz.gay/auth/callback',
      'https://math.vz.gay/auth/callback',
      'https://ekonometrics.vz.gay/auth/callback',
      'https://metrics.vz.gay/auth/callback',
      'https://chat.vz.gay/auth/callback',
      'https://groups.vz.gay/auth/callback',
      'https://contacts.vz.gay/auth/callback',
      'https://data.vz.gay/auth/callback',
      'https://cite.vz.gay/auth/callback',
      'https://anf.vz.gay/auth/callback',
      'https://view.vz.gay/auth/callback',
      'https://pub.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzbuilder',
    name: 'VZ Builder',
    domain: 'builder.vz.gay',
    description: {
      id: 'Pembuat situs web, blog, dan halaman bisnis instan VZ',
      en: 'Instant website, blog, and business page builder',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://builder.vz.gay/api/auth/callback/vz',
      'https://builder.vz.gay/auth/callback',
      'https://business.vz.gay/api/auth/callback/vz',
      'https://business.vz.gay/auth/callback',
      'https://go-blog.vz.gay/api/auth/callback/vz',
      'https://go-blog.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzlibrary',
    name: 'VZ Library',
    domain: 'library.vz.gay',
    description: {
      id: 'Perpustakaan terpadu buku, komik, manga, dan artikel sains VZ',
      en: 'Unified library for books, comics, manga, and science articles',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://library.vz.gay/api/auth/callback',
      'https://library.vz.gay/auth/callback',
      'https://books.vz.gay/api/auth/callback',
      'https://books.vz.gay/auth/callback',
      'https://comic.vz.gay/api/auth/callback',
      'https://comic.vz.gay/auth/callback',
      'https://manga.vz.gay/api/auth/callback',
      'https://manga.vz.gay/auth/callback',
      'https://science.vz.gay/api/auth/callback',
      'https://science.vz.gay/auth/callback',
      'https://knowledge.vz.gay/api/auth/callback',
      'https://knowledge.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzjournal',
    name: 'VZ Journal',
    domain: 'journal.vz.gay',
    description: {
      id: 'Publikasi jurnal ilmiah dan riset terbuka',
      en: 'Open scholarly journal publishing platform',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://journal.vz.gay/auth/callback',
      'https://jurnal.vz.gay/auth/callback',
      'https://ojs.journal.vz.gay/auth/callback',
      'https://ojs.jurnal.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzfithealth',
    name: 'VZ Fit & Health',
    domain: 'fit.vz.gay',
    description: {
      id: 'Portal kebugaran, olahraga, dan kesehatan VZ',
      en: 'Fitness, workout, and health portal',
    },
    clientType: 'public',
    redirectUris: [
      'https://fit.vz.gay/auth/callback',
      'https://health.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzculture',
    name: 'VZ Culture',
    domain: 'culture.vz.gay',
    description: {
      id: 'Portal budaya Nusantara dan dunia VZ',
      en: 'Indonesian archipelago and global culture portal',
    },
    clientType: 'public',
    redirectUris: ['https://culture.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vztour',
    name: 'VZ Tour',
    domain: 'tour.vz.gay',
    description: {
      id: 'Pariwisata, peta perjalanan, komunitas, dan pemesanan VZ',
      en: 'Travel, maps, community, and bookings portal',
    },
    clientType: 'confidential',
    redirectUris: ['https://tour.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzgreen',
    name: 'VZ Green',
    domain: 'green.vz.gay',
    description: {
      id: 'Komunitas aktivis ekologis dan perlindungan alam VZ',
      en: 'Environmental protection and ecological activist community',
    },
    clientType: 'public',
    redirectUris: ['https://green.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzgames',
    name: 'VZ Games',
    domain: 'games.vz.gay',
    description: {
      id: 'Portal permainan interaktif ekosistem VZ',
      en: 'Interactive games portal in the VZ ecosystem',
    },
    clientType: 'public',
    redirectUris: [
      'https://games.vz.gay/auth/callback',
      'https://game.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzapp',
    name: 'VZ App & Play Hub',
    domain: 'app.vz.gay',
    description: {
      id: 'Direktori aplikasi dan hub layanan ekosistem VZ',
      en: 'VZ ecosystem app directory and service hub',
    },
    clientType: 'public',
    redirectUris: [
      'https://app.vz.gay/auth/callback',
      'https://play.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzconvert',
    name: 'VZ Convert',
    domain: 'convert.vz.gay',
    description: {
      id: 'Layanan konversi berkas dan kode pemrograman VZ',
      en: 'File and programming code conversion service',
    },
    clientType: 'public',
    redirectUris: ['https://convert.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzfiles',
    name: 'VZ Files',
    domain: 'files.vz.gay',
    description: {
      id: 'Layanan berbagi berkas sementara ekosistem VZ',
      en: 'Temporary file sharing service in the VZ ecosystem',
    },
    clientType: 'public',
    redirectUris: [
      'https://files.vz.gay/auth/callback',
      'https://file.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzads',
    name: 'VZ Ads',
    domain: 'ads.vz.gay',
    description: {
      id: 'Platform periklanan dan kampanye ekosistem VZ',
      en: 'Advertising and campaign platform in the VZ ecosystem',
    },
    clientType: 'public',
    redirectUris: [
      'https://ads.vz.gay/auth/callback',
      'https://ads.vz.gay/auth/callback/',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'codeplace',
    name: 'VZ CodePlace',
    domain: 'codeplace.vz.gay',
    description: {
      id: 'Platform kode sumber terbuka dan marketplace pengembang VZ',
      en: 'Open-source code repository and developer marketplace',
    },
    clientType: 'public',
    redirectUris: [
      'https://codeplace.vz.gay',
      'https://codeplace.vz.gay/',
      'https://codeplace.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzcodeplace',
    name: 'VZ CodePlace',
    domain: 'codeplace.vz.gay',
    description: {
      id: 'Platform kode sumber terbuka dan marketplace pengembang VZ',
      en: 'Open-source code repository and developer marketplace',
    },
    clientType: 'public',
    redirectUris: [
      'https://codeplace.vz.gay',
      'https://codeplace.vz.gay/',
      'https://codeplace.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzai',
    name: 'VZ AI',
    domain: 'ai.vz.gay',
    description: {
      id: 'Layanan dan portal kecerdasan buatan ekosistem VZ',
      en: 'VZ ecosystem AI portal and interactive chat services',
    },
    clientType: 'public',
    redirectUris: [
      'https://ai.vz.gay/auth/callback',
      'https://chat.ai.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzsupport',
    name: 'VZ Support',
    domain: 'support.vz.gay',
    description: {
      id: 'Pusat bantuan dan tiket dukungan VZ',
      en: 'VZ help center and support tickets',
    },
    clientType: 'public',
    redirectUris: ['https://support.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzwork',
    name: 'VZ Work',
    domain: 'work.vz.gay',
    description: {
      id: 'Ruang kerja tim dan CRM bisnis VZ',
      en: 'Team workspace and business CRM',
    },
    clientType: 'public',
    redirectUris: ['https://work.vz.gay/auth/callback', 'https://biz.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vznurdb',
    name: 'VZ NurDB',
    domain: 'nurdb.vz.gay',
    description: {
      id: 'Database dan layanan aplikasi VZ NurDB',
      en: 'VZ NurDB database and application service',
    },
    clientType: 'confidential',
    redirectUris: ['https://nurdb.vz.gay/api/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzwonderplace',
    name: 'VZ Wonderplace',
    domain: 'wonderplace.vz.gay',
    description: {
      id: 'Panel pengelolaan klien dan akun hosting VZ',
      en: 'Client and hosting account management portal',
    },
    clientType: 'public',
    redirectUris: [
      'https://wonderplace.vz.gay/auth/callback',
      'https://wonderplace.vz.gay/login-with.php?provider=Auth0',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzsearch',
    name: 'VZ Search',
    domain: 'search.vz.gay',
    description: {
      id: 'Mesin pencari terbuka ekosistem VZ',
      en: 'Open search engine in the VZ ecosystem',
    },
    clientType: 'public',
    redirectUris: ['https://search.vz.gay/auth/callback'],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzstudio',
    name: 'VZ Studio',
    domain: 'studio.vz.gay',
    description: {
      id: 'Studio kreatif multimedia, foto, desain, dan penyuntingan VZ',
      en: 'VZ multimedia creative studio for photo, design, and editing',
    },
    clientType: 'public',
    redirectUris: [
      'https://studio.vz.gay/auth/callback',
      'https://photo.vz.gay/auth/callback',
      'https://photos.vz.gay/auth/callback',
      'https://media.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
  {
    clientId: 'vzshares',
    name: 'VZ Shares',
    domain: 'shares.vz.gay',
    description: {
      id: 'Distribusi dan berbagi berkas multi-mirror ekosistem VZ',
      en: 'Multi-mirror file distribution and sharing in the VZ ecosystem',
    },
    clientType: 'confidential',
    redirectUris: [
      'https://shares.vz.gay/api/auth/callback',
      'https://shares.vz.gay/auth/callback',
      'https://share.vz.gay/api/auth/callback',
      'https://share.vz.gay/auth/callback',
    ],
    allowedScopes: ['openid', 'profile', 'email'],
    firstParty: true,
  },
];

export interface OAuthTokenClientAuthInput {
  clientType: 'public' | 'confidential';
  hasClientSecretHash: boolean;
  clientSecretProvided: boolean;
  clientSecretMatches: boolean;
  hasPkceChallenge: boolean;
  pkceVerified: boolean;
}

export type OAuthTokenClientAuthResult =
  | { ok: true }
  | {
      ok: false;
      status: 400 | 401;
      error: 'invalid_client' | 'invalid_grant';
      errorDescription: string;
    };

/**
 * Evaluates OAuth 2.1 / OIDC token-endpoint client authentication & PKCE rules.
 * - Whenever `client_secret_hash` is provisioned in D1, a matching `client_secret`
 *   (via `client_secret_basic` or `client_secret_post`) is strictly required.
 * - If a client sends `client_secret` while `client_secret_hash` is still NULL in D1,
 *   fail closed with an explicit error so operators immediately spot D1 secret drift.
 * - If a client has no provisioned secret yet, PKCE S256 proof is mandatory.
 */
export function evaluateOAuthTokenClientAuth(
  input: OAuthTokenClientAuthInput
): OAuthTokenClientAuthResult {
  if (input.hasClientSecretHash) {
    if (!input.clientSecretProvided) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_client',
        errorDescription: 'Missing client_secret for confidential client',
      };
    }
    if (!input.clientSecretMatches) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_client',
        errorDescription: 'Invalid client_secret',
      };
    }
  } else if (input.clientSecretProvided) {
    return {
      ok: false,
      status: 401,
      error: 'invalid_client',
      errorDescription:
        'Client secret was provided, but client_secret_hash is not configured in vzaccounts oauth_clients',
    };
  }

  if (input.hasPkceChallenge) {
    if (!input.pkceVerified) {
      return {
        ok: false,
        status: 400,
        error: 'invalid_grant',
        errorDescription: 'PKCE verification failed',
      };
    }
  } else if (!input.hasClientSecretHash) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_grant',
      errorDescription:
        input.clientType === 'confidential'
          ? 'PKCE code_verifier or provisioned client_secret_hash required'
          : 'PKCE or client secret required',
    };
  }

  return { ok: true };
}

export function validateOAuthRedirect(
  clientId: string,
  redirectUri: string,
  clients: readonly VzOAuthClient[] = VZ_ECOSYSTEM_OAUTH_CLIENTS
): { valid: boolean; client?: VzOAuthClient; reason?: string } {
  const client = clients.find((c) => c.clientId === clientId);
  if (!client) {
    return { valid: false, reason: 'CLIENT_NOT_FOUND' };
  }
  let parsed: URL;
  try {
    parsed = new URL(redirectUri);
  } catch {
    return { valid: false, reason: 'INVALID_REDIRECT_URI' };
  }
  if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost') {
    return { valid: false, reason: 'INSECURE_REDIRECT_URI' };
  }
  const exactMatch = client.redirectUris.some((allowed) => allowed === redirectUri);
  if (!exactMatch) {
    return { valid: false, reason: 'REDIRECT_URI_MISMATCH' };
  }
  return { valid: true, client };
}

export function validatePhoneNumber(
  raw: string,
  defaultCountryIso2: string = DEFAULT_PHONE_COUNTRY_ISO2
): { valid: boolean; normalized: string } {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return { valid: false, normalized: '' };

  const primary = parsePhoneNumber(trimmed, defaultCountryIso2);
  if (primary.valid && primary.e164) {
    return { valid: true, normalized: primary.e164 };
  }

  // Fallback for webhook payloads that omit leading '+' (e.g. WhatsApp Cloud API `14155552671` or `447911123456`)
  if (!trimmed.startsWith('+') && !trimmed.startsWith('0') && !trimmed.startsWith('(')) {
    const asIntl = parsePhoneNumber(`+${trimmed}`, defaultCountryIso2);
    if (asIntl.valid && asIntl.e164) {
      return { valid: true, normalized: asIntl.e164 };
    }
  }

  return { valid: false, normalized: '' };
}

export interface OneTimeUsernameClaimInput {
  currentUsername: string;
  candidateUsername: string;
  oneTimeEligible: boolean;
  takenByAnotherUser: boolean;
  isRetiredTombstone: boolean;
}

export interface OneTimeUsernameClaimResult {
  allowed: boolean;
  reason?: string;
  normalized: string;
  vzMail: string;
  retireOldUsername: string | null;
}

export function evaluateOneTimeUsernameClaim(
  input: OneTimeUsernameClaimInput
): OneTimeUsernameClaimResult {
  const current = sanitizeUsername(input.currentUsername);
  const check = validateUsername(input.candidateUsername);
  if (!input.oneTimeEligible) {
    return {
      allowed: false,
      reason: 'USERNAME_CLAIM_NOT_ELIGIBLE',
      normalized: check.normalized,
      vzMail: check.vzMail,
      retireOldUsername: null,
    };
  }
  if (!check.valid) {
    return {
      allowed: false,
      reason: check.reason,
      normalized: check.normalized,
      vzMail: check.vzMail,
      retireOldUsername: null,
    };
  }
  if (check.normalized !== current && input.isRetiredTombstone) {
    return {
      allowed: false,
      reason: 'USERNAME_RETIRED',
      normalized: check.normalized,
      vzMail: check.vzMail,
      retireOldUsername: null,
    };
  }
  if (check.normalized !== current && input.takenByAnotherUser) {
    return {
      allowed: false,
      reason: 'TAKEN',
      normalized: check.normalized,
      vzMail: check.vzMail,
      retireOldUsername: null,
    };
  }
  return {
    allowed: true,
    normalized: check.normalized,
    vzMail: check.vzMail,
    retireOldUsername: check.normalized !== current ? current : null,
  };
}

// ============================================================================
// OIDC Client Registry Validation (for dev.vz.gay & platform.vz.gay RPCs)
// ============================================================================
export const ALLOWED_OIDC_SCOPES = [
  'openid',
  'profile',
  'email',
  'vz.mail',
  'vz.security',
  'vz.profile',
  'offline_access',
] as const;

export const PROTECTED_CORE_OAUTH_CLIENT_IDS: readonly string[] = [
  'vzportal',
  'vzmyaccount',
  'vzdev',
  'vzplatform',
];

export interface OAuthClientRegistrationInput {
  clientId?: unknown;
  clientName?: unknown;
  serviceDomain?: unknown;
  descriptionId?: unknown;
  descriptionEn?: unknown;
  clientType?: unknown;
  redirectUris?: unknown;
  allowedScopes?: unknown;
  firstParty?: unknown;
  ownerUserId?: unknown;
}

export interface ValidatedOAuthClientRegistration {
  clientId: string;
  clientName: string;
  serviceDomain: string;
  descriptionId: string;
  descriptionEn: string;
  clientType: 'public' | 'confidential';
  redirectUris: string[];
  allowedScopes: string[];
  firstParty: boolean;
  ownerUserId: string | null;
}

export function validateOAuthClientRegistration(
  input: OAuthClientRegistrationInput
):
  | { valid: true; client: ValidatedOAuthClientRegistration }
  | { valid: false; reason: string } {
  const clientId = typeof input.clientId === 'string' ? input.clientId.trim().toLowerCase() : '';
  if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(clientId)) {
    return { valid: false, reason: 'INVALID_CLIENT_ID' };
  }

  const clientName = typeof input.clientName === 'string' ? input.clientName.trim() : '';
  if (clientName.length < 2 || clientName.length > 100) {
    return { valid: false, reason: 'INVALID_CLIENT_NAME' };
  }

  const serviceDomainRaw =
    typeof input.serviceDomain === 'string'
      ? input.serviceDomain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')
      : '';
  const isValidHost =
    serviceDomainRaw === 'localhost' ||
    (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      serviceDomainRaw
    ) &&
      serviceDomainRaw.length <= 253);
  if (!isValidHost) {
    return { valid: false, reason: 'INVALID_SERVICE_DOMAIN' };
  }

  const clientTypeRaw = typeof input.clientType === 'string' ? input.clientType.trim() : 'public';
  if (clientTypeRaw !== 'public' && clientTypeRaw !== 'confidential') {
    return { valid: false, reason: 'INVALID_CLIENT_TYPE' };
  }
  const clientType: 'public' | 'confidential' = clientTypeRaw;

  if (!Array.isArray(input.redirectUris) || input.redirectUris.length === 0) {
    return { valid: false, reason: 'REDIRECT_URIS_REQUIRED' };
  }
  if (input.redirectUris.length > 50) {
    return { valid: false, reason: 'TOO_MANY_REDIRECT_URIS' };
  }

  const redirectUris: string[] = [];
  for (const rawUri of input.redirectUris) {
    if (typeof rawUri !== 'string') {
      return { valid: false, reason: 'INVALID_REDIRECT_URI' };
    }
    const trimmed = rawUri.trim();
    if (!trimmed || trimmed.length > 512 || trimmed.includes('*')) {
      return { valid: false, reason: 'INVALID_REDIRECT_URI' };
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { valid: false, reason: 'INVALID_REDIRECT_URI' };
    }
    if (parsed.hash) {
      return { valid: false, reason: 'REDIRECT_URI_FRAGMENT_NOT_ALLOWED' };
    }
    const isLocalLoopback =
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
    if (parsed.protocol !== 'https:' && !isLocalLoopback) {
      return { valid: false, reason: 'INSECURE_REDIRECT_URI' };
    }
    if (!redirectUris.includes(trimmed)) {
      redirectUris.push(trimmed);
    }
  }

  const rawScopes =
    input.allowedScopes === undefined
      ? ['openid', 'profile', 'email']
      : Array.isArray(input.allowedScopes)
        ? input.allowedScopes
        : null;
  if (!rawScopes || rawScopes.length === 0) {
    return { valid: false, reason: 'INVALID_SCOPES' };
  }

  const allowedScopeSet = new Set<string>(ALLOWED_OIDC_SCOPES);
  const normalizedScopes: string[] = [];
  for (const s of rawScopes) {
    if (typeof s !== 'string') return { valid: false, reason: 'INVALID_SCOPES' };
    const clean = s.trim();
    if (!allowedScopeSet.has(clean)) {
      return { valid: false, reason: 'UNSUPPORTED_SCOPE' };
    }
    if (!normalizedScopes.includes(clean)) {
      normalizedScopes.push(clean);
    }
  }
  if (!normalizedScopes.includes('openid')) {
    normalizedScopes.unshift('openid');
  }

  const descriptionId =
    typeof input.descriptionId === 'string' && input.descriptionId.trim()
      ? input.descriptionId.trim().slice(0, 240)
      : `Layanan ${clientName}`;
  const descriptionEn =
    typeof input.descriptionEn === 'string' && input.descriptionEn.trim()
      ? input.descriptionEn.trim().slice(0, 240)
      : `${clientName} service`;

  const firstParty = typeof input.firstParty === 'boolean' ? input.firstParty : false;
  const ownerUserId =
    typeof input.ownerUserId === 'string' && input.ownerUserId.trim()
      ? input.ownerUserId.trim().slice(0, 80)
      : null;

  return {
    valid: true,
    client: {
      clientId,
      clientName,
      serviceDomain: serviceDomainRaw,
      descriptionId,
      descriptionEn,
      clientType,
      redirectUris,
      allowedScopes: normalizedScopes,
      firstParty,
      ownerUserId,
    },
  };
}

// ============================================================================
// OIDC CORS Allowlist, Signing JWK Parsing & Safe Post-Logout Redirect
// ============================================================================

export function extractOriginFromUri(uri: string): string | null {
  try {
    const parsed = new URL(uri.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function isTrustedOidcOrigin(
  origin: string | null | undefined,
  extraAllowedOrigins?: Iterable<string>,
  options?: { allowLocalhost?: boolean }
): boolean {
  if (!origin || typeof origin !== 'string') return false;
  const trimmed = origin.trim();
  if (!trimmed || trimmed === 'null') return false;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.origin !== trimmed) return false;

  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === 'https:') {
    if (
      host === 'vz.gay' ||
      host.endsWith('.vz.gay') ||
      host === 'imy.li' ||
      host.endsWith('.imy.li')
    ) {
      return true;
    }
  }

  if (
    options?.allowLocalhost &&
    parsed.protocol === 'http:' &&
    (host === 'localhost' || host === '127.0.0.1')
  ) {
    return true;
  }

  if (extraAllowedOrigins) {
    for (const allowed of extraAllowedOrigins) {
      if (allowed && allowed.trim() === trimmed) return true;
    }
  }

  return false;
}

export function buildOidcCorsHeaders(params: {
  origin: string | null | undefined;
  publicMetadata?: boolean;
  extraAllowedOrigins?: Iterable<string>;
  allowLocalhost?: boolean;
}): Record<string, string> {
  if (params.publicMetadata) {
    return {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Accept, Content-Type',
      'Access-Control-Max-Age': '600',
    };
  }

  const origin = typeof params.origin === 'string' ? params.origin.trim() : '';
  if (!isTrustedOidcOrigin(origin, params.extraAllowedOrigins, { allowLocalhost: params.allowLocalhost })) {
    return { Vary: 'Origin' };
  }

  return {
    'Access-Control-Allow-Origin': origin,
    Vary: 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept',
    'Access-Control-Max-Age': '600',
  };
}

export function parseOidcPrivateJwk(raw: string | undefined): JsonWebKey | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const candidates: string[] = [trimmed];
  // Also tolerate Base64 / Base64URL-encoded JSON secrets
  if (!trimmed.startsWith('{')) {
    try {
      const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const decoded = atob(padded);
      if (decoded.trim().startsWith('{')) {
        candidates.push(decoded.trim());
      }
    } catch {
      // Ignore non-base64 strings
    }
  }

  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate) as JsonWebKey;
      if (
        parsed &&
        typeof parsed === 'object' &&
        parsed.kty === 'EC' &&
        parsed.crv === 'P-256' &&
        typeof parsed.d === 'string' &&
        parsed.d.length > 0 &&
        typeof parsed.x === 'string' &&
        parsed.x.length > 0 &&
        typeof parsed.y === 'string' &&
        parsed.y.length > 0
      ) {
        return parsed;
      }
    } catch {
      // Try next candidate
    }
  }

  return null;
}

export function resolveSafePostLogoutRedirect(
  rawUri: string | null | undefined,
  issuer: string,
  extraAllowedOrigins?: Iterable<string>,
  options?: { allowLocalhost?: boolean }
): string {
  const fallback = `${issuer.replace(/\/+$/, '')}/`;
  if (!rawUri || typeof rawUri !== 'string') return fallback;
  const trimmed = rawUri.trim();
  if (!trimmed || trimmed.length > 512) return fallback;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return fallback;
  }

  if (parsed.protocol !== 'https:' && !(options?.allowLocalhost && parsed.protocol === 'http:')) {
    return fallback;
  }

  if (
    parsed.origin === new URL(fallback).origin ||
    isTrustedOidcOrigin(parsed.origin, extraAllowedOrigins, options)
  ) {
    return parsed.toString();
  }

  return fallback;
}

export function resolveSafeReturnTo(
  rawReturnTo: string | null | undefined,
  issuer: string,
  extraAllowedOrigins?: Iterable<string>,
  options?: { allowLocalhost?: boolean }
): string | null {
  if (!rawReturnTo || typeof rawReturnTo !== 'string') return null;
  const trimmed = rawReturnTo.trim();
  if (!trimmed || trimmed.length > 512) return null;

  let parsed: URL;
  let issuerOrigin: string;
  try {
    parsed = new URL(trimmed);
    issuerOrigin = new URL(issuer).origin;
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && !(options?.allowLocalhost && parsed.protocol === 'http:')) {
    return null;
  }

  if (
    parsed.origin === issuerOrigin ||
    isTrustedOidcOrigin(parsed.origin, extraAllowedOrigins, options)
  ) {
    return parsed.toString();
  }

  return null;
}

export function appendSocialLinkResultParams(
  returnTo: string,
  params: { provider: string; linked?: boolean; error?: string }
): string {
  const target = new URL(returnTo);
  const safeProvider = params.provider.replace(/[^a-z0-9_-]/gi, '').toLowerCase();
  if (params.error) {
    const safeError = params.error.replace(/[^a-zA-Z0-9_]/g, '');
    target.searchParams.set('link_error', safeError || 'SOCIAL_LOGIN_FAILED');
    if (safeProvider) target.searchParams.set('provider', safeProvider);
  } else if (params.linked) {
    target.searchParams.set('linked', safeProvider || 'ok');
    target.searchParams.set('link_status', 'ok');
  }
  return target.toString();
}

export function serializeSocialIdentityRow(
  row: {
    provider: string;
    provider_email?: string | null;
    linked_at?: string | null;
  },
  fallbackEmail?: string | null
): {
  provider: string;
  email: string | null;
  providerEmail: string | null;
  linkedAt: string;
} {
  const email = row.provider_email || fallbackEmail || null;
  return {
    provider: String(row.provider),
    email,
    providerEmail: email,
    linkedAt: row.linked_at ? String(row.linked_at) : new Date().toISOString(),
  };
}

export interface SerializedConnectedApp {
  clientId: string;
  name: string;
  clientName: string;
  domain: string;
  serviceDomain: string;
  firstParty: boolean;
  scopes: string[];
  grantedAt: string;
  lastUsedAt: string;
}

function sanitizeConnectedDomain(raw: string | null | undefined, fallback: string): string {
  const candidate = (raw ?? '').trim().toLowerCase();
  if (!candidate) return fallback;
  const cleaned = candidate
    .replace(/^https?:\/\//i, '')
    .replace(/[/?#].*$/, '')
    .trim();
  if (!cleaned || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}

export function serializeConnectedAppRow(row: {
  client_id: string;
  scopes_json?: string | null;
  granted_at?: string | null;
  client_name?: string | null;
  service_domain?: string | null;
  first_party?: number | boolean | null;
}): SerializedConnectedApp {
  const clientId = String(row.client_id ?? '').trim().toLowerCase();
  const staticClient = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === clientId);

  let scopes: string[] = ['openid', 'profile', 'email'];
  if (typeof row.scopes_json === 'string' && row.scopes_json.trim()) {
    try {
      const parsed = JSON.parse(row.scopes_json);
      if (Array.isArray(parsed)) {
        const filtered = parsed.filter((s): s is string => typeof s === 'string' && s.trim().length > 0);
        if (filtered.length > 0) scopes = filtered;
      }
    } catch {
      // Fallback to default OIDC scopes
    }
  }

  const name =
    (typeof row.client_name === 'string' && row.client_name.trim()) ||
    staticClient?.name ||
    clientId;
  const domain = sanitizeConnectedDomain(
    row.service_domain,
    staticClient?.domain || 'www.vz.gay'
  );
  const firstParty =
    row.first_party !== undefined && row.first_party !== null
      ? Boolean(row.first_party)
      : Boolean(staticClient?.firstParty);
  const grantedAt = row.granted_at ? String(row.granted_at) : new Date().toISOString();

  return {
    clientId,
    name,
    clientName: name,
    domain,
    serviceDomain: domain,
    firstParty,
    scopes,
    grantedAt,
    lastUsedAt: grantedAt,
  };
}



