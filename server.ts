import express, { type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import {
  PROTECTED_CORE_OAUTH_CLIENT_IDS,
  VZ_ECOSYSTEM_OAUTH_CLIENTS,
  VZ_MAIL_DOMAIN,
  appendSocialLinkResultParams,
  base64UrlEncode,
  buildOidcCorsHeaders,
  buildTotpOtpauthUri,
  constantTimeEqualString,
  evaluateLogin2faPolicy,
  evaluateOAuthTokenClientAuth,
  evaluatePasswordStrength,
  extractOriginFromUri,
  generateBase32Secret,
  generateRecoveryPhrase,
  generateTotpCode,
  generateUsernameSuggestions,
  isValidExternalEmail,
  normalizeRecoveryPhrase,
  resolveSafePostLogoutRedirect,
  resolveSafeReturnTo,
  sanitizeUsername,
  serializeConnectedAppRow,
  serializeSocialIdentityRow,
  validateBirthDate,
  validateOAuthClientRegistration,
  validateOAuthRedirect,
  validatePhoneNumber,
  validateUsername,
  verifyPkceS256,
  verifyRecoveryPhraseWords,
  verifyTotpCode,
  type AccountType,
  type GenderOption,
  type PhoneChannel,
  type TwoFactorMethodType,
  type VzOAuthClient,
} from './src/lib/authCore';
import {
  buildProviderAuthorizeUrl,
  buildReverseOtpDeepLink,
  computeHmacSha256Hex,
  exchangeProviderCodeForProfile,
  extractReverseOtpCode,
  getActiveOtpDeliveryChannels,
  getActivePhoneChannels,
  getActiveReverseOtpChannels,
  getPhoneChannelsConfig,
  getPhoneVerificationMethodsConfig,
  getProviderCredentials,
  getSocialConfigStatus,
  isAnySocialProvider,
  isOAuthSocialProvider,
  resolvePreferredPhoneChannel,
  type OAuthSocialProvider,
  type PhoneOtpDeliveryChannel,
  type ReverseOtpChannel,
  type SocialEnvSource,
  type SocialProvider,
} from './src/lib/socialOAuth';
import {
  pickRecoveryChallengeIndices,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
  type WebAuthnAssertionPayload,
  type WebAuthnRegistrationPayload,
} from './src/lib/webauthn';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
// Production email verification runs natively on Cloudflare Workers Paid (`SEND_EMAIL` binding
// from `security@noreply.vz.gay`); local Express preview does not have the Cloudflare binding.
const HAS_OUTBOUND_MAIL = false;
const HAS_PHONE_API = Boolean(
  process.env.TELEGRAM_BOT_TOKEN ||
    process.env.WHATSAPP_CLOUD_TOKEN ||
    process.env.SMS_GATEWAY_URL
);

// Ephemeral in-memory fallback signing key if SESSION_SECRET is unset (never hardcoded)
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const INTERNAL_RPC_SECRET = process.env.INTERNAL_RPC_SECRET?.trim() || '';

interface OAuthClientStoreRecord extends VzOAuthClient {
  clientSecretHash: string | null;
  ownerUserId: string | null;
  createdAt: string;
  updatedAt: string;
}

const oauthClientsStore = new Map<string, OAuthClientStoreRecord>();
for (const seeded of VZ_ECOSYSTEM_OAUTH_CLIENTS) {
  const nowIso = new Date().toISOString();
  oauthClientsStore.set(seeded.clientId, {
    ...seeded,
    clientSecretHash: null,
    ownerUserId: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

function serializeLocalOAuthClient(row: OAuthClientStoreRecord) {
  return {
    clientId: row.clientId,
    clientName: row.name,
    serviceDomain: row.domain,
    descriptionId: row.description.id,
    descriptionEn: row.description.en,
    clientType: row.clientType,
    hasClientSecret: Boolean(row.clientSecretHash),
    redirectUris: row.redirectUris,
    allowedScopes: row.allowedScopes,
    firstParty: row.firstParty,
    ownerUserId: row.ownerUserId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function verifyInternalRpc(req: Request): boolean {
  if (!INTERNAL_RPC_SECRET) return false;
  const header =
    (req.headers['x-vz-internal-secret'] as string | undefined) ??
    (req.headers['x-vz-service-secret'] as string | undefined) ??
    '';
  return constantTimeEqualString(header, INTERNAL_RPC_SECRET);
}

interface PasskeyRecord {
  id: string;
  label: string;
  credentialId: string;
  publicKeyJwk: JsonWebKey;
  signCount: number;
  createdAt: string;
}

interface UserRecord {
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
  birthPlace: string;
  birthDate: string;
  gender: GenderOption;
  customGender: string;
  accountType: AccountType;
  passwordHash: string | null;
  passwordEnabled: boolean;
  recoveryEmail: string | null;
  recoveryEmailVerified: boolean;
  phoneNumber: string | null;
  phoneChannel: PhoneChannel;
  phoneVerified: boolean;
  phone2faEnabled?: boolean;
  totpSecret: string | null;
  totpEnabled: boolean;
  recoveryPhraseWords: string[] | null;
  recoveryPhraseEnabled: boolean;
  passkeys: PasskeyRecord[];
  socialProviders: Array<{ provider: SocialProvider; email: string; linkedAt: string }>;
  createdAt: string;
}

const socialOAuthStates = new Map<
  string,
  {
    provider: OAuthSocialProvider;
    codeVerifier: string;
    redirectUri: string;
    deviceId: string;
    flowMode: 'login' | 'link';
    linkUserId?: string;
    returnTo: string | null;
    expiresAt: number;
  }
>();

const oauthConsentsByUser = new Map<
  string,
  Map<string, { clientId: string; scopes: string[]; grantedAt: string }>
>();

function getLocalAppOrigin(req: Request): string {
  if (process.env.APP_URL && process.env.APP_URL.startsWith('http')) {
    return process.env.APP_URL.replace(/\/+$/, '');
  }
  const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol;
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function getWebAuthnOrigin(req: Request): string {
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || `localhost:${PORT}`;
  const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
  const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (reqOrigin) {
    try {
      const parsed = new URL(reqOrigin);
      if (parsed.host === host) {
        return parsed.origin;
      }
    } catch {
      // ignore invalid origin
    }
  }
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function sendOAuthPopupCallbackHtml(
  res: Response,
  provider: OAuthSocialProvider,
  errorCode?: string
) {
  const safeError = errorCode ? errorCode.replace(/[^a-zA-Z0-9_]/g, '') : '';
  const payloadJson = safeError
    ? JSON.stringify({ type: 'VZ_OAUTH_ERROR', provider, error: safeError })
    : JSON.stringify({ type: 'VZ_OAUTH_SUCCESS', provider });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  return res.send(`<!doctype html>
<html lang="id">
<head><meta charset="utf-8"><title>Akun VZ</title></head>
<body style="font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#F0F4F9;color:#1F1F1F;margin:0;">
  <p style="font-size:14px;">${safeError ? 'Gagal menyelesaikan proses masuk.' : 'Berhasil masuk. Menutup jendela...'}</p>
  <script>
    (function () {
      var payload = ${payloadJson};
      if (window.opener && !window.opener.closed) {
        try {
          window.opener.postMessage(payload, window.location.origin);
        } catch (e) {}
        window.close();
      } else {
        window.location.replace('/');
      }
    })();
  </script>
</body>
</html>`);
}

interface SessionRecord {
  tokenHash: string;
  userId: string;
  amr: string[];
  createdAt: number;
  expiresAt: number;
}

interface OtpRecord {
  codeHash: string;
  expiresAt: number;
  attempts: number;
}

interface MfaChallengeRecord {
  userId: string;
  availableMethods: TwoFactorMethodType[];
  phraseIndices: number[];
  expiresAt: number;
  attempts: number;
}

interface OAuthCodeRecord {
  userId: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  codeChallenge?: string;
  nonce?: string;
  expiresAt: number;
}

// ============================================================================
// Password Hashing (Node scrypt + constant-time comparison)
// ============================================================================
function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function verifyPasswordScrypt(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function hmacSign(value: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}

function generateOtp6(): string {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
}

// ============================================================================
// In-Memory State Mirror (Local Express Dev Server for Preview & Verification)
// Production deploys via cloudflare/worker-accounts.ts using Cloudflare D1 & KV.
// ============================================================================
const usersById = new Map<string, UserRecord>();
const retiredUsernames = new Map<
  string,
  { username: string; userId: string; replacedByUsername: string | null; reason: string; retiredAt: string }
>();
const sessionsByHash = new Map<string, SessionRecord>();
const regEmailOtps = new Map<string, OtpRecord>();
const regPhoneOtps = new Map<string, OtpRecord & { channel: PhoneOtpDeliveryChannel }>();
const regMissedCallOtps = new Map<
  string,
  OtpRecord & { digitsLength: number; maskedCallerPrefix: string }
>();
const regReverseSessions = new Map<
  string,
  {
    phone: string;
    channel: ReverseOtpChannel;
    code: string;
    codeHash: string;
    status: 'pending' | 'verified';
    expiresAt: number;
  }
>();
const regReverseCodeIndex = new Map<string, string>();
const regVerifiedEmails = new Map<
  string,
  {
    contactType: 'email' | 'phone';
    email?: string;
    phone?: string;
    channel?: PhoneChannel;
    recoveryPhraseWords: string[];
    recoveryChallengeIndices: number[];
    expiresAt: number;
  }
>();
const loginOtps = new Map<string, OtpRecord>();
const mfaChallenges = new Map<string, MfaChallengeRecord>();
const pendingTotpSetups = new Map<string, { secret: string; expiresAt: number }>();
const pendingRecoveryEmailSetups = new Map<
  string,
  { email: string; codeHash: string; attempts: number; expiresAt: number }
>();
const pendingRecoveryPhraseSetups = new Map<
  string,
  { words: string[]; challengeIndices: number[]; expiresAt: number }
>();
const pendingWebAuthnChallenges = new Map<
  string,
  {
    kind: 'register' | 'login' | 'mfa';
    challenge: string;
    rpId: string;
    origin: string;
    userId: string | null;
    mfaChallengeToken?: string;
    expiresAt: number;
  }
>();
const pendingPhoneSetups = new Map<
  string,
  { phone: string; channel: PhoneChannel; codeHash: string; expiresAt: number }
>();
const phoneRecoveryOtps = new Map<
  string,
  { userId: string; channel: PhoneChannel; codeHash: string; expiresAt: number; attempts: number }
>();
const recoveryResetTokens = new Map<string, { userId: string; expiresAt: number }>();
const oauthCodes = new Map<string, OAuthCodeRecord>();
const oauthAccessTokens = new Map<string, { userId: string; clientId: string; scope: string; expiresAt: number }>();
const rateLimits = new Map<string, { count: number; resetAt: number }>();

// Seed a deterministic local preview account (non-production only) so phone OTP recovery
// and channel auto-detection can be tested immediately in the local preview environment.
if (!IS_PROD) {
  const demoUserId = 'vzu_local_preview_1';
  usersById.set(demoUserId, {
    id: demoUserId,
    username: 'nadia.putri',
    vzMail: `nadia.putri@${VZ_MAIL_DOMAIN}`,
    vzMailActivated: true,
    vzMailActivatedAt: '2026-01-10T08:00:00.000Z',
    oneTimeUsernameEligible: false,
    oneTimeUsernameClaimedAt: null,
    primaryEmail: 'nadia.putri@example.com',
    primaryEmailVerified: true,
    firstName: 'Nadia',
    middleName: '',
    lastName: 'Putri',
    birthPlace: 'Jakarta',
    birthDate: '1999-08-17',
    gender: 'female',
    customGender: '',
    accountType: 'personal',
    passwordHash: hashPasswordScrypt('NadiaDemo#2026'),
    passwordEnabled: true,
    recoveryEmail: 'nadia.recovery@example.com',
    recoveryEmailVerified: true,
    phoneNumber: '+6281234567890',
    phoneChannel: 'whatsapp',
    phoneVerified: true,
    totpSecret: null,
    totpEnabled: false,
    recoveryPhraseWords: [
      'aurora',
      'bintang',
      'cahaya',
      'danau',
      'embun',
      'fajar',
      'gelora',
      'harmoni',
      'intan',
      'jelita',
      'karsa',
      'lentera',
    ],
    recoveryPhraseEnabled: true,
    passkeys: [],
    socialProviders: [],
    createdAt: '2026-01-10T08:00:00.000Z',
  });
}

type PublicJwkWithKid = JsonWebKey & { kid?: string };

// OIDC ECDSA P-256 signing keypair (in-memory for local preview)
let oidcKeyPairPromise: Promise<{ privateKey: CryptoKey; publicJwk: PublicJwkWithKid }> | null = null;
function getOidcKeyPair() {
  if (!oidcKeyPairPromise) {
    oidcKeyPairPromise = (async () => {
      const pair = (await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      )) as CryptoKeyPair;
      const pub = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
      return {
        privateKey: pair.privateKey,
        publicJwk: { ...pub, use: 'sig', alg: 'ES256', kid: 'vzaccounts-es256-1' } as PublicJwkWithKid,
      };
    })();
  }
  return oidcKeyPairPromise;
}

async function signOidcJwt(payload: Record<string, unknown>): Promise<string> {
  const { privateKey, publicJwk } = await getOidcKeyPair();
  const header = { alg: 'ES256', typ: 'JWT', kid: publicJwk.kid };
  const enc = new TextEncoder();
  const h64 = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const p64 = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const input = `${h64}.${p64}`;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    enc.encode(input)
  );
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function checkRateLimitLocal(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const existing = rateLimits.get(key);
  if (!existing || existing.resetAt < now) {
    rateLimits.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (existing.count >= max) return false;
  existing.count += 1;
  return true;
}

function findUserByIdentifier(raw: string): UserRecord | undefined {
  const clean = raw.trim().replace(/^@+/, '').toLowerCase();
  if (!clean) return undefined;
  const phoneCheck = validatePhoneNumber(raw);
  const normalizedPhone = phoneCheck.valid ? phoneCheck.normalized : null;
  for (const user of usersById.values()) {
    if (
      user.username === clean ||
      user.vzMail === clean ||
      user.primaryEmail === clean ||
      (normalizedPhone && user.phoneVerified && user.phoneNumber === normalizedPhone)
    ) {
      return user;
    }
  }
  return undefined;
}

function getEnabled2faMethods(user: UserRecord): TwoFactorMethodType[] {
  const list: TwoFactorMethodType[] = [];
  if (user.totpEnabled && user.totpSecret) list.push('totp');
  if (user.recoveryEmail && user.recoveryEmailVerified) list.push('recovery_email');
  if (user.recoveryPhraseEnabled && user.recoveryPhraseWords) list.push('recovery_phrase');
  if (user.passkeys.length > 0) list.push('passkey');
  if (user.phoneVerified && user.phoneNumber && user.phone2faEnabled !== false) {
    list.push('phone_otp');
  }
  return list;
}

function serializeUserPublic(user: UserRecord) {
  const fullName = [user.firstName, user.middleName, user.lastName].filter(Boolean).join(' ');
  return {
    id: user.id,
    username: user.username,
    vzMail: user.vzMail,
    vzMailActivated: user.vzMailActivated,
    vzMailActivatedAt: user.vzMailActivatedAt,
    oneTimeUsernameEligible: user.oneTimeUsernameEligible,
    oneTimeUsernameClaimedAt: user.oneTimeUsernameClaimedAt,
    primaryEmail: user.primaryEmail,
    primaryEmailVerified: user.primaryEmailVerified,
    firstName: user.firstName,
    middleName: user.middleName,
    lastName: user.lastName,
    fullName,
    birthPlace: user.birthPlace,
    birthDate: user.birthDate,
    gender: user.gender,
    customGender: user.customGender,
    accountType: user.accountType,
    passwordEnabled: user.passwordEnabled,
    recoveryEmail: user.recoveryEmail,
    recoveryEmailVerified: user.recoveryEmailVerified,
    phoneNumber: user.phoneNumber,
    phoneChannel: user.phoneChannel,
    phoneVerified: user.phoneVerified,
    totpEnabled: user.totpEnabled,
    recoveryPhraseEnabled: user.recoveryPhraseEnabled,
    passkeys: user.passkeys.map((p) => ({
      id: p.id,
      label: p.label,
      credentialId: p.credentialId,
      createdAt: p.createdAt,
    })),
    enabled2faMethods: getEnabled2faMethods(user),
    socialProviders: user.socialProviders,
    createdAt: user.createdAt,
  };
}

function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return email;
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${'•'.repeat(Math.max(2, local.length - 2))}@${domain}`;
}

function maskPhone(phone: string): string {
  if (phone.length <= 6) return phone;
  return `${phone.slice(0, 4)}••••${phone.slice(-3)}`;
}

function extractSessionToken(req: Request): string | null {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const cookieHeader = req.headers.cookie ?? '';
  const match = cookieHeader.match(/(?:^|;\s*)vz_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

function getAuthenticatedUser(req: Request): { user: UserRecord; session: SessionRecord } | null {
  const token = extractSessionToken(req);
  if (!token) return null;
  const hash = sha256(token);
  const sess = sessionsByHash.get(hash);
  if (!sess || sess.expiresAt < Date.now()) {
    if (sess) sessionsByHash.delete(hash);
    return null;
  }
  const user = usersById.get(sess.userId);
  if (!user) return null;
  return { user, session: sess };
}

function issueSession(res: Response, user: UserRecord, amr: string[]): string {
  const rawToken = `${crypto.randomBytes(24).toString('base64url')}.${hmacSign(user.id)}`;
  const hash = sha256(rawToken);
  const now = Date.now();
  const maxAgeMs = 1000 * 60 * 60 * 24 * 14;
  sessionsByHash.set(hash, {
    tokenHash: hash,
    userId: user.id,
    amr,
    createdAt: now,
    expiresAt: now + maxAgeMs,
  });
  res.setHeader(
    'Set-Cookie',
    `vz_session=${encodeURIComponent(rawToken)}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${Math.floor(maxAgeMs / 1000)}`
  );
  return rawToken;
}

function verifyCsrfGuard(req: Request): boolean {
  // Require X-Requested-With on state-changing requests authenticated via cookie
  if (req.headers.authorization?.startsWith('Bearer ')) return true;
  if (req.headers['x-requested-with'] === 'VZAccounts') return true;
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
  if (!origin || !host) return true;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

async function createServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(
    express.json({
      limit: '64kb',
      verify: (req, _res, buf) => {
        (req as Request & { rawBody?: string }).rawBody = buf.toString('utf8');
      },
    })
  );
  app.use(express.urlencoded({ extended: false }));

  // Global security & noindex headers
  app.use((_req, res, next) => {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // ==========================================================================
  // OIDC CORS Helper, Discovery & JWKS
  // ==========================================================================
  function getRegisteredOAuthOriginsLocal(): Set<string> {
    const origins = new Set<string>();
    for (const client of oauthClientsStore.values()) {
      for (const uri of client.redirectUris) {
        const origin = extractOriginFromUri(uri);
        if (origin) origins.add(origin);
      }
    }
    return origins;
  }

  function applyOidcCors(req: Request, res: Response, publicMetadata = false): void {
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : null;
    const headers = buildOidcCorsHeaders({
      origin,
      publicMetadata,
      extraAllowedOrigins: publicMetadata ? undefined : getRegisteredOAuthOriginsLocal(),
      allowLocalhost: !IS_PROD,
    });
    for (const [k, v] of Object.entries(headers)) {
      res.setHeader(k, v);
    }
  }

  app.options(['/.well-known/openid-configuration', '/.well-known/jwks.json'], (req, res) => {
    applyOidcCors(req, res, true);
    res.status(204).end();
  });

  app.options(
    ['/oauth/token', '/oauth/userinfo', '/userinfo', '/api/auth/oauth2/userinfo', '/oauth/revoke', '/oauth/logout'],
    (req, res) => {
      applyOidcCors(req, res, false);
      res.status(204).end();
    }
  );

  app.get('/.well-known/openid-configuration', (req, res) => {
    applyOidcCors(req, res, true);
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol;
    const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
    const issuer = process.env.APP_URL || `${proto}://${host}`;
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      end_session_endpoint: `${issuer}/oauth/logout`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['ES256'],
      scopes_supported: ['openid', 'profile', 'email', 'vz.mail', 'vz.security'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
    });
  });

  app.get('/.well-known/jwks.json', async (req, res) => {
    applyOidcCors(req, res, true);
    const { publicJwk } = await getOidcKeyPair();
    res.json({ keys: [publicJwk] });
  });

  // ==========================================================================
  // Session, Social Config & Account Lookup
  // ==========================================================================
  app.get('/api/auth/social/config', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const envSource = process.env as SocialEnvSource;
    res.json({
      ...getSocialConfigStatus(envSource, {
        allowLocalSimulation: !IS_PROD,
      }),
      phoneVerification: getPhoneVerificationMethodsConfig(envSource, {
        allowLocalSimulation: !IS_PROD,
      }),
      isLocalDev: !IS_PROD,
      turnstileSiteKey: (process.env.VITE_TURNSTILE_SITE_KEY || '').trim(),
      turnstileRequired: Boolean(process.env.TURNSTILE_SECRET_KEY),
    });
  });

  function upsertLocalSocialUser(params: {
    provider: SocialProvider;
    email: string;
    fullName?: string;
    preferredHandle?: string;
    birthDate?: string;
    gender?: 'female' | 'male' | 'prefer_not_to_say';
    birthPlace?: string;
  }): UserRecord {
    const normalizedEmail = params.email.trim().toLowerCase();
    let user = Array.from(usersById.values()).find((u) => u.primaryEmail === normalizedEmail);
    if (!user) {
      const nameParts = (params.fullName || normalizedEmail.split('@')[0]).trim().split(/\s+/);
      const firstName = nameParts[0] || 'Pengguna';
      const lastName = nameParts.length > 1 ? nameParts.slice(1).join(' ') : '';
      const baseHandle = sanitizeUsername(
        params.preferredHandle || normalizedEmail.split('@')[0] || 'vzuser'
      ).replace(/[^a-z0-9._-]/g, '');
      let candidate = validateUsername(baseHandle).valid
        ? baseHandle
        : `vz${crypto.randomInt(1000, 9999)}`;
      while (
        Array.from(usersById.values()).some((u) => u.username === candidate) ||
        retiredUsernames.has(candidate)
      ) {
        candidate = `${candidate.slice(0, 24)}${crypto.randomInt(10, 99)}`;
      }
      user = {
        id: `vzu_${crypto.randomBytes(12).toString('base64url')}`,
        username: candidate,
        vzMail: `${candidate}@${VZ_MAIL_DOMAIN}`,
        vzMailActivated: false,
        vzMailActivatedAt: null,
        oneTimeUsernameEligible: true,
        oneTimeUsernameClaimedAt: null,
        primaryEmail: normalizedEmail,
        primaryEmailVerified: true,
        firstName,
        middleName: '',
        lastName,
        birthPlace: params.birthPlace?.trim().slice(0, 80) || '',
        birthDate: params.birthDate || '2000-01-01',
        gender: params.gender || 'prefer_not_to_say',
        customGender: '',
        accountType: 'personal',
        passwordHash: null,
        passwordEnabled: false,
        recoveryEmail: normalizedEmail,
        recoveryEmailVerified: true,
        phoneNumber: null,
        phoneChannel: 'telegram',
        phoneVerified: false,
        totpSecret: null,
        totpEnabled: false,
        recoveryPhraseWords: null,
        recoveryPhraseEnabled: false,
        passkeys: [],
        socialProviders: [
          { provider: params.provider, email: normalizedEmail, linkedAt: new Date().toISOString() },
        ],
        createdAt: new Date().toISOString(),
      };
      usersById.set(user.id, user);
    } else {
      if (user.birthDate === '2000-01-01' && params.birthDate) {
        user.birthDate = params.birthDate;
      }
      if (user.gender === 'prefer_not_to_say' && params.gender) {
        user.gender = params.gender;
      }
      if (!user.birthPlace && params.birthPlace) {
        user.birthPlace = params.birthPlace.trim().slice(0, 80);
      }
      if (!user.socialProviders.some((s) => s.provider === params.provider)) {
        user.socialProviders.push({
          provider: params.provider,
          email: normalizedEmail,
          linkedAt: new Date().toISOString(),
        });
      }
    }
    return user;
  }

  // Auth0 React SPA SDK token bridge (`POST /api/auth/social/auth0/bridge`)
  app.post('/api/auth/social/auth0/bridge', async (req, res) => {
    const { accessToken } = req.body as { accessToken?: string };
    if (!accessToken || typeof accessToken !== 'string') {
      return res.status(400).json({ ok: false, error: 'SOCIAL_LOGIN_FAILED' });
    }
    const legacyIssuer = (
      process.env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay'
    ).replace(/\/+$/, '');
    try {
      const userInfoResp = await fetch(`${legacyIssuer}/userinfo`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!userInfoResp.ok) {
        return res.status(401).json({ ok: false, error: 'SOCIAL_LOGIN_FAILED' });
      }
      const profile = (await userInfoResp.json()) as {
        sub?: string;
        email?: string;
        email_verified?: boolean;
        name?: string;
        nickname?: string;
      };
      if (!profile.sub || !profile.email || profile.email_verified !== true) {
        return res.status(403).json({ ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' });
      }
      const user = upsertLocalSocialUser({
        provider: 'auth0',
        email: profile.email,
        fullName: profile.name,
        preferredHandle: profile.nickname,
      });
      const token = issueSession(res, user, ['social_auth0']);
      return res.json({ ok: true, token, user: serializeUserPublic(user) });
    } catch {
      return res.status(502).json({ ok: false, error: 'SOCIAL_LOGIN_FAILED' });
    }
  });

  // Unified Plug-and-Play OAuth 2.0 / OIDC (+ PKCE S256) URL builder & start redirect
  app.get('/api/auth/social/:provider/:action', (req, res, next) => {
    const { provider, action } = req.params;
    if ((action !== 'url' && action !== 'start') || provider === 'auth0') return next();
    if (!isOAuthSocialProvider(provider)) {
      return res.status(400).json({ ok: false, error: 'UNSUPPORTED_PROVIDER' });
    }

    const origin = getLocalAppOrigin(req);
    const flowMode: 'login' | 'link' = req.query.mode === 'link' ? 'link' : 'login';
    const rawReturnTo =
      typeof req.query.return_to === 'string'
        ? req.query.return_to
        : typeof req.query.returnTo === 'string'
          ? req.query.returnTo
          : null;
    const safeReturnTo = resolveSafeReturnTo(rawReturnTo, origin, getRegisteredOAuthOriginsLocal(), {
      allowLocalhost: !IS_PROD,
    });

    const envSource = process.env as SocialEnvSource;
    if (!getProviderCredentials(envSource, provider).ready) {
      if (action === 'start' && safeReturnTo) {
        return res.redirect(
          302,
          appendSocialLinkResultParams(safeReturnTo, { provider, error: 'PROVIDER_NOT_CONFIGURED' })
        );
      }
      return res.status(503).json({ ok: false, error: 'PROVIDER_NOT_CONFIGURED' });
    }

    let linkUserId: string | undefined;
    if (flowMode === 'link') {
      const auth = getAuthenticatedUser(req);
      if (!auth) {
        if (action === 'start' && safeReturnTo) {
          return res.redirect(
            302,
            appendSocialLinkResultParams(safeReturnTo, { provider, error: 'UNAUTHORIZED' })
          );
        }
        return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
      }
      linkUserId = auth.user.id;
    }

    const redirectUri = `${origin}/api/auth/social/${provider}/callback`;
    const state = crypto.randomBytes(24).toString('base64url');
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier)
      .digest('base64url');
    const deviceId = crypto.randomBytes(16).toString('base64url');

    const authorizeUrl = buildProviderAuthorizeUrl(provider, envSource, {
      state,
      codeChallenge,
      redirectUri,
      deviceId,
    });
    if (!authorizeUrl) {
      return res.status(503).json({ ok: false, error: 'PROVIDER_NOT_CONFIGURED' });
    }

    socialOAuthStates.set(state, {
      provider,
      codeVerifier,
      redirectUri,
      deviceId,
      flowMode,
      linkUserId,
      returnTo: safeReturnTo,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    if (action === 'start') {
      return res.redirect(302, authorizeUrl);
    }
    return res.json({ ok: true, url: authorizeUrl });
  });

  // Unified OAuth 2.0 / OIDC Callback handler (supports GET & POST for Apple form_post, /callback & /callback/)
  app.all(
    ['/api/auth/social/:provider/callback', '/api/auth/social/:provider/callback/'],
    async (req, res) => {
      if (req.method !== 'GET' && req.method !== 'POST') {
        return res.status(405).send('Method Not Allowed');
      }
      const provider = req.params.provider;
      if (!isOAuthSocialProvider(provider)) {
        return res.status(400).send('Unsupported provider');
      }

      const source = req.method === 'POST' ? (req.body as Record<string, unknown>) : req.query;
      const code = String(source?.code || '');
      const state = String(source?.state || '');
      const callbackDeviceId = String(source?.device_id || '');
      const providerError = String(source?.error || '');
      const appleUserJson =
        typeof source?.user === 'string' && source.user ? source.user : undefined;

      const envSource = process.env as SocialEnvSource;
      const saved = socialOAuthStates.get(state);
      socialOAuthStates.delete(state);

      if (!saved || saved.provider !== provider || saved.expiresAt < Date.now()) {
        return sendOAuthPopupCallbackHtml(res, provider, 'SOCIAL_LOGIN_FAILED');
      }

      if (providerError || !code || !getProviderCredentials(envSource, provider).ready) {
        const errCode = providerError ? 'SOCIAL_LOGIN_CANCELLED' : 'SOCIAL_LOGIN_FAILED';
        if (saved.returnTo) {
          return res.redirect(302, appendSocialLinkResultParams(saved.returnTo, { provider, error: errCode }));
        }
        return sendOAuthPopupCallbackHtml(res, provider, errCode);
      }

      const exchange = await exchangeProviderCodeForProfile(provider, envSource, {
        code,
        codeVerifier: saved.codeVerifier,
        redirectUri: saved.redirectUri,
        deviceId: callbackDeviceId || saved.deviceId,
        appleUserJson,
      });

      if (!exchange.ok) {
        if (saved.returnTo) {
          return res.redirect(
            302,
            appendSocialLinkResultParams(saved.returnTo, { provider, error: exchange.error })
          );
        }
        return sendOAuthPopupCallbackHtml(res, provider, exchange.error);
      }

      if (saved.flowMode === 'link') {
        const target = saved.linkUserId ? usersById.get(saved.linkUserId) : undefined;
        if (!target) {
          if (saved.returnTo) {
            return res.redirect(
              302,
              appendSocialLinkResultParams(saved.returnTo, { provider, error: 'UNAUTHORIZED' })
            );
          }
          return sendOAuthPopupCallbackHtml(res, provider, 'UNAUTHORIZED');
        }
        const normalizedEmail = exchange.profile.email.trim().toLowerCase();
        const existingIdx = target.socialProviders.findIndex((s) => s.provider === provider);
        if (existingIdx >= 0) {
          target.socialProviders[existingIdx] = {
            ...target.socialProviders[existingIdx],
            email: normalizedEmail,
          };
        } else {
          target.socialProviders.push({
            provider,
            email: normalizedEmail,
            linkedAt: new Date().toISOString(),
          });
        }
        if (saved.returnTo) {
          return res.redirect(
            302,
            appendSocialLinkResultParams(saved.returnTo, { provider, linked: true })
          );
        }
        return sendOAuthPopupCallbackHtml(res, provider);
      }

      const fullName = [exchange.profile.firstName, exchange.profile.lastName]
        .filter(Boolean)
        .join(' ');
      const user = upsertLocalSocialUser({
        provider: exchange.profile.provider,
        email: exchange.profile.email,
        fullName,
        preferredHandle: exchange.profile.preferredHandle,
        birthDate: exchange.profile.birthDate,
        gender: exchange.profile.gender,
        birthPlace: exchange.profile.birthPlace,
      });
      issueSession(res, user, [`social_${provider}`]);
      if (saved.returnTo) {
        return res.redirect(302, saved.returnTo);
      }
      return sendOAuthPopupCallbackHtml(res, provider);
    }
  );

  app.get('/api/auth/social/auth0/start', (req, res) => {
    const legacyIssuer = (
      process.env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay'
    ).replace(/\/+$/, '');
    if (!process.env.AUTH0_CLIENT_ID) {
      return res.redirect(302, legacyIssuer);
    }
    const issuer = getLocalAppOrigin(req);
    const state = crypto.randomBytes(24).toString('base64url');
    const authorizeUrl = new URL(`${legacyIssuer}/authorize`);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('client_id', process.env.AUTH0_CLIENT_ID);
    authorizeUrl.searchParams.set('redirect_uri', `${issuer}/api/auth/social/auth0/callback`);
    authorizeUrl.searchParams.set('scope', 'openid profile email');
    authorizeUrl.searchParams.set('state', state);
    return res.redirect(302, authorizeUrl.toString());
  });

  app.get('/api/auth/session', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const auth = getAuthenticatedUser(req);
    if (!auth) {
      return res.json({ authenticated: false, user: null });
    }
    return res.json({
      authenticated: true,
      user: serializeUserPublic(auth.user),
      amr: auth.session.amr,
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = extractSessionToken(req);
    if (token) {
      sessionsByHash.delete(sha256(token));
    }
    res.setHeader(
      'Set-Cookie',
      'vz_session=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0'
    );
    res.json({ ok: true });
  });

  app.post('/api/auth/identifier', (req, res) => {
    const { identifier } = req.body as { identifier?: string };
    const clean = (identifier ?? '').trim();
    if (!clean) {
      return res.status(400).json({ ok: false, error: 'IDENTIFIER_REQUIRED' });
    }
    const user = findUserByIdentifier(clean);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });
    }
    const fullName = [user.firstName, user.middleName, user.lastName].filter(Boolean).join(' ');
    return res.json({
      ok: true,
      account: {
        username: user.username,
        vzMail: user.vzMail,
        maskedEmail: maskEmail(user.primaryEmail),
        maskedPhone: user.phoneNumber ? maskPhone(user.phoneNumber) : null,
        phoneChannel: user.phoneChannel,
        fullName,
        passwordEnabled: user.passwordEnabled,
        hasPasskey: user.passkeys.length > 0,
        hasPhone: user.phoneVerified && Boolean(user.phoneNumber),
        hasRecoveryPhrase: user.recoveryPhraseEnabled,
        enabled2faMethods: getEnabled2faMethods(user),
      },
    });
  });

  // ==========================================================================
  // Registration Flow (Step 3: External Email OTP -> Step 4: Username -> Complete)
  // ==========================================================================
  app.get('/api/auth/username/check', (req, res) => {
    const raw = String(req.query.username ?? '');
    const check = validateUsername(raw);
    if (!check.valid) {
      return res.json({
        available: false,
        reason: check.reason,
        normalized: check.normalized,
        vzMail: check.vzMail,
      });
    }
    const taken = Array.from(usersById.values()).some((u) => u.username === check.normalized);
    if (taken) {
      return res.json({
        available: false,
        reason: 'TAKEN',
        normalized: check.normalized,
        vzMail: check.vzMail,
      });
    }
    const retired = retiredUsernames.has(check.normalized);
    return res.json({
      available: !retired,
      reason: retired ? 'USERNAME_RETIRED' : undefined,
      normalized: check.normalized,
      vzMail: check.vzMail,
    });
  });

  app.post('/api/auth/username/suggestions', (req, res) => {
    const { firstName, middleName, lastName } = req.body as {
      firstName?: string;
      middleName?: string;
      lastName?: string;
    };
    const base = generateUsernameSuggestions(firstName ?? '', middleName ?? '', lastName ?? '');
    const available = base.filter(
      (candidate) =>
        !Array.from(usersById.values()).some((u) => u.username === candidate) &&
        !retiredUsernames.has(candidate)
    );
    return res.json({
      suggestions: available.map((u) => ({
        username: u,
        vzMail: `${u}@${VZ_MAIL_DOMAIN}`,
      })),
    });
  });

  app.post('/api/auth/register/email-otp/send', async (req, res) => {
    const { email, turnstileToken } = req.body as { email?: string; turnstileToken?: string };
    const check = isValidExternalEmail(email);
    if (!check.valid) {
      return res.status(400).json({ ok: false, error: check.reason });
    }
    if (process.env.TURNSTILE_SECRET_KEY) {
      if (!turnstileToken) {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
      try {
        const form = new URLSearchParams();
        form.set('secret', process.env.TURNSTILE_SECRET_KEY);
        form.set('response', turnstileToken);
        if (req.ip) form.set('remoteip', req.ip);
        const verifyResp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          body: form,
        });
        const verifyData = (await verifyResp.json()) as { success?: boolean };
        if (!verifyData.success) {
          return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
        }
      } catch {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
    }
    const ip = req.ip || 'local';
    if (!checkRateLimitLocal(`reg_otp:${ip}:${check.normalized}`, 10, 600_000)) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const exists = Array.from(usersById.values()).some((u) => u.primaryEmail === check.normalized);
    if (exists) {
      return res.status(409).json({ ok: false, error: 'EMAIL_ALREADY_REGISTERED' });
    }

    const code = generateOtp6();
    regEmailOtps.set(check.normalized, {
      codeHash: sha256(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
    });

    return res.json({
      ok: true,
      email: check.normalized,
      ...(!IS_PROD && !HAS_OUTBOUND_MAIL ? { previewCode: code } : {}),
    });
  });

  app.post('/api/auth/register/email-otp/verify', (req, res) => {
    const { email, code } = req.body as { email?: string; code?: string };
    const check = isValidExternalEmail(email);
    if (!check.valid || !code?.trim()) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    const rec = regEmailOtps.get(check.normalized);
    if (!rec || rec.expiresAt < Date.now()) {
      regEmailOtps.delete(check.normalized);
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (rec.attempts >= 5) {
      regEmailOtps.delete(check.normalized);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    if (!constantTimeEqualString(sha256(code.trim()), rec.codeHash)) {
      rec.attempts += 1;
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }

    regEmailOtps.delete(check.normalized);
    const token = crypto.randomBytes(24).toString('base64url');
    const suggestedPhrase = generateRecoveryPhrase();
    const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
    regVerifiedEmails.set(token, {
      contactType: 'email',
      email: check.normalized,
      recoveryPhraseWords: suggestedPhrase,
      recoveryChallengeIndices,
      expiresAt: Date.now() + 30 * 60 * 1000,
    });

    return res.json({
      ok: true,
      verificationToken: token,
      emailVerificationToken: token,
      contactType: 'email',
      recoveryPhrasePreview: suggestedPhrase,
      recoveryChallengeIndices,
    });
  });

  app.post('/api/auth/register/phone-otp/send', async (req, res) => {
    const { phone, channel, turnstileToken } = req.body as {
      phone?: string;
      channel?: PhoneOtpDeliveryChannel;
      turnstileToken?: string;
    };
    const phoneCheck = validatePhoneNumber(phone ?? '');
    if (!phoneCheck.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    }
    const phoneVerifConfig = getPhoneVerificationMethodsConfig(process.env as SocialEnvSource, {
      allowLocalSimulation: !IS_PROD,
    });
    if (!phoneVerifConfig.otp.anyEnabled) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const activeChannels = getActiveOtpDeliveryChannels(phoneVerifConfig);
    let chosenChannel: PhoneOtpDeliveryChannel;
    if (
      channel === 'whatsapp' ||
      channel === 'telegram' ||
      channel === 'sms' ||
      channel === 'voice_call'
    ) {
      const enabled =
        channel === 'voice_call'
          ? phoneVerifConfig.otp.voiceCall
          : phoneVerifConfig.otp[channel];
      if (!enabled) {
        return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
      }
      chosenChannel = channel;
    } else {
      chosenChannel = activeChannels[0];
    }

    if (process.env.TURNSTILE_SECRET_KEY) {
      if (!turnstileToken) {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
      try {
        const form = new URLSearchParams();
        form.set('secret', process.env.TURNSTILE_SECRET_KEY);
        form.set('response', turnstileToken);
        if (req.ip) form.set('remoteip', req.ip);
        const verifyResp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          body: form,
        });
        const verifyData = (await verifyResp.json()) as { success?: boolean };
        if (!verifyData.success) {
          return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
        }
      } catch {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
    }

    const ip = req.ip || 'local';
    if (
      !checkRateLimitLocal(`reg_phone_otp:${ip}:${phoneCheck.normalized}`, 10, 600_000) ||
      !checkRateLimitLocal(`reg_phone_otp_num:${phoneCheck.normalized}`, 10, 600_000)
    ) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }

    const exists = Array.from(usersById.values()).some(
      (u) => u.phoneVerified && u.phoneNumber === phoneCheck.normalized
    );
    if (exists) {
      return res.status(409).json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' });
    }

    const code = generateOtp6();
    regPhoneOtps.set(phoneCheck.normalized, {
      codeHash: sha256(code),
      channel: chosenChannel,
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
    });

    return res.json({
      ok: true,
      phone: phoneCheck.normalized,
      channel: chosenChannel,
      ...(!IS_PROD && phoneVerifConfig.simulationMode ? { previewCode: code } : {}),
    });
  });

  app.post('/api/auth/register/phone-otp/verify', (req, res) => {
    const { phone, code } = req.body as { phone?: string; code?: string };
    const phoneCheck = validatePhoneNumber(phone ?? '');
    if (!phoneCheck.valid || !code?.trim()) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    const rec = regPhoneOtps.get(phoneCheck.normalized);
    if (!rec || rec.expiresAt < Date.now()) {
      regPhoneOtps.delete(phoneCheck.normalized);
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (rec.attempts >= 5) {
      regPhoneOtps.delete(phoneCheck.normalized);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    if (!constantTimeEqualString(sha256(code.trim()), rec.codeHash)) {
      rec.attempts += 1;
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }

    regPhoneOtps.delete(phoneCheck.normalized);
    const token = crypto.randomBytes(24).toString('base64url');
    const suggestedPhrase = generateRecoveryPhrase();
    const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
    const storedChannel: PhoneChannel =
      rec.channel === 'whatsapp' || rec.channel === 'telegram' || rec.channel === 'sms'
        ? rec.channel
        : 'sms';
    regVerifiedEmails.set(token, {
      contactType: 'phone',
      phone: phoneCheck.normalized,
      channel: storedChannel,
      recoveryPhraseWords: suggestedPhrase,
      recoveryChallengeIndices,
      expiresAt: Date.now() + 30 * 60 * 1000,
    });

    return res.json({
      ok: true,
      verificationToken: token,
      emailVerificationToken: token,
      contactType: 'phone',
      phone: phoneCheck.normalized,
      channel: storedChannel,
      recoveryPhrasePreview: suggestedPhrase,
      recoveryChallengeIndices,
    });
  });

  // Category 2: Missed Call / Flash Call Verification (`send` -> `verify`)
  app.post('/api/auth/register/phone-missed-call/send', async (req, res) => {
    const { phone, turnstileToken } = req.body as { phone?: string; turnstileToken?: string };
    const phoneCheck = validatePhoneNumber(phone ?? '');
    if (!phoneCheck.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    }
    const phoneVerifConfig = getPhoneVerificationMethodsConfig(process.env as SocialEnvSource, {
      allowLocalSimulation: !IS_PROD,
    });
    if (!phoneVerifConfig.missedCall.enabled) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    if (process.env.TURNSTILE_SECRET_KEY) {
      if (!turnstileToken) {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
      try {
        const form = new URLSearchParams();
        form.set('secret', process.env.TURNSTILE_SECRET_KEY);
        form.set('response', turnstileToken);
        if (req.ip) form.set('remoteip', req.ip);
        const verifyResp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          body: form,
        });
        const verifyData = (await verifyResp.json()) as { success?: boolean };
        if (!verifyData.success) {
          return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
        }
      } catch {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
    }

    const ip = req.ip || 'local';
    if (
      !checkRateLimitLocal(`reg_missed_call:${ip}:${phoneCheck.normalized}`, 10, 600_000) ||
      !checkRateLimitLocal(`reg_missed_call_num:${phoneCheck.normalized}`, 10, 600_000)
    ) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const exists = Array.from(usersById.values()).some(
      (u) => u.phoneVerified && u.phoneNumber === phoneCheck.normalized
    );
    if (exists) {
      return res.status(409).json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' });
    }

    const last4 = String(crypto.randomInt(1000, 10_000));
    const maskedCallerPrefix = '+62215098••••';
    regMissedCallOtps.set(phoneCheck.normalized, {
      codeHash: sha256(last4),
      digitsLength: 4,
      maskedCallerPrefix,
      expiresAt: Date.now() + 5 * 60 * 1000,
      attempts: 0,
    });

    return res.json({
      ok: true,
      phone: phoneCheck.normalized,
      digitsLength: 4,
      maskedCallerPrefix,
      ...(!IS_PROD && phoneVerifConfig.simulationMode
        ? { previewCallerId: `+62215098${last4}`, previewCode: last4 }
        : {}),
    });
  });

  app.post('/api/auth/register/phone-missed-call/verify', (req, res) => {
    const { phone, code } = req.body as { phone?: string; code?: string };
    const phoneCheck = validatePhoneNumber(phone ?? '');
    const cleanDigits = (code ?? '').replace(/[^0-9]/g, '');
    if (!phoneCheck.valid || cleanDigits.length < 4 || cleanDigits.length > 6) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    const rec = regMissedCallOtps.get(phoneCheck.normalized);
    if (!rec || rec.expiresAt < Date.now()) {
      regMissedCallOtps.delete(phoneCheck.normalized);
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (rec.attempts >= 5) {
      regMissedCallOtps.delete(phoneCheck.normalized);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    if (!constantTimeEqualString(sha256(cleanDigits), rec.codeHash)) {
      rec.attempts += 1;
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }

    regMissedCallOtps.delete(phoneCheck.normalized);
    const token = crypto.randomBytes(24).toString('base64url');
    const suggestedPhrase = generateRecoveryPhrase();
    const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
    regVerifiedEmails.set(token, {
      contactType: 'phone',
      phone: phoneCheck.normalized,
      channel: 'sms',
      recoveryPhraseWords: suggestedPhrase,
      recoveryChallengeIndices,
      expiresAt: Date.now() + 30 * 60 * 1000,
    });

    return res.json({
      ok: true,
      verificationToken: token,
      emailVerificationToken: token,
      contactType: 'phone',
      phone: phoneCheck.normalized,
      channel: 'sms',
      recoveryPhrasePreview: suggestedPhrase,
      recoveryChallengeIndices,
    });
  });

  // Category 3: Reverse OTP / User-Initiated Text Verification (`start` -> webhook -> `status`)
  app.post('/api/auth/register/phone-reverse/start', async (req, res) => {
    const { phone, channel, turnstileToken } = req.body as {
      phone?: string;
      channel?: ReverseOtpChannel;
      turnstileToken?: string;
    };
    const phoneCheck = validatePhoneNumber(phone ?? '');
    if (!phoneCheck.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    }
    const phoneVerifConfig = getPhoneVerificationMethodsConfig(process.env as SocialEnvSource, {
      allowLocalSimulation: !IS_PROD,
    });
    if (!phoneVerifConfig.reverseOtp.anyEnabled) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const activeChannels = getActiveReverseOtpChannels(phoneVerifConfig);
    let chosenChannel: ReverseOtpChannel;
    if (channel === 'whatsapp' || channel === 'telegram' || channel === 'sms') {
      if (!phoneVerifConfig.reverseOtp[channel]) {
        return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
      }
      chosenChannel = channel;
    } else {
      chosenChannel = activeChannels[0];
    }

    if (process.env.TURNSTILE_SECRET_KEY) {
      if (!turnstileToken) {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
      try {
        const form = new URLSearchParams();
        form.set('secret', process.env.TURNSTILE_SECRET_KEY);
        form.set('response', turnstileToken);
        if (req.ip) form.set('remoteip', req.ip);
        const verifyResp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          body: form,
        });
        const verifyData = (await verifyResp.json()) as { success?: boolean };
        if (!verifyData.success) {
          return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
        }
      } catch {
        return res.status(403).json({ ok: false, error: 'BOT_CHECK_FAILED' });
      }
    }

    const ip = req.ip || 'local';
    if (
      !checkRateLimitLocal(`reg_reverse:${ip}:${phoneCheck.normalized}`, 10, 600_000) ||
      !checkRateLimitLocal(`reg_reverse_num:${phoneCheck.normalized}`, 10, 600_000)
    ) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const exists = Array.from(usersById.values()).some(
      (u) => u.phoneVerified && u.phoneNumber === phoneCheck.normalized
    );
    if (exists) {
      return res.status(409).json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' });
    }

    const destination =
      chosenChannel === 'whatsapp'
        ? (process.env.WHATSAPP_REVERSE_NUMBER || (!IS_PROD ? '+6281100008899' : '')).trim()
        : chosenChannel === 'telegram'
          ? (process.env.TELEGRAM_BOT_USERNAME || (!IS_PROD ? 'vzaccounts_bot' : ''))
              .trim()
              .replace(/^@+/, '')
          : (process.env.SMS_REVERSE_NUMBER || (!IS_PROD ? '+6281100008899' : '')).trim();
    if (!destination) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }

    const sessionId = crypto.randomBytes(18).toString('base64url');
    const code = `VZ-${generateOtp6()}`;
    const codeHash = sha256(code);
    const deepLink = buildReverseOtpDeepLink(chosenChannel, destination, code);
    regReverseSessions.set(sessionId, {
      phone: phoneCheck.normalized,
      channel: chosenChannel,
      code,
      codeHash,
      status: 'pending',
      expiresAt: Date.now() + 10 * 60 * 1000,
    });
    regReverseCodeIndex.set(codeHash, sessionId);

    return res.json({
      ok: true,
      sessionId,
      code,
      channel: chosenChannel,
      destination: chosenChannel === 'telegram' ? `@${destination}` : destination,
      deepLink,
      expiresInSeconds: 600,
      ...(!IS_PROD && phoneVerifConfig.simulationMode ? { simulationMode: true } : {}),
    });
  });

  app.post('/api/auth/register/phone-reverse/status', (req, res) => {
    const { sessionId } = req.body as { sessionId?: string };
    const cleanId = (sessionId ?? '').trim();
    if (!cleanId) {
      return res.status(400).json({ ok: false, error: 'REVERSE_OTP_EXPIRED' });
    }
    const sess = regReverseSessions.get(cleanId);
    if (!sess || sess.expiresAt < Date.now()) {
      if (sess) {
        regReverseCodeIndex.delete(sess.codeHash);
        regReverseSessions.delete(cleanId);
      }
      return res.status(404).json({ ok: false, error: 'REVERSE_OTP_EXPIRED' });
    }
    if (sess.status !== 'verified') {
      return res.json({ ok: true, status: 'pending' });
    }

    regReverseSessions.delete(cleanId);
    regReverseCodeIndex.delete(sess.codeHash);
    const token = crypto.randomBytes(24).toString('base64url');
    const suggestedPhrase = generateRecoveryPhrase();
    const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
    regVerifiedEmails.set(token, {
      contactType: 'phone',
      phone: sess.phone,
      channel: sess.channel,
      recoveryPhraseWords: suggestedPhrase,
      recoveryChallengeIndices,
      expiresAt: Date.now() + 30 * 60 * 1000,
    });

    return res.json({
      ok: true,
      status: 'verified',
      verificationToken: token,
      emailVerificationToken: token,
      contactType: 'phone',
      phone: sess.phone,
      channel: sess.channel,
      recoveryPhrasePreview: suggestedPhrase,
      recoveryChallengeIndices,
    });
  });

  // Local dev ONLY simulation trigger for Reverse OTP (never enabled in production)
  if (!IS_PROD) {
    app.post('/api/auth/register/phone-reverse/simulate', (req, res) => {
      const phoneVerifConfig = getPhoneVerificationMethodsConfig(process.env as SocialEnvSource, {
        allowLocalSimulation: true,
      });
      if (!phoneVerifConfig.simulationMode) {
        return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
      }
      const { sessionId } = req.body as { sessionId?: string };
      const sess = regReverseSessions.get((sessionId ?? '').trim());
      if (!sess || sess.expiresAt < Date.now()) {
        return res.status(404).json({ ok: false, error: 'REVERSE_OTP_EXPIRED' });
      }
      sess.status = 'verified';
      return res.json({ ok: true, status: 'verified' });
    });
  }

  // Inbound Webhooks for Reverse OTP (mirrors production Cloudflare Worker)
  app.get('/api/webhooks/phone-verify/whatsapp', (req, res) => {
    const mode = String(req.query['hub.mode'] ?? '');
    const token = String(req.query['hub.verify_token'] ?? '');
    const challenge = String(req.query['hub.challenge'] ?? '');
    const expected = (process.env.WHATSAPP_WEBHOOK_VERIFY_TOKEN || '').trim();
    if (
      mode === 'subscribe' &&
      expected &&
      constantTimeEqualString(token, expected) &&
      /^[a-zA-Z0-9._-]{1,128}$/.test(challenge)
    ) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.status(200).send(challenge);
    }
    return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
  });

  app.post('/api/webhooks/phone-verify/whatsapp', async (req, res) => {
    const appSecret = (process.env.WHATSAPP_APP_SECRET || '').trim();
    const sharedSecret = (process.env.REVERSE_OTP_WEBHOOK_SECRET || '').trim();
    if (!appSecret && !sharedSecret) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const rawBody = (req as Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
    if (appSecret) {
      const sigHeader = String(req.headers['x-hub-signature-256'] ?? '').trim();
      const expectedHex = await computeHmacSha256Hex(appSecret, rawBody);
      if (!constantTimeEqualString(sigHeader, `sha256=${expectedHex}`)) {
        return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
      }
    } else {
      const auth = String(req.headers.authorization ?? '');
      const provided = auth.startsWith('Bearer ')
        ? auth.slice(7).trim()
        : String(req.headers['x-webhook-secret'] ?? '').trim();
      if (!provided || !constantTimeEqualString(provided, sharedSecret)) {
        return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
      }
    }
    const entries = Array.isArray((req.body as { entry?: unknown[] })?.entry)
      ? ((req.body as { entry: unknown[] }).entry)
      : [];
    let verifiedCount = 0;
    for (const entry of entries) {
      const changes = Array.isArray((entry as { changes?: unknown[] }).changes)
        ? ((entry as { changes: unknown[] }).changes)
        : [];
      for (const change of changes) {
        const val = (change as { value?: { messages?: Array<{ from?: string; text?: { body?: string } }> } }).value;
        const messages = Array.isArray(val?.messages) ? val.messages : [];
        for (const msg of messages) {
          const code = extractReverseOtpCode(msg.text?.body);
          const sender = validatePhoneNumber(msg.from ?? '');
          if (!code || !sender.valid) continue;
          const sessId = regReverseCodeIndex.get(sha256(code));
          const sess = sessId ? regReverseSessions.get(sessId) : undefined;
          if (!sess || sess.channel !== 'whatsapp' || sess.phone !== sender.normalized) continue;
          sess.status = 'verified';
          verifiedCount += 1;
        }
      }
    }
    return res.json({ ok: true, verified: verifiedCount });
  });

  app.post('/api/webhooks/phone-verify/telegram', (req, res) => {
    const expectedSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || '').trim();
    if (!expectedSecret) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const headerSecret = String(req.headers['x-telegram-bot-api-secret-token'] ?? '').trim();
    if (!headerSecret || !constantTimeEqualString(headerSecret, expectedSecret)) {
      return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    }
    const msg = (req.body as {
      message?: { text?: string; contact?: { phone_number?: string; user_id?: number }; from?: { id?: number } };
    })?.message;
    const code = extractReverseOtpCode(msg?.text);
    const contactPhone = msg?.contact?.phone_number ? validatePhoneNumber(msg.contact.phone_number) : null;
    if (code && contactPhone?.valid && msg?.contact?.user_id === msg?.from?.id) {
      const sessId = regReverseCodeIndex.get(sha256(code));
      const sess = sessId ? regReverseSessions.get(sessId) : undefined;
      if (sess && sess.channel === 'telegram' && sess.phone === contactPhone.normalized) {
        sess.status = 'verified';
        return res.json({ ok: true, verified: true });
      }
    }
    return res.json({ ok: true });
  });

  app.post('/api/webhooks/phone-verify/sms', (req, res) => {
    const expectedSecret = (process.env.REVERSE_OTP_WEBHOOK_SECRET || '').trim();
    if (!expectedSecret) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const auth = String(req.headers.authorization ?? '');
    const provided = auth.startsWith('Bearer ')
      ? auth.slice(7).trim()
      : String(req.headers['x-webhook-secret'] ?? '').trim();
    if (!provided || !constantTimeEqualString(provided, expectedSecret)) {
      return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    }
    const body = req.body as {
      from?: string;
      sender?: string;
      phone?: string;
      text?: string;
      message?: string;
      body?: string;
    };
    const sender = validatePhoneNumber(body.from || body.sender || body.phone || '');
    const code = extractReverseOtpCode(body.text || body.message || body.body || '');
    if (!sender.valid || !code) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    const sessId = regReverseCodeIndex.get(sha256(code));
    const sess = sessId ? regReverseSessions.get(sessId) : undefined;
    if (!sess || sess.channel !== 'sms' || sess.phone !== sender.normalized) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    sess.status = 'verified';
    return res.json({ ok: true, verified: true });
  });

  app.post('/api/auth/register/complete', (req, res) => {
    const body = req.body as {
      verificationToken?: string;
      emailVerificationToken?: string;
      firstName?: string;
      middleName?: string;
      lastName?: string;
      birthPlace?: string;
      birthDay?: number;
      birthMonth?: number;
      birthYear?: number;
      gender?: GenderOption;
      customGender?: string;
      accountType?: AccountType;
      username?: string;
      password?: string;
      enableRecoveryPhrase?: boolean;
      saveRecoveryPhrase?: boolean;
      recoveryPhraseAnswers?: Array<{ index: number; word: string }>;
      activateVzMail?: boolean;
      vzMailConsentAccepted?: boolean;
    };

    const verificationToken = (body.verificationToken || body.emailVerificationToken || '').trim();
    if (!verificationToken) {
      return res.status(400).json({ ok: false, error: 'CONTACT_NOT_VERIFIED' });
    }
    const verified = regVerifiedEmails.get(verificationToken);
    if (!verified || verified.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'CONTACT_VERIFICATION_EXPIRED' });
    }
    const isPhoneVerifiedReg = verified.contactType === 'phone' && Boolean(verified.phone);
    if (!isPhoneVerifiedReg && !verified.email) {
      return res.status(400).json({ ok: false, error: 'CONTACT_VERIFICATION_EXPIRED' });
    }

    const firstName = (body.firstName ?? '').trim();
    if (!firstName) {
      return res.status(400).json({ ok: false, error: 'FIRST_NAME_REQUIRED' });
    }

    const dob = validateBirthDate(
      Number(body.birthDay),
      Number(body.birthMonth),
      Number(body.birthYear)
    );
    if (!dob.valid) {
      return res.status(400).json({ ok: false, error: dob.reason });
    }

    const usernameCheck = validateUsername(body.username);
    if (!usernameCheck.valid) {
      return res.status(400).json({ ok: false, error: usernameCheck.reason });
    }
    if (retiredUsernames.has(usernameCheck.normalized)) {
      return res.status(409).json({ ok: false, error: 'USERNAME_RETIRED' });
    }
    if (isPhoneVerifiedReg && verified.phone) {
      const phoneTaken = Array.from(usersById.values()).some(
        (u) => u.phoneVerified && u.phoneNumber === verified.phone
      );
      if (phoneTaken) {
        return res.status(409).json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' });
      }
    }
    const duplicate = Array.from(usersById.values()).some(
      (u) =>
        u.username === usernameCheck.normalized ||
        (!isPhoneVerifiedReg && verified.email && u.primaryEmail === verified.email)
    );
    if (duplicate) {
      return res.status(409).json({ ok: false, error: 'USERNAME_OR_EMAIL_TAKEN' });
    }

    const activateVzMail = Boolean(body.activateVzMail);
    if (activateVzMail && !body.vzMailConsentAccepted) {
      return res.status(400).json({ ok: false, error: 'VZMAIL_CONSENT_REQUIRED' });
    }

    const pwCheck = evaluatePasswordStrength(body.password ?? '');
    if (!pwCheck.valid) {
      return res.status(400).json({ ok: false, error: 'WEAK_PASSWORD' });
    }

    const enablePhrase = Boolean(body.enableRecoveryPhrase || body.saveRecoveryPhrase);
    let phraseWords: string[] | null = null;
    if (enablePhrase) {
      const answers = Array.isArray(body.recoveryPhraseAnswers) ? body.recoveryPhraseAnswers : [];
      const answeredIndices = new Set(answers.map((a) => a.index));
      const allRequiredPresent = verified.recoveryChallengeIndices.every((idx) =>
        answeredIndices.has(idx)
      );
      if (
        !allRequiredPresent ||
        !verifyRecoveryPhraseWords(verified.recoveryPhraseWords, answers)
      ) {
        return res.status(400).json({ ok: false, error: 'PHRASE_VERIFICATION_FAILED' });
      }
      phraseWords = verified.recoveryPhraseWords;
    }

    const nowIso = new Date().toISOString();
    const user: UserRecord = {
      id: `vzu_${crypto.randomBytes(12).toString('base64url')}`,
      username: usernameCheck.normalized,
      vzMail: usernameCheck.vzMail,
      vzMailActivated: activateVzMail,
      vzMailActivatedAt: activateVzMail ? nowIso : null,
      oneTimeUsernameEligible: !activateVzMail,
      oneTimeUsernameClaimedAt: null,
      primaryEmail: isPhoneVerifiedReg ? usernameCheck.vzMail : verified.email!,
      primaryEmailVerified: !isPhoneVerifiedReg,
      firstName: firstName.slice(0, 64),
      middleName: (body.middleName ?? '').trim().slice(0, 64),
      lastName: (body.lastName ?? '').trim().slice(0, 64),
      birthPlace: (body.birthPlace ?? '').trim().slice(0, 80),
      birthDate: dob.isoDate,
      gender:
        body.gender === 'female' || body.gender === 'male' || body.gender === 'custom'
          ? body.gender
          : 'prefer_not_to_say',
      customGender: body.gender === 'custom' ? (body.customGender ?? '').trim().slice(0, 64) : '',
      accountType:
        body.accountType === 'organization' || body.accountType === 'business'
          ? body.accountType
          : 'personal',
      passwordHash: hashPasswordScrypt(body.password!),
      passwordEnabled: true,
      recoveryEmail: isPhoneVerifiedReg ? null : verified.email!,
      recoveryEmailVerified: false, // Can be enabled as 2FA recovery email explicitly
      phoneNumber: isPhoneVerifiedReg ? verified.phone! : null,
      phoneChannel: isPhoneVerifiedReg && verified.channel ? verified.channel : 'telegram',
      phoneVerified: isPhoneVerifiedReg,
      phone2faEnabled: false,
      totpSecret: null,
      totpEnabled: false,
      recoveryPhraseWords: phraseWords,
      recoveryPhraseEnabled: Boolean(phraseWords),
      passkeys: [],
      socialProviders: [],
      createdAt: nowIso,
    };

    usersById.set(user.id, user);
    regVerifiedEmails.delete(verificationToken);

    const token = issueSession(res, user, ['pwd', isPhoneVerifiedReg ? 'phone_verified' : 'email_verified']);
    return res.status(201).json({
      ok: true,
      token,
      user: serializeUserPublic(user),
    });
  });

  app.post('/api/account/vzmail/activate', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { acceptTerms } = req.body as { acceptTerms?: boolean };
    if (acceptTerms !== true) {
      return res.status(400).json({ ok: false, error: 'VZMAIL_CONSENT_REQUIRED' });
    }
    if (!auth.user.vzMailActivated) {
      auth.user.vzMailActivated = true;
      auth.user.vzMailActivatedAt = new Date().toISOString();
    }
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  // ==========================================================================
  // Login Flows: Password (+ 2FA if active), Passwordless (SKIPS 2FA!), Passkey, Social
  // ==========================================================================
  app.post('/api/auth/login/password', (req, res) => {
    const { identifier, password } = req.body as { identifier?: string; password?: string };
    const ip = req.ip || 'local';
    if (!checkRateLimitLocal(`login_pw:${ip}`, 15, 300_000)) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const user = findUserByIdentifier(identifier ?? '');
    if (!user) {
      return res.status(401).json({ ok: false, error: 'INVALID_CREDENTIALS' });
    }
    if (!user.passwordEnabled || !user.passwordHash) {
      return res.status(403).json({ ok: false, error: 'PASSWORD_DISABLED' });
    }
    if (!verifyPasswordScrypt(password ?? '', user.passwordHash)) {
      return res.status(401).json({ ok: false, error: 'INVALID_CREDENTIALS' });
    }

    const policy = evaluateLogin2faPolicy({
      authMethod: 'password',
      enabled2faMethods: getEnabled2faMethods(user),
    });

    if (policy.requires2fa) {
      const challengeToken = crypto.randomBytes(24).toString('base64url');
      // Pick 3 random word indices (0..11) for 12-word phrase verification
      const indices: number[] = [];
      while (indices.length < 3) {
        const idx = crypto.randomInt(0, 12);
        if (!indices.includes(idx)) indices.push(idx);
      }
      indices.sort((a, b) => a - b);

      mfaChallenges.set(challengeToken, {
        userId: user.id,
        availableMethods: policy.availableMethods,
        phraseIndices: indices,
        expiresAt: Date.now() + 10 * 60 * 1000,
        attempts: 0,
      });

      return res.json({
        ok: true,
        requires2fa: true,
        challengeToken,
        availableMethods: policy.availableMethods,
        phraseIndices: indices,
        maskedRecoveryEmail: user.recoveryEmail ? maskEmail(user.recoveryEmail) : null,
        maskedPhone: user.phoneNumber ? maskPhone(user.phoneNumber) : null,
        phoneChannel: user.phoneChannel,
      });
    }

    const token = issueSession(res, user, ['pwd']);
    return res.json({
      ok: true,
      requires2fa: false,
      token,
      user: serializeUserPublic(user),
    });
  });

  // Passwordless OTP Send (Email or Phone) -> Always skips 2FA!
  app.post('/api/auth/login/passwordless/send', (req, res) => {
    const { identifier, channel } = req.body as {
      identifier?: string;
      channel?: 'email' | PhoneChannel;
    };
    const user = findUserByIdentifier(identifier ?? '');
    if (!user) return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });

    const code = generateOtp6();
    const key = `pwdless:${user.id}`;
    loginOtps.set(key, {
      codeHash: sha256(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
    });

    const isPhone = channel === 'telegram' || channel === 'whatsapp' || channel === 'sms';
    return res.json({
      ok: true,
      destination: isPhone && user.phoneNumber ? maskPhone(user.phoneNumber) : maskEmail(user.primaryEmail),
      channel: channel || 'email',
      ...(!IS_PROD && ((isPhone && !HAS_PHONE_API) || (!isPhone && !HAS_OUTBOUND_MAIL))
        ? { previewCode: code }
        : {}),
    });
  });

  app.post('/api/auth/login/passwordless/verify', (req, res) => {
    const { identifier, code } = req.body as { identifier?: string; code?: string };
    const user = findUserByIdentifier(identifier ?? '');
    if (!user || !code?.trim()) return res.status(400).json({ ok: false, error: 'INVALID_CODE' });

    const key = `pwdless:${user.id}`;
    const rec = loginOtps.get(key);
    if (!rec || rec.expiresAt < Date.now()) {
      loginOtps.delete(key);
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (rec.attempts >= 5) {
      loginOtps.delete(key);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    if (!constantTimeEqualString(sha256(code.trim()), rec.codeHash)) {
      rec.attempts += 1;
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }

    loginOtps.delete(key);
    // Passwordless ALWAYS skips 2FA per policy
    const policy = evaluateLogin2faPolicy({
      authMethod: 'passwordless_email',
      enabled2faMethods: getEnabled2faMethods(user),
    });
    const token = issueSession(res, user, ['pwdless']);
    return res.json({
      ok: true,
      requires2fa: policy.requires2fa,
      token,
      user: serializeUserPublic(user),
    });
  });

  // Real WebAuthn Passkey Login (`options` -> `verify`) -> Skips 2FA
  app.post('/api/auth/passkey/login/options', (req, res) => {
    const { identifier } = (req.body ?? {}) as { identifier?: string };
    let targetUserId: string | null = null;
    let allowCredentialIds: string[] = [];

    if (identifier?.trim()) {
      const user = findUserByIdentifier(identifier);
      if (user) {
        targetUserId = user.id;
        allowCredentialIds = user.passkeys.map((p) => p.credentialId);
        if (allowCredentialIds.length === 0) {
          return res.status(404).json({ ok: false, error: 'PASSKEY_NOT_FOUND' });
        }
      }
    }

    const origin = getWebAuthnOrigin(req);
    const rpId = new URL(origin).hostname;
    const challenge = crypto.randomBytes(32).toString('base64url');
    const challengeId = crypto.randomBytes(16).toString('base64url');
    pendingWebAuthnChallenges.set(challengeId, {
      kind: 'login',
      challenge,
      rpId,
      origin,
      userId: targetUserId,
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    return res.json({
      ok: true,
      challengeId,
      challenge,
      rpId,
      allowCredentialIds,
    });
  });

  app.post('/api/auth/passkey/login/verify', async (req, res) => {
    const { challengeId, assertion } = req.body as {
      challengeId?: string;
      assertion?: WebAuthnAssertionPayload;
    };
    if (!challengeId || !assertion?.credentialId) {
      return res.status(400).json({ ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' });
    }
    const ch = pendingWebAuthnChallenges.get(challengeId);
    pendingWebAuthnChallenges.delete(challengeId);
    if (!ch || ch.kind !== 'login' || ch.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    }

    let matchedUser: UserRecord | undefined;
    let matchedPasskey: PasskeyRecord | undefined;
    for (const u of usersById.values()) {
      const found = u.passkeys.find((p) => p.credentialId === assertion.credentialId);
      if (found) {
        matchedUser = u;
        matchedPasskey = found;
        break;
      }
    }
    if (!matchedUser || !matchedPasskey) {
      return res.status(404).json({ ok: false, error: 'PASSKEY_NOT_FOUND' });
    }
    if (ch.userId && ch.userId !== matchedUser.id) {
      return res.status(403).json({ ok: false, error: 'PASSKEY_NOT_FOUND' });
    }

    const verified = await verifyWebAuthnAssertion({
      payload: assertion,
      expectedChallenge: ch.challenge,
      expectedOrigin: ch.origin,
      expectedRpId: ch.rpId,
      storedPublicKeyJwk: matchedPasskey.publicKeyJwk,
      storedSignCount: matchedPasskey.signCount,
    });
    if (!verified.ok) {
      return res.status(401).json({ ok: false, error: verified.error });
    }

    matchedPasskey.signCount = verified.signCount;
    const token = issueSession(res, matchedUser, ['passkey', 'pwdless']);
    return res.json({
      ok: true,
      requires2fa: false,
      token,
      user: serializeUserPublic(matchedUser),
    });
  });

  // Social Login preview fallback (STRICTLY local dev only — disabled in production!)
  app.post('/api/auth/login/social', (req, res) => {
    if (IS_PROD) {
      return res.status(403).json({ ok: false, error: 'PROVIDER_NOT_CONFIGURED' });
    }
    const { provider, email, fullName } = req.body as {
      provider?: string;
      email?: string;
      fullName?: string;
    };
    if (!provider || !isAnySocialProvider(provider)) {
      return res.status(400).json({ ok: false, error: 'UNSUPPORTED_PROVIDER' });
    }
    const emailCheck = isValidExternalEmail(email);
    if (!emailCheck.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_EMAIL' });
    }

    const user = upsertLocalSocialUser({
      provider,
      email: emailCheck.normalized,
      fullName,
    });
    const token = issueSession(res, user, [`social_${provider}`]);
    return res.json({
      ok: true,
      token,
      user: serializeUserPublic(user),
    });
  });

  // ==========================================================================
  // 2FA Verification Endpoints (All 5 Methods!)
  // ==========================================================================
  app.post('/api/auth/2fa/passkey/options', (req, res) => {
    const { challengeToken } = req.body as { challengeToken?: string };
    if (!challengeToken) return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    const challenge = mfaChallenges.get(challengeToken);
    if (!challenge || challenge.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    }
    const user = usersById.get(challenge.userId);
    if (!user || user.passkeys.length === 0) {
      return res.status(404).json({ ok: false, error: 'PASSKEY_NOT_FOUND' });
    }

    const origin = getWebAuthnOrigin(req);
    const rpId = new URL(origin).hostname;
    const webauthnChallenge = crypto.randomBytes(32).toString('base64url');
    const challengeId = crypto.randomBytes(16).toString('base64url');
    pendingWebAuthnChallenges.set(challengeId, {
      kind: 'mfa',
      challenge: webauthnChallenge,
      rpId,
      origin,
      userId: user.id,
      mfaChallengeToken: challengeToken,
      expiresAt: Date.now() + 5 * 60 * 1000,
    });
    return res.json({
      ok: true,
      challengeId,
      challenge: webauthnChallenge,
      rpId,
      allowCredentialIds: user.passkeys.map((p) => p.credentialId),
    });
  });

  app.post('/api/auth/2fa/send-otp', (req, res) => {
    const { challengeToken, method, phoneChannel } = req.body as {
      challengeToken?: string;
      method?: 'recovery_email' | 'phone_otp';
      phoneChannel?: PhoneChannel;
    };
    if (!challengeToken) return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    const challenge = mfaChallenges.get(challengeToken);
    if (!challenge || challenge.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    }
    const user = usersById.get(challenge.userId);
    if (!user) return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });

    const code = generateOtp6();
    loginOtps.set(`mfa_otp:${challengeToken}:${method}`, {
      codeHash: sha256(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
    });

    const isPhone = method === 'phone_otp';
    return res.json({
      ok: true,
      channel: isPhone ? phoneChannel || user.phoneChannel : 'email',
      destination: isPhone && user.phoneNumber
        ? maskPhone(user.phoneNumber)
        : maskEmail(user.recoveryEmail || user.primaryEmail),
      ...(!IS_PROD && ((isPhone && !HAS_PHONE_API) || (!isPhone && !HAS_OUTBOUND_MAIL))
        ? { previewCode: code }
        : {}),
    });
  });

  app.post('/api/auth/2fa/verify', async (req, res) => {
    const { challengeToken, method, code, phraseAnswers, passkeyChallengeId, passkeyAssertion } =
      req.body as {
        challengeToken?: string;
        method?: TwoFactorMethodType;
        code?: string;
        phraseAnswers?: Array<{ index: number; word: string }>;
        passkeyChallengeId?: string;
        passkeyAssertion?: WebAuthnAssertionPayload;
      };
    if (!challengeToken || !method) {
      return res.status(400).json({ ok: false, error: 'INVALID_REQUEST' });
    }
    const challenge = mfaChallenges.get(challengeToken);
    if (!challenge || challenge.expiresAt < Date.now()) {
      mfaChallenges.delete(challengeToken);
      return res.status(400).json({ ok: false, error: 'CHALLENGE_EXPIRED' });
    }
    if (challenge.attempts >= 6) {
      mfaChallenges.delete(challengeToken);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    const user = usersById.get(challenge.userId);
    if (!user) return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });

    let verified = false;
    let errorCode = 'INVALID_CODE';
    if (method === 'totp') {
      if (user.totpSecret && code) {
        verified = await verifyTotpCode(user.totpSecret, code);
      }
    } else if (method === 'recovery_email' || method === 'phone_otp') {
      const otpKey = `mfa_otp:${challengeToken}:${method}`;
      const rec = loginOtps.get(otpKey);
      if (rec && rec.expiresAt >= Date.now() && code) {
        verified = constantTimeEqualString(sha256(code.trim()), rec.codeHash);
        if (verified) loginOtps.delete(otpKey);
      }
    } else if (method === 'recovery_phrase') {
      if (user.recoveryPhraseWords && Array.isArray(phraseAnswers)) {
        const answered = new Set(phraseAnswers.map((a) => a.index));
        const hasAll = challenge.phraseIndices.every((idx) => answered.has(idx));
        verified = hasAll && verifyRecoveryPhraseWords(user.recoveryPhraseWords, phraseAnswers);
      }
    } else if (method === 'passkey') {
      if (!passkeyChallengeId || !passkeyAssertion?.credentialId) {
        errorCode = 'INVALID_WEBAUTHN_PAYLOAD';
      } else {
        const ch = pendingWebAuthnChallenges.get(passkeyChallengeId);
        pendingWebAuthnChallenges.delete(passkeyChallengeId);
        if (
          !ch ||
          ch.kind !== 'mfa' ||
          ch.expiresAt < Date.now() ||
          ch.userId !== user.id ||
          ch.mfaChallengeToken !== challengeToken
        ) {
          errorCode = 'CHALLENGE_EXPIRED';
        } else {
          const pk = user.passkeys.find((p) => p.credentialId === passkeyAssertion.credentialId);
          if (!pk) {
            errorCode = 'PASSKEY_NOT_FOUND';
          } else {
            const check = await verifyWebAuthnAssertion({
              payload: passkeyAssertion,
              expectedChallenge: ch.challenge,
              expectedOrigin: ch.origin,
              expectedRpId: ch.rpId,
              storedPublicKeyJwk: pk.publicKeyJwk,
              storedSignCount: pk.signCount,
            });
            if (check.ok) {
              pk.signCount = check.signCount;
              verified = true;
            } else {
              errorCode = check.error;
            }
          }
        }
      }
    }

    if (!verified) {
      challenge.attempts += 1;
      return res.status(401).json({ ok: false, error: errorCode });
    }

    mfaChallenges.delete(challengeToken);
    const token = issueSession(res, user, ['pwd', method]);
    return res.json({
      ok: true,
      token,
      user: serializeUserPublic(user),
    });
  });

  // Account Recovery (Forgot email/username or 12-word phrase)
  app.post('/api/auth/recover', (req, res) => {
    const { recoveryEmail, phrase } = req.body as {
      recoveryEmail?: string;
      phrase?: string;
    };
    if (recoveryEmail) {
      const clean = recoveryEmail.trim().toLowerCase();
      const found = Array.from(usersById.values()).find(
        (u) => u.primaryEmail === clean || u.recoveryEmail === clean
      );
      if (!found) return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });
      return res.json({
        ok: true,
        username: found.username,
        vzMail: found.vzMail,
      });
    }
    if (phrase) {
      const normalized = normalizeRecoveryPhrase(phrase);
      const found = Array.from(usersById.values()).find(
        (u) =>
          u.recoveryPhraseWords &&
          constantTimeEqualString(normalizeRecoveryPhrase(u.recoveryPhraseWords), normalized)
      );
      if (!found) return res.status(404).json({ ok: false, error: 'PHRASE_NOT_FOUND' });
      const token = issueSession(res, found, ['recovery_phrase']);
      return res.json({
        ok: true,
        recovered: true,
        token,
        user: serializeUserPublic(found),
      });
    }
    return res.status(400).json({ ok: false, error: 'INVALID_REQUEST' });
  });

  // Phone OTP Account Recovery: Lookup verified channel -> Send OTP -> Verify OTP -> Optional Password Reset
  app.post('/api/auth/recover/phone/lookup', (req, res) => {
    const ip = req.ip || 'local';
    if (!checkRateLimitLocal(`recover_phone_lookup:${ip}`, 20, 600_000)) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const phoneConfig = getPhoneChannelsConfig(process.env as SocialEnvSource, {
      allowLocalSimulation: !IS_PROD,
    });
    if (!phoneConfig.anyEnabled) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const { phone } = req.body as { phone?: string };
    const check = validatePhoneNumber(phone ?? '');
    if (!check.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    }
    const found = Array.from(usersById.values()).find(
      (u) => u.phoneVerified && u.phoneNumber === check.normalized
    );
    if (!found) {
      return res.status(404).json({ ok: false, error: 'PHONE_NOT_FOUND' });
    }
    const preferred = resolvePreferredPhoneChannel(found.phoneChannel, phoneConfig);
    return res.json({
      ok: true,
      normalizedPhone: check.normalized,
      maskedPhone: maskPhone(check.normalized),
      verifiedChannel: found.phoneChannel,
      recommendedChannel: preferred.selected,
      matchedVerifiedChannel: preferred.matchedVerified,
      activeChannels: getActivePhoneChannels(phoneConfig),
      simulationMode: phoneConfig.simulationMode,
    });
  });

  app.post('/api/auth/recover/phone/send', (req, res) => {
    const ip = req.ip || 'local';
    const { phone, channel } = req.body as { phone?: string; channel?: PhoneChannel };
    const check = validatePhoneNumber(phone ?? '');
    if (!check.valid) {
      return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    }
    if (!checkRateLimitLocal(`recover_phone_send:${ip}:${check.normalized}`, 6, 600_000)) {
      return res.status(429).json({ ok: false, error: 'RATE_LIMITED' });
    }
    const phoneConfig = getPhoneChannelsConfig(process.env as SocialEnvSource, {
      allowLocalSimulation: !IS_PROD,
    });
    if (!phoneConfig.anyEnabled) {
      return res.status(503).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }
    const found = Array.from(usersById.values()).find(
      (u) => u.phoneVerified && u.phoneNumber === check.normalized
    );
    if (!found) {
      return res.status(404).json({ ok: false, error: 'PHONE_NOT_FOUND' });
    }

    const preferred = resolvePreferredPhoneChannel(found.phoneChannel, phoneConfig);
    const chosenChannel: PhoneChannel | null =
      channel === 'whatsapp' || channel === 'telegram' || channel === 'sms'
        ? phoneConfig[channel]
          ? channel
          : null
        : preferred.selected;
    if (!chosenChannel) {
      return res.status(400).json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' });
    }

    const code = generateOtp6();
    phoneRecoveryOtps.set(check.normalized, {
      userId: found.id,
      channel: chosenChannel,
      codeHash: sha256(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
    });

    return res.json({
      ok: true,
      normalizedPhone: check.normalized,
      destination: maskPhone(check.normalized),
      channel: chosenChannel,
      verifiedChannel: found.phoneChannel,
      ...(!IS_PROD && phoneConfig.simulationMode ? { previewCode: code } : {}),
    });
  });

  app.post('/api/auth/recover/phone/verify', (req, res) => {
    const { phone, code } = req.body as { phone?: string; code?: string };
    const check = validatePhoneNumber(phone ?? '');
    if (!check.valid || !code?.trim()) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    const rec = phoneRecoveryOtps.get(check.normalized);
    if (!rec || rec.expiresAt < Date.now()) {
      phoneRecoveryOtps.delete(check.normalized);
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (rec.attempts >= 5) {
      phoneRecoveryOtps.delete(check.normalized);
      return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
    }
    if (!constantTimeEqualString(sha256(code.trim()), rec.codeHash)) {
      rec.attempts += 1;
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }

    phoneRecoveryOtps.delete(check.normalized);
    const user = usersById.get(rec.userId);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });
    }

    const token = issueSession(res, user, ['recovery_phone', rec.channel]);
    const resetToken = crypto.randomBytes(24).toString('base64url');
    recoveryResetTokens.set(sha256(resetToken), {
      userId: user.id,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    return res.json({
      ok: true,
      recovered: true,
      channel: rec.channel,
      token,
      resetToken,
      user: serializeUserPublic(user),
    });
  });

  app.post('/api/auth/recover/phone/reset-password', (req, res) => {
    const { resetToken, newPassword } = req.body as {
      resetToken?: string;
      newPassword?: string;
    };
    if (!resetToken || typeof resetToken !== 'string') {
      return res.status(400).json({ ok: false, error: 'RESET_TOKEN_EXPIRED' });
    }
    const tokenHash = sha256(resetToken);
    const rec = recoveryResetTokens.get(tokenHash);
    if (!rec || rec.expiresAt < Date.now()) {
      recoveryResetTokens.delete(tokenHash);
      return res.status(400).json({ ok: false, error: 'RESET_TOKEN_EXPIRED' });
    }
    const pwCheck = evaluatePasswordStrength(newPassword ?? '');
    if (!pwCheck.valid) {
      return res.status(400).json({ ok: false, error: 'WEAK_PASSWORD' });
    }
    const user = usersById.get(rec.userId);
    if (!user) {
      recoveryResetTokens.delete(tokenHash);
      return res.status(404).json({ ok: false, error: 'ACCOUNT_NOT_FOUND' });
    }

    user.passwordHash = hashPasswordScrypt(newPassword!);
    user.passwordEnabled = true;
    recoveryResetTokens.delete(tokenHash);

    return res.json({
      ok: true,
      user: serializeUserPublic(user),
    });
  });

  // ==========================================================================
  // Sign-In & 2FA Management API (mirrors myaccount.vz.gay Service Binding API)
  // ==========================================================================
  app.post('/api/account/security/password-toggle', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { enabled } = req.body as { enabled?: boolean };
    if (typeof enabled !== 'boolean') {
      return res.status(400).json({ ok: false, error: 'INVALID_REQUEST' });
    }
    if (
      !enabled &&
      !auth.user.primaryEmailVerified &&
      !auth.user.phoneVerified &&
      auth.user.passkeys.length === 0
    ) {
      return res.status(400).json({ ok: false, error: 'NEED_ALTERNATIVE_SIGNIN' });
    }
    auth.user.passwordEnabled = enabled;
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.post('/api/account/security/totp/setup', async (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });

    const secret = generateBase32Secret(20);
    pendingTotpSetups.set(auth.user.id, { secret, expiresAt: Date.now() + 15 * 60 * 1000 });
    const otpauthUri = buildTotpOtpauthUri({
      accountLabel: auth.user.vzMail,
      secret,
      issuer: 'VZ Accounts',
    });
    const currentPreviewCode = !IS_PROD ? await generateTotpCode(secret) : undefined;
    return res.json({
      ok: true,
      secret,
      otpauthUri,
      ...(currentPreviewCode ? { previewCode: currentPreviewCode } : {}),
    });
  });

  app.post('/api/account/security/totp/confirm', async (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });

    const { code } = req.body as { code?: string };
    const pending = pendingTotpSetups.get(auth.user.id);
    if (!pending || pending.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'SETUP_EXPIRED' });
    }
    const valid = await verifyTotpCode(pending.secret, code ?? '');
    if (!valid) return res.status(400).json({ ok: false, error: 'INVALID_CODE' });

    auth.user.totpSecret = pending.secret;
    auth.user.totpEnabled = true;
    pendingTotpSetups.delete(auth.user.id);
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.delete('/api/account/security/totp', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    auth.user.totpSecret = null;
    auth.user.totpEnabled = false;
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.post('/api/account/security/recovery-email', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { email, enabled, action, code } = req.body as {
      email?: string;
      enabled?: boolean;
      action?: 'send' | 'confirm';
      code?: string;
    };
    if (enabled === false) {
      auth.user.recoveryEmailVerified = false;
      pendingRecoveryEmailSetups.delete(auth.user.id);
      return res.json({ ok: true, user: serializeUserPublic(auth.user) });
    }
    if (action === 'confirm') {
      const pending = pendingRecoveryEmailSetups.get(auth.user.id);
      if (!pending || pending.expiresAt < Date.now()) {
        pendingRecoveryEmailSetups.delete(auth.user.id);
        return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
      }
      if (pending.attempts >= 5) {
        pendingRecoveryEmailSetups.delete(auth.user.id);
        return res.status(429).json({ ok: false, error: 'TOO_MANY_ATTEMPTS' });
      }
      if (!code?.trim() || !constantTimeEqualString(sha256(code.trim()), pending.codeHash)) {
        pending.attempts += 1;
        return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
      }
      pendingRecoveryEmailSetups.delete(auth.user.id);
      auth.user.recoveryEmail = pending.email;
      auth.user.recoveryEmailVerified = true;
      return res.json({ ok: true, user: serializeUserPublic(auth.user) });
    }

    const target = email ? email.trim().toLowerCase() : auth.user.primaryEmail;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(target)) {
      return res.status(400).json({ ok: false, error: 'INVALID_EMAIL' });
    }
    if (target === auth.user.primaryEmail.toLowerCase() && auth.user.primaryEmailVerified) {
      auth.user.recoveryEmail = target;
      auth.user.recoveryEmailVerified = true;
      return res.json({ ok: true, user: serializeUserPublic(auth.user) });
    }

    const otp = generateOtp6();
    pendingRecoveryEmailSetups.set(auth.user.id, {
      email: target,
      codeHash: sha256(otp),
      attempts: 0,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });
    return res.json({
      ok: true,
      requiresVerification: true,
      email: target,
      ...(!IS_PROD && !HAS_OUTBOUND_MAIL ? { previewCode: otp } : {}),
    });
  });

  app.post('/api/account/security/recovery-phrase', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { action, answers } = req.body as {
      action?: 'begin' | 'confirm' | 'disable';
      answers?: Array<{ index: number; word: string }>;
    };
    if (action === 'disable') {
      auth.user.recoveryPhraseEnabled = false;
      auth.user.recoveryPhraseWords = null;
      pendingRecoveryPhraseSetups.delete(auth.user.id);
      return res.json({ ok: true, user: serializeUserPublic(auth.user) });
    }
    if (action === 'confirm') {
      const pending = pendingRecoveryPhraseSetups.get(auth.user.id);
      if (!pending || pending.expiresAt < Date.now()) {
        pendingRecoveryPhraseSetups.delete(auth.user.id);
        return res.status(400).json({ ok: false, error: 'SETUP_EXPIRED' });
      }
      const list = Array.isArray(answers) ? answers : [];
      const answered = new Set(list.map((a) => a.index));
      const allRequired = pending.challengeIndices.every((idx) => answered.has(idx));
      if (!allRequired || !verifyRecoveryPhraseWords(pending.words, list)) {
        return res.status(400).json({ ok: false, error: 'PHRASE_VERIFICATION_FAILED' });
      }
      auth.user.recoveryPhraseWords = pending.words;
      auth.user.recoveryPhraseEnabled = true;
      pendingRecoveryPhraseSetups.delete(auth.user.id);
      return res.json({ ok: true, user: serializeUserPublic(auth.user) });
    }

    // Default: 'begin' — generate 12 words + 3 challenge indices, do NOT enable until confirmed
    const words = generateRecoveryPhrase();
    const challengeIndices = pickRecoveryChallengeIndices(3);
    pendingRecoveryPhraseSetups.set(auth.user.id, {
      words,
      challengeIndices,
      expiresAt: Date.now() + 15 * 60 * 1000,
    });
    return res.json({ ok: true, words, challengeIndices });
  });

  // Real WebAuthn Passkey Registration (`options` -> `verify`)
  app.post('/api/account/security/passkey/options', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });

    const origin = getWebAuthnOrigin(req);
    const rpId = new URL(origin).hostname;
    const challenge = crypto.randomBytes(32).toString('base64url');
    const challengeId = crypto.randomBytes(16).toString('base64url');
    pendingWebAuthnChallenges.set(challengeId, {
      kind: 'register',
      challenge,
      rpId,
      origin,
      userId: auth.user.id,
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    const fullName = [auth.user.firstName, auth.user.middleName, auth.user.lastName]
      .filter(Boolean)
      .join(' ');
    return res.json({
      ok: true,
      challengeId,
      challenge,
      rp: { id: rpId, name: 'Akun VZ' },
      user: {
        id: auth.user.id,
        name: auth.user.vzMail,
        displayName: fullName || auth.user.username,
      },
      excludeCredentialIds: auth.user.passkeys.map((p) => p.credentialId),
    });
  });

  app.post('/api/account/security/passkey/verify', async (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });

    const { challengeId, label, credential } = req.body as {
      challengeId?: string;
      label?: string;
      credential?: WebAuthnRegistrationPayload;
    };
    if (!challengeId || !credential) {
      return res.status(400).json({ ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' });
    }
    const ch = pendingWebAuthnChallenges.get(challengeId);
    pendingWebAuthnChallenges.delete(challengeId);
    if (!ch || ch.kind !== 'register' || ch.userId !== auth.user.id || ch.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'SETUP_EXPIRED' });
    }

    const verified = await verifyWebAuthnRegistration({
      payload: credential,
      expectedChallenge: ch.challenge,
      expectedOrigin: ch.origin,
      expectedRpId: ch.rpId,
    });
    if (!verified.ok) {
      return res.status(400).json({ ok: false, error: verified.error });
    }

    const alreadyExists = Array.from(usersById.values()).some((u) =>
      u.passkeys.some((p) => p.credentialId === verified.credentialId)
    );
    if (alreadyExists) {
      return res.status(409).json({ ok: false, error: 'PASSKEY_ALREADY_REGISTERED' });
    }

    const record: PasskeyRecord = {
      id: `pk_${crypto.randomBytes(8).toString('base64url')}`,
      label: (label || 'Kunci Sandi Perangkat').trim().slice(0, 48),
      credentialId: verified.credentialId,
      publicKeyJwk: verified.publicKeyJwk,
      signCount: verified.signCount,
      createdAt: new Date().toISOString(),
    };
    auth.user.passkeys.push(record);
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.delete('/api/account/security/passkey/:id', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    auth.user.passkeys = auth.user.passkeys.filter((p) => p.id !== req.params.id);
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.post('/api/account/security/phone/send', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { phone, channel } = req.body as { phone?: string; channel?: PhoneChannel };
    const check = validatePhoneNumber(phone ?? '');
    if (!check.valid) return res.status(400).json({ ok: false, error: 'INVALID_PHONE' });
    const safeChannel: PhoneChannel =
      channel === 'whatsapp' || channel === 'sms' ? channel : 'telegram';
    const code = generateOtp6();
    pendingPhoneSetups.set(auth.user.id, {
      phone: check.normalized,
      channel: safeChannel,
      codeHash: sha256(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
    });
    return res.json({
      ok: true,
      phone: check.normalized,
      channel: safeChannel,
      ...(!IS_PROD && !HAS_PHONE_API ? { previewCode: code } : {}),
    });
  });

  app.post('/api/account/security/phone/confirm', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const { code } = req.body as { code?: string };
    const pending = pendingPhoneSetups.get(auth.user.id);
    if (!pending || pending.expiresAt < Date.now()) {
      return res.status(400).json({ ok: false, error: 'CODE_EXPIRED' });
    }
    if (!code || !constantTimeEqualString(sha256(code.trim()), pending.codeHash)) {
      return res.status(400).json({ ok: false, error: 'INVALID_CODE' });
    }
    auth.user.phoneNumber = pending.phone;
    auth.user.phoneChannel = pending.channel;
    auth.user.phoneVerified = true;
    auth.user.phone2faEnabled = true;
    pendingPhoneSetups.delete(auth.user.id);
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  app.delete('/api/account/security/phone', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    auth.user.phoneNumber = null;
    auth.user.phoneVerified = false;
    auth.user.phone2faEnabled = false;
    return res.json({ ok: true, user: serializeUserPublic(auth.user) });
  });

  // ==========================================================================
  // OAuth 2.1 / OIDC Consent & Token Exchange
  // ==========================================================================
  app.get('/api/oauth/client', (req, res) => {
    const clientId = String(req.query.client_id ?? '');
    const redirectUri = String(req.query.redirect_uri ?? '');
    const check = validateOAuthRedirect(
      clientId,
      redirectUri,
      Array.from(oauthClientsStore.values())
    );
    if (!check.valid || !check.client) {
      return res.status(400).json({ ok: false, error: check.reason });
    }
    return res.json({
      ok: true,
      client: {
        clientId: check.client.clientId,
        name: check.client.name,
        domain: check.client.domain,
        description: check.client.description,
        firstParty: check.client.firstParty,
      },
    });
  });

  app.post('/api/oauth/consent', (req, res) => {
    if (!verifyCsrfGuard(req)) return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    const auth = getAuthenticatedUser(req);
    if (!auth) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });

    const { clientId, redirectUri, scope, state, codeChallenge, nonce, approve } = req.body as {
      clientId?: string;
      redirectUri?: string;
      scope?: string;
      state?: string;
      codeChallenge?: string;
      nonce?: string;
      approve?: boolean;
    };

    const check = validateOAuthRedirect(
      clientId ?? '',
      redirectUri ?? '',
      Array.from(oauthClientsStore.values())
    );
    if (!check.valid) {
      return res.status(400).json({ ok: false, error: check.reason });
    }

    const targetUrl = new URL(redirectUri!);
    if (!approve) {
      targetUrl.searchParams.set('error', 'access_denied');
      if (state) targetUrl.searchParams.set('state', state);
      return res.json({ ok: true, redirectUrl: targetUrl.toString() });
    }

    const grantedScopes = (scope || 'openid profile email')
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const userConsents = oauthConsentsByUser.get(auth.user.id) ?? new Map();
    userConsents.set(clientId!, {
      clientId: clientId!,
      scopes: grantedScopes.length > 0 ? grantedScopes : ['openid'],
      grantedAt: new Date().toISOString(),
    });
    oauthConsentsByUser.set(auth.user.id, userConsents);

    const code = crypto.randomBytes(24).toString('base64url');
    oauthCodes.set(code, {
      userId: auth.user.id,
      clientId: clientId!,
      redirectUri: redirectUri!,
      scope: scope || 'openid profile email',
      codeChallenge,
      nonce,
      expiresAt: Date.now() + 60_000,
    });

    targetUrl.searchParams.set('code', code);
    if (state) targetUrl.searchParams.set('state', state);
    return res.json({ ok: true, code, redirectUrl: targetUrl.toString() });
  });

  app.post('/oauth/token', async (req, res) => {
    applyOidcCors(req, res, false);
    const body = (req.body ?? {}) as Record<string, string>;
    let client_id = body.client_id ?? '';
    let client_secret = body.client_secret ?? '';
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const colonIdx = decoded.indexOf(':');
        if (colonIdx > 0) {
          const basicId = decodeURIComponent(decoded.slice(0, colonIdx));
          const basicSecret = decodeURIComponent(decoded.slice(colonIdx + 1));
          if (!client_id) client_id = basicId;
          if (!client_secret) client_secret = basicSecret;
        }
      } catch {
        // Ignore malformed Basic Authorization header
      }
    }

    const { grant_type, code, redirect_uri, code_verifier } = body;
    if (grant_type !== 'authorization_code') {
      return res.status(400).json({ error: 'unsupported_grant_type' });
    }
    if (!code || !client_id || !redirect_uri) {
      return res.status(400).json({ error: 'invalid_request' });
    }
    const clientRecord = oauthClientsStore.get(client_id);
    if (!clientRecord) {
      return res.status(401).json({ error: 'invalid_client', error_description: 'Unknown client_id' });
    }

    const clientSecretMatches = Boolean(
      clientRecord.clientSecretHash &&
        client_secret &&
        constantTimeEqualString(sha256(client_secret), clientRecord.clientSecretHash.toLowerCase())
    );
    if (clientRecord.clientSecretHash) {
      if (!client_secret) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Missing client_secret for confidential client',
        });
      }
      if (!clientSecretMatches) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client_secret',
        });
      }
    } else if (client_secret) {
      return res.status(401).json({
        error: 'invalid_client',
        error_description:
          'Client secret was provided, but client_secret_hash is not configured in vzaccounts oauth_clients',
      });
    }

    const stored = oauthCodes.get(code);
    oauthCodes.delete(code);
    if (
      !stored ||
      stored.expiresAt < Date.now() ||
      stored.clientId !== client_id ||
      stored.redirectUri !== redirect_uri
    ) {
      return res.status(400).json({ error: 'invalid_grant' });
    }

    const pkceVerified = stored.codeChallenge
      ? await verifyPkceS256(code_verifier ?? '', stored.codeChallenge)
      : false;
    const clientAuthCheck = evaluateOAuthTokenClientAuth({
      clientType: clientRecord.clientType,
      hasClientSecretHash: Boolean(clientRecord.clientSecretHash),
      clientSecretProvided: Boolean(client_secret),
      clientSecretMatches,
      hasPkceChallenge: Boolean(stored.codeChallenge),
      pkceVerified,
    });
    if (!clientAuthCheck.ok) {
      return res.status(clientAuthCheck.status).json({
        error: clientAuthCheck.error,
        error_description: clientAuthCheck.errorDescription,
      });
    }

    const user = usersById.get(stored.userId);
    if (!user) return res.status(400).json({ error: 'invalid_grant' });

    const now = Math.floor(Date.now() / 1000);
    const issuer = process.env.APP_URL || `http://localhost:${PORT}`;
    const fullName = [user.firstName, user.middleName, user.lastName].filter(Boolean).join(' ');
    const idToken = await signOidcJwt({
      iss: issuer,
      sub: user.id,
      aud: client_id,
      iat: now,
      exp: now + 3600,
      ...(stored.nonce ? { nonce: stored.nonce } : {}),
      preferred_username: user.username,
      name: fullName,
      given_name: user.firstName,
      middle_name: user.middleName || undefined,
      family_name: user.lastName || undefined,
      email: user.primaryEmail,
      email_verified: user.primaryEmailVerified,
      vz_mail: user.vzMail,
      vz_mail_activated: user.vzMailActivated,
      one_time_username_eligible: user.oneTimeUsernameEligible,
    });
    const accessToken = await signOidcJwt({
      iss: issuer,
      sub: user.id,
      aud: client_id,
      scope: stored.scope,
      iat: now,
      exp: now + 3600,
    });
    oauthAccessTokens.set(sha256(accessToken), {
      userId: user.id,
      clientId: client_id,
      scope: stored.scope,
      expiresAt: Date.now() + 3600_000,
    });

    return res.json({
      token_type: 'Bearer',
      expires_in: 3600,
      access_token: accessToken,
      id_token: idToken,
      scope: stored.scope,
    });
  });

  const handleOidcUserinfo = (req: Request, res: Response) => {
    applyOidcCors(req, res, false);
    const bodyToken =
      req.method === 'POST' && typeof (req.body as Record<string, unknown>)?.access_token === 'string'
        ? String((req.body as Record<string, unknown>).access_token).trim()
        : null;
    const token = extractSessionToken(req) || bodyToken;
    if (!token) return res.status(401).json({ error: 'invalid_token' });
    const record = oauthAccessTokens.get(sha256(token));
    if (!record || record.expiresAt < Date.now()) {
      return res.status(401).json({ error: 'invalid_token' });
    }
    const user = usersById.get(record.userId);
    if (!user) return res.status(401).json({ error: 'invalid_token' });
    return res.json({
      sub: user.id,
      preferred_username: user.username,
      name: [user.firstName, user.middleName, user.lastName].filter(Boolean).join(' '),
      given_name: user.firstName,
      middle_name: user.middleName || undefined,
      family_name: user.lastName || undefined,
      email: user.primaryEmail,
      email_verified: user.primaryEmailVerified,
      vz_mail: user.vzMail,
      vz_mail_activated: user.vzMailActivated,
      one_time_username_eligible: user.oneTimeUsernameEligible,
      birthdate: user.birthDate,
      gender: user.gender,
    });
  };

  app.get(['/oauth/userinfo', '/userinfo', '/api/auth/oauth2/userinfo'], handleOidcUserinfo);
  app.post(['/oauth/userinfo', '/userinfo', '/api/auth/oauth2/userinfo'], handleOidcUserinfo);

  app.post('/oauth/revoke', (req, res) => {
    applyOidcCors(req, res, false);
    const rawToken = typeof (req.body as Record<string, unknown>)?.token === 'string'
      ? String((req.body as Record<string, unknown>).token).trim()
      : '';
    if (rawToken) {
      oauthAccessTokens.delete(sha256(rawToken));
    }
    return res.json({ ok: true });
  });

  const handleOidcLogout = (req: Request, res: Response) => {
    const token = extractSessionToken(req);
    if (token) {
      sessionsByHash.delete(sha256(token));
    }
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol;
    const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
    const issuer = process.env.APP_URL || `${proto}://${host}`;
    const rawRedirect =
      typeof req.query.post_logout_redirect_uri === 'string'
        ? req.query.post_logout_redirect_uri
        : typeof (req.body as Record<string, unknown>)?.post_logout_redirect_uri === 'string'
          ? String((req.body as Record<string, unknown>).post_logout_redirect_uri)
          : null;
    const safeTarget = resolveSafePostLogoutRedirect(
      rawRedirect,
      issuer,
      getRegisteredOAuthOriginsLocal(),
      { allowLocalhost: !IS_PROD }
    );
    res.setHeader(
      'Set-Cookie',
      'vz_session=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0'
    );
    return res.redirect(302, safeTarget);
  };

  app.get('/oauth/logout', handleOidcLogout);
  app.post('/oauth/logout', handleOidcLogout);

  // ==========================================================================
  // Internal Security Overview & OIDC Client Registry RPCs (mirrors CF Worker)
  // ==========================================================================
  app.post('/internal/v1/security/overview', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = (req.body ?? {}) as { userId?: string };
    if (!body.userId) return res.status(400).json({ ok: false, error: 'INVALID_USER' });
    const user = usersById.get(body.userId);
    if (!user) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
    const socialProviders = user.socialProviders.map((s) =>
      serializeSocialIdentityRow(
        { provider: s.provider, provider_email: s.email, linked_at: s.linkedAt },
        user.primaryEmail
      )
    );
    const serializeUserConnectedAppsLocal = (uid: string) => {
      const userMap = oauthConsentsByUser.get(uid);
      if (!userMap) return [];
      return Array.from(userMap.values())
        .sort((a, b) => b.grantedAt.localeCompare(a.grantedAt))
        .map((c) => {
          const client = oauthClientsStore.get(c.clientId);
          return serializeConnectedAppRow({
            client_id: c.clientId,
            scopes_json: JSON.stringify(c.scopes),
            granted_at: c.grantedAt,
            client_name: client?.name ?? null,
            service_domain: client?.domain ?? null,
            first_party: client ? (client.firstParty ? 1 : 0) : null,
          });
        });
    };

    const connectedApps = serializeUserConnectedAppsLocal(user.id);
    return res.json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        vz_mail: user.vzMail,
        vz_mail_activated: user.vzMailActivated ? 1 : 0,
        vz_mail_activated_at: user.vzMailActivatedAt,
        one_time_username_eligible: user.oneTimeUsernameEligible ? 1 : 0,
        one_time_username_claimed_at: user.oneTimeUsernameClaimedAt,
        primary_email: user.primaryEmail,
        primary_email_verified: user.primaryEmailVerified ? 1 : 0,
        password_enabled: user.passwordEnabled ? 1 : 0,
        recovery_email: user.recoveryEmail,
        recovery_email_verified: user.recoveryEmailVerified ? 1 : 0,
        phone_number: user.phoneNumber,
        phone_channel: user.phoneChannel,
        phone_verified: user.phoneVerified ? 1 : 0,
      },
      methods: getEnabled2faMethods(user).map((m) => ({
        id: `m_${m}`,
        method_type: m,
        label: m,
        enabled: 1,
        verified_at: user.createdAt,
        created_at: user.createdAt,
      })),
      retiredUsernames: [],
      socialProviders,
      socialIdentities: socialProviders,
      connectedApps,
      oauthConsents: connectedApps,
    });
  });

  app.post('/internal/v1/security/consent-revoke', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = (req.body ?? {}) as { userId?: string; clientId?: string };
    const cleanUserId = typeof body.userId === 'string' ? body.userId.trim() : '';
    const cleanClientId =
      typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
    if (!cleanUserId || !/^[a-z0-9][a-z0-9._-]{1,63}$/.test(cleanClientId)) {
      return res.status(400).json({ ok: false, error: 'INVALID_REQUEST' });
    }
    const userMap = oauthConsentsByUser.get(cleanUserId);
    if (userMap) {
      userMap.delete(cleanClientId);
    }
    const connectedApps = Array.from(userMap?.values() ?? [])
      .sort((a, b) => b.grantedAt.localeCompare(a.grantedAt))
      .map((c) => {
        const client = oauthClientsStore.get(c.clientId);
        return serializeConnectedAppRow({
          client_id: c.clientId,
          scopes_json: JSON.stringify(c.scopes),
          granted_at: c.grantedAt,
          client_name: client?.name ?? null,
          service_domain: client?.domain ?? null,
          first_party: client ? (client.firstParty ? 1 : 0) : null,
        });
      });
    return res.json({
      ok: true,
      revoked: true,
      clientId: cleanClientId,
      connectedApps,
      oauthConsents: connectedApps,
    });
  });

  app.post('/internal/v1/security/social-unlink', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = (req.body ?? {}) as { userId?: string; provider?: string };
    const provider = typeof body.provider === 'string' ? body.provider.trim().toLowerCase() : '';
    if (!body.userId || !isAnySocialProvider(provider)) {
      return res.status(400).json({ ok: false, error: 'INVALID_REQUEST' });
    }
    const user = usersById.get(body.userId);
    if (!user) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
    const remaining = user.socialProviders.filter((s) => s.provider !== provider);
    if (remaining.length === 0 && !user.passwordEnabled && !user.primaryEmailVerified) {
      return res.status(400).json({ ok: false, error: 'CANNOT_UNLINK_LAST_METHOD' });
    }
    user.socialProviders = remaining;
    const serialized = remaining.map((s) =>
      serializeSocialIdentityRow(
        { provider: s.provider, provider_email: s.email, linked_at: s.linkedAt },
        user.primaryEmail
      )
    );
    return res.json({
      ok: true,
      unlinked: provider,
      socialProviders: serialized,
      socialIdentities: serialized,
    });
  });

  app.get('/internal/v1/oauth-clients', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const firstPartyParam = String(req.query.firstParty ?? '');
    const ownerUserIdParam = String(req.query.ownerUserId ?? '').trim();
    const searchParam = String(req.query.search ?? '').trim().toLowerCase();

    const list = Array.from(oauthClientsStore.values())
      .filter((row) => {
        if (firstPartyParam === '1' || firstPartyParam === 'true') {
          if (!row.firstParty) return false;
        } else if (firstPartyParam === '0' || firstPartyParam === 'false') {
          if (row.firstParty) return false;
        }
        if (ownerUserIdParam && row.ownerUserId !== ownerUserIdParam) return false;
        if (
          searchParam &&
          !row.clientId.toLowerCase().includes(searchParam) &&
          !row.name.toLowerCase().includes(searchParam) &&
          !row.domain.toLowerCase().includes(searchParam)
        ) {
          return false;
        }
        return true;
      })
      .map(serializeLocalOAuthClient);

    res.setHeader('Cache-Control', 'no-store');
    return res.json({ ok: true, clients: list });
  });

  app.get('/internal/v1/oauth-clients/:clientId', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const cleanId = String(req.params.clientId ?? '').trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(cleanId)) {
      return res.status(400).json({ ok: false, error: 'INVALID_CLIENT_ID' });
    }
    const row = oauthClientsStore.get(cleanId);
    if (!row) return res.status(404).json({ ok: false, error: 'CLIENT_NOT_FOUND' });
    res.setHeader('Cache-Control', 'no-store');
    return res.json({ ok: true, client: serializeLocalOAuthClient(row) });
  });

  app.post('/internal/v1/oauth-clients/upsert', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = req.body as {
      clientId?: string;
      clientName?: string;
      serviceDomain?: string;
      descriptionId?: string;
      descriptionEn?: string;
      clientType?: 'public' | 'confidential';
      redirectUris?: string[];
      allowedScopes?: string[];
      firstParty?: boolean;
      ownerUserId?: string | null;
      generateSecret?: boolean;
      clientSecret?: string;
    };

    const validated = validateOAuthClientRegistration(body);
    if (!validated.valid) {
      return res.status(400).json({ ok: false, error: validated.reason });
    }
    const c = validated.client;
    const existing = oauthClientsStore.get(c.clientId);

    if (existing && c.ownerUserId && existing.ownerUserId !== c.ownerUserId) {
      return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    }

    let nextSecretHash: string | null = null;
    let issuedPlaintextSecret: string | undefined;

    if (c.clientType === 'confidential') {
      if (typeof body.clientSecret === 'string' && body.clientSecret.trim().length > 0) {
        const supplied = body.clientSecret.trim();
        if (supplied.length < 32) {
          return res.status(400).json({ ok: false, error: 'WEAK_CLIENT_SECRET' });
        }
        nextSecretHash = sha256(supplied);
      } else if (body.generateSecret === true || !existing?.clientSecretHash) {
        issuedPlaintextSecret = `vzcs_${base64UrlEncode(crypto.randomBytes(32))}`;
        nextSecretHash = sha256(issuedPlaintextSecret);
      } else {
        nextSecretHash = existing.clientSecretHash;
      }
    }

    const nowIso = new Date().toISOString();
    const record: OAuthClientStoreRecord = {
      clientId: c.clientId,
      name: c.clientName,
      domain: c.serviceDomain,
      description: { id: c.descriptionId, en: c.descriptionEn },
      clientType: c.clientType,
      clientSecretHash: nextSecretHash,
      redirectUris: c.redirectUris,
      allowedScopes: c.allowedScopes,
      firstParty: c.firstParty,
      ownerUserId: c.ownerUserId ?? existing?.ownerUserId ?? null,
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
    };
    oauthClientsStore.set(c.clientId, record);

    res.setHeader('Cache-Control', 'no-store');
    return res.status(existing ? 200 : 201).json({
      ok: true,
      created: !existing,
      client: serializeLocalOAuthClient(record),
      ...(issuedPlaintextSecret ? { clientSecret: issuedPlaintextSecret } : {}),
    });
  });

  app.post('/internal/v1/oauth-clients/rotate-secret', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = req.body as {
      clientId?: string;
      clientSecret?: string;
      upgradeToConfidential?: boolean;
      ownerUserId?: string;
    };
    const cleanId = typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(cleanId)) {
      return res.status(400).json({ ok: false, error: 'INVALID_CLIENT_ID' });
    }
    const existing = oauthClientsStore.get(cleanId);
    if (!existing) return res.status(404).json({ ok: false, error: 'CLIENT_NOT_FOUND' });
    if (body.ownerUserId && existing.ownerUserId !== body.ownerUserId) {
      return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    }
    if (existing.clientType !== 'confidential' && body.upgradeToConfidential !== true) {
      return res.status(400).json({ ok: false, error: 'CLIENT_NOT_CONFIDENTIAL' });
    }

    let newSecret: string;
    if (typeof body.clientSecret === 'string' && body.clientSecret.trim().length > 0) {
      if (body.clientSecret.trim().length < 32) {
        return res.status(400).json({ ok: false, error: 'WEAK_CLIENT_SECRET' });
      }
      newSecret = body.clientSecret.trim();
    } else {
      newSecret = `vzcs_${base64UrlEncode(crypto.randomBytes(32))}`;
    }

    const rotatedAt = new Date().toISOString();
    existing.clientType = 'confidential';
    existing.clientSecretHash = sha256(newSecret);
    existing.updatedAt = rotatedAt;

    res.setHeader('Cache-Control', 'no-store');
    return res.json({
      ok: true,
      clientId: cleanId,
      clientType: 'confidential',
      clientSecret: newSecret,
      rotatedAt,
    });
  });

  app.post('/internal/v1/oauth-clients/delete', (req, res) => {
    if (!verifyInternalRpc(req)) return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
    const body = req.body as {
      clientId?: string;
      force?: boolean;
      ownerUserId?: string;
    };
    const cleanId = typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(cleanId)) {
      return res.status(400).json({ ok: false, error: 'INVALID_CLIENT_ID' });
    }
    if (PROTECTED_CORE_OAUTH_CLIENT_IDS.includes(cleanId) && body.force !== true) {
      return res.status(400).json({ ok: false, error: 'CORE_CLIENT_PROTECTED' });
    }
    const existing = oauthClientsStore.get(cleanId);
    if (!existing) return res.status(404).json({ ok: false, error: 'CLIENT_NOT_FOUND' });
    if (body.ownerUserId && existing.ownerUserId !== body.ownerUserId) {
      return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
    }
    oauthClientsStore.delete(cleanId);
    res.setHeader('Cache-Control', 'no-store');
    return res.json({ ok: true, deleted: true, clientId: cleanId });
  });

  // ==========================================================================
  // Vite Middleware (dev) or Static Dist (production)
  // ==========================================================================
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VZ Accounts server running on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
