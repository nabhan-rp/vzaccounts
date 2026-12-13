/**
 * Production Cloudflare Worker for VZ Accounts (accounts.vz.gay)
 *
 * Architecture:
 * - Isolated D1 (`AUTH_DB`) for permanent identity, 2FA methods, social links, & OIDC clients
 * - Cloudflare KV (`SESSION_KV`) for high-throughput sessions, OTPs, PKCE auth codes, & rate limits
 * - Cloudflare Workers Service Bindings:
 *   - `VZMAIL`: provisions @imy.li onboarding transit & dispatches outbound verification emails
 *   - `VZDASHBOARD` (myaccount.vz.gay): prepared RPC/fetch bridge for Microsoft My Sign-Ins style management
 *   - `VZPROFILE` (profile.vz.gay): prepared RPC/fetch bridge for public profile identity sync
 * - Full OIDC 1.0 + OAuth 2.1 PKCE Provider (`/.well-known/openid-configuration`, `/oauth/*`)
 * - Social Login: Google OAuth 2.0 + Legacy Auth0 OIDC Social Bridge
 * - Free-Tier Phone 2FA Channels: Telegram Bot API, WhatsApp Cloud API, & configurable SMS gateway
 */

import type {
  CfD1Database,
  CfExecutionContext,
  CfFetcher,
  CfKVNamespace,
  CfR2Bucket,
  CfScheduledController,
  CfSendEmail,
} from './cf-types';
import {
  PROTECTED_CORE_OAUTH_CLIENT_IDS,
  VZ_ECOSYSTEM_OAUTH_CLIENTS,
  appendSocialLinkResultParams,
  base64UrlEncode,
  buildOidcCorsHeaders,
  buildTotpOtpauthUri,
  constantTimeEqualString,
  evaluateLogin2faPolicy,
  evaluateOAuthTokenClientAuth,
  evaluateOneTimeUsernameClaim,
  evaluatePasswordStrength,
  extractOriginFromUri,
  generateBase32Secret,
  generateRecoveryPhrase,
  generateUsernameSuggestions,
  isTrustedOidcOrigin,
  isValidExternalEmail,
  normalizeRecoveryPhrase,
  parseOidcPrivateJwk,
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
  verifyTotpCode,
  type PhoneChannel,
  type TwoFactorMethodType,
  type VzOAuthClient,
} from '../src/lib/authCore';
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
} from '../src/lib/socialOAuth';
import {
  hashRecoveryPhraseWords,
  pickRecoveryChallengeIndices,
  verifyRecoveryPhraseWordHashes,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
  type WebAuthnAssertionPayload,
  type WebAuthnRegistrationPayload,
} from '../src/lib/webauthn';

export interface Env extends SocialEnvSource {
  ASSETS: CfFetcher;
  AUTH_DB: CfD1Database;
  SESSION_KV: CfKVNamespace;
  SEND_EMAIL: CfSendEmail;
  AVATARS_R2?: CfR2Bucket;

  // Workers Service Bindings
  // VZMAIL is strictly for `@imy.li` user mailbox onboarding (not verification email dispatch)
  VZMAIL?: CfFetcher;
  VZDASHBOARD?: CfFetcher;
  VZPROFILE?: CfFetcher;

  // Public Vars
  APP_URL: string;
  PRIMARY_MAIL_DOMAIN: string;
  VZ_PORTAL_URL: string;
  VZ_MAIL_URL: string;
  VZ_DASHBOARD_URL: string;
  VZ_PROFILE_URL: string;
  MAIL_FROM?: string;
  VITE_TURNSTILE_SITE_KEY?: string;

  // Core & Messaging Secrets (OAuth provider secrets inherited from SocialEnvSource)
  SESSION_SECRET?: string;
  OIDC_PRIVATE_JWK?: string;
  INTERNAL_RPC_SECRET?: string;
  TURNSTILE_SECRET_KEY?: string;
  AUTH0_CLIENT_SECRET?: string;
  TELEGRAM_BOT_TOKEN?: string;
  WHATSAPP_CLOUD_TOKEN?: string;
  WHATSAPP_PHONE_NUMBER_ID?: string;
  SMS_GATEWAY_URL?: string;
  SMS_GATEWAY_API_KEY?: string;
}

async function derivePkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

function buildOAuthPopupCallbackResponse(
  issuer: string,
  provider: OAuthSocialProvider,
  sessionToken?: string,
  errorCode?: string
): Response {
  const safeProvider = provider;
  const safeError = errorCode ? errorCode.replace(/[^a-zA-Z0-9_]/g, '') : '';
  const payloadJson = safeError
    ? JSON.stringify({ type: 'VZ_OAUTH_ERROR', provider: safeProvider, error: safeError })
    : JSON.stringify({ type: 'VZ_OAUTH_SUCCESS', provider: safeProvider });
  const fallbackUrl = safeError ? `${issuer}/?error=${encodeURIComponent(safeError)}` : `${issuer}/`;

  const html = `<!doctype html>
<html lang="id">
<head><meta charset="utf-8"><title>Akun VZ</title></head>
<body style="font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#F0F4F9;color:#1F1F1F;margin:0;">
  <p style="font-size:14px;">${safeError ? 'Gagal menyelesaikan proses masuk.' : 'Berhasil masuk. Mengalihkan ke Akun VZ...'}</p>
  <script>
    (function () {
      var payload = ${payloadJson};
      if (window.opener && !window.opener.closed) {
        try {
          window.opener.postMessage(payload, window.location.origin);
        } catch (e) {}
        window.close();
      } else {
        window.location.replace(${JSON.stringify(fallbackUrl)});
      }
    })();
  </script>
</body>
</html>`;

  const headers: Record<string, string> = {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
  };
  if (sessionToken) {
    headers['Set-Cookie'] = buildSessionCookie(sessionToken);
  }
  return new Response(html, { status: 200, headers });
}

function buildSocialCallbackResponse(params: {
  issuer: string;
  provider: SocialProvider;
  returnTo?: string | null;
  sessionToken?: string;
  linked?: boolean;
  errorCode?: string;
}): Response {
  const { issuer, provider, returnTo, sessionToken, linked, errorCode } = params;
  if (returnTo) {
    const location =
      linked || errorCode
        ? appendSocialLinkResultParams(returnTo, { provider, linked, error: errorCode })
        : returnTo;
    const headers: Record<string, string> = {
      Location: location,
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
    };
    if (sessionToken) {
      headers['Set-Cookie'] = buildSessionCookie(sessionToken);
    }
    return new Response(null, { status: 302, headers });
  }

  if (isOAuthSocialProvider(provider)) {
    return buildOAuthPopupCallbackResponse(issuer, provider, sessionToken, errorCode);
  }

  const fallbackLocation = errorCode
    ? `${issuer}/?error=${encodeURIComponent(errorCode.replace(/[^a-zA-Z0-9_]/g, '') || 'legacy_login_failed')}`
    : `${issuer}/`;
  const headers: Record<string, string> = {
    Location: fallbackLocation,
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
  };
  if (sessionToken) {
    headers['Set-Cookie'] = buildSessionCookie(sessionToken);
  }
  return new Response(null, { status: 302, headers });
}

async function linkSocialIdentityToUser(
  env: Env,
  params: {
    userId: string;
    provider: SocialProvider;
    providerSub: string;
    email: string;
  }
): Promise<{ ok: true } | { ok: false; error: string }> {
  const normalizedEmail = params.email.trim().toLowerCase();
  const targetUser = await env.AUTH_DB.prepare(
    `SELECT id FROM users WHERE id = ? AND status = 'active' LIMIT 1`
  )
    .bind(params.userId)
    .first<{ id: string }>();
  if (!targetUser) {
    return { ok: false, error: 'UNAUTHORIZED' };
  }

  const existing = await env.AUTH_DB.prepare(
    `SELECT id, user_id FROM social_identities WHERE provider = ? AND provider_sub = ? LIMIT 1`
  )
    .bind(params.provider, params.providerSub)
    .first<{ id: string; user_id: string }>();

  if (existing) {
    if (existing.user_id !== params.userId) {
      return { ok: false, error: 'SOCIAL_ALREADY_LINKED' };
    }
    await env.AUTH_DB.prepare(
      `UPDATE social_identities SET provider_email = ? WHERE id = ?`
    )
      .bind(normalizedEmail, existing.id)
      .run();
    return { ok: true };
  }

  await env.AUTH_DB.prepare(
    `INSERT INTO social_identities (id, user_id, provider, provider_sub, provider_email)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(`soc_${randomToken(12)}`, params.userId, params.provider, params.providerSub, normalizedEmail)
    .run();

  try {
    await env.AUTH_DB.prepare(
      `INSERT INTO audit_events (id, user_id, event_type, user_agent)
       VALUES (?, ?, ?, ?)`
    )
      .bind(`aud_${randomToken(12)}`, params.userId, `social_linked:${params.provider}`, 'oauth-link')
      .run();
  } catch {
    // Non-blocking audit write
  }

  return { ok: true };
}

async function upsertSocialUserAndIssueSession(
  env: Env,
  ctx: CfExecutionContext,
  params: {
    provider: SocialProvider;
    providerSub: string;
    email: string;
    firstName?: string;
    lastName?: string;
    preferredHandle?: string;
    birthDate?: string;
    gender?: 'female' | 'male' | 'prefer_not_to_say';
    birthPlace?: string;
  }
): Promise<{
  sessionToken: string;
  user: {
    id: string;
    username: string;
    vzMail: string;
    primaryEmail: string;
    firstName: string;
    lastName: string;
  };
}> {
  const normalizedEmail = params.email.trim().toLowerCase();

  // 1. Check existing social_identities link first
  let user = await env.AUTH_DB.prepare(
    `SELECT u.id, u.username, u.vz_mail, u.primary_email, u.first_name, u.last_name,
            u.birth_date, u.gender, u.birth_place
     FROM social_identities s
     JOIN users u ON u.id = s.user_id
     WHERE s.provider = ? AND s.provider_sub = ? LIMIT 1`
  )
    .bind(params.provider, params.providerSub)
    .first<{
      id: string;
      username: string;
      vz_mail: string;
      primary_email: string;
      first_name: string;
      last_name: string | null;
      birth_date?: string;
      gender?: string;
      birth_place?: string | null;
    }>();

  // 2. Otherwise match by verified primary email
  if (!user) {
    user = await env.AUTH_DB.prepare(
      `SELECT id, username, vz_mail, primary_email, first_name, last_name,
              birth_date, gender, birth_place
       FROM users WHERE primary_email = ? LIMIT 1`
    )
      .bind(normalizedEmail)
      .first<{
        id: string;
        username: string;
        vz_mail: string;
        primary_email: string;
        first_name: string;
        last_name: string | null;
        birth_date?: string;
        gender?: string;
        birth_place?: string | null;
      }>();
  }

  // 3. Provision a fresh VZ Account if not found
  if (!user) {
    const rawHandle = sanitizeUsername(
      params.preferredHandle || normalizedEmail.split('@')[0] || 'vzuser'
    ).replace(/[^a-z0-9._-]/g, '');
    let candidate = validateUsername(rawHandle).valid ? rawHandle : `vz${generateNumericOtp(6)}`;
    const existingHandle = await env.AUTH_DB.prepare(
      `SELECT id FROM users WHERE username = ? LIMIT 1`
    )
      .bind(candidate)
      .first();
    const retiredHandle = await env.AUTH_DB.prepare(
      `SELECT username FROM retired_usernames WHERE username = ? LIMIT 1`
    )
      .bind(candidate)
      .first();
    if (existingHandle || retiredHandle) {
      candidate = `${candidate.slice(0, 24)}${generateNumericOtp(4)}`;
    }
    const userId = `vzu_${randomToken(16)}`;
    const vzMail = `${candidate}@${env.PRIMARY_MAIL_DOMAIN || 'imy.li'}`;
    const firstName = (params.firstName || candidate).trim().slice(0, 64) || candidate;
    const lastName = params.lastName?.trim().slice(0, 64) || null;
    const birthDate = params.birthDate || '2000-01-01';
    const gender = params.gender || 'prefer_not_to_say';
    const birthPlace = params.birthPlace?.trim().slice(0, 80) || null;

    await env.AUTH_DB.prepare(
      `INSERT INTO users (
        id, username, vz_mail, primary_email, primary_email_verified,
        first_name, last_name, birth_place, birth_date, gender, account_type,
        password_enabled, recovery_email, recovery_email_verified,
        vz_mail_activated, one_time_username_eligible
      ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 'personal', 0, ?, 1, 0, 1)`
    )
      .bind(
        userId,
        candidate,
        vzMail,
        normalizedEmail,
        firstName,
        lastName,
        birthPlace,
        birthDate,
        gender,
        normalizedEmail
      )
      .run();

    user = {
      id: userId,
      username: candidate,
      vz_mail: vzMail,
      primary_email: normalizedEmail,
      first_name: firstName,
      last_name: lastName,
      birth_date: birthDate,
      gender,
      birth_place: birthPlace,
    };
    // Do NOT auto-provision VZ Mail for social signups: handle is reserved only until user opts in.
  } else if (params.birthDate || params.gender || params.birthPlace) {
    // Backfill demographic fields if the existing account still has default placeholders
    const nextBirthDate =
      user.birth_date === '2000-01-01' && params.birthDate ? params.birthDate : user.birth_date || '2000-01-01';
    const nextGender =
      (!user.gender || user.gender === 'prefer_not_to_say') && params.gender
        ? params.gender
        : user.gender || 'prefer_not_to_say';
    const nextBirthPlace =
      !user.birth_place && params.birthPlace ? params.birthPlace.trim().slice(0, 80) : user.birth_place ?? null;
    if (
      nextBirthDate !== user.birth_date ||
      nextGender !== user.gender ||
      nextBirthPlace !== (user.birth_place ?? null)
    ) {
      await env.AUTH_DB.prepare(
        `UPDATE users
         SET birth_date = ?, gender = ?, birth_place = ?, updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
        .bind(nextBirthDate, nextGender, nextBirthPlace, user.id)
        .run();
    }
  }

  await env.AUTH_DB.prepare(
    `INSERT OR IGNORE INTO social_identities (id, user_id, provider, provider_sub, provider_email)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(`soc_${randomToken(12)}`, user.id, params.provider, params.providerSub, normalizedEmail)
    .run();

  const sessionToken = randomToken(32);
  await env.SESSION_KV.put(
    `sess:${await sha256Hex(sessionToken)}`,
    JSON.stringify({
      userId: user.id,
      username: user.username,
      vzMail: user.vz_mail,
      amr: [`social_${params.provider}`],
      createdAt: Date.now(),
      expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
    }),
    { expirationTtl: 60 * 60 * 24 * 14 }
  );

  return {
    sessionToken,
    user: {
      id: user.id,
      username: user.username,
      vzMail: user.vz_mail,
      primaryEmail: user.primary_email,
      firstName: user.first_name,
      lastName: user.last_name || '',
    },
  };
}

const SECURITY_HEADERS: Record<string, string> = {
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
      ...(extraHeaders ?? {}),
    },
  });
}

function randomToken(byteLength = 32): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return base64UrlEncode(bytes);
}

function generateNumericOtp(digits = 6): string {
  const arr = crypto.getRandomValues(new Uint32Array(1));
  return String(arr[0] % 10 ** digits).padStart(digits, '0');
}

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hashPasswordWorker(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return `pbkdf2_sha256$100000$${base64UrlEncode(salt)}$${base64UrlEncode(new Uint8Array(derived))}`;
}

async function verifyPasswordWorker(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number(parts[1]);
  if (!Number.isFinite(iterations) || iterations < 10000) return false;
  const salt = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/')), (c) =>
    c.charCodeAt(0)
  );
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256
  );
  const computed = base64UrlEncode(new Uint8Array(derived));
  return constantTimeEqualString(computed, parts[3]);
}

async function checkRateLimit(
  kv: CfKVNamespace,
  key: string,
  maxRequests: number,
  windowSeconds: number
): Promise<boolean> {
  const rlKey = `rl:${key}`;
  const currentRaw = await kv.get(rlKey);
  const current = currentRaw ? Number(currentRaw) : 0;
  if (current >= maxRequests) return false;
  await kv.put(rlKey, String(current + 1), { expirationTtl: windowSeconds });
  return true;
}

async function verifyTurnstile(env: Env, token: string | undefined, ip: string | null): Promise<boolean> {
  if (!env.TURNSTILE_SECRET_KEY) return true;
  if (!token) return false;
  const form = new URLSearchParams();
  form.set('secret', env.TURNSTILE_SECRET_KEY);
  form.set('response', token);
  if (ip) form.set('remoteip', ip);
  const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: form,
  });
  if (!resp.ok) return false;
  const parsed = (await resp.json()) as { success?: boolean };
  return parsed.success === true;
}

const DEFAULT_SECURITY_MAIL_FROM = 'security@noreply.vz.gay';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Dispatches transactional verification & security emails exclusively through
 * Cloudflare Email Sending (`env.SEND_EMAIL` on Workers Paid) using `security@noreply.vz.gay`.
 * Keeps apex `vz.gay` free for Spaceship registrar mailbox and `@imy.li` strictly for user mailboxes.
 */
async function dispatchVerificationEmail(
  env: Env,
  toEmail: string,
  subject: string,
  textBody: string,
  otpCode?: string
): Promise<boolean> {
  if (!env.SEND_EMAIL) return false;
  const from = env.MAIL_FROM || DEFAULT_SECURITY_MAIL_FROM;
  const safeBody = escapeHtml(textBody).replace(/\n/g, '<br/>');
  const htmlBody = `<!doctype html><html><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#F0F4F9;padding:24px;color:#1F1F1F;"><div style="max-width:520px;margin:0 auto;background:#FFFFFF;border-radius:16px;padding:28px;"><h2 style="margin:0 0 12px;font-size:20px;color:#1F1F1F;">${escapeHtml(subject)}</h2>${
    otpCode
      ? `<div style="margin:16px 0;padding:14px 18px;background:#F5F9FF;border:1px solid #D3E3FD;border-radius:10px;font-family:monospace;font-size:24px;font-weight:700;letter-spacing:6px;color:#0B57D0;text-align:center;">${escapeHtml(otpCode)}</div>`
      : ''
  }<p style="margin:0;font-size:14px;line-height:1.6;color:#444746;">${safeBody}</p><hr style="margin:20px 0;border:none;border-top:1px solid #E0E2E0;"/><p style="margin:0;font-size:12px;color:#747775;">Akun VZ · Email otomatis dari ${escapeHtml(from)}. Jangan balas pesan ini.</p></div></body></html>`;

  try {
    await env.SEND_EMAIL.send({
      from,
      to: toEmail,
      subject,
      text: textBody,
      html: htmlBody,
    });
    return true;
  } catch {
    return false;
  }
}

async function dispatchPhoneOtp(
  env: Env,
  channel: PhoneChannel,
  destination: string,
  code: string
): Promise<boolean> {
  const message = `Kode verifikasi Akun VZ Anda: ${code}. Berlaku 10 menit. Jangan bagikan kode ini kepada siapa pun.`;

  if (channel === 'telegram' && env.TELEGRAM_BOT_TOKEN) {
    const resp = await fetch(
      `https://api.telegram.org/bot${encodeURIComponent(env.TELEGRAM_BOT_TOKEN)}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: destination, text: message }),
      }
    );
    return resp.ok;
  }

  if (channel === 'whatsapp' && env.WHATSAPP_CLOUD_TOKEN && env.WHATSAPP_PHONE_NUMBER_ID) {
    const phoneDigits = destination.replace(/[^0-9]/g, '');
    const resp = await fetch(
      `https://graph.facebook.com/v21.0/${encodeURIComponent(env.WHATSAPP_PHONE_NUMBER_ID)}/messages`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env.WHATSAPP_CLOUD_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          to: phoneDigits,
          type: 'text',
          text: { body: message },
        }),
      }
    );
    return resp.ok;
  }

  if (channel === 'sms' && env.SMS_GATEWAY_URL && env.SMS_GATEWAY_API_KEY) {
    const resp = await fetch(env.SMS_GATEWAY_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.SMS_GATEWAY_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ phone: destination, message, key: env.SMS_GATEWAY_API_KEY }),
    });
    return resp.ok;
  }

  return false;
}

function isSafeHttpsGatewayUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl?.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

async function dispatchVoiceOtp(
  env: Env,
  destination: string,
  code: string
): Promise<boolean> {
  const gatewayUrl = isSafeHttpsGatewayUrl(env.VOICE_OTP_GATEWAY_URL);
  const apiKey = env.VOICE_OTP_API_KEY?.trim();
  if (!gatewayUrl || !apiKey) return false;
  const spacedCode = code.split('').join(' ');
  const spokenText = `Kode verifikasi Akun VZ Anda adalah ${spacedCode}. Sekali lagi, ${spacedCode}.`;
  try {
    const resp = await fetch(gatewayUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        phone: destination,
        code,
        language: 'id-ID',
        spoken_text: spokenText,
      }),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

async function dispatchMissedCall(
  env: Env,
  destination: string
): Promise<{ ok: true; expectedDigits: string; maskedCallerPrefix: string } | { ok: false }> {
  const gatewayUrl = isSafeHttpsGatewayUrl(env.MISSED_CALL_GATEWAY_URL);
  const apiKey = env.MISSED_CALL_API_KEY?.trim();
  if (!gatewayUrl || !apiKey) return { ok: false };
  try {
    const resp = await fetch(gatewayUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        phone: destination,
        msisdn: destination.replace(/^\+/, ''),
        gateway: 'missed_call',
      }),
    });
    if (!resp.ok) return { ok: false };
    const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
    const rawToken =
      (typeof data.expected_digits === 'string' && data.expected_digits) ||
      (typeof data.expectedDigits === 'string' && data.expectedDigits) ||
      (typeof data.token === 'string' && data.token) ||
      (typeof data.code === 'string' && data.code) ||
      (typeof data.caller_id === 'string' && data.caller_id) ||
      (typeof data.callerId === 'string' && data.callerId) ||
      '';
    const digitsOnly = rawToken.replace(/[^0-9]/g, '');
    if (digitsOnly.length < 4) return { ok: false };
    const expectedDigits =
      digitsOnly.length <= 6 ? digitsOnly : digitsOnly.slice(-4);
    const callerRaw =
      (typeof data.caller_id === 'string' && data.caller_id) ||
      (typeof data.callerId === 'string' && data.callerId) ||
      (typeof data.token === 'string' && data.token.length > 6 ? data.token : '');
    const maskedCallerPrefix =
      callerRaw && callerRaw.length > expectedDigits.length
        ? `${callerRaw.slice(0, callerRaw.length - expectedDigits.length)}${'•'.repeat(expectedDigits.length)}`
        : `${'•'.repeat(Math.max(4, expectedDigits.length))}`;
    return { ok: true, expectedDigits, maskedCallerPrefix };
  } catch {
    return { ok: false };
  }
}

function normalizeStoredPhoneChannel(channel: string | undefined): PhoneChannel {
  if (channel === 'whatsapp' || channel === 'telegram' || channel === 'sms') {
    return channel;
  }
  return 'sms';
}

function extractWebhookSecretFromHeaders(request: Request): string {
  const authHeader = request.headers.get('Authorization') || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return (request.headers.get('X-Webhook-Secret') || '').trim();
}

function maskPhoneWorker(phone: string): string {
  if (phone.length <= 6) return phone;
  return `${phone.slice(0, 4)}••••${phone.slice(-3)}`;
}

function maskEmailWorker(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return email;
  const shown = local.length <= 2 ? local[0] : `${local.slice(0, 2)}•••`;
  return `${shown}@${domain}`;
}

async function loadPublicUserById(
  env: Env,
  userId: string
): Promise<Record<string, unknown> | null> {
  const row = await env.AUTH_DB.prepare(
    `SELECT id, username, vz_mail, vz_mail_activated, vz_mail_activated_at,
            one_time_username_eligible, one_time_username_claimed_at,
            primary_email, primary_email_verified,
            first_name, middle_name, last_name, birth_place, birth_date,
            gender, custom_gender, account_type, password_enabled,
            recovery_email, recovery_email_verified,
            phone_number, phone_channel, phone_verified, created_at
     FROM users WHERE id = ? AND status = 'active' LIMIT 1`
  )
    .bind(userId)
    .first<Record<string, string | number | null>>();
  if (!row) return null;

  const methodsRes = await env.AUTH_DB.prepare(
    `SELECT id, method_type, label, credential_id, enabled, created_at
     FROM user_2fa_methods WHERE user_id = ? AND enabled = 1`
  )
    .bind(userId)
    .all<{
      id: string;
      method_type: TwoFactorMethodType;
      label: string;
      credential_id: string | null;
      enabled: number;
      created_at: string;
    }>();

  const socialRes = await env.AUTH_DB.prepare(
    `SELECT provider, provider_email, linked_at
     FROM social_identities WHERE user_id = ?`
  )
    .bind(userId)
    .all<{ provider: string; provider_email: string | null; linked_at: string }>();

  const methods = methodsRes.results ?? [];
  const enabled2faMethods = Array.from(new Set(methods.map((m) => m.method_type)));
  const passkeys = methods
    .filter((m) => m.method_type === 'passkey')
    .map((m) => ({
      id: m.id,
      label: m.label,
      credentialId: m.credential_id ?? '',
      createdAt: m.created_at,
    }));

  const firstName = String(row.first_name ?? '');
  const middleName = String(row.middle_name ?? '');
  const lastName = String(row.last_name ?? '');

  return {
    id: String(row.id),
    username: String(row.username),
    vzMail: String(row.vz_mail),
    vzMailActivated: Boolean(row.vz_mail_activated),
    vzMailActivatedAt: row.vz_mail_activated_at ? String(row.vz_mail_activated_at) : null,
    oneTimeUsernameEligible: Boolean(row.one_time_username_eligible),
    oneTimeUsernameClaimedAt: row.one_time_username_claimed_at
      ? String(row.one_time_username_claimed_at)
      : null,
    primaryEmail: String(row.primary_email),
    primaryEmailVerified: Boolean(row.primary_email_verified),
    firstName,
    middleName,
    lastName,
    fullName: [firstName, middleName, lastName].filter(Boolean).join(' '),
    birthPlace: String(row.birth_place ?? ''),
    birthDate: String(row.birth_date ?? '2000-01-01'),
    gender: String(row.gender ?? 'prefer_not_to_say'),
    customGender: String(row.custom_gender ?? ''),
    accountType: String(row.account_type ?? 'personal'),
    passwordEnabled: Boolean(row.password_enabled),
    recoveryEmail: row.recovery_email ? String(row.recovery_email) : null,
    recoveryEmailVerified: Boolean(row.recovery_email_verified),
    phoneNumber: row.phone_number ? String(row.phone_number) : null,
    phoneChannel: String(row.phone_channel ?? 'telegram'),
    phoneVerified: Boolean(row.phone_verified),
    totpEnabled: enabled2faMethods.includes('totp'),
    recoveryPhraseEnabled: enabled2faMethods.includes('recovery_phrase'),
    passkeys,
    enabled2faMethods,
    socialProviders: (socialRes.results ?? []).map((s) => ({
      provider: s.provider,
      email: s.provider_email ?? String(row.primary_email),
      linkedAt: s.linked_at,
    })),
    createdAt: String(row.created_at ?? new Date().toISOString()),
  };
}

async function notifyVzMailProvision(env: Env, username: string): Promise<void> {
  if (!env.VZMAIL) return;
  try {
    await env.VZMAIL.fetch('https://mail.vz.gay/api/mail/seed-transit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username }),
    });
  } catch {
    // Non-blocking best-effort onboarding trigger
  }
}

type PublicJwkWithKid = JsonWebKey & { kid?: string };

const OIDC_FALLBACK_JWK_KV_KEY = 'oidc_fallback_jwk:v1';

async function importEcP256SigningKey(
  jwk: JsonWebKey,
  kid = 'vzaccounts-es256-1'
): Promise<{ privateKey: CryptoKey; publicJwk: PublicJwkWithKid }> {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const { d: _d, key_ops: _ops, ext: _ext, ...pub } = jwk;
  return {
    privateKey,
    publicJwk: { ...pub, use: 'sig', alg: 'ES256', kid },
  };
}

async function loadSigningKey(env: Env): Promise<{ privateKey: CryptoKey; publicJwk: PublicJwkWithKid }> {
  const envJwk = parseOidcPrivateJwk(env.OIDC_PRIVATE_JWK);
  if (envJwk) {
    try {
      return await importEcP256SigningKey(envJwk, 'vzaccounts-es256-1');
    } catch {
      // Fall through to KV-backed stable fallback key instead of throwing Error 1101
    }
  }

  try {
    const storedRaw = await env.SESSION_KV.get(OIDC_FALLBACK_JWK_KV_KEY);
    const storedJwk = parseOidcPrivateJwk(storedRaw ?? undefined);
    if (storedJwk) {
      return await importEcP256SigningKey(storedJwk, 'vzaccounts-es256-kv1');
    }
  } catch {
    // Proceed to generate a fresh stable key
  }

  const generated = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const privateJwk = (await crypto.subtle.exportKey('jwk', generated.privateKey)) as JsonWebKey;
  const publicJwk = (await crypto.subtle.exportKey('jwk', generated.publicKey)) as JsonWebKey;
  try {
    await env.SESSION_KV.put(OIDC_FALLBACK_JWK_KV_KEY, JSON.stringify(privateJwk));
  } catch {
    // Non-fatal if KV write is unavailable
  }
  return {
    privateKey: generated.privateKey,
    publicJwk: { ...publicJwk, use: 'sig', alg: 'ES256', kid: 'vzaccounts-es256-kv1' },
  };
}

async function loadRegisteredOAuthOrigins(env: Env): Promise<Set<string>> {
  const origins = new Set<string>();
  for (const client of VZ_ECOSYSTEM_OAUTH_CLIENTS) {
    for (const uri of client.redirectUris) {
      const origin = extractOriginFromUri(uri);
      if (origin) origins.add(origin);
    }
  }
  try {
    const rows = await env.AUTH_DB.prepare(
      `SELECT redirect_uris_json FROM oauth_clients LIMIT 500`
    ).all<{ redirect_uris_json: string }>();
    for (const row of rows.results ?? []) {
      try {
        const parsed = JSON.parse(row.redirect_uris_json);
        if (Array.isArray(parsed)) {
          for (const uri of parsed) {
            if (typeof uri === 'string') {
              const origin = extractOriginFromUri(uri);
              if (origin) origins.add(origin);
            }
          }
        }
      } catch {
        // Skip malformed row
      }
    }
  } catch {
    // Static registry origins remain available
  }
  return origins;
}

async function resolveWorkerOidcCors(
  request: Request,
  env: Env,
  publicMetadata = false
): Promise<Record<string, string>> {
  const origin = request.headers.get('Origin');
  if (publicMetadata) {
    return buildOidcCorsHeaders({ origin, publicMetadata: true });
  }
  if (!origin) {
    return { Vary: 'Origin' };
  }
  if (isTrustedOidcOrigin(origin)) {
    return buildOidcCorsHeaders({ origin });
  }
  const registeredOrigins = await loadRegisteredOAuthOrigins(env);
  return buildOidcCorsHeaders({ origin, extraAllowedOrigins: registeredOrigins });
}

async function signJwtEs256(env: Env, payload: Record<string, unknown>): Promise<string> {
  const { privateKey, publicJwk } = await loadSigningKey(env);
  const header = { alg: 'ES256', typ: 'JWT', kid: publicJwk.kid ?? 'vzaccounts-es256-1' };
  const enc = new TextEncoder();
  const h64 = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const p64 = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const signingInput = `${h64}.${p64}`;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    enc.encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

interface SessionPayload {
  userId: string;
  username: string;
  vzMail: string;
  amr: string[];
  createdAt: number;
  expiresAt: number;
}

function readSessionToken(request: Request): string | null {
  const authHeader = request.headers.get('Authorization');
  if (authHeader?.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookieHeader = request.headers.get('Cookie') ?? '';
  const match = cookieHeader.match(/(?:^|;\s*)vz_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

function buildSessionCookie(token: string, maxAgeSeconds = 60 * 60 * 24 * 14): string {
  return `vz_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

function verifyInternalBindingAuth(request: Request, env: Env): boolean {
  if (!env.INTERNAL_RPC_SECRET) return false;
  const header =
    request.headers.get('X-VZ-Internal-Secret') ??
    request.headers.get('X-VZ-Service-Secret') ??
    '';
  return constantTimeEqualString(header, env.INTERNAL_RPC_SECRET);
}

function verifySameOriginMutation(request: Request, issuer: string): boolean {
  const authHeader = request.headers.get('Authorization') ?? '';
  if (authHeader.startsWith('Bearer ')) return true;
  const origin = request.headers.get('Origin');
  if (origin) {
    return origin === issuer;
  }
  const secFetchSite = request.headers.get('Sec-Fetch-Site');
  if (secFetchSite === 'same-origin') return true;
  const xrw = request.headers.get('X-Requested-With');
  return xrw === 'VZAccounts' || xrw === 'XMLHttpRequest';
}

interface ResolvedOAuthClient extends VzOAuthClient {
  clientSecretHash: string | null;
}

interface OAuthClientDbRow {
  client_id: string;
  client_name: string;
  service_domain: string;
  description_id: string;
  description_en: string;
  client_type: 'public' | 'confidential';
  client_secret_hash: string | null;
  redirect_uris_json: string;
  allowed_scopes_json: string;
  first_party: number;
  owner_user_id?: string | null;
  created_at?: string;
  updated_at?: string;
}

function serializeOAuthClientAdminRow(row: OAuthClientDbRow) {
  let redirectUris: string[] = [];
  let allowedScopes: string[] = ['openid', 'profile', 'email'];
  try {
    const parsedUris = JSON.parse(row.redirect_uris_json);
    if (Array.isArray(parsedUris)) {
      redirectUris = parsedUris.filter((u): u is string => typeof u === 'string');
    }
  } catch {
    redirectUris = [];
  }
  try {
    const parsedScopes = JSON.parse(row.allowed_scopes_json);
    if (Array.isArray(parsedScopes)) {
      allowedScopes = parsedScopes.filter((s): s is string => typeof s === 'string');
    }
  } catch {
    allowedScopes = ['openid', 'profile', 'email'];
  }
  return {
    clientId: row.client_id,
    clientName: row.client_name,
    serviceDomain: row.service_domain,
    descriptionId: row.description_id,
    descriptionEn: row.description_en,
    clientType: row.client_type === 'confidential' ? ('confidential' as const) : ('public' as const),
    hasClientSecret: Boolean(row.client_secret_hash && row.client_secret_hash.trim().length > 0),
    redirectUris,
    allowedScopes,
    firstParty: Boolean(row.first_party),
    ownerUserId: row.owner_user_id ?? null,
    createdAt: row.created_at ?? null,
    updatedAt: row.updated_at ?? row.created_at ?? null,
  };
}

async function loadOAuthClientById(
  env: Env,
  clientId: string
): Promise<ResolvedOAuthClient | null> {
  if (!clientId) return null;
  try {
    const row = await env.AUTH_DB.prepare(
      `SELECT client_id, client_name, service_domain, description_id, description_en,
              client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json, first_party
       FROM oauth_clients WHERE client_id = ? LIMIT 1`
    )
      .bind(clientId)
      .first<{
        client_id: string;
        client_name: string;
        service_domain: string;
        description_id: string;
        description_en: string;
        client_type: 'public' | 'confidential';
        client_secret_hash: string | null;
        redirect_uris_json: string;
        allowed_scopes_json: string;
        first_party: number;
      }>();

    if (row) {
      let redirectUris: string[] = [];
      let allowedScopes: string[] = ['openid', 'profile', 'email'];
      try {
        const parsedUris = JSON.parse(row.redirect_uris_json);
        if (Array.isArray(parsedUris)) {
          redirectUris = parsedUris.filter((u): u is string => typeof u === 'string');
        }
      } catch {
        redirectUris = [];
      }
      try {
        const parsedScopes = JSON.parse(row.allowed_scopes_json);
        if (Array.isArray(parsedScopes)) {
          allowedScopes = parsedScopes.filter((s): s is string => typeof s === 'string');
        }
      } catch {
        allowedScopes = ['openid', 'profile', 'email'];
      }
      return {
        clientId: row.client_id,
        name: row.client_name,
        domain: row.service_domain,
        description: {
          id: row.description_id,
          en: row.description_en,
        },
        clientType: row.client_type === 'confidential' ? 'confidential' : 'public',
        clientSecretHash: row.client_secret_hash ? row.client_secret_hash.trim() : null,
        redirectUris,
        allowedScopes,
        firstParty: Boolean(row.first_party),
      };
    }
  } catch {
    // Fallback to static first-party registry if D1 table is not yet seeded
  }

  const fallback = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === clientId);
  return fallback ? { ...fallback, clientSecretHash: null } : null;
}

async function resolveOAuthClientRedirect(
  env: Env,
  clientId: string,
  redirectUri: string
): Promise<{ valid: boolean; client?: ResolvedOAuthClient; reason?: string }> {
  const client = await loadOAuthClientById(env, clientId);
  if (!client) {
    return { valid: false, reason: 'CLIENT_NOT_FOUND' };
  }
  const check = validateOAuthRedirect(clientId, redirectUri, [client]);
  if (!check.valid) {
    return { valid: false, reason: check.reason };
  }
  return { valid: true, client };
}

function extractTokenClientCredentials(
  request: Request,
  params: Record<string, string>
): { clientId: string; clientSecret: string } {
  let clientId = params.client_id ?? '';
  let clientSecret = params.client_secret ?? '';
  const authHeader = request.headers.get('Authorization') ?? '';
  if (authHeader.startsWith('Basic ')) {
    try {
      const decoded = atob(authHeader.slice(6).trim());
      const sep = decoded.indexOf(':');
      if (sep !== -1) {
        const basicId = decodeURIComponent(decoded.slice(0, sep));
        const basicSecret = decodeURIComponent(decoded.slice(sep + 1));
        if (!clientId) clientId = basicId;
        if (!clientSecret) clientSecret = basicSecret;
      }
    } catch {
      // Ignore malformed Basic Authorization header
    }
  }
  return { clientId, clientSecret };
}

async function loadAuthenticatedSessionUser(
  request: Request,
  env: Env
): Promise<{
  session: SessionPayload;
  user: Record<string, unknown>;
} | null> {
  const token = readSessionToken(request);
  if (!token) return null;
  const raw = await env.SESSION_KV.get(`sess:${await sha256Hex(token)}`);
  if (!raw) return null;

  let session: SessionPayload;
  try {
    session = JSON.parse(raw) as SessionPayload;
  } catch {
    return null;
  }
  if (!session.userId || (session.expiresAt && session.expiresAt < Date.now())) {
    return null;
  }

  const row = await env.AUTH_DB.prepare(
    `SELECT id, username, vz_mail, vz_mail_activated, vz_mail_activated_at,
            one_time_username_eligible, one_time_username_claimed_at,
            primary_email, primary_email_verified,
            first_name, middle_name, last_name, birth_place, birth_date,
            gender, custom_gender, account_type, password_enabled,
            recovery_email, recovery_email_verified,
            phone_number, phone_channel, phone_verified, created_at
     FROM users WHERE id = ? AND status = 'active' LIMIT 1`
  )
    .bind(session.userId)
    .first<Record<string, string | number | null>>();
  if (!row) return null;

  const methodsRes = await env.AUTH_DB.prepare(
    `SELECT id, method_type, label, enabled, created_at
     FROM user_2fa_methods WHERE user_id = ? AND enabled = 1`
  )
    .bind(session.userId)
    .all<{
      id: string;
      method_type: TwoFactorMethodType;
      label: string;
      enabled: number;
      created_at: string;
    }>();

  const socialRes = await env.AUTH_DB.prepare(
    `SELECT provider, provider_email, linked_at
     FROM social_identities WHERE user_id = ?`
  )
    .bind(session.userId)
    .all<{ provider: string; provider_email: string | null; linked_at: string }>();

  const methods = methodsRes.results ?? [];
  const enabled2faMethods = Array.from(new Set(methods.map((m) => m.method_type)));
  const passkeys = methods
    .filter((m) => m.method_type === 'passkey')
    .map((m) => ({ id: m.id, label: m.label, createdAt: m.created_at }));

  const firstName = String(row.first_name ?? '');
  const middleName = String(row.middle_name ?? '');
  const lastName = String(row.last_name ?? '');

  return {
    session,
    user: {
      id: String(row.id),
      username: String(row.username),
      vzMail: String(row.vz_mail),
      vzMailActivated: Boolean(row.vz_mail_activated),
      vzMailActivatedAt: row.vz_mail_activated_at ? String(row.vz_mail_activated_at) : null,
      oneTimeUsernameEligible: Boolean(row.one_time_username_eligible),
      oneTimeUsernameClaimedAt: row.one_time_username_claimed_at
        ? String(row.one_time_username_claimed_at)
        : null,
      primaryEmail: String(row.primary_email),
      primaryEmailVerified: Boolean(row.primary_email_verified),
      firstName,
      middleName,
      lastName,
      fullName: [firstName, middleName, lastName].filter(Boolean).join(' '),
      birthPlace: String(row.birth_place ?? ''),
      birthDate: String(row.birth_date ?? '2000-01-01'),
      gender: String(row.gender ?? 'prefer_not_to_say'),
      customGender: String(row.custom_gender ?? ''),
      accountType: String(row.account_type ?? 'personal'),
      passwordEnabled: Boolean(row.password_enabled),
      recoveryEmail: row.recovery_email ? String(row.recovery_email) : null,
      recoveryEmailVerified: Boolean(row.recovery_email_verified),
      phoneNumber: row.phone_number ? String(row.phone_number) : null,
      phoneChannel: String(row.phone_channel ?? 'telegram'),
      phoneVerified: Boolean(row.phone_verified),
      totpEnabled: enabled2faMethods.includes('totp'),
      recoveryPhraseEnabled: enabled2faMethods.includes('recovery_phrase'),
      passkeys,
      enabled2faMethods,
      socialProviders: (socialRes.results ?? []).map((s) => ({
        provider: s.provider,
        email: s.provider_email ?? String(row.primary_email),
        linkedAt: s.linked_at,
      })),
      createdAt: String(row.created_at ?? new Date().toISOString()),
    },
  };
}

export default {
  async fetch(request: Request, env: Env, ctx: CfExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const issuer = (env.APP_URL || 'https://accounts.vz.gay').replace(/\/+$/, '');
    const clientIp = request.headers.get('CF-Connecting-IP');

    // ------------------------------------------------------------------------
    // 0. CORS Preflight (OPTIONS) for OIDC Discovery, JWKS, Token & UserInfo
    // ------------------------------------------------------------------------
    if (request.method === 'OPTIONS') {
      if (path === '/.well-known/openid-configuration' || path === '/.well-known/jwks.json') {
        const corsHeaders = await resolveWorkerOidcCors(request, env, true);
        return new Response(null, {
          status: 204,
          headers: { ...SECURITY_HEADERS, ...corsHeaders },
        });
      }
      if (
        path === '/oauth/token' ||
        path === '/oauth/userinfo' ||
        path === '/userinfo' ||
        path === '/api/auth/oauth2/userinfo' ||
        path === '/oauth/revoke' ||
        path === '/oauth/logout'
      ) {
        const corsHeaders = await resolveWorkerOidcCors(request, env, false);
        return new Response(null, {
          status: 204,
          headers: { ...SECURITY_HEADERS, ...corsHeaders },
        });
      }
    }

    // ------------------------------------------------------------------------
    // 1. OIDC Discovery & JWKS (Standards-compliant for 37+ VZ Services)
    // ------------------------------------------------------------------------
    if (path === '/.well-known/openid-configuration' && request.method === 'GET') {
      const corsHeaders = await resolveWorkerOidcCors(request, env, true);
      return json(
        {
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
          claims_supported: [
            'sub',
            'preferred_username',
            'name',
            'given_name',
            'middle_name',
            'family_name',
            'email',
            'email_verified',
            'vz_mail',
            'vz_mail_activated',
            'one_time_username_eligible',
            'birthdate',
            'gender',
          ],
        },
        200,
        corsHeaders
      );
    }

    if (path === '/.well-known/jwks.json' && request.method === 'GET') {
      const corsHeaders = await resolveWorkerOidcCors(request, env, true);
      const { publicJwk } = await loadSigningKey(env);
      return json({ keys: [publicJwk] }, 200, {
        'Cache-Control': 'public, max-age=300',
        ...corsHeaders,
      });
    }

    // ------------------------------------------------------------------------
    // 2. Internal Service Binding Endpoints for myaccount.vz.gay, profile.vz.gay & mail.vz.gay
    //    (Mirrors Microsoft My Sign-Ins management over zero-latency CF Service Bindings)
    // ------------------------------------------------------------------------
    if (path.startsWith('/internal/')) {
      if (!verifyInternalBindingAuth(request, env)) {
        return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      }

      if (path === '/internal/v1/security/overview' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string };
        if (!body.userId) return json({ ok: false, error: 'INVALID_USER' }, 400);
        const user = await env.AUTH_DB.prepare(
          `SELECT id, username, vz_mail, vz_mail_activated, vz_mail_activated_at,
                  one_time_username_eligible, one_time_username_claimed_at,
                  primary_email, primary_email_verified,
                  password_enabled, recovery_email, recovery_email_verified,
                  phone_number, phone_channel, phone_verified
           FROM users WHERE id = ? LIMIT 1`
        )
          .bind(body.userId)
          .first<Record<string, string | number | null>>();
        if (!user) return json({ ok: false, error: 'NOT_FOUND' }, 404);
        const methods = await env.AUTH_DB.prepare(
          `SELECT id, method_type, label, enabled, verified_at, created_at
           FROM user_2fa_methods WHERE user_id = ?`
        )
          .bind(body.userId)
          .all();
        const retired = await env.AUTH_DB.prepare(
          `SELECT username, replaced_by_username, reason, retired_at
           FROM retired_usernames WHERE user_id = ? ORDER BY retired_at DESC LIMIT 20`
        )
          .bind(body.userId)
          .all();
        const socialRes = await env.AUTH_DB.prepare(
          `SELECT id, provider, provider_email, linked_at
           FROM social_identities WHERE user_id = ? ORDER BY linked_at DESC`
        )
          .bind(body.userId)
          .all<{
            id: string;
            provider: string;
            provider_email: string | null;
            linked_at: string;
          }>();
        const fallbackEmail = user.primary_email ? String(user.primary_email) : null;
        const socialProviders = (socialRes.results ?? []).map((row) =>
          serializeSocialIdentityRow(row, fallbackEmail)
        );
        const consentsRes = await env.AUTH_DB.prepare(
          `SELECT oc.client_id, oc.scopes_json, oc.granted_at,
                  c.client_name, c.service_domain, c.first_party
           FROM oauth_consents oc
           LEFT JOIN oauth_clients c ON c.client_id = oc.client_id
           WHERE oc.user_id = ?
           ORDER BY oc.granted_at DESC
           LIMIT 100`
        )
          .bind(body.userId)
          .all<{
            client_id: string;
            scopes_json: string | null;
            granted_at: string | null;
            client_name: string | null;
            service_domain: string | null;
            first_party: number | null;
          }>();
        const connectedApps = (consentsRes.results ?? []).map((row) =>
          serializeConnectedAppRow(row)
        );
        return json({
          ok: true,
          user,
          methods: methods.results ?? [],
          retiredUsernames: retired.results ?? [],
          socialProviders,
          socialIdentities: socialProviders,
          connectedApps,
          oauthConsents: connectedApps,
        });
      }

      if (path === '/internal/v1/security/consent-revoke' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string; clientId?: string };
        const cleanUserId = typeof body.userId === 'string' ? body.userId.trim() : '';
        const cleanClientId =
          typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
        if (!cleanUserId || !/^[a-z0-9][a-z0-9._-]{1,63}$/.test(cleanClientId)) {
          return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
        }

        await env.AUTH_DB.prepare(
          `DELETE FROM oauth_consents WHERE user_id = ? AND client_id = ?`
        )
          .bind(cleanUserId, cleanClientId)
          .run();

        try {
          await env.AUTH_DB.prepare(
            `INSERT INTO audit_events (id, user_id, event_type, user_agent)
             VALUES (?, ?, ?, ?)`
          )
            .bind(
              `aud_${randomToken(12)}`,
              cleanUserId,
              `oauth_consent_revoked:${cleanClientId}`,
              request.headers.get('User-Agent')?.slice(0, 160) ?? 'internal-rpc'
            )
            .run();
        } catch {
          // Non-blocking audit write
        }

        const remainingRes = await env.AUTH_DB.prepare(
          `SELECT oc.client_id, oc.scopes_json, oc.granted_at,
                  c.client_name, c.service_domain, c.first_party
           FROM oauth_consents oc
           LEFT JOIN oauth_clients c ON c.client_id = oc.client_id
           WHERE oc.user_id = ?
           ORDER BY oc.granted_at DESC
           LIMIT 100`
        )
          .bind(cleanUserId)
          .all<{
            client_id: string;
            scopes_json: string | null;
            granted_at: string | null;
            client_name: string | null;
            service_domain: string | null;
            first_party: number | null;
          }>();
        const connectedApps = (remainingRes.results ?? []).map((row) =>
          serializeConnectedAppRow(row)
        );
        return json({
          ok: true,
          revoked: true,
          clientId: cleanClientId,
          connectedApps,
          oauthConsents: connectedApps,
        });
      }

      if (path === '/internal/v1/security/social-unlink' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string; provider?: string };
        const provider = typeof body.provider === 'string' ? body.provider.trim().toLowerCase() : '';
        if (!body.userId || !isAnySocialProvider(provider)) {
          return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
        }
        const user = await env.AUTH_DB.prepare(
          `SELECT id, primary_email, primary_email_verified, password_enabled
           FROM users WHERE id = ? AND status = 'active' LIMIT 1`
        )
          .bind(body.userId)
          .first<{
            id: string;
            primary_email: string;
            primary_email_verified: number;
            password_enabled: number;
          }>();
        if (!user) return json({ ok: false, error: 'NOT_FOUND' }, 404);

        const existingLinks = await env.AUTH_DB.prepare(
          `SELECT id, provider, provider_email, linked_at
           FROM social_identities WHERE user_id = ?`
        )
          .bind(body.userId)
          .all<{ id: string; provider: string; provider_email: string | null; linked_at: string }>();
        const links = existingLinks.results ?? [];
        const remainingCount = links.filter((l) => l.provider !== provider).length;
        if (remainingCount === 0 && !user.password_enabled && !user.primary_email_verified) {
          return json({ ok: false, error: 'CANNOT_UNLINK_LAST_METHOD' }, 400);
        }

        await env.AUTH_DB.prepare(
          `DELETE FROM social_identities WHERE user_id = ? AND provider = ?`
        )
          .bind(body.userId, provider)
          .run();

        const updatedSocialProviders = links
          .filter((l) => l.provider !== provider)
          .map((row) => serializeSocialIdentityRow(row, user.primary_email));

        return json({
          ok: true,
          unlinked: provider,
          socialProviders: updatedSocialProviders,
          socialIdentities: updatedSocialProviders,
        });
      }

      if (path === '/internal/v1/security/password-toggle' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string; enabled?: boolean };
        if (!body.userId || typeof body.enabled !== 'boolean') {
          return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
        }
        await env.AUTH_DB.prepare(
          `UPDATE users SET password_enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(body.enabled ? 1 : 0, body.userId)
          .run();
        return json({ ok: true, passwordEnabled: body.enabled });
      }

      if (path === '/internal/v1/username/claim' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string; username?: string };
        if (!body.userId || !body.username) {
          return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
        }
        const currentUser = await env.AUTH_DB.prepare(
          `SELECT id, username, vz_mail, vz_mail_activated, one_time_username_eligible
           FROM users WHERE id = ? AND status = 'active' LIMIT 1`
        )
          .bind(body.userId)
          .first<{
            id: string;
            username: string;
            vz_mail: string;
            vz_mail_activated: number;
            one_time_username_eligible: number;
          }>();
        if (!currentUser) return json({ ok: false, error: 'NOT_FOUND' }, 404);

        const candidateClean = sanitizeUsername(body.username);
        const existingOther = await env.AUTH_DB.prepare(
          `SELECT id FROM users WHERE username = ? AND id != ? LIMIT 1`
        )
          .bind(candidateClean, currentUser.id)
          .first();
        const retiredHit = await env.AUTH_DB.prepare(
          `SELECT username FROM retired_usernames WHERE username = ? LIMIT 1`
        )
          .bind(candidateClean)
          .first();

        const decision = evaluateOneTimeUsernameClaim({
          currentUsername: currentUser.username,
          candidateUsername: body.username,
          oneTimeEligible: Boolean(currentUser.one_time_username_eligible),
          takenByAnotherUser: Boolean(existingOther),
          isRetiredTombstone: Boolean(retiredHit),
        });
        if (!decision.allowed) {
          const status =
            decision.reason === 'TAKEN' || decision.reason === 'USERNAME_RETIRED' ? 409 : 400;
          return json({ ok: false, error: decision.reason || 'INVALID_USERNAME' }, status);
        }

        const newVzMail = `${decision.normalized}@${env.PRIMARY_MAIL_DOMAIN || 'imy.li'}`;
        if (decision.retireOldUsername) {
          await env.AUTH_DB.prepare(
            `INSERT OR IGNORE INTO retired_usernames (username, user_id, replaced_by_username, reason)
             VALUES (?, ?, ?, 'username_claimed')`
          )
            .bind(decision.retireOldUsername, currentUser.id, decision.normalized)
            .run();
        }

        try {
          await env.AUTH_DB.prepare(
            `UPDATE users
             SET username = ?, vz_mail = ?,
                 one_time_username_eligible = 0,
                 one_time_username_claimed_at = CURRENT_TIMESTAMP,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(decision.normalized, newVzMail, currentUser.id)
            .run();
        } catch {
          return json({ ok: false, error: 'TAKEN' }, 409);
        }

        return json({
          ok: true,
          user: {
            id: currentUser.id,
            username: decision.normalized,
            vzMail: newVzMail,
            vzMailActivated: Boolean(currentUser.vz_mail_activated),
            oneTimeUsernameEligible: false,
            oneTimeUsernameClaimedAt: new Date().toISOString(),
          },
          retiredUsername: decision.retireOldUsername,
        });
      }

      if (path === '/internal/v1/mail/activate' && request.method === 'POST') {
        const body = (await request.json()) as { userId?: string; acceptTerms?: boolean };
        if (!body.userId) return json({ ok: false, error: 'INVALID_USER' }, 400);
        if (body.acceptTerms !== true) {
          return json({ ok: false, error: 'VZMAIL_CONSENT_REQUIRED' }, 400);
        }
        const user = await env.AUTH_DB.prepare(
          `SELECT id, username, vz_mail, vz_mail_activated
           FROM users WHERE id = ? AND status = 'active' LIMIT 1`
        )
          .bind(body.userId)
          .first<{ id: string; username: string; vz_mail: string; vz_mail_activated: number }>();
        if (!user) return json({ ok: false, error: 'NOT_FOUND' }, 404);

        const nowIso = new Date().toISOString();
        await env.AUTH_DB.prepare(
          `UPDATE users
           SET vz_mail_activated = 1,
               vz_mail_activated_at = COALESCE(vz_mail_activated_at, ?),
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(nowIso, user.id)
          .run();

        if (!user.vz_mail_activated && env.VZMAIL) {
          ctx.waitUntil(notifyVzMailProvision(env, user.username));
        }

        return json({
          ok: true,
          vzMail: user.vz_mail,
          vzMailActivated: true,
          vzMailActivatedAt: nowIso,
        });
      }

      if (path === '/internal/v1/profile/public-core' && request.method === 'POST') {
        const body = (await request.json()) as { username?: string };
        const clean = sanitizeUsername(body.username);
        if (!clean) return json({ ok: false, error: 'INVALID_USERNAME' }, 400);
        const user = await env.AUTH_DB.prepare(
          `SELECT id, username, first_name, middle_name, last_name, account_type, created_at
           FROM users WHERE username = ? AND status = 'active' LIMIT 1`
        )
          .bind(clean)
          .first();
        if (!user) return json({ ok: false, error: 'NOT_FOUND' }, 404);
        return json({ ok: true, profile: user });
      }

      // ----------------------------------------------------------------------
      // Internal OIDC Client Registry RPCs (for dev.vz.gay & platform.vz.gay)
      // ----------------------------------------------------------------------
      if (path === '/internal/v1/oauth-clients' && request.method === 'GET') {
        const firstPartyParam = url.searchParams.get('firstParty');
        const ownerUserIdParam = url.searchParams.get('ownerUserId')?.trim() || '';
        const searchParam = url.searchParams.get('search')?.trim().toLowerCase() || '';

        const conditions: string[] = [];
        const bindings: unknown[] = [];

        if (firstPartyParam === '1' || firstPartyParam === 'true') {
          conditions.push('first_party = 1');
        } else if (firstPartyParam === '0' || firstPartyParam === 'false') {
          conditions.push('first_party = 0');
        }
        if (ownerUserIdParam) {
          conditions.push('owner_user_id = ?');
          bindings.push(ownerUserIdParam);
        }
        if (searchParam) {
          conditions.push(
            '(LOWER(client_id) LIKE ? OR LOWER(client_name) LIKE ? OR LOWER(service_domain) LIKE ?)'
          );
          const like = `%${searchParam}%`;
          bindings.push(like, like, like);
        }

        const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
        const query = `SELECT client_id, client_name, service_domain, description_id, description_en,
                              client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json,
                              first_party, owner_user_id, created_at, updated_at
                       FROM oauth_clients ${whereClause}
                       ORDER BY first_party DESC, created_at DESC
                       LIMIT 200`;
        const res = await env.AUTH_DB.prepare(query)
          .bind(...bindings)
          .all<OAuthClientDbRow>();
        return json(
          {
            ok: true,
            clients: (res.results ?? []).map(serializeOAuthClientAdminRow),
          },
          200,
          { 'Cache-Control': 'no-store' }
        );
      }

      if (path.startsWith('/internal/v1/oauth-clients/') && request.method === 'GET') {
        let rawClientId = '';
        try {
          rawClientId = decodeURIComponent(path.slice('/internal/v1/oauth-clients/'.length))
            .trim()
            .toLowerCase();
        } catch {
          return json({ ok: false, error: 'INVALID_CLIENT_ID' }, 400);
        }
        if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(rawClientId)) {
          return json({ ok: false, error: 'INVALID_CLIENT_ID' }, 400);
        }
        const row = await env.AUTH_DB.prepare(
          `SELECT client_id, client_name, service_domain, description_id, description_en,
                  client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json,
                  first_party, owner_user_id, created_at, updated_at
           FROM oauth_clients WHERE client_id = ? LIMIT 1`
        )
          .bind(rawClientId)
          .first<OAuthClientDbRow>();
        if (!row) return json({ ok: false, error: 'CLIENT_NOT_FOUND' }, 404);
        return json({ ok: true, client: serializeOAuthClientAdminRow(row) }, 200, {
          'Cache-Control': 'no-store',
        });
      }

      if (path === '/internal/v1/oauth-clients/upsert' && request.method === 'POST') {
        const body = (await request.json()) as {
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
          actorUserId?: string;
        };

        const validated = validateOAuthClientRegistration(body);
        if (!validated.valid) {
          return json({ ok: false, error: validated.reason }, 400);
        }
        const c = validated.client;

        const existing = await env.AUTH_DB.prepare(
          `SELECT client_id, client_secret_hash, owner_user_id, created_at
           FROM oauth_clients WHERE client_id = ? LIMIT 1`
        )
          .bind(c.clientId)
          .first<{
            client_id: string;
            client_secret_hash: string | null;
            owner_user_id: string | null;
            created_at: string;
          }>();

        if (existing && c.ownerUserId && existing.owner_user_id !== c.ownerUserId) {
          return json({ ok: false, error: 'FORBIDDEN' }, 403);
        }

        let nextSecretHash: string | null = null;
        let issuedPlaintextSecret: string | undefined;

        if (c.clientType === 'confidential') {
          if (typeof body.clientSecret === 'string' && body.clientSecret.trim().length > 0) {
            const supplied = body.clientSecret.trim();
            if (supplied.length < 32) {
              return json({ ok: false, error: 'WEAK_CLIENT_SECRET' }, 400);
            }
            nextSecretHash = await sha256Hex(supplied);
          } else if (body.generateSecret === true || !existing?.client_secret_hash) {
            issuedPlaintextSecret = `vzcs_${randomToken(32)}`;
            nextSecretHash = await sha256Hex(issuedPlaintextSecret);
          } else {
            nextSecretHash = existing.client_secret_hash;
          }
        }

        const effectiveOwnerId = c.ownerUserId ?? existing?.owner_user_id ?? null;

        if (existing) {
          await env.AUTH_DB.prepare(
            `UPDATE oauth_clients
             SET client_name = ?,
                 service_domain = ?,
                 description_id = ?,
                 description_en = ?,
                 client_type = ?,
                 client_secret_hash = ?,
                 redirect_uris_json = ?,
                 allowed_scopes_json = ?,
                 first_party = ?,
                 owner_user_id = ?,
                 updated_at = CURRENT_TIMESTAMP
             WHERE client_id = ?`
          )
            .bind(
              c.clientName,
              c.serviceDomain,
              c.descriptionId,
              c.descriptionEn,
              c.clientType,
              nextSecretHash,
              JSON.stringify(c.redirectUris),
              JSON.stringify(c.allowedScopes),
              c.firstParty ? 1 : 0,
              effectiveOwnerId,
              c.clientId
            )
            .run();
        } else {
          await env.AUTH_DB.prepare(
            `INSERT INTO oauth_clients (
               client_id, client_name, service_domain, description_id, description_en,
               client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json,
               first_party, owner_user_id
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
            .bind(
              c.clientId,
              c.clientName,
              c.serviceDomain,
              c.descriptionId,
              c.descriptionEn,
              c.clientType,
              nextSecretHash,
              JSON.stringify(c.redirectUris),
              JSON.stringify(c.allowedScopes),
              c.firstParty ? 1 : 0,
              effectiveOwnerId
            )
            .run();
        }

        await env.AUTH_DB.prepare(
          `INSERT INTO audit_events (id, user_id, event_type, user_agent)
           VALUES (?, ?, ?, ?)`
        )
          .bind(
            `aud_${randomToken(12)}`,
            body.actorUserId ?? effectiveOwnerId,
            existing ? `oauth_client_updated:${c.clientId}` : `oauth_client_created:${c.clientId}`,
            request.headers.get('User-Agent')?.slice(0, 160) ?? 'internal-rpc'
          )
          .run();

        const saved = await env.AUTH_DB.prepare(
          `SELECT client_id, client_name, service_domain, description_id, description_en,
                  client_type, client_secret_hash, redirect_uris_json, allowed_scopes_json,
                  first_party, owner_user_id, created_at, updated_at
           FROM oauth_clients WHERE client_id = ? LIMIT 1`
        )
          .bind(c.clientId)
          .first<OAuthClientDbRow>();

        return json(
          {
            ok: true,
            created: !existing,
            client: saved ? serializeOAuthClientAdminRow(saved) : null,
            ...(issuedPlaintextSecret ? { clientSecret: issuedPlaintextSecret } : {}),
          },
          existing ? 200 : 201,
          { 'Cache-Control': 'no-store' }
        );
      }

      if (path === '/internal/v1/oauth-clients/rotate-secret' && request.method === 'POST') {
        const body = (await request.json()) as {
          clientId?: string;
          clientSecret?: string;
          upgradeToConfidential?: boolean;
          ownerUserId?: string;
          actorUserId?: string;
        };
        const cleanId = typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
        if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(cleanId)) {
          return json({ ok: false, error: 'INVALID_CLIENT_ID' }, 400);
        }

        let existing = await env.AUTH_DB.prepare(
          `SELECT client_id, client_type, owner_user_id
           FROM oauth_clients WHERE client_id = ? LIMIT 1`
        )
          .bind(cleanId)
          .first<{ client_id: string; client_type: string; owner_user_id: string | null }>();
        if (!existing) {
          const staticFirstParty = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === cleanId);
          if (staticFirstParty && !body.ownerUserId) {
            await env.AUTH_DB.prepare(
              `INSERT OR IGNORE INTO oauth_clients (
                client_id, client_name, service_domain, description_id, description_en,
                client_type, redirect_uris_json, allowed_scopes_json, first_party
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`
            )
              .bind(
                staticFirstParty.clientId,
                staticFirstParty.name,
                staticFirstParty.domain,
                staticFirstParty.description.id,
                staticFirstParty.description.en,
                staticFirstParty.clientType,
                JSON.stringify(staticFirstParty.redirectUris),
                JSON.stringify(staticFirstParty.allowedScopes)
              )
              .run();
            existing = {
              client_id: staticFirstParty.clientId,
              client_type: staticFirstParty.clientType,
              owner_user_id: null,
            };
          } else {
            return json({ ok: false, error: 'CLIENT_NOT_FOUND' }, 404);
          }
        }

        if (body.ownerUserId && existing.owner_user_id !== body.ownerUserId) {
          return json({ ok: false, error: 'FORBIDDEN' }, 403);
        }

        if (existing.client_type !== 'confidential' && body.upgradeToConfidential !== true) {
          return json({ ok: false, error: 'CLIENT_NOT_CONFIDENTIAL' }, 400);
        }

        let newSecret: string;
        if (typeof body.clientSecret === 'string' && body.clientSecret.trim().length > 0) {
          if (body.clientSecret.trim().length < 32) {
            return json({ ok: false, error: 'WEAK_CLIENT_SECRET' }, 400);
          }
          newSecret = body.clientSecret.trim();
        } else {
          newSecret = `vzcs_${randomToken(32)}`;
        }

        const newHash = await sha256Hex(newSecret);
        const rotatedAt = new Date().toISOString();

        await env.AUTH_DB.prepare(
          `UPDATE oauth_clients
           SET client_type = 'confidential',
               client_secret_hash = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE client_id = ?`
        )
          .bind(newHash, cleanId)
          .run();

        await env.AUTH_DB.prepare(
          `INSERT INTO audit_events (id, user_id, event_type, user_agent)
           VALUES (?, ?, ?, ?)`
        )
          .bind(
            `aud_${randomToken(12)}`,
            body.actorUserId ?? existing.owner_user_id,
            `oauth_client_secret_rotated:${cleanId}`,
            request.headers.get('User-Agent')?.slice(0, 160) ?? 'internal-rpc'
          )
          .run();

        return json(
          {
            ok: true,
            clientId: cleanId,
            clientType: 'confidential',
            clientSecret: newSecret,
            rotatedAt,
          },
          200,
          { 'Cache-Control': 'no-store' }
        );
      }

      if (path === '/internal/v1/oauth-clients/delete' && request.method === 'POST') {
        const body = (await request.json()) as {
          clientId?: string;
          force?: boolean;
          ownerUserId?: string;
          actorUserId?: string;
        };
        const cleanId = typeof body.clientId === 'string' ? body.clientId.trim().toLowerCase() : '';
        if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(cleanId)) {
          return json({ ok: false, error: 'INVALID_CLIENT_ID' }, 400);
        }

        if (PROTECTED_CORE_OAUTH_CLIENT_IDS.includes(cleanId) && body.force !== true) {
          return json({ ok: false, error: 'CORE_CLIENT_PROTECTED' }, 400);
        }

        const existing = await env.AUTH_DB.prepare(
          `SELECT client_id, owner_user_id FROM oauth_clients WHERE client_id = ? LIMIT 1`
        )
          .bind(cleanId)
          .first<{ client_id: string; owner_user_id: string | null }>();
        if (!existing) return json({ ok: false, error: 'CLIENT_NOT_FOUND' }, 404);

        if (body.ownerUserId && existing.owner_user_id !== body.ownerUserId) {
          return json({ ok: false, error: 'FORBIDDEN' }, 403);
        }

        await env.AUTH_DB.prepare(`DELETE FROM oauth_clients WHERE client_id = ?`)
          .bind(cleanId)
          .run();

        await env.AUTH_DB.prepare(
          `INSERT INTO audit_events (id, user_id, event_type, user_agent)
           VALUES (?, ?, ?, ?)`
        )
          .bind(
            `aud_${randomToken(12)}`,
            body.actorUserId ?? existing.owner_user_id,
            `oauth_client_deleted:${cleanId}`,
            request.headers.get('User-Agent')?.slice(0, 160) ?? 'internal-rpc'
          )
          .run();

        return json({ ok: true, deleted: true, clientId: cleanId }, 200, {
          'Cache-Control': 'no-store',
        });
      }

      return json({ ok: false, error: 'NOT_FOUND' }, 404);
    }

    // ------------------------------------------------------------------------
    // 3. OAuth 2.1 Token, UserInfo, Revocation & End-Session Endpoints
    // ------------------------------------------------------------------------
    if (path === '/oauth/token' && request.method === 'POST') {
      const corsHeaders = await resolveWorkerOidcCors(request, env, false);
      const contentType = (request.headers.get('Content-Type') ?? '').toLowerCase();
      let params: Record<string, string> = {};
      try {
        if (contentType.includes('application/json')) {
          const parsed = (await request.json()) as Record<string, unknown>;
          for (const [k, v] of Object.entries(parsed ?? {})) {
            if (typeof v === 'string') params[k] = v;
          }
        } else {
          params = Object.fromEntries(new URLSearchParams(await request.text()).entries());
        }
      } catch {
        return json({ error: 'invalid_request' }, 400, corsHeaders);
      }

      if (params.grant_type !== 'authorization_code') {
        return json({ error: 'unsupported_grant_type' }, 400, corsHeaders);
      }
      const code = params.code;
      const { clientId, clientSecret } = extractTokenClientCredentials(request, params);
      const redirectUri = params.redirect_uri;
      const codeVerifier = params.code_verifier;

      if (!code || !clientId || !redirectUri) {
        return json({ error: 'invalid_request' }, 400, corsHeaders);
      }

      const registeredClient = await loadOAuthClientById(env, clientId);
      if (!registeredClient) {
        return json({ error: 'invalid_client', error_description: 'Unknown client_id' }, 401, corsHeaders);
      }

      let clientSecretMatches = false;
      if (registeredClient.clientSecretHash && clientSecret) {
        const providedHash = await sha256Hex(clientSecret);
        clientSecretMatches = constantTimeEqualString(
          providedHash,
          registeredClient.clientSecretHash.toLowerCase()
        );
      }

      // Pre-check client_secret before consuming the single-use authorization code
      if (registeredClient.clientSecretHash) {
        if (!clientSecret) {
          return json(
            {
              error: 'invalid_client',
              error_description: 'Missing client_secret for confidential client',
            },
            401,
            corsHeaders
          );
        }
        if (!clientSecretMatches) {
          return json(
            { error: 'invalid_client', error_description: 'Invalid client_secret' },
            401,
            corsHeaders
          );
        }
      } else if (clientSecret) {
        return json(
          {
            error: 'invalid_client',
            error_description:
              'Client secret was provided, but client_secret_hash is not configured in vzaccounts oauth_clients',
          },
          401,
          corsHeaders
        );
      }

      const storedRaw = await env.SESSION_KV.get(`oauth_code:${code}`);
      if (!storedRaw) {
        return json({ error: 'invalid_grant' }, 400, corsHeaders);
      }
      // Single-use authorization code
      await env.SESSION_KV.delete(`oauth_code:${code}`);

      const authCode = JSON.parse(storedRaw) as {
        userId: string;
        clientId: string;
        redirectUri: string;
        scope: string;
        codeChallenge?: string;
        nonce?: string;
      };

      if (authCode.clientId !== clientId || authCode.redirectUri !== redirectUri) {
        return json({ error: 'invalid_grant' }, 400, corsHeaders);
      }

      const pkceVerified = authCode.codeChallenge
        ? await verifyPkceS256(codeVerifier || '', authCode.codeChallenge)
        : false;
      const clientAuthCheck = evaluateOAuthTokenClientAuth({
        clientType: registeredClient.clientType,
        hasClientSecretHash: Boolean(registeredClient.clientSecretHash),
        clientSecretProvided: Boolean(clientSecret),
        clientSecretMatches,
        hasPkceChallenge: Boolean(authCode.codeChallenge),
        pkceVerified,
      });
      if (!clientAuthCheck.ok) {
        return json(
          { error: clientAuthCheck.error, error_description: clientAuthCheck.errorDescription },
          clientAuthCheck.status,
          corsHeaders
        );
      }

      const user = await env.AUTH_DB.prepare(
        `SELECT id, username, vz_mail, vz_mail_activated, one_time_username_eligible,
                primary_email, primary_email_verified,
                first_name, middle_name, last_name, birth_date, gender
         FROM users WHERE id = ? LIMIT 1`
      )
        .bind(authCode.userId)
        .first<Record<string, string | number | null>>();

      if (!user) return json({ error: 'invalid_grant' }, 400, corsHeaders);

      const now = Math.floor(Date.now() / 1000);
      const fullName = [user.first_name, user.middle_name, user.last_name]
        .filter(Boolean)
        .join(' ');

      const idToken = await signJwtEs256(env, {
        iss: issuer,
        sub: user.id,
        aud: clientId,
        iat: now,
        exp: now + 3600,
        ...(authCode.nonce ? { nonce: authCode.nonce } : {}),
        preferred_username: user.username,
        name: fullName,
        given_name: user.first_name,
        middle_name: user.middle_name || undefined,
        family_name: user.last_name || undefined,
        email: user.primary_email,
        email_verified: Boolean(user.primary_email_verified),
        vz_mail: user.vz_mail,
        vz_mail_activated: Boolean(user.vz_mail_activated),
        one_time_username_eligible: Boolean(user.one_time_username_eligible),
      });

      const accessToken = await signJwtEs256(env, {
        iss: issuer,
        sub: user.id,
        aud: clientId,
        scope: authCode.scope,
        iat: now,
        exp: now + 3600,
      });

      await env.SESSION_KV.put(
        `oauth_at:${await sha256Hex(accessToken)}`,
        JSON.stringify({ userId: user.id, clientId, scope: authCode.scope }),
        { expirationTtl: 3600 }
      );

      return json(
        {
          token_type: 'Bearer',
          expires_in: 3600,
          access_token: accessToken,
          id_token: idToken,
          scope: authCode.scope,
        },
        200,
        corsHeaders
      );
    }

    if (
      (path === '/oauth/userinfo' || path === '/userinfo' || path === '/api/auth/oauth2/userinfo') &&
      (request.method === 'GET' || request.method === 'POST')
    ) {
      const corsHeaders = await resolveWorkerOidcCors(request, env, false);
      let token = readSessionToken(request);
      if (!token && request.method === 'POST') {
        try {
          const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
          if (ct.includes('application/x-www-form-urlencoded')) {
            const form = new URLSearchParams(await request.text());
            token = form.get('access_token')?.trim() || null;
          } else if (ct.includes('application/json')) {
            const parsed = (await request.json()) as { access_token?: string };
            token = typeof parsed.access_token === 'string' ? parsed.access_token.trim() : null;
          }
        } catch {
          token = null;
        }
      }
      if (!token) return json({ error: 'invalid_token' }, 401, corsHeaders);
      const tokenMetaRaw = await env.SESSION_KV.get(`oauth_at:${await sha256Hex(token)}`);
      if (!tokenMetaRaw) return json({ error: 'invalid_token' }, 401, corsHeaders);
      const { userId } = JSON.parse(tokenMetaRaw) as { userId: string };
      const user = await env.AUTH_DB.prepare(
        `SELECT id, username, vz_mail, vz_mail_activated, one_time_username_eligible,
                primary_email, primary_email_verified,
                first_name, middle_name, last_name, birth_date, gender
         FROM users WHERE id = ? LIMIT 1`
      )
        .bind(userId)
        .first<Record<string, string | number | null>>();
      if (!user) return json({ error: 'invalid_token' }, 401, corsHeaders);
      return json(
        {
          sub: user.id,
          preferred_username: user.username,
          name: [user.first_name, user.middle_name, user.last_name].filter(Boolean).join(' '),
          given_name: user.first_name,
          middle_name: user.middle_name || undefined,
          family_name: user.last_name || undefined,
          email: user.primary_email,
          email_verified: Boolean(user.primary_email_verified),
          vz_mail: user.vz_mail,
          vz_mail_activated: Boolean(user.vz_mail_activated),
          one_time_username_eligible: Boolean(user.one_time_username_eligible),
          birthdate: user.birth_date,
          gender: user.gender,
        },
        200,
        corsHeaders
      );
    }

    if (path === '/oauth/revoke' && request.method === 'POST') {
      const corsHeaders = await resolveWorkerOidcCors(request, env, false);
      let tokenToRevoke = '';
      try {
        const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
        if (ct.includes('application/json')) {
          const parsed = (await request.json()) as { token?: string };
          tokenToRevoke = typeof parsed.token === 'string' ? parsed.token.trim() : '';
        } else {
          const form = new URLSearchParams(await request.text());
          tokenToRevoke = form.get('token')?.trim() ?? '';
        }
      } catch {
        return json({ error: 'invalid_request' }, 400, corsHeaders);
      }
      if (tokenToRevoke) {
        await env.SESSION_KV.delete(`oauth_at:${await sha256Hex(tokenToRevoke)}`);
      }
      return json({ ok: true }, 200, corsHeaders);
    }

    if (path === '/oauth/logout' && (request.method === 'GET' || request.method === 'POST')) {
      const token = readSessionToken(request);
      if (token) {
        await env.SESSION_KV.delete(`sess:${await sha256Hex(token)}`);
      }
      let rawRedirect = url.searchParams.get('post_logout_redirect_uri');
      if (!rawRedirect && request.method === 'POST') {
        try {
          const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
          if (ct.includes('application/json')) {
            const parsed = (await request.json()) as { post_logout_redirect_uri?: string };
            rawRedirect = parsed.post_logout_redirect_uri ?? null;
          } else {
            const form = new URLSearchParams(await request.text());
            rawRedirect = form.get('post_logout_redirect_uri');
          }
        } catch {
          rawRedirect = null;
        }
      }
      const extraOrigins =
        rawRedirect && !isTrustedOidcOrigin(extractOriginFromUri(rawRedirect))
          ? await loadRegisteredOAuthOrigins(env)
          : undefined;
      const safeTarget = resolveSafePostLogoutRedirect(rawRedirect, issuer, extraOrigins);
      return new Response(null, {
        status: 302,
        headers: {
          Location: safeTarget,
          'Set-Cookie': 'vz_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0',
          'Cache-Control': 'no-store',
          ...SECURITY_HEADERS,
        },
      });
    }

    // ------------------------------------------------------------------------
    // 4. Core Public Auth API Routes (`/api/auth/*`)
    // ------------------------------------------------------------------------
    if (path === '/api/auth/social/config' && request.method === 'GET') {
      return json(
        {
          ...getSocialConfigStatus(env),
          phoneVerification: getPhoneVerificationMethodsConfig(env),
          isLocalDev: false,
          turnstileSiteKey: env.VITE_TURNSTILE_SITE_KEY?.trim() || '',
          turnstileRequired: Boolean(env.TURNSTILE_SECRET_KEY),
        },
        200,
        { 'Cache-Control': 'no-store' }
      );
    }

    // Auth0 React SPA SDK token bridge (`POST /api/auth/social/auth0/bridge`)
    // Strictly validates the Auth0 access token against the server-pinned legacy issuer.
    if (path === '/api/auth/social/auth0/bridge' && request.method === 'POST') {
      const body = (await request.json()) as { accessToken?: string };
      if (!body.accessToken || typeof body.accessToken !== 'string') {
        return json({ ok: false, error: 'SOCIAL_LOGIN_FAILED' }, 400);
      }
      const legacyIssuer = (env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay').replace(/\/+$/, '');
      const userInfoResp = await fetch(`${legacyIssuer}/userinfo`, {
        headers: { Authorization: `Bearer ${body.accessToken}` },
      });
      if (!userInfoResp.ok) {
        return json({ ok: false, error: 'SOCIAL_LOGIN_FAILED' }, 401);
      }
      const profile = (await userInfoResp.json()) as {
        sub?: string;
        email?: string;
        email_verified?: boolean;
        given_name?: string;
        family_name?: string;
        name?: string;
        nickname?: string;
      };
      if (!profile.sub || !profile.email || profile.email_verified !== true) {
        return json({ ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' }, 403);
      }
      const result = await upsertSocialUserAndIssueSession(env, ctx, {
        provider: 'auth0',
        providerSub: profile.sub,
        email: profile.email,
        firstName: profile.given_name || profile.name,
        lastName: profile.family_name,
        preferredHandle: profile.nickname,
      });
      const fullPublicUser = await loadPublicUserById(env, result.user.id);
      return json(
        {
          ok: true,
          token: result.sessionToken,
          user: fullPublicUser,
        },
        200,
        { 'Set-Cookie': buildSessionCookie(result.sessionToken) }
      );
    }

    // Unified Plug-and-Play OAuth 2.0 / OIDC (+ PKCE S256) Authorization URL & Redirect Start
    // Supports all 13 external providers: google, facebook, x, github, apple, microsoft,
    // tiktok, amazon, yahoo, linkedin, line, vk, yandex
    // Also supports `?mode=link&return_to=<trusted_url>` for linking accounts from myaccount.vz.gay
    const socialStartMatch = path.match(/^\/api\/auth\/social\/([a-z0-9]+)\/(url|start)$/);
    if (socialStartMatch && socialStartMatch[1] !== 'auth0' && request.method === 'GET') {
      const provider = socialStartMatch[1];
      const mode = socialStartMatch[2];
      if (!isOAuthSocialProvider(provider)) {
        return json({ ok: false, error: 'UNSUPPORTED_PROVIDER' }, 400);
      }

      const flowMode = url.searchParams.get('mode') === 'link' ? 'link' : 'login';
      const rawReturnTo = url.searchParams.get('return_to') ?? url.searchParams.get('returnTo');
      const extraOrigins =
        rawReturnTo && !isTrustedOidcOrigin(extractOriginFromUri(rawReturnTo))
          ? await loadRegisteredOAuthOrigins(env)
          : undefined;
      const safeReturnTo = resolveSafeReturnTo(rawReturnTo, issuer, extraOrigins);

      if (!getProviderCredentials(env, provider).ready) {
        if (mode === 'start' && safeReturnTo) {
          return buildSocialCallbackResponse({
            issuer,
            provider,
            returnTo: safeReturnTo,
            errorCode: 'PROVIDER_NOT_CONFIGURED',
          });
        }
        return json({ ok: false, error: 'PROVIDER_NOT_CONFIGURED' }, 503);
      }

      let linkUserId: string | undefined;
      if (flowMode === 'link') {
        const auth = await loadAuthenticatedSessionUser(request, env);
        if (!auth) {
          if (mode === 'start' && safeReturnTo) {
            return buildSocialCallbackResponse({
              issuer,
              provider,
              returnTo: safeReturnTo,
              errorCode: 'UNAUTHORIZED',
            });
          }
          return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
        }
        linkUserId = auth.session.userId;
      }

      const state = randomToken(24);
      const codeVerifier = randomToken(32);
      const codeChallenge = await derivePkceChallenge(codeVerifier);
      const deviceId = randomToken(16);
      const redirectUri = `${issuer}/api/auth/social/${provider}/callback`;

      const authorizeUrl = buildProviderAuthorizeUrl(provider, env, {
        state,
        codeChallenge,
        redirectUri,
        deviceId,
      });
      if (!authorizeUrl) {
        return json({ ok: false, error: 'PROVIDER_NOT_CONFIGURED' }, 503);
      }

      await env.SESSION_KV.put(
        `social_state:${provider}:${state}`,
        JSON.stringify({
          codeVerifier,
          redirectUri,
          deviceId,
          flowMode,
          linkUserId,
          returnTo: safeReturnTo,
        }),
        { expirationTtl: 600 }
      );

      if (mode === 'start') {
        return Response.redirect(authorizeUrl, 302);
      }
      return json({ ok: true, url: authorizeUrl });
    }

    // Unified OAuth 2.0 / OIDC Callback Handler (supports GET and POST for Apple form_post)
    const socialCallbackMatch = path.match(/^\/api\/auth\/social\/([a-z0-9]+)\/callback\/?$/);
    if (
      socialCallbackMatch &&
      socialCallbackMatch[1] !== 'auth0' &&
      (request.method === 'GET' || request.method === 'POST')
    ) {
      const provider = socialCallbackMatch[1];
      if (!isOAuthSocialProvider(provider)) {
        return json({ ok: false, error: 'UNSUPPORTED_PROVIDER' }, 400);
      }

      let code = '';
      let state = '';
      let callbackDeviceId = '';
      let providerError = '';
      let appleUserJson: string | undefined;

      if (request.method === 'POST') {
        try {
          const form = await request.formData();
          code = String(form.get('code') || '');
          state = String(form.get('state') || '');
          callbackDeviceId = String(form.get('device_id') || '');
          providerError = String(form.get('error') || '');
          const rawUser = form.get('user');
          if (typeof rawUser === 'string' && rawUser) {
            appleUserJson = rawUser;
          }
        } catch {
          return buildOAuthPopupCallbackResponse(issuer, provider, undefined, 'SOCIAL_LOGIN_FAILED');
        }
      } else {
        code = url.searchParams.get('code') || '';
        state = url.searchParams.get('state') || '';
        callbackDeviceId = url.searchParams.get('device_id') || '';
        providerError = url.searchParams.get('error') || '';
      }

      if (!state) {
        return buildOAuthPopupCallbackResponse(issuer, provider, undefined, 'SOCIAL_LOGIN_FAILED');
      }

      const stateKey = `social_state:${provider}:${state}`;
      const rawState = await env.SESSION_KV.get(stateKey);
      await env.SESSION_KV.delete(stateKey);
      if (!rawState) {
        return buildOAuthPopupCallbackResponse(issuer, provider, undefined, 'SOCIAL_LOGIN_FAILED');
      }
      const savedState = JSON.parse(rawState) as {
        codeVerifier: string;
        redirectUri: string;
        deviceId?: string;
        flowMode?: 'login' | 'link';
        linkUserId?: string;
        returnTo?: string | null;
      };
      const safeReturnTo = savedState.returnTo ?? null;

      if (providerError || !code || !getProviderCredentials(env, provider).ready) {
        return buildSocialCallbackResponse({
          issuer,
          provider,
          returnTo: safeReturnTo,
          errorCode: providerError ? 'SOCIAL_LOGIN_CANCELLED' : 'SOCIAL_LOGIN_FAILED',
        });
      }

      const exchange = await exchangeProviderCodeForProfile(provider, env, {
        code,
        codeVerifier: savedState.codeVerifier,
        redirectUri: savedState.redirectUri,
        deviceId: callbackDeviceId || savedState.deviceId,
        appleUserJson,
      });

      if (!exchange.ok) {
        return buildSocialCallbackResponse({
          issuer,
          provider,
          returnTo: safeReturnTo,
          errorCode: exchange.error,
        });
      }

      if (savedState.flowMode === 'link') {
        if (!savedState.linkUserId) {
          return buildSocialCallbackResponse({
            issuer,
            provider,
            returnTo: safeReturnTo,
            errorCode: 'UNAUTHORIZED',
          });
        }
        const linkResult = await linkSocialIdentityToUser(env, {
          userId: savedState.linkUserId,
          provider: exchange.profile.provider,
          providerSub: exchange.profile.providerSub,
          email: exchange.profile.email,
        });
        if (!linkResult.ok) {
          return buildSocialCallbackResponse({
            issuer,
            provider,
            returnTo: safeReturnTo,
            errorCode: linkResult.error,
          });
        }
        return buildSocialCallbackResponse({
          issuer,
          provider,
          returnTo: safeReturnTo,
          linked: true,
        });
      }

      const result = await upsertSocialUserAndIssueSession(env, ctx, {
        provider: exchange.profile.provider,
        providerSub: exchange.profile.providerSub,
        email: exchange.profile.email,
        firstName: exchange.profile.firstName,
        lastName: exchange.profile.lastName,
        preferredHandle: exchange.profile.preferredHandle,
        birthDate: exchange.profile.birthDate,
        gender: exchange.profile.gender,
        birthPlace: exchange.profile.birthPlace,
      });
      return buildSocialCallbackResponse({
        issuer,
        provider,
        returnTo: safeReturnTo,
        sessionToken: result.sessionToken,
      });
    }

    if (path === '/api/auth/social/auth0/start' && request.method === 'GET') {
      const legacyIssuer = (env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay').replace(/\/+$/, '');
      const flowMode = url.searchParams.get('mode') === 'link' ? 'link' : 'login';
      const rawReturnTo = url.searchParams.get('return_to') ?? url.searchParams.get('returnTo');
      const extraOrigins =
        rawReturnTo && !isTrustedOidcOrigin(extractOriginFromUri(rawReturnTo))
          ? await loadRegisteredOAuthOrigins(env)
          : undefined;
      const safeReturnTo = resolveSafeReturnTo(rawReturnTo, issuer, extraOrigins);

      if (!env.AUTH0_CLIENT_ID) {
        return Response.redirect(legacyIssuer, 302);
      }

      let linkUserId: string | undefined;
      if (flowMode === 'link') {
        const auth = await loadAuthenticatedSessionUser(request, env);
        if (!auth) {
          return buildSocialCallbackResponse({
            issuer,
            provider: 'auth0',
            returnTo: safeReturnTo,
            errorCode: 'UNAUTHORIZED',
          });
        }
        linkUserId = auth.session.userId;
      }

      const state = randomToken(24);
      await env.SESSION_KV.put(
        `auth0_state:${state}`,
        JSON.stringify({ flowMode, linkUserId, returnTo: safeReturnTo }),
        { expirationTtl: 600 }
      );
      const authorizeUrl = new URL(`${legacyIssuer}/authorize`);
      authorizeUrl.searchParams.set('response_type', 'code');
      authorizeUrl.searchParams.set('client_id', env.AUTH0_CLIENT_ID);
      authorizeUrl.searchParams.set('redirect_uri', `${issuer}/api/auth/social/auth0/callback`);
      authorizeUrl.searchParams.set('scope', 'openid profile email');
      authorizeUrl.searchParams.set('state', state);
      return Response.redirect(authorizeUrl.toString(), 302);
    }

    if (path === '/api/auth/social/auth0/callback' && request.method === 'GET') {
      const legacyIssuer = (env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay').replace(/\/+$/, '');
      const code = url.searchParams.get('code');
      const state = url.searchParams.get('state');
      const providerError = url.searchParams.get('error');
      if (!state) {
        return Response.redirect(`${issuer}/?error=legacy_login_failed`, 302);
      }
      const rawState = await env.SESSION_KV.get(`auth0_state:${state}`);
      await env.SESSION_KV.delete(`auth0_state:${state}`);
      if (!rawState) {
        return Response.redirect(`${issuer}/?error=legacy_login_failed`, 302);
      }

      let flowMode: 'login' | 'link' = 'login';
      let linkUserId: string | undefined;
      let safeReturnTo: string | null = null;
      if (rawState !== '1') {
        try {
          const parsed = JSON.parse(rawState) as {
            flowMode?: 'login' | 'link';
            linkUserId?: string;
            returnTo?: string | null;
          };
          flowMode = parsed.flowMode === 'link' ? 'link' : 'login';
          linkUserId = parsed.linkUserId;
          safeReturnTo = parsed.returnTo ?? null;
        } catch {
          // Legacy plain state value fallback
        }
      }

      if (providerError || !code || !env.AUTH0_CLIENT_ID || !env.AUTH0_CLIENT_SECRET) {
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          errorCode: providerError ? 'SOCIAL_LOGIN_CANCELLED' : 'legacy_login_failed',
        });
      }

      const tokenResp = await fetch(`${legacyIssuer}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          client_id: env.AUTH0_CLIENT_ID,
          client_secret: env.AUTH0_CLIENT_SECRET,
          code,
          redirect_uri: `${issuer}/api/auth/social/auth0/callback`,
        }),
      });
      if (!tokenResp.ok) {
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          errorCode: 'legacy_login_failed',
        });
      }
      const tokenData = (await tokenResp.json()) as { access_token?: string };
      if (!tokenData.access_token) {
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          errorCode: 'legacy_login_failed',
        });
      }

      const userInfoResp = await fetch(`${legacyIssuer}/userinfo`, {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      if (!userInfoResp.ok) {
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          errorCode: 'legacy_login_failed',
        });
      }
      const profile = (await userInfoResp.json()) as {
        sub?: string;
        email?: string;
        email_verified?: boolean;
        given_name?: string;
        family_name?: string;
        name?: string;
      };
      if (!profile.sub || !profile.email || profile.email_verified !== true) {
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          errorCode: 'legacy_email_unverified',
        });
      }

      if (flowMode === 'link') {
        if (!linkUserId) {
          return buildSocialCallbackResponse({
            issuer,
            provider: 'auth0',
            returnTo: safeReturnTo,
            errorCode: 'UNAUTHORIZED',
          });
        }
        const linkResult = await linkSocialIdentityToUser(env, {
          userId: linkUserId,
          provider: 'auth0',
          providerSub: profile.sub,
          email: profile.email,
        });
        if (!linkResult.ok) {
          return buildSocialCallbackResponse({
            issuer,
            provider: 'auth0',
            returnTo: safeReturnTo,
            errorCode: linkResult.error,
          });
        }
        return buildSocialCallbackResponse({
          issuer,
          provider: 'auth0',
          returnTo: safeReturnTo,
          linked: true,
        });
      }

      const result = await upsertSocialUserAndIssueSession(env, ctx, {
        provider: 'auth0',
        providerSub: profile.sub,
        email: profile.email,
        firstName: profile.given_name || profile.name,
        lastName: profile.family_name,
      });

      return buildSocialCallbackResponse({
        issuer,
        provider: 'auth0',
        returnTo: safeReturnTo,
        sessionToken: result.sessionToken,
      });
    }

    if (path === '/api/auth/identifier' && request.method === 'POST') {
      const allowed = await checkRateLimit(env.SESSION_KV, `id_lookup:${clientIp ?? 'anon'}`, 30, 300);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      const body = (await request.json()) as { identifier?: string };
      const clean = (body.identifier ?? '').trim().replace(/^@+/, '').toLowerCase();
      if (!clean) {
        return json({ ok: false, error: 'IDENTIFIER_REQUIRED' }, 400);
      }
      const phoneCheck = validatePhoneNumber(body.identifier ?? '');
      const row = phoneCheck.valid
        ? await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail, primary_email, first_name, middle_name, last_name,
                    password_enabled, phone_number, phone_channel, phone_verified
             FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ? OR (phone_number = ? AND phone_verified = 1))
               AND status = 'active'
             LIMIT 1`
          )
            .bind(clean, clean, clean, phoneCheck.normalized)
            .first<Record<string, string | number | null>>()
        : await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail, primary_email, first_name, middle_name, last_name,
                    password_enabled, phone_number, phone_channel, phone_verified
             FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ?) AND status = 'active'
             LIMIT 1`
          )
            .bind(clean, clean, clean)
            .first<Record<string, string | number | null>>();
      if (!row) {
        return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);
      }
      const methodsRes = await env.AUTH_DB.prepare(
        `SELECT method_type FROM user_2fa_methods WHERE user_id = ? AND enabled = 1`
      )
        .bind(row.id)
        .all<{ method_type: TwoFactorMethodType }>();
      const enabled2faMethods = Array.from(
        new Set((methodsRes.results ?? []).map((m) => m.method_type))
      );
      const fullName = [row.first_name, row.middle_name, row.last_name].filter(Boolean).join(' ');
      return json({
        ok: true,
        account: {
          username: String(row.username),
          vzMail: String(row.vz_mail),
          maskedEmail: maskEmailWorker(String(row.primary_email)),
          maskedPhone: row.phone_number ? maskPhoneWorker(String(row.phone_number)) : null,
          phoneChannel: String(row.phone_channel ?? 'telegram'),
          fullName,
          passwordEnabled: Boolean(row.password_enabled),
          hasPasskey: enabled2faMethods.includes('passkey'),
          hasPhone: Boolean(row.phone_verified) && Boolean(row.phone_number),
          hasRecoveryPhrase: enabled2faMethods.includes('recovery_phrase'),
          enabled2faMethods,
        },
      });
    }

    if (path === '/api/auth/username/check' && request.method === 'GET') {
      const raw = url.searchParams.get('username') ?? '';
      const check = validateUsername(raw);
      if (!check.valid) {
        return json({ available: false, reason: check.reason, vzMail: check.vzMail });
      }
      const existing = await env.AUTH_DB.prepare(
        `SELECT id FROM users WHERE username = ? LIMIT 1`
      )
        .bind(check.normalized)
        .first();
      if (existing) {
        return json({
          available: false,
          reason: 'TAKEN',
          normalized: check.normalized,
          vzMail: check.vzMail,
        });
      }
      const retired = await env.AUTH_DB.prepare(
        `SELECT username FROM retired_usernames WHERE username = ? LIMIT 1`
      )
        .bind(check.normalized)
        .first();
      return json({
        available: !retired,
        reason: retired ? 'USERNAME_RETIRED' : undefined,
        normalized: check.normalized,
        vzMail: check.vzMail,
      });
    }

    if (path === '/api/auth/username/suggestions' && request.method === 'POST') {
      const body = (await request.json()) as {
        firstName?: string;
        middleName?: string;
        lastName?: string;
      };
      const mailDomain = env.PRIMARY_MAIL_DOMAIN || 'imy.li';
      const base = generateUsernameSuggestions(
        body.firstName ?? '',
        body.middleName ?? '',
        body.lastName ?? ''
      );
      const suggestions: Array<{ username: string; vzMail: string }> = [];
      for (const candidate of base) {
        const taken = await env.AUTH_DB.prepare(`SELECT id FROM users WHERE username = ? LIMIT 1`)
          .bind(candidate)
          .first();
        if (taken) continue;
        const retired = await env.AUTH_DB.prepare(
          `SELECT username FROM retired_usernames WHERE username = ? LIMIT 1`
        )
          .bind(candidate)
          .first();
        if (retired) continue;
        suggestions.push({ username: candidate, vzMail: `${candidate}@${mailDomain}` });
      }
      return json({ suggestions });
    }

    if (path === '/api/auth/register/email-otp/send' && request.method === 'POST') {
      const body = (await request.json()) as { email?: string; turnstileToken?: string };
      const check = isValidExternalEmail(body.email);
      if (!check.valid) {
        return json({ ok: false, error: check.reason }, 400);
      }
      const turnstileOk = await verifyTurnstile(env, body.turnstileToken, clientIp);
      if (!turnstileOk) {
        return json({ ok: false, error: 'BOT_CHECK_FAILED' }, 403);
      }
      const allowed = await checkRateLimit(env.SESSION_KV, `reg_otp:${clientIp ?? check.normalized}`, 5, 600);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);

      const exists = await env.AUTH_DB.prepare(
        `SELECT id FROM users WHERE primary_email = ? LIMIT 1`
      )
        .bind(check.normalized)
        .first();
      if (exists) {
        return json({ ok: false, error: 'EMAIL_ALREADY_REGISTERED' }, 409);
      }

      const code = generateNumericOtp(6);
      const codeHash = await sha256Hex(code);
      await env.SESSION_KV.put(
        `reg_otp:${check.normalized}`,
        JSON.stringify({ codeHash, attempts: 0 }),
        { expirationTtl: 600 }
      );
      const sent = await dispatchVerificationEmail(
        env,
        check.normalized,
        'Kode verifikasi Akun VZ Anda',
        `Kode verifikasi Anda adalah: ${code}\n\nMasukkan kode ini untuk melanjutkan pembuatan Akun VZ Anda. Kode berlaku selama 10 menit.`,
        code
      );
      if (!sent) {
        return json({ ok: false, error: 'EMAIL_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, email: check.normalized });
    }

    if (path === '/api/auth/register/email-otp/verify' && request.method === 'POST') {
      const body = (await request.json()) as { email?: string; code?: string };
      const check = isValidExternalEmail(body.email);
      if (!check.valid || !body.code) return json({ ok: false, error: 'INVALID_CODE' }, 400);

      const key = `reg_otp:${check.normalized}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);

      const rec = JSON.parse(raw) as { codeHash: string; attempts: number };
      if (rec.attempts >= 5) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }

      const candidateHash = await sha256Hex(body.code.trim());
      if (!constantTimeEqualString(candidateHash, rec.codeHash)) {
        await env.SESSION_KV.put(key, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
          expirationTtl: 600,
        });
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      await env.SESSION_KV.delete(key);
      const verifiedToken = randomToken(24);
      const recoveryPhraseWords = generateRecoveryPhrase();
      const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
      await env.SESSION_KV.put(
        `reg_verified:${verifiedToken}`,
        JSON.stringify({
          contactType: 'email',
          email: check.normalized,
          recoveryPhraseWords,
          recoveryChallengeIndices,
        }),
        { expirationTtl: 1800 }
      );
      return json({
        ok: true,
        verificationToken: verifiedToken,
        emailVerificationToken: verifiedToken,
        contactType: 'email',
        recoveryPhrasePreview: recoveryPhraseWords,
        recoveryChallengeIndices,
      });
    }

    if (path === '/api/auth/register/phone-otp/send' && request.method === 'POST') {
      const body = (await request.json()) as {
        phone?: string;
        channel?: PhoneOtpDeliveryChannel;
        turnstileToken?: string;
      };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) {
        return json({ ok: false, error: 'INVALID_PHONE' }, 400);
      }
      const phoneVerifConfig = getPhoneVerificationMethodsConfig(env);
      if (!phoneVerifConfig.otp.anyEnabled) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const activeChannels = getActiveOtpDeliveryChannels(phoneVerifConfig);
      const requestedChannel = body.channel;
      let chosenChannel: PhoneOtpDeliveryChannel;
      if (
        requestedChannel === 'whatsapp' ||
        requestedChannel === 'telegram' ||
        requestedChannel === 'sms' ||
        requestedChannel === 'voice_call'
      ) {
        const isConfigured =
          requestedChannel === 'voice_call'
            ? phoneVerifConfig.otp.voiceCall
            : phoneVerifConfig.otp[requestedChannel];
        if (!isConfigured) {
          return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
        }
        chosenChannel = requestedChannel;
      } else {
        chosenChannel = activeChannels[0];
      }

      const turnstileOk = await verifyTurnstile(env, body.turnstileToken, clientIp);
      if (!turnstileOk) {
        return json({ ok: false, error: 'BOT_CHECK_FAILED' }, 403);
      }
      const ipAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_phone_otp:${clientIp ?? phoneCheck.normalized}`,
        5,
        600
      );
      const numAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_phone_otp_num:${phoneCheck.normalized}`,
        5,
        600
      );
      if (!ipAllowed || !numAllowed) {
        return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      }

      const exists = await env.AUTH_DB.prepare(
        `SELECT id FROM users WHERE phone_number = ? AND phone_verified = 1 LIMIT 1`
      )
        .bind(phoneCheck.normalized)
        .first();
      if (exists) {
        return json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' }, 409);
      }

      const code = generateNumericOtp(6);
      const codeHash = await sha256Hex(code);
      const key = `reg_phone_otp:${phoneCheck.normalized}`;
      await env.SESSION_KV.put(
        key,
        JSON.stringify({ codeHash, channel: chosenChannel, attempts: 0 }),
        { expirationTtl: 600 }
      );
      const delivered =
        chosenChannel === 'voice_call'
          ? await dispatchVoiceOtp(env, phoneCheck.normalized, code)
          : await dispatchPhoneOtp(env, chosenChannel, phoneCheck.normalized, code);
      if (!delivered) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, phone: phoneCheck.normalized, channel: chosenChannel });
    }

    if (path === '/api/auth/register/phone-otp/verify' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; code?: string };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid || !body.code?.trim()) {
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      const key = `reg_phone_otp:${phoneCheck.normalized}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);

      const rec = JSON.parse(raw) as {
        codeHash: string;
        channel: PhoneOtpDeliveryChannel;
        attempts: number;
      };
      if (rec.attempts >= 5) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }

      const candidateHash = await sha256Hex(body.code.trim());
      if (!constantTimeEqualString(candidateHash, rec.codeHash)) {
        await env.SESSION_KV.put(key, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
          expirationTtl: 600,
        });
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      await env.SESSION_KV.delete(key);
      const verifiedToken = randomToken(24);
      const recoveryPhraseWords = generateRecoveryPhrase();
      const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
      const storedChannel = normalizeStoredPhoneChannel(rec.channel);
      await env.SESSION_KV.put(
        `reg_verified:${verifiedToken}`,
        JSON.stringify({
          contactType: 'phone',
          phone: phoneCheck.normalized,
          channel: storedChannel,
          verificationMethod: rec.channel === 'voice_call' ? 'voice_otp' : 'otp',
          recoveryPhraseWords,
          recoveryChallengeIndices,
        }),
        { expirationTtl: 1800 }
      );
      return json({
        ok: true,
        verificationToken: verifiedToken,
        emailVerificationToken: verifiedToken,
        contactType: 'phone',
        phone: phoneCheck.normalized,
        channel: storedChannel,
        recoveryPhrasePreview: recoveryPhraseWords,
        recoveryChallengeIndices,
      });
    }

    // Category 2: Missed Call / Flash Call Verification (`send` -> `verify`)
    if (path === '/api/auth/register/phone-missed-call/send' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; turnstileToken?: string };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) {
        return json({ ok: false, error: 'INVALID_PHONE' }, 400);
      }
      const phoneVerifConfig = getPhoneVerificationMethodsConfig(env);
      if (!phoneVerifConfig.missedCall.enabled) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const turnstileOk = await verifyTurnstile(env, body.turnstileToken, clientIp);
      if (!turnstileOk) {
        return json({ ok: false, error: 'BOT_CHECK_FAILED' }, 403);
      }
      const ipAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_missed_call:${clientIp ?? phoneCheck.normalized}`,
        5,
        600
      );
      const numAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_missed_call_num:${phoneCheck.normalized}`,
        5,
        600
      );
      if (!ipAllowed || !numAllowed) {
        return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      }
      const exists = await env.AUTH_DB.prepare(
        `SELECT id FROM users WHERE phone_number = ? AND phone_verified = 1 LIMIT 1`
      )
        .bind(phoneCheck.normalized)
        .first();
      if (exists) {
        return json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' }, 409);
      }

      const callResult = await dispatchMissedCall(env, phoneCheck.normalized);
      if (!callResult.ok) {
        return json({ ok: false, error: 'MISSED_CALL_FAILED' }, 503);
      }
      const codeHash = await sha256Hex(callResult.expectedDigits);
      await env.SESSION_KV.put(
        `reg_missed_call:${phoneCheck.normalized}`,
        JSON.stringify({
          codeHash,
          digitsLength: callResult.expectedDigits.length,
          attempts: 0,
        }),
        { expirationTtl: 300 }
      );
      return json({
        ok: true,
        phone: phoneCheck.normalized,
        digitsLength: callResult.expectedDigits.length,
        maskedCallerPrefix: callResult.maskedCallerPrefix,
      });
    }

    if (path === '/api/auth/register/phone-missed-call/verify' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; code?: string };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      const cleanDigits = (body.code ?? '').replace(/[^0-9]/g, '');
      if (!phoneCheck.valid || cleanDigits.length < 4 || cleanDigits.length > 6) {
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }
      const key = `reg_missed_call:${phoneCheck.normalized}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);

      const rec = JSON.parse(raw) as {
        codeHash: string;
        digitsLength: number;
        attempts: number;
      };
      if (rec.attempts >= 5) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }
      const candidateHash = await sha256Hex(cleanDigits);
      if (!constantTimeEqualString(candidateHash, rec.codeHash)) {
        await env.SESSION_KV.put(key, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
          expirationTtl: 300,
        });
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      await env.SESSION_KV.delete(key);
      const verifiedToken = randomToken(24);
      const recoveryPhraseWords = generateRecoveryPhrase();
      const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
      await env.SESSION_KV.put(
        `reg_verified:${verifiedToken}`,
        JSON.stringify({
          contactType: 'phone',
          phone: phoneCheck.normalized,
          channel: 'sms',
          verificationMethod: 'missed_call',
          recoveryPhraseWords,
          recoveryChallengeIndices,
        }),
        { expirationTtl: 1800 }
      );
      return json({
        ok: true,
        verificationToken: verifiedToken,
        emailVerificationToken: verifiedToken,
        contactType: 'phone',
        phone: phoneCheck.normalized,
        channel: 'sms',
        recoveryPhrasePreview: recoveryPhraseWords,
        recoveryChallengeIndices,
      });
    }

    // Category 3: Reverse OTP / User-Initiated Text Verification (`start` -> webhook -> `status`)
    if (path === '/api/auth/register/phone-reverse/start' && request.method === 'POST') {
      const body = (await request.json()) as {
        phone?: string;
        channel?: ReverseOtpChannel;
        turnstileToken?: string;
      };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) {
        return json({ ok: false, error: 'INVALID_PHONE' }, 400);
      }
      const phoneVerifConfig = getPhoneVerificationMethodsConfig(env);
      if (!phoneVerifConfig.reverseOtp.anyEnabled) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const activeChannels = getActiveReverseOtpChannels(phoneVerifConfig);
      let chosenChannel: ReverseOtpChannel;
      if (body.channel === 'whatsapp' || body.channel === 'telegram' || body.channel === 'sms') {
        if (!phoneVerifConfig.reverseOtp[body.channel]) {
          return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
        }
        chosenChannel = body.channel;
      } else {
        chosenChannel = activeChannels[0];
      }

      const turnstileOk = await verifyTurnstile(env, body.turnstileToken, clientIp);
      if (!turnstileOk) {
        return json({ ok: false, error: 'BOT_CHECK_FAILED' }, 403);
      }
      const ipAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_reverse:${clientIp ?? phoneCheck.normalized}`,
        6,
        600
      );
      const numAllowed = await checkRateLimit(
        env.SESSION_KV,
        `reg_reverse_num:${phoneCheck.normalized}`,
        6,
        600
      );
      if (!ipAllowed || !numAllowed) {
        return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      }

      const exists = await env.AUTH_DB.prepare(
        `SELECT id FROM users WHERE phone_number = ? AND phone_verified = 1 LIMIT 1`
      )
        .bind(phoneCheck.normalized)
        .first();
      if (exists) {
        return json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' }, 409);
      }

      const destination =
        chosenChannel === 'whatsapp'
          ? (env.WHATSAPP_REVERSE_NUMBER || '').trim()
          : chosenChannel === 'telegram'
            ? (env.TELEGRAM_BOT_USERNAME || '').trim().replace(/^@+/, '')
            : (env.SMS_REVERSE_NUMBER || '').trim();
      if (!destination) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }

      const sessionId = randomToken(20);
      const code = `VZ-${generateNumericOtp(6)}`;
      const codeHash = await sha256Hex(code);
      const deepLink = buildReverseOtpDeepLink(chosenChannel, destination, code);
      await env.SESSION_KV.put(
        `reg_reverse_sess:${sessionId}`,
        JSON.stringify({
          phone: phoneCheck.normalized,
          channel: chosenChannel,
          codeHash,
          status: 'pending',
          createdAt: Date.now(),
        }),
        { expirationTtl: 600 }
      );
      await env.SESSION_KV.put(
        `reg_reverse_code:${codeHash}`,
        JSON.stringify({
          sessionId,
          phone: phoneCheck.normalized,
          channel: chosenChannel,
        }),
        { expirationTtl: 600 }
      );

      return json({
        ok: true,
        sessionId,
        code,
        channel: chosenChannel,
        destination: chosenChannel === 'telegram' ? `@${destination}` : destination,
        deepLink,
        expiresInSeconds: 600,
      });
    }

    if (path === '/api/auth/register/phone-reverse/status' && request.method === 'POST') {
      const body = (await request.json()) as { sessionId?: string };
      const sessionId = (body.sessionId ?? '').trim();
      if (!sessionId || sessionId.length > 128) {
        return json({ ok: false, error: 'REVERSE_OTP_EXPIRED' }, 400);
      }
      const sessKey = `reg_reverse_sess:${sessionId}`;
      const raw = await env.SESSION_KV.get(sessKey);
      if (!raw) {
        return json({ ok: false, error: 'REVERSE_OTP_EXPIRED' }, 404);
      }
      const sess = JSON.parse(raw) as {
        phone: string;
        channel: ReverseOtpChannel;
        codeHash: string;
        status: 'pending' | 'verified';
      };
      if (sess.status !== 'verified') {
        return json({ ok: true, status: 'pending' });
      }

      await env.SESSION_KV.delete(sessKey);
      await env.SESSION_KV.delete(`reg_reverse_code:${sess.codeHash}`);
      const verifiedToken = randomToken(24);
      const recoveryPhraseWords = generateRecoveryPhrase();
      const recoveryChallengeIndices = pickRecoveryChallengeIndices(3);
      await env.SESSION_KV.put(
        `reg_verified:${verifiedToken}`,
        JSON.stringify({
          contactType: 'phone',
          phone: sess.phone,
          channel: sess.channel,
          verificationMethod: 'reverse_otp',
          recoveryPhraseWords,
          recoveryChallengeIndices,
        }),
        { expirationTtl: 1800 }
      );
      return json({
        ok: true,
        status: 'verified',
        verificationToken: verifiedToken,
        emailVerificationToken: verifiedToken,
        contactType: 'phone',
        phone: sess.phone,
        channel: sess.channel,
        recoveryPhrasePreview: recoveryPhraseWords,
        recoveryChallengeIndices,
      });
    }

    // Inbound Webhooks for Reverse OTP (WhatsApp Cloud API, Telegram Bot API, & SMS Gateway)
    if (path === '/api/webhooks/phone-verify/whatsapp' && request.method === 'GET') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token') || '';
      const challenge = url.searchParams.get('hub.challenge') || '';
      const expectedToken = env.WHATSAPP_WEBHOOK_VERIFY_TOKEN?.trim() || '';
      if (
        mode === 'subscribe' &&
        expectedToken &&
        constantTimeEqualString(token, expectedToken) &&
        /^[a-zA-Z0-9._-]{1,128}$/.test(challenge)
      ) {
        return new Response(challenge, {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }
      return json({ ok: false, error: 'FORBIDDEN' }, 403);
    }

    if (path === '/api/webhooks/phone-verify/whatsapp' && request.method === 'POST') {
      const rawBody = await request.text();
      const appSecret = env.WHATSAPP_APP_SECRET?.trim() || '';
      const sharedSecret = env.REVERSE_OTP_WEBHOOK_SECRET?.trim() || '';
      if (!appSecret && !sharedSecret) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      if (appSecret) {
        const sigHeader = (request.headers.get('X-Hub-Signature-256') || '').trim();
        const expectedHex = await computeHmacSha256Hex(appSecret, rawBody);
        if (!constantTimeEqualString(sigHeader, `sha256=${expectedHex}`)) {
          return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
        }
      } else {
        const provided = extractWebhookSecretFromHeaders(request);
        if (!provided || !constantTimeEqualString(provided, sharedSecret)) {
          return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
        }
      }

      let payload: Record<string, unknown> = {};
      try {
        payload = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        return json({ ok: false, error: 'INVALID_JSON' }, 400);
      }

      const entries = Array.isArray(payload.entry) ? payload.entry : [];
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
            const codeHash = await sha256Hex(code);
            const idxRaw = await env.SESSION_KV.get(`reg_reverse_code:${codeHash}`);
            if (!idxRaw) continue;
            const idx = JSON.parse(idxRaw) as {
              sessionId: string;
              phone: string;
              channel: ReverseOtpChannel;
            };
            if (idx.channel !== 'whatsapp' || idx.phone !== sender.normalized) continue;
            const sessRaw = await env.SESSION_KV.get(`reg_reverse_sess:${idx.sessionId}`);
            if (!sessRaw) continue;
            const sess = JSON.parse(sessRaw) as Record<string, unknown>;
            await env.SESSION_KV.put(
              `reg_reverse_sess:${idx.sessionId}`,
              JSON.stringify({ ...sess, status: 'verified', verifiedAt: Date.now() }),
              { expirationTtl: 600 }
            );
            verifiedCount += 1;
          }
        }
      }
      return json({ ok: true, verified: verifiedCount });
    }

    if (path === '/api/webhooks/phone-verify/telegram' && request.method === 'POST') {
      const expectedSecret = env.TELEGRAM_WEBHOOK_SECRET?.trim() || '';
      if (!expectedSecret) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const headerSecret = (request.headers.get('X-Telegram-Bot-Api-Secret-Token') || '').trim();
      if (!headerSecret || !constantTimeEqualString(headerSecret, expectedSecret)) {
        return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      }
      const update = (await request.json().catch(() => ({}))) as {
        message?: {
          chat?: { id?: number | string };
          from?: { id?: number | string };
          text?: string;
          contact?: { phone_number?: string; user_id?: number | string };
        };
      };
      const msg = update.message;
      const chatId = msg?.chat?.id ? String(msg.chat.id) : '';
      const fromId = msg?.from?.id ? String(msg.from.id) : '';
      if (!chatId || !fromId) return json({ ok: true });

      const replyTelegram = async (text: string, requestContact = false) => {
        if (!env.TELEGRAM_BOT_TOKEN) return;
        await fetch(
          `https://api.telegram.org/bot${encodeURIComponent(env.TELEGRAM_BOT_TOKEN)}/sendMessage`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              chat_id: chatId,
              text,
              ...(requestContact
                ? {
                    reply_markup: {
                      keyboard: [[{ text: 'Bagikan Nomor Telepon Saya', request_contact: true }]],
                      one_time_keyboard: true,
                      resize_keyboard: true,
                    },
                  }
                : { reply_markup: { remove_keyboard: true } }),
            }),
          }
        ).catch(() => {});
      };

      // Step A: User sent /start VZ-XXXXXX or typed VZ-XXXXXX -> bind chat and ask Telegram native contact share
      const code = extractReverseOtpCode(msg?.text);
      if (code) {
        const codeHash = await sha256Hex(code);
        const idxRaw = await env.SESSION_KV.get(`reg_reverse_code:${codeHash}`);
        if (!idxRaw) {
          await replyTelegram('Kode verifikasi tidak ditemukan atau sudah kedaluwarsa.');
          return json({ ok: true });
        }
        const idx = JSON.parse(idxRaw) as {
          sessionId: string;
          phone: string;
          channel: ReverseOtpChannel;
        };
        if (idx.channel !== 'telegram') return json({ ok: true });
        await env.SESSION_KV.put(
          `reg_reverse_tg_chat:${chatId}`,
          JSON.stringify({ sessionId: idx.sessionId, fromId }),
          { expirationTtl: 600 }
        );
        await replyTelegram(
          'Ketuk tombol "Bagikan Nomor Telepon Saya" di bawah untuk mengonfirmasi kepemilikan nomor Anda di Akun VZ.',
          true
        );
        return json({ ok: true, awaitingContact: true });
      }

      // Step B: User shared verified Telegram contact -> match sender user_id and phone number
      if (msg?.contact?.phone_number && String(msg.contact.user_id ?? '') === fromId) {
        const pendingRaw = await env.SESSION_KV.get(`reg_reverse_tg_chat:${chatId}`);
        if (!pendingRaw) return json({ ok: true });
        const pending = JSON.parse(pendingRaw) as { sessionId: string; fromId: string };
        if (pending.fromId !== fromId) return json({ ok: true });
        const sessRaw = await env.SESSION_KV.get(`reg_reverse_sess:${pending.sessionId}`);
        if (!sessRaw) return json({ ok: true });
        const sess = JSON.parse(sessRaw) as {
          phone: string;
          channel: ReverseOtpChannel;
          codeHash: string;
          status: string;
        };
        const contactPhone = validatePhoneNumber(msg.contact.phone_number);
        if (!contactPhone.valid || contactPhone.normalized !== sess.phone) {
          await replyTelegram(
            'Nomor telepon Telegram Anda tidak cocok dengan nomor yang dimasukkan di halaman pendaftaran.'
          );
          return json({ ok: true, matched: false });
        }
        await env.SESSION_KV.put(
          `reg_reverse_sess:${pending.sessionId}`,
          JSON.stringify({ ...sess, status: 'verified', verifiedAt: Date.now() }),
          { expirationTtl: 600 }
        );
        await env.SESSION_KV.delete(`reg_reverse_tg_chat:${chatId}`);
        await replyTelegram('Nomor telepon berhasil diverifikasi! Silakan kembali ke halaman Akun VZ.');
        return json({ ok: true, verified: true });
      }

      return json({ ok: true });
    }

    if (path === '/api/webhooks/phone-verify/sms' && request.method === 'POST') {
      const expectedSecret = env.REVERSE_OTP_WEBHOOK_SECRET?.trim() || '';
      if (!expectedSecret) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const provided = extractWebhookSecretFromHeaders(request);
      if (!provided || !constantTimeEqualString(provided, expectedSecret)) {
        return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      }
      const body = (await request.json().catch(() => ({}))) as {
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
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }
      const codeHash = await sha256Hex(code);
      const idxRaw = await env.SESSION_KV.get(`reg_reverse_code:${codeHash}`);
      if (!idxRaw) {
        return json({ ok: false, error: 'REVERSE_OTP_EXPIRED' }, 404);
      }
      const idx = JSON.parse(idxRaw) as {
        sessionId: string;
        phone: string;
        channel: ReverseOtpChannel;
      };
      if (idx.channel !== 'sms' || idx.phone !== sender.normalized) {
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }
      const sessRaw = await env.SESSION_KV.get(`reg_reverse_sess:${idx.sessionId}`);
      if (!sessRaw) {
        return json({ ok: false, error: 'REVERSE_OTP_EXPIRED' }, 404);
      }
      const sess = JSON.parse(sessRaw) as Record<string, unknown>;
      await env.SESSION_KV.put(
        `reg_reverse_sess:${idx.sessionId}`,
        JSON.stringify({ ...sess, status: 'verified', verifiedAt: Date.now() }),
        { expirationTtl: 600 }
      );
      return json({ ok: true, verified: true });
    }

    if (path === '/api/auth/register/complete' && request.method === 'POST') {
      const body = (await request.json()) as {
        verificationToken?: string;
        emailVerificationToken?: string;
        firstName?: string;
        middleName?: string;
        lastName?: string;
        birthPlace?: string;
        birthDay?: number;
        birthMonth?: number;
        birthYear?: number;
        gender?: string;
        customGender?: string;
        accountType?: string;
        username?: string;
        password?: string;
        saveRecoveryPhrase?: boolean;
        enableRecoveryPhrase?: boolean;
        recoveryPhraseAnswers?: Array<{ index: number; word: string }>;
        activateVzMail?: boolean;
        vzMailConsentAccepted?: boolean;
      };

      const verificationToken = (body.verificationToken || body.emailVerificationToken || '').trim();
      if (!verificationToken) {
        return json({ ok: false, error: 'CONTACT_NOT_VERIFIED' }, 400);
      }
      const verRaw = await env.SESSION_KV.get(`reg_verified:${verificationToken}`);
      if (!verRaw) return json({ ok: false, error: 'CONTACT_VERIFICATION_EXPIRED' }, 400);
      const verified = JSON.parse(verRaw) as {
        contactType?: 'email' | 'phone';
        email?: string;
        phone?: string;
        channel?: PhoneChannel;
        recoveryPhraseWords?: string[];
        recoveryChallengeIndices?: number[];
      };
      const isPhoneVerifiedReg = verified.contactType === 'phone' && Boolean(verified.phone);
      const verifiedEmail = !isPhoneVerifiedReg ? verified.email : undefined;
      if (!isPhoneVerifiedReg && !verifiedEmail) {
        return json({ ok: false, error: 'CONTACT_VERIFICATION_EXPIRED' }, 400);
      }

      const userCheck = validateUsername(body.username);
      if (!userCheck.valid) return json({ ok: false, error: 'INVALID_USERNAME' }, 400);

      const retiredHit = await env.AUTH_DB.prepare(
        `SELECT username FROM retired_usernames WHERE username = ? LIMIT 1`
      )
        .bind(userCheck.normalized)
        .first();
      if (retiredHit) {
        return json({ ok: false, error: 'USERNAME_RETIRED' }, 409);
      }

      if (isPhoneVerifiedReg && verified.phone) {
        const phoneTaken = await env.AUTH_DB.prepare(
          `SELECT id FROM users WHERE phone_number = ? AND phone_verified = 1 LIMIT 1`
        )
          .bind(verified.phone)
          .first();
        if (phoneTaken) {
          return json({ ok: false, error: 'PHONE_ALREADY_REGISTERED' }, 409);
        }
      }

      const activateVzMail = Boolean(body.activateVzMail);
      if (activateVzMail && !body.vzMailConsentAccepted) {
        return json({ ok: false, error: 'VZMAIL_CONSENT_REQUIRED' }, 400);
      }

      const dob = validateBirthDate(
        Number(body.birthDay),
        Number(body.birthMonth),
        Number(body.birthYear)
      );
      if (!dob.valid) return json({ ok: false, error: dob.reason }, 400);

      const pwStrength = evaluatePasswordStrength(body.password ?? '');
      if (!pwStrength.valid) return json({ ok: false, error: 'WEAK_PASSWORD' }, 400);

      const enablePhrase = Boolean(body.saveRecoveryPhrase || body.enableRecoveryPhrase);
      let verifiedPhraseWords: string[] | null = null;
      let verifiedPhraseWordHashes: string[] | null = null;
      if (enablePhrase) {
        if (
          !Array.isArray(verified.recoveryPhraseWords) ||
          verified.recoveryPhraseWords.length !== 12 ||
          !Array.isArray(verified.recoveryChallengeIndices) ||
          verified.recoveryChallengeIndices.length === 0 ||
          !Array.isArray(body.recoveryPhraseAnswers)
        ) {
          return json({ ok: false, error: 'PHRASE_VERIFICATION_FAILED' }, 400);
        }
        const wordHashes = await hashRecoveryPhraseWords(verified.recoveryPhraseWords);
        const phraseMatch = await verifyRecoveryPhraseWordHashes(
          wordHashes,
          body.recoveryPhraseAnswers,
          verified.recoveryChallengeIndices
        );
        if (!phraseMatch) {
          return json({ ok: false, error: 'PHRASE_VERIFICATION_FAILED' }, 400);
        }
        verifiedPhraseWords = verified.recoveryPhraseWords;
        verifiedPhraseWordHashes = wordHashes;
      }

      const userId = `vzu_${randomToken(16)}`;
      const passwordHash = await hashPasswordWorker(body.password!);
      const gender =
        body.gender === 'female' || body.gender === 'male' || body.gender === 'custom'
          ? body.gender
          : 'prefer_not_to_say';
      const accountType =
        body.accountType === 'organization' || body.accountType === 'business'
          ? body.accountType
          : 'personal';
      const nowIso = new Date().toISOString();
      const firstName = (body.firstName ?? '').trim().slice(0, 64);
      const middleName = body.middleName?.trim().slice(0, 64) || '';
      const lastName = body.lastName?.trim().slice(0, 64) || '';
      const birthPlace = body.birthPlace?.trim().slice(0, 80) || '';
      const customGender = gender === 'custom' ? body.customGender?.trim().slice(0, 64) || '' : '';
      const oneTimeEligible = !activateVzMail;
      const storedPrimaryEmail = isPhoneVerifiedReg ? userCheck.vzMail : verifiedEmail!;
      const storedPrimaryEmailVerified = isPhoneVerifiedReg ? 0 : 1;
      const storedRecoveryEmail = isPhoneVerifiedReg ? null : verifiedEmail!;
      const storedPhoneNumber = isPhoneVerifiedReg ? verified.phone! : null;
      const storedPhoneChannel: PhoneChannel =
        isPhoneVerifiedReg &&
        (verified.channel === 'whatsapp' ||
          verified.channel === 'telegram' ||
          verified.channel === 'sms')
          ? verified.channel
          : 'telegram';
      const storedPhoneVerified = isPhoneVerifiedReg ? 1 : 0;

      try {
        await env.AUTH_DB.prepare(
          `INSERT INTO users (
            id, username, vz_mail, primary_email, primary_email_verified,
            first_name, middle_name, last_name, birth_place, birth_date,
            gender, custom_gender, account_type, password_hash, password_enabled,
            recovery_email, recovery_email_verified,
            phone_number, phone_channel, phone_verified,
            vz_mail_activated, vz_mail_activated_at, one_time_username_eligible
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 0, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            userId,
            userCheck.normalized,
            userCheck.vzMail,
            storedPrimaryEmail,
            storedPrimaryEmailVerified,
            firstName,
            middleName || null,
            lastName || null,
            birthPlace || null,
            dob.isoDate,
            gender,
            customGender || null,
            accountType,
            passwordHash,
            storedRecoveryEmail,
            storedPhoneNumber,
            storedPhoneChannel,
            storedPhoneVerified,
            activateVzMail ? 1 : 0,
            activateVzMail ? nowIso : null,
            oneTimeEligible ? 1 : 0
          )
          .run();
      } catch {
        return json({ ok: false, error: 'USERNAME_OR_EMAIL_TAKEN' }, 409);
      }

      if (enablePhrase && verifiedPhraseWords && verifiedPhraseWordHashes) {
        const phraseHash = await sha256Hex(normalizeRecoveryPhrase(verifiedPhraseWords));
        await env.AUTH_DB.prepare(
          `INSERT INTO user_2fa_methods (id, user_id, method_type, label, secret_hash, metadata_json, enabled, verified_at)
           VALUES (?, ?, 'recovery_phrase', '12 Kata Pemulihan', ?, ?, 1, CURRENT_TIMESTAMP)`
        )
          .bind(
            `m2fa_${randomToken(12)}`,
            userId,
            phraseHash,
            JSON.stringify({ wordHashes: verifiedPhraseWordHashes })
          )
          .run();
      }

      await env.SESSION_KV.delete(`reg_verified:${verificationToken}`);
      if (activateVzMail && env.VZMAIL) {
        ctx.waitUntil(notifyVzMailProvision(env, userCheck.normalized));
      }

      const sessionToken = randomToken(32);
      const session: SessionPayload = {
        userId,
        username: userCheck.normalized,
        vzMail: userCheck.vzMail,
        amr: ['pwd', isPhoneVerifiedReg ? 'phone_verified' : 'email_verified'],
        createdAt: Date.now(),
        expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
      };
      await env.SESSION_KV.put(`sess:${await sha256Hex(sessionToken)}`, JSON.stringify(session), {
        expirationTtl: 60 * 60 * 24 * 14,
      });

      const createdPublicUser = await loadPublicUserById(env, userId);
      return json(
        {
          ok: true,
          token: sessionToken,
          user: createdPublicUser,
        },
        201,
        { 'Set-Cookie': buildSessionCookie(sessionToken) }
      );
    }

    if (path === '/api/account/vzmail/activate' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) {
        return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      }
      const body = (await request.json()) as { acceptTerms?: boolean };
      if (body.acceptTerms !== true) {
        return json({ ok: false, error: 'VZMAIL_CONSENT_REQUIRED' }, 400);
      }
      const nowIso = new Date().toISOString();
      await env.AUTH_DB.prepare(
        `UPDATE users
         SET vz_mail_activated = 1,
             vz_mail_activated_at = COALESCE(vz_mail_activated_at, ?),
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
        .bind(nowIso, auth.session.userId)
        .run();

      if (!auth.user.vzMailActivated && env.VZMAIL) {
        ctx.waitUntil(notifyVzMailProvision(env, String(auth.user.username)));
      }

      const refreshed = await loadAuthenticatedSessionUser(request, env);
      return json({ ok: true, user: refreshed?.user ?? auth.user });
    }

    // ------------------------------------------------------------------------
    // Authenticated Account Security Management (`/api/account/security/*`)
    // ------------------------------------------------------------------------
    if (path === '/api/account/security/password-toggle' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as { enabled?: boolean };
      if (typeof body.enabled !== 'boolean') {
        return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
      }
      if (
        !body.enabled &&
        !auth.user.primaryEmailVerified &&
        !auth.user.phoneVerified &&
        (auth.user.passkeys as unknown[]).length === 0
      ) {
        return json({ ok: false, error: 'NEED_ALTERNATIVE_SIGNIN' }, 400);
      }
      await env.AUTH_DB.prepare(
        `UPDATE users SET password_enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
      )
        .bind(body.enabled ? 1 : 0, auth.session.userId)
        .run();
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    if (path === '/api/account/security/totp/setup' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const secret = generateBase32Secret(20);
      await env.SESSION_KV.put(
        `sec_totp:${auth.session.userId}`,
        JSON.stringify({ secret }),
        { expirationTtl: 900 }
      );
      const otpauthUri = buildTotpOtpauthUri({
        accountLabel: String(auth.user.vzMail),
        secret,
        issuer: 'VZ Accounts',
      });
      return json({ ok: true, secret, otpauthUri });
    }

    if (path === '/api/account/security/totp/confirm' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as { code?: string };
      const pendingRaw = await env.SESSION_KV.get(`sec_totp:${auth.session.userId}`);
      if (!pendingRaw) return json({ ok: false, error: 'SETUP_EXPIRED' }, 400);
      const pending = JSON.parse(pendingRaw) as { secret: string };
      const valid = await verifyTotpCode(pending.secret, body.code ?? '');
      if (!valid) return json({ ok: false, error: 'INVALID_CODE' }, 400);

      await env.AUTH_DB.prepare(
        `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'totp'`
      )
        .bind(auth.session.userId)
        .run();
      await env.AUTH_DB.prepare(
        `INSERT INTO user_2fa_methods (id, user_id, method_type, label, secret_encrypted, enabled, verified_at)
         VALUES (?, ?, 'totp', 'Aplikasi Authenticator', ?, 1, CURRENT_TIMESTAMP)`
      )
        .bind(`m2fa_${randomToken(12)}`, auth.session.userId, pending.secret)
        .run();
      await env.SESSION_KV.delete(`sec_totp:${auth.session.userId}`);
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    if (path === '/api/account/security/totp' && request.method === 'DELETE') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      await env.AUTH_DB.prepare(
        `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'totp'`
      )
        .bind(auth.session.userId)
        .run();
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    if (path === '/api/account/security/recovery-email' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as {
        email?: string;
        enabled?: boolean;
        action?: 'send' | 'confirm';
        code?: string;
      };

      if (body.enabled === false) {
        await env.AUTH_DB.prepare(
          `UPDATE users SET recovery_email_verified = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'recovery_email'`
        )
          .bind(auth.session.userId)
          .run();
        const updated = await loadPublicUserById(env, auth.session.userId);
        return json({ ok: true, user: updated });
      }

      if (body.action === 'confirm') {
        const pendingKey = `sec_rec_email:${auth.session.userId}`;
        const pendingRaw = await env.SESSION_KV.get(pendingKey);
        if (!pendingRaw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);
        const pending = JSON.parse(pendingRaw) as { email: string; codeHash: string; attempts: number };
        if (pending.attempts >= 5) {
          await env.SESSION_KV.delete(pendingKey);
          return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
        }
        const candHash = await sha256Hex((body.code ?? '').trim());
        if (!body.code?.trim() || !constantTimeEqualString(candHash, pending.codeHash)) {
          await env.SESSION_KV.put(
            pendingKey,
            JSON.stringify({ ...pending, attempts: pending.attempts + 1 }),
            { expirationTtl: 600 }
          );
          return json({ ok: false, error: 'INVALID_CODE' }, 400);
        }
        await env.SESSION_KV.delete(pendingKey);
        await env.AUTH_DB.prepare(
          `UPDATE users SET recovery_email = ?, recovery_email_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(pending.email, auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'recovery_email'`
        )
          .bind(auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `INSERT INTO user_2fa_methods (id, user_id, method_type, label, enabled, verified_at)
           VALUES (?, ?, 'recovery_email', ?, 1, CURRENT_TIMESTAMP)`
        )
          .bind(`m2fa_${randomToken(12)}`, auth.session.userId, pending.email)
          .run();
        const updated = await loadPublicUserById(env, auth.session.userId);
        return json({ ok: true, user: updated });
      }

      const target = (body.email ?? String(auth.user.primaryEmail)).trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(target)) {
        return json({ ok: false, error: 'INVALID_EMAIL' }, 400);
      }

      // If matching the already-verified primary email, enable immediately without redundant OTP
      if (target === String(auth.user.primaryEmail).toLowerCase() && Boolean(auth.user.primaryEmailVerified)) {
        await env.AUTH_DB.prepare(
          `UPDATE users SET recovery_email = ?, recovery_email_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(target, auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'recovery_email'`
        )
          .bind(auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `INSERT INTO user_2fa_methods (id, user_id, method_type, label, enabled, verified_at)
           VALUES (?, ?, 'recovery_email', ?, 1, CURRENT_TIMESTAMP)`
        )
          .bind(`m2fa_${randomToken(12)}`, auth.session.userId, target)
          .run();
        const updated = await loadPublicUserById(env, auth.session.userId);
        return json({ ok: true, user: updated });
      }

      // Different email requires real OTP verification via SEND_EMAIL
      const code = generateNumericOtp(6);
      await env.SESSION_KV.put(
        `sec_rec_email:${auth.session.userId}`,
        JSON.stringify({ email: target, codeHash: await sha256Hex(code), attempts: 0 }),
        { expirationTtl: 600 }
      );
      const sent = await dispatchVerificationEmail(
        env,
        target,
        'Verifikasi email pemulihan Akun VZ',
        `Kode verifikasi email pemulihan Anda adalah: ${code}\n\nKode berlaku selama 10 menit.`,
        code
      );
      if (!sent) {
        await env.SESSION_KV.delete(`sec_rec_email:${auth.session.userId}`);
        return json({ ok: false, error: 'EMAIL_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, requiresVerification: true, email: target });
    }

    if (path === '/api/account/security/recovery-phrase' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as {
        action?: 'begin' | 'confirm' | 'disable';
        answers?: Array<{ index: number; word: string }>;
      };

      if (body.action === 'disable') {
        await env.AUTH_DB.prepare(
          `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'recovery_phrase'`
        )
          .bind(auth.session.userId)
          .run();
        await env.SESSION_KV.delete(`sec_phrase:${auth.session.userId}`);
        const updated = await loadPublicUserById(env, auth.session.userId);
        return json({ ok: true, user: updated });
      }

      if (body.action === 'confirm') {
        const pendingRaw = await env.SESSION_KV.get(`sec_phrase:${auth.session.userId}`);
        if (!pendingRaw) return json({ ok: false, error: 'SETUP_EXPIRED' }, 400);
        const pending = JSON.parse(pendingRaw) as { words: string[]; challengeIndices: number[] };
        const wordHashes = await hashRecoveryPhraseWords(pending.words);
        const valid = await verifyRecoveryPhraseWordHashes(
          wordHashes,
          body.answers ?? [],
          pending.challengeIndices
        );
        if (!valid) {
          return json({ ok: false, error: 'PHRASE_VERIFICATION_FAILED' }, 400);
        }
        const phraseHash = await sha256Hex(normalizeRecoveryPhrase(pending.words));
        await env.AUTH_DB.prepare(
          `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'recovery_phrase'`
        )
          .bind(auth.session.userId)
          .run();
        await env.AUTH_DB.prepare(
          `INSERT INTO user_2fa_methods (id, user_id, method_type, label, secret_hash, metadata_json, enabled, verified_at)
           VALUES (?, ?, 'recovery_phrase', '12 Kata Pemulihan', ?, ?, 1, CURRENT_TIMESTAMP)`
        )
          .bind(
            `m2fa_${randomToken(12)}`,
            auth.session.userId,
            phraseHash,
            JSON.stringify({ wordHashes })
          )
          .run();
        await env.SESSION_KV.delete(`sec_phrase:${auth.session.userId}`);
        const updated = await loadPublicUserById(env, auth.session.userId);
        return json({ ok: true, user: updated });
      }

      // Default: 'begin' — generate 12 words & 3 random indices, require confirmation before enabling
      const words = generateRecoveryPhrase();
      const challengeIndices = pickRecoveryChallengeIndices(3);
      await env.SESSION_KV.put(
        `sec_phrase:${auth.session.userId}`,
        JSON.stringify({ words, challengeIndices }),
        { expirationTtl: 900 }
      );
      return json({ ok: true, words, challengeIndices });
    }

    // Real WebAuthn FIDO2 Passkey Registration (`options` -> `verify`) & Delete
    if (path === '/api/account/security/passkey/options' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const challenge = randomToken(32);
      const challengeId = randomToken(16);
      const webauthnOrigin = url.origin;
      const rpId = url.hostname;
      await env.SESSION_KV.put(
        `webauthn_reg:${auth.session.userId}:${challengeId}`,
        JSON.stringify({ challenge, rpId, origin: webauthnOrigin }),
        { expirationTtl: 300 }
      );
      const existingPasskeys = (auth.user.passkeys as Array<{ credentialId?: string }>)
        .map((p) => p.credentialId)
        .filter((id): id is string => Boolean(id));
      return json({
        ok: true,
        challengeId,
        challenge,
        rp: { id: rpId, name: 'Akun VZ' },
        user: {
          id: String(auth.user.id),
          name: String(auth.user.vzMail),
          displayName: String(auth.user.fullName || auth.user.username),
        },
        excludeCredentialIds: existingPasskeys,
      });
    }

    if (path === '/api/account/security/passkey/verify' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as {
        challengeId?: string;
        label?: string;
        credential?: WebAuthnRegistrationPayload;
      };
      if (!body.challengeId || !body.credential) {
        return json({ ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' }, 400);
      }
      const chKey = `webauthn_reg:${auth.session.userId}:${body.challengeId}`;
      const chRaw = await env.SESSION_KV.get(chKey);
      if (!chRaw) return json({ ok: false, error: 'SETUP_EXPIRED' }, 400);
      await env.SESSION_KV.delete(chKey);
      const ch = JSON.parse(chRaw) as { challenge: string; rpId: string; origin: string };

      const verified = await verifyWebAuthnRegistration({
        payload: body.credential,
        expectedChallenge: ch.challenge,
        expectedOrigin: ch.origin,
        expectedRpId: ch.rpId,
      });
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, 400);
      }

      const label = (body.label || 'Kunci Sandi Perangkat').trim().slice(0, 48);
      try {
        await env.AUTH_DB.prepare(
          `INSERT INTO user_2fa_methods (
             id, user_id, method_type, label, credential_id, public_key_jwk, sign_count,
             metadata_json, enabled, verified_at
           ) VALUES (?, ?, 'passkey', ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)`
        )
          .bind(
            `pk_${randomToken(10)}`,
            auth.session.userId,
            label,
            verified.credentialId,
            JSON.stringify(verified.publicKeyJwk),
            verified.signCount,
            JSON.stringify({ algorithm: verified.algorithm })
          )
          .run();
      } catch {
        return json({ ok: false, error: 'PASSKEY_ALREADY_REGISTERED' }, 409);
      }

      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    const deletePasskeyMatch = path.match(/^\/api\/account\/security\/passkey\/([^/]+)$/);
    if (deletePasskeyMatch && request.method === 'DELETE') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const passkeyId = decodeURIComponent(deletePasskeyMatch[1]);
      await env.AUTH_DB.prepare(
        `DELETE FROM user_2fa_methods WHERE id = ? AND user_id = ? AND method_type = 'passkey'`
      )
        .bind(passkeyId, auth.session.userId)
        .run();
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    if (path === '/api/account/security/phone/send' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as { phone?: string; channel?: PhoneChannel };
      const check = validatePhoneNumber(body.phone ?? '');
      if (!check.valid) return json({ ok: false, error: 'INVALID_PHONE' }, 400);
      const phoneConfig = getPhoneChannelsConfig(env);
      const safeChannel: PhoneChannel =
        body.channel === 'whatsapp' || body.channel === 'sms' ? body.channel : 'telegram';
      if (!phoneConfig[safeChannel]) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const code = generateNumericOtp(6);
      await env.SESSION_KV.put(
        `sec_phone:${auth.session.userId}`,
        JSON.stringify({
          phone: check.normalized,
          channel: safeChannel,
          codeHash: await sha256Hex(code),
          attempts: 0,
        }),
        { expirationTtl: 600 }
      );
      const delivered = await dispatchPhoneOtp(env, safeChannel, check.normalized, code);
      if (!delivered) {
        await env.SESSION_KV.delete(`sec_phone:${auth.session.userId}`);
        return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, phone: check.normalized, channel: safeChannel });
    }

    if (path === '/api/account/security/phone/confirm' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      const body = (await request.json()) as { code?: string };
      const pendingKey = `sec_phone:${auth.session.userId}`;
      const pendingRaw = await env.SESSION_KV.get(pendingKey);
      if (!pendingRaw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);
      const pending = JSON.parse(pendingRaw) as {
        phone: string;
        channel: PhoneChannel;
        codeHash: string;
        attempts: number;
      };
      if (pending.attempts >= 5) {
        await env.SESSION_KV.delete(pendingKey);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }
      const candHash = await sha256Hex((body.code ?? '').trim());
      if (!body.code?.trim() || !constantTimeEqualString(candHash, pending.codeHash)) {
        await env.SESSION_KV.put(
          pendingKey,
          JSON.stringify({ ...pending, attempts: pending.attempts + 1 }),
          { expirationTtl: 600 }
        );
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }
      await env.SESSION_KV.delete(pendingKey);
      await env.AUTH_DB.prepare(
        `UPDATE users
         SET phone_number = ?, phone_channel = ?, phone_verified = 1, updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
        .bind(pending.phone, pending.channel, auth.session.userId)
        .run();
      await env.AUTH_DB.prepare(
        `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'phone_otp'`
      )
        .bind(auth.session.userId)
        .run();
      await env.AUTH_DB.prepare(
        `INSERT INTO user_2fa_methods (id, user_id, method_type, label, enabled, verified_at)
         VALUES (?, ?, 'phone_otp', ?, 1, CURRENT_TIMESTAMP)`
      )
        .bind(`m2fa_${randomToken(12)}`, auth.session.userId, `${pending.phone} (${pending.channel})`)
        .run();
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    if (path === '/api/account/security/phone' && request.method === 'DELETE') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      await env.AUTH_DB.prepare(
        `UPDATE users SET phone_number = NULL, phone_verified = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
      )
        .bind(auth.session.userId)
        .run();
      await env.AUTH_DB.prepare(
        `DELETE FROM user_2fa_methods WHERE user_id = ? AND method_type = 'phone_otp'`
      )
        .bind(auth.session.userId)
        .run();
      const updated = await loadPublicUserById(env, auth.session.userId);
      return json({ ok: true, user: updated });
    }

    // ------------------------------------------------------------------------
    // Password, Passwordless, Passkey (WebAuthn), & 2FA Login Endpoints
    // ------------------------------------------------------------------------
    if (path === '/api/auth/login/password' && request.method === 'POST') {
      const body = (await request.json()) as { identifier?: string; password?: string };
      const idClean = (body.identifier ?? '').trim().replace(/^@+/, '').toLowerCase();
      if (!idClean || !body.password) return json({ ok: false, error: 'INVALID_CREDENTIALS' }, 400);

      const allowed = await checkRateLimit(env.SESSION_KV, `login_pw:${clientIp ?? idClean}`, 10, 300);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);

      const phoneCheck = validatePhoneNumber(body.identifier ?? '');
      const user = phoneCheck.valid
        ? await env.AUTH_DB.prepare(
            `SELECT * FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ? OR (phone_number = ? AND phone_verified = 1))
               AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean, phoneCheck.normalized)
            .first<Record<string, string | number | null>>()
        : await env.AUTH_DB.prepare(
            `SELECT * FROM users WHERE (username = ? OR vz_mail = ? OR primary_email = ?) AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean)
            .first<Record<string, string | number | null>>();

      if (!user || !user.password_hash) {
        return json({ ok: false, error: 'INVALID_CREDENTIALS' }, 401);
      }
      if (!user.password_enabled) {
        return json({ ok: false, error: 'PASSWORD_DISABLED' }, 403);
      }

      const valid = await verifyPasswordWorker(body.password, String(user.password_hash));
      if (!valid) return json({ ok: false, error: 'INVALID_CREDENTIALS' }, 401);

      const methodsRes = await env.AUTH_DB.prepare(
        `SELECT method_type FROM user_2fa_methods WHERE user_id = ? AND enabled = 1`
      )
        .bind(user.id)
        .all<{ method_type: TwoFactorMethodType }>();

      const enabledMethods = (methodsRes.results ?? []).map((r) => r.method_type);
      const policy = evaluateLogin2faPolicy({
        authMethod: 'password',
        enabled2faMethods: enabledMethods,
      });

      if (policy.requires2fa) {
        const challengeToken = randomToken(24);
        const phraseIndices = pickRecoveryChallengeIndices(3);
        await env.SESSION_KV.put(
          `mfa:${challengeToken}`,
          JSON.stringify({
            userId: String(user.id),
            methods: policy.availableMethods,
            phraseIndices,
          }),
          { expirationTtl: 600 }
        );
        return json({
          ok: true,
          requires2fa: true,
          challengeToken,
          availableMethods: policy.availableMethods,
          phraseIndices,
          maskedRecoveryEmail: user.recovery_email
            ? maskEmailWorker(String(user.recovery_email))
            : maskEmailWorker(String(user.primary_email)),
          maskedPhone: user.phone_number ? maskPhoneWorker(String(user.phone_number)) : null,
          phoneChannel: String(user.phone_channel ?? 'telegram'),
        });
      }

      const sessionToken = randomToken(32);
      await env.SESSION_KV.put(
        `sess:${await sha256Hex(sessionToken)}`,
        JSON.stringify({
          userId: String(user.id),
          username: String(user.username),
          vzMail: String(user.vz_mail),
          amr: ['pwd'],
          createdAt: Date.now(),
          expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
        }),
        { expirationTtl: 60 * 60 * 24 * 14 }
      );
      const publicUser = await loadPublicUserById(env, String(user.id));
      return json({ ok: true, requires2fa: false, token: sessionToken, user: publicUser }, 200, {
        'Set-Cookie': buildSessionCookie(sessionToken),
      });
    }

    if (path === '/api/auth/login/passwordless/send' && request.method === 'POST') {
      const body = (await request.json()) as { identifier?: string; channel?: 'email' | PhoneChannel };
      const idClean = (body.identifier ?? '').trim().replace(/^@+/, '').toLowerCase();
      if (!idClean) return json({ ok: false, error: 'IDENTIFIER_REQUIRED' }, 400);

      const allowed = await checkRateLimit(env.SESSION_KV, `pwdless_send:${clientIp ?? idClean}`, 6, 600);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);

      const phoneCheck = validatePhoneNumber(body.identifier ?? '');
      const user = phoneCheck.valid
        ? await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail, primary_email, phone_number, phone_channel, phone_verified
             FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ? OR (phone_number = ? AND phone_verified = 1))
               AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean, phoneCheck.normalized)
            .first<Record<string, string | number | null>>()
        : await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail, primary_email, phone_number, phone_channel, phone_verified
             FROM users WHERE (username = ? OR vz_mail = ? OR primary_email = ?) AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean)
            .first<Record<string, string | number | null>>();
      if (!user) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);

      const requestedChannel = body.channel ?? 'email';
      const isPhone =
        requestedChannel === 'telegram' || requestedChannel === 'whatsapp' || requestedChannel === 'sms';
      const code = generateNumericOtp(6);
      const codeHash = await sha256Hex(code);

      if (isPhone) {
        if (!user.phone_verified || !user.phone_number) {
          return json({ ok: false, error: 'PHONE_NOT_FOUND' }, 400);
        }
        const phoneConfig = getPhoneChannelsConfig(env);
        if (!phoneConfig[requestedChannel]) {
          return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
        }
        await env.SESSION_KV.put(
          `pwdless_otp:${user.id}`,
          JSON.stringify({ codeHash, channel: requestedChannel, attempts: 0 }),
          { expirationTtl: 600 }
        );
        const delivered = await dispatchPhoneOtp(env, requestedChannel, String(user.phone_number), code);
        if (!delivered) {
          await env.SESSION_KV.delete(`pwdless_otp:${user.id}`);
          return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
        }
        return json({
          ok: true,
          channel: requestedChannel,
          destination: maskPhoneWorker(String(user.phone_number)),
        });
      }

      await env.SESSION_KV.put(
        `pwdless_otp:${user.id}`,
        JSON.stringify({ codeHash, channel: 'email', attempts: 0 }),
        { expirationTtl: 600 }
      );
      const sent = await dispatchVerificationEmail(
        env,
        String(user.primary_email),
        'Kode masuk Akun VZ Anda',
        `Kode masuk sekali pakai Anda adalah: ${code}\n\nKode berlaku selama 10 menit. Jangan bagikan kode ini kepada siapa pun.`,
        code
      );
      if (!sent) {
        await env.SESSION_KV.delete(`pwdless_otp:${user.id}`);
        return json({ ok: false, error: 'EMAIL_DELIVERY_FAILED' }, 503);
      }
      return json({
        ok: true,
        channel: 'email',
        destination: maskEmailWorker(String(user.primary_email)),
      });
    }

    if (path === '/api/auth/login/passwordless/verify' && request.method === 'POST') {
      const body = (await request.json()) as { identifier?: string; code?: string };
      const idClean = (body.identifier ?? '').trim().replace(/^@+/, '').toLowerCase();
      if (!idClean || !body.code?.trim()) return json({ ok: false, error: 'INVALID_CODE' }, 400);

      const phoneCheck = validatePhoneNumber(body.identifier ?? '');
      const user = phoneCheck.valid
        ? await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ? OR (phone_number = ? AND phone_verified = 1))
               AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean, phoneCheck.normalized)
            .first<{ id: string; username: string; vz_mail: string }>()
        : await env.AUTH_DB.prepare(
            `SELECT id, username, vz_mail FROM users
             WHERE (username = ? OR vz_mail = ? OR primary_email = ?) AND status = 'active' LIMIT 1`
          )
            .bind(idClean, idClean, idClean)
            .first<{ id: string; username: string; vz_mail: string }>();
      if (!user) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);

      const key = `pwdless_otp:${user.id}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);
      const rec = JSON.parse(raw) as { codeHash: string; channel: string; attempts: number };
      if (rec.attempts >= 5) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }
      const candHash = await sha256Hex(body.code.trim());
      if (!constantTimeEqualString(candHash, rec.codeHash)) {
        await env.SESSION_KV.put(key, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
          expirationTtl: 600,
        });
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      await env.SESSION_KV.delete(key);
      const sessionToken = randomToken(32);
      await env.SESSION_KV.put(
        `sess:${await sha256Hex(sessionToken)}`,
        JSON.stringify({
          userId: user.id,
          username: user.username,
          vzMail: user.vz_mail,
          amr: ['pwdless', rec.channel === 'email' ? 'email_otp' : 'phone_otp'],
          createdAt: Date.now(),
          expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
        }),
        { expirationTtl: 60 * 60 * 24 * 14 }
      );
      const publicUser = await loadPublicUserById(env, user.id);
      return json({ ok: true, token: sessionToken, user: publicUser }, 200, {
        'Set-Cookie': buildSessionCookie(sessionToken),
      });
    }

    // Real WebAuthn Passkey Login (`options` -> `verify`)
    if (path === '/api/auth/passkey/login/options' && request.method === 'POST') {
      const allowed = await checkRateLimit(env.SESSION_KV, `pk_opt:${clientIp ?? 'anon'}`, 30, 300);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      const body = (await request.json().catch(() => ({}))) as { identifier?: string };
      let targetUserId: string | null = null;
      let allowCredentialIds: string[] = [];

      if (body.identifier?.trim()) {
        const idClean = body.identifier.trim().replace(/^@+/, '').toLowerCase();
        const user = await env.AUTH_DB.prepare(
          `SELECT id FROM users
           WHERE (username = ? OR vz_mail = ? OR primary_email = ?) AND status = 'active' LIMIT 1`
        )
          .bind(idClean, idClean, idClean)
          .first<{ id: string }>();
        if (user) {
          targetUserId = user.id;
          const rows = await env.AUTH_DB.prepare(
            `SELECT credential_id FROM user_2fa_methods
             WHERE user_id = ? AND method_type = 'passkey' AND enabled = 1 AND credential_id IS NOT NULL`
          )
            .bind(user.id)
            .all<{ credential_id: string }>();
          allowCredentialIds = (rows.results ?? []).map((r) => r.credential_id).filter(Boolean);
          if (allowCredentialIds.length === 0) {
            return json({ ok: false, error: 'PASSKEY_NOT_FOUND' }, 404);
          }
        }
      }

      const challenge = randomToken(32);
      const challengeId = randomToken(16);
      const webauthnOrigin = url.origin;
      const rpId = url.hostname;
      await env.SESSION_KV.put(
        `webauthn_login:${challengeId}`,
        JSON.stringify({ challenge, rpId, origin: webauthnOrigin, userId: targetUserId }),
        { expirationTtl: 300 }
      );
      return json({
        ok: true,
        challengeId,
        challenge,
        rpId,
        allowCredentialIds,
      });
    }

    if (path === '/api/auth/passkey/login/verify' && request.method === 'POST') {
      const body = (await request.json()) as {
        challengeId?: string;
        assertion?: WebAuthnAssertionPayload;
      };
      if (!body.challengeId || !body.assertion?.credentialId) {
        return json({ ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' }, 400);
      }
      const chKey = `webauthn_login:${body.challengeId}`;
      const chRaw = await env.SESSION_KV.get(chKey);
      if (!chRaw) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      await env.SESSION_KV.delete(chKey);
      const ch = JSON.parse(chRaw) as {
        challenge: string;
        rpId: string;
        origin: string;
        userId: string | null;
      };

      const pkRow = await env.AUTH_DB.prepare(
        `SELECT m.id, m.user_id, m.public_key_jwk, m.sign_count, u.username, u.vz_mail
         FROM user_2fa_methods m
         JOIN users u ON u.id = m.user_id
         WHERE m.method_type = 'passkey' AND m.enabled = 1
           AND m.credential_id = ? AND u.status = 'active'
         LIMIT 1`
      )
        .bind(body.assertion.credentialId)
        .first<{
          id: string;
          user_id: string;
          public_key_jwk: string | null;
          sign_count: number;
          username: string;
          vz_mail: string;
        }>();
      if (!pkRow || !pkRow.public_key_jwk) {
        return json({ ok: false, error: 'PASSKEY_NOT_FOUND' }, 404);
      }
      if (ch.userId && ch.userId !== pkRow.user_id) {
        return json({ ok: false, error: 'PASSKEY_NOT_FOUND' }, 403);
      }

      let storedJwk: JsonWebKey;
      try {
        storedJwk = JSON.parse(pkRow.public_key_jwk) as JsonWebKey;
      } catch {
        return json({ ok: false, error: 'WEBAUTHN_SIGNATURE_INVALID' }, 400);
      }

      const verified = await verifyWebAuthnAssertion({
        payload: body.assertion,
        expectedChallenge: ch.challenge,
        expectedOrigin: ch.origin,
        expectedRpId: ch.rpId,
        storedPublicKeyJwk: storedJwk,
        storedSignCount: Number(pkRow.sign_count ?? 0),
      });
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, 401);
      }

      await env.AUTH_DB.prepare(`UPDATE user_2fa_methods SET sign_count = ? WHERE id = ?`)
        .bind(verified.signCount, pkRow.id)
        .run();

      const sessionToken = randomToken(32);
      await env.SESSION_KV.put(
        `sess:${await sha256Hex(sessionToken)}`,
        JSON.stringify({
          userId: pkRow.user_id,
          username: pkRow.username,
          vzMail: pkRow.vz_mail,
          amr: ['passkey', 'pwdless'],
          createdAt: Date.now(),
          expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
        }),
        { expirationTtl: 60 * 60 * 24 * 14 }
      );
      const publicUser = await loadPublicUserById(env, pkRow.user_id);
      return json({ ok: true, token: sessionToken, user: publicUser }, 200, {
        'Set-Cookie': buildSessionCookie(sessionToken),
      });
    }

    if (path === '/api/auth/2fa/passkey/options' && request.method === 'POST') {
      const body = (await request.json()) as { challengeToken?: string };
      if (!body.challengeToken) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfaRaw = await env.SESSION_KV.get(`mfa:${body.challengeToken}`);
      if (!mfaRaw) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfa = JSON.parse(mfaRaw) as { userId: string };
      const rows = await env.AUTH_DB.prepare(
        `SELECT credential_id FROM user_2fa_methods
         WHERE user_id = ? AND method_type = 'passkey' AND enabled = 1 AND credential_id IS NOT NULL`
      )
        .bind(mfa.userId)
        .all<{ credential_id: string }>();
      const allowCredentialIds = (rows.results ?? []).map((r) => r.credential_id).filter(Boolean);
      if (allowCredentialIds.length === 0) {
        return json({ ok: false, error: 'PASSKEY_NOT_FOUND' }, 404);
      }
      const challenge = randomToken(32);
      const challengeId = randomToken(16);
      const webauthnOrigin = url.origin;
      const rpId = url.hostname;
      await env.SESSION_KV.put(
        `webauthn_mfa:${body.challengeToken}:${challengeId}`,
        JSON.stringify({ challenge, rpId, origin: webauthnOrigin, userId: mfa.userId }),
        { expirationTtl: 300 }
      );
      return json({ ok: true, challengeId, challenge, rpId, allowCredentialIds });
    }

    if (path === '/api/auth/2fa/send-otp' && request.method === 'POST') {
      const body = (await request.json()) as {
        challengeToken?: string;
        method?: 'recovery_email' | 'phone_otp';
        phoneChannel?: PhoneChannel;
      };
      if (!body.challengeToken) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfaRaw = await env.SESSION_KV.get(`mfa:${body.challengeToken}`);
      if (!mfaRaw) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfa = JSON.parse(mfaRaw) as { userId: string };

      const user = await env.AUTH_DB.prepare(
        `SELECT primary_email, recovery_email, phone_number, phone_channel, phone_verified
         FROM users WHERE id = ? AND status = 'active' LIMIT 1`
      )
        .bind(mfa.userId)
        .first<Record<string, string | number | null>>();
      if (!user) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);

      const code = generateNumericOtp(6);
      const codeHash = await sha256Hex(code);

      if (body.method === 'phone_otp') {
        if (!user.phone_verified || !user.phone_number) {
          return json({ ok: false, error: 'PHONE_NOT_FOUND' }, 400);
        }
        const phoneConfig = getPhoneChannelsConfig(env);
        const ch: PhoneChannel =
          body.phoneChannel === 'whatsapp' || body.phoneChannel === 'sms' || body.phoneChannel === 'telegram'
            ? body.phoneChannel
            : ((String(user.phone_channel ?? 'telegram') as PhoneChannel));
        if (!phoneConfig[ch]) return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
        await env.SESSION_KV.put(
          `mfa_otp:${body.challengeToken}`,
          JSON.stringify({ method: 'phone_otp', codeHash, attempts: 0 }),
          { expirationTtl: 600 }
        );
        const delivered = await dispatchPhoneOtp(env, ch, String(user.phone_number), code);
        if (!delivered) {
          await env.SESSION_KV.delete(`mfa_otp:${body.challengeToken}`);
          return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
        }
        return json({ ok: true, channel: ch, destination: maskPhoneWorker(String(user.phone_number)) });
      }

      const targetEmail = String(user.recovery_email || user.primary_email);
      await env.SESSION_KV.put(
        `mfa_otp:${body.challengeToken}`,
        JSON.stringify({ method: 'recovery_email', codeHash, attempts: 0 }),
        { expirationTtl: 600 }
      );
      const sent = await dispatchVerificationEmail(
        env,
        targetEmail,
        'Kode Verifikasi 2 Langkah Akun VZ',
        `Kode verifikasi 2 langkah Anda adalah: ${code}\n\nKode berlaku selama 10 menit.`,
        code
      );
      if (!sent) {
        await env.SESSION_KV.delete(`mfa_otp:${body.challengeToken}`);
        return json({ ok: false, error: 'EMAIL_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, channel: 'email', destination: maskEmailWorker(targetEmail) });
    }

    if (
      (path === '/api/auth/2fa/verify' || path === '/api/auth/2fa/verify-totp') &&
      request.method === 'POST'
    ) {
      const body = (await request.json()) as {
        challengeToken?: string;
        method?: TwoFactorMethodType;
        code?: string;
        phraseAnswers?: Array<{ index: number; word: string }>;
        passkeyChallengeId?: string;
        passkeyAssertion?: WebAuthnAssertionPayload;
      };
      if (!body.challengeToken) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfaRaw = await env.SESSION_KV.get(`mfa:${body.challengeToken}`);
      if (!mfaRaw) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
      const mfa = JSON.parse(mfaRaw) as {
        userId: string;
        methods: TwoFactorMethodType[];
        phraseIndices?: number[];
      };

      const method: TwoFactorMethodType =
        path === '/api/auth/2fa/verify-totp' ? 'totp' : (body.method ?? 'totp');
      let verified = false;

      if (method === 'totp') {
        const totpRow = await env.AUTH_DB.prepare(
          `SELECT secret_encrypted FROM user_2fa_methods
           WHERE user_id = ? AND method_type = 'totp' AND enabled = 1 LIMIT 1`
        )
          .bind(mfa.userId)
          .first<{ secret_encrypted: string }>();
        if (totpRow?.secret_encrypted && body.code) {
          verified = await verifyTotpCode(totpRow.secret_encrypted, body.code);
        }
      } else if (method === 'recovery_email' || method === 'phone_otp') {
        const otpKey = `mfa_otp:${body.challengeToken}`;
        const otpRaw = await env.SESSION_KV.get(otpKey);
        if (otpRaw && body.code?.trim()) {
          const rec = JSON.parse(otpRaw) as { method: string; codeHash: string; attempts: number };
          if (rec.attempts >= 5) {
            await env.SESSION_KV.delete(otpKey);
            return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
          }
          const candHash = await sha256Hex(body.code.trim());
          if (rec.method === method && constantTimeEqualString(candHash, rec.codeHash)) {
            verified = true;
            await env.SESSION_KV.delete(otpKey);
          } else {
            await env.SESSION_KV.put(otpKey, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
              expirationTtl: 600,
            });
          }
        }
      } else if (method === 'recovery_phrase') {
        const phraseRow = await env.AUTH_DB.prepare(
          `SELECT metadata_json FROM user_2fa_methods
           WHERE user_id = ? AND method_type = 'recovery_phrase' AND enabled = 1 LIMIT 1`
        )
          .bind(mfa.userId)
          .first<{ metadata_json: string | null }>();
        if (phraseRow?.metadata_json && Array.isArray(body.phraseAnswers)) {
          try {
            const meta = JSON.parse(phraseRow.metadata_json) as { wordHashes?: string[] };
            if (Array.isArray(meta.wordHashes)) {
              verified = await verifyRecoveryPhraseWordHashes(
                meta.wordHashes,
                body.phraseAnswers,
                mfa.phraseIndices
              );
            }
          } catch {
            verified = false;
          }
        }
      } else if (method === 'passkey') {
        if (!body.passkeyChallengeId || !body.passkeyAssertion?.credentialId) {
          return json({ ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' }, 400);
        }
        const pkChKey = `webauthn_mfa:${body.challengeToken}:${body.passkeyChallengeId}`;
        const pkChRaw = await env.SESSION_KV.get(pkChKey);
        if (!pkChRaw) return json({ ok: false, error: 'CHALLENGE_EXPIRED' }, 400);
        await env.SESSION_KV.delete(pkChKey);
        const pkCh = JSON.parse(pkChRaw) as { challenge: string; rpId: string; origin: string; userId: string };
        const pkRow = await env.AUTH_DB.prepare(
          `SELECT id, public_key_jwk, sign_count FROM user_2fa_methods
           WHERE user_id = ? AND method_type = 'passkey' AND enabled = 1 AND credential_id = ? LIMIT 1`
        )
          .bind(mfa.userId, body.passkeyAssertion.credentialId)
          .first<{ id: string; public_key_jwk: string | null; sign_count: number }>();
        if (pkRow?.public_key_jwk) {
          try {
            const jwk = JSON.parse(pkRow.public_key_jwk) as JsonWebKey;
            const res = await verifyWebAuthnAssertion({
              payload: body.passkeyAssertion,
              expectedChallenge: pkCh.challenge,
              expectedOrigin: pkCh.origin,
              expectedRpId: pkCh.rpId,
              storedPublicKeyJwk: jwk,
              storedSignCount: Number(pkRow.sign_count ?? 0),
            });
            if (res.ok) {
              verified = true;
              await env.AUTH_DB.prepare(`UPDATE user_2fa_methods SET sign_count = ? WHERE id = ?`)
                .bind(res.signCount, pkRow.id)
                .run();
            }
          } catch {
            verified = false;
          }
        }
      }

      if (!verified) {
        return json({ ok: false, error: 'INVALID_CODE' }, 401);
      }

      await env.SESSION_KV.delete(`mfa:${body.challengeToken}`);
      const publicUser = await loadPublicUserById(env, mfa.userId);
      if (!publicUser) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);

      const sessionToken = randomToken(32);
      await env.SESSION_KV.put(
        `sess:${await sha256Hex(sessionToken)}`,
        JSON.stringify({
          userId: mfa.userId,
          username: String(publicUser.username),
          vzMail: String(publicUser.vzMail),
          amr: ['pwd', method],
          createdAt: Date.now(),
          expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
        }),
        { expirationTtl: 60 * 60 * 24 * 14 }
      );
      return json({ ok: true, token: sessionToken, user: publicUser }, 200, {
        'Set-Cookie': buildSessionCookie(sessionToken),
      });
    }

    if (path === '/api/auth/phone-otp/send' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; channel?: PhoneChannel };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) return json({ ok: false, error: 'INVALID_PHONE' }, 400);
      const phoneConfig = getPhoneChannelsConfig(env);
      const channel: PhoneChannel =
        body.channel === 'whatsapp' || body.channel === 'sms' ? body.channel : 'telegram';
      if (!phoneConfig[channel]) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 400);
      }
      const code = generateNumericOtp(6);
      await env.SESSION_KV.put(`phone_otp:${phoneCheck.normalized}`, await sha256Hex(code), {
        expirationTtl: 600,
      });
      const delivered = await dispatchPhoneOtp(env, channel, phoneCheck.normalized, code);
      if (!delivered) {
        return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
      }
      return json({ ok: true, channel });
    }

    // Account Recovery: Recovery Email or 12-Word Phrase (Worker parity)
    if (path === '/api/auth/recover' && request.method === 'POST') {
      const allowed = await checkRateLimit(env.SESSION_KV, `recover:${clientIp ?? 'anon'}`, 15, 600);
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      const body = (await request.json()) as { recoveryEmail?: string; phrase?: string };
      if (body.recoveryEmail) {
        const clean = body.recoveryEmail.trim().toLowerCase();
        const found = await env.AUTH_DB.prepare(
          `SELECT username, vz_mail FROM users
           WHERE (primary_email = ? OR recovery_email = ?) AND status = 'active' LIMIT 1`
        )
          .bind(clean, clean)
          .first<{ username: string; vz_mail: string }>();
        if (!found) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);
        return json({ ok: true, username: found.username, vzMail: found.vz_mail });
      }
      if (body.phrase) {
        const phraseHash = await sha256Hex(normalizeRecoveryPhrase(body.phrase));
        const match = await env.AUTH_DB.prepare(
          `SELECT m.user_id FROM user_2fa_methods m
           JOIN users u ON u.id = m.user_id
           WHERE m.method_type = 'recovery_phrase' AND m.enabled = 1
             AND m.secret_hash = ? AND u.status = 'active' LIMIT 1`
        )
          .bind(phraseHash)
          .first<{ user_id: string }>();
        if (!match) return json({ ok: false, error: 'PHRASE_NOT_FOUND' }, 404);
        const publicUser = await loadPublicUserById(env, match.user_id);
        if (!publicUser) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);
        const sessionToken = randomToken(32);
        await env.SESSION_KV.put(
          `sess:${await sha256Hex(sessionToken)}`,
          JSON.stringify({
            userId: match.user_id,
            username: String(publicUser.username),
            vzMail: String(publicUser.vzMail),
            amr: ['recovery_phrase'],
            createdAt: Date.now(),
            expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
          }),
          { expirationTtl: 60 * 60 * 24 * 14 }
        );
        return json(
          { ok: true, recovered: true, token: sessionToken, user: publicUser },
          200,
          { 'Set-Cookie': buildSessionCookie(sessionToken) }
        );
      }
      return json({ ok: false, error: 'INVALID_REQUEST' }, 400);
    }

    // Account Recovery via Phone OTP (Secret-Gated in Production, Auto-Detects Verified Channel)
    if (path === '/api/auth/recover/phone/lookup' && request.method === 'POST') {
      const allowed = await checkRateLimit(
        env.SESSION_KV,
        `recover_phone_lookup:${clientIp ?? 'anon'}`,
        15,
        600
      );
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);
      const phoneConfig = getPhoneChannelsConfig(env);
      if (!phoneConfig.anyEnabled) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }
      const body = (await request.json()) as { phone?: string };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) return json({ ok: false, error: 'INVALID_PHONE' }, 400);

      const found = await env.AUTH_DB.prepare(
        `SELECT id, phone_channel FROM users
         WHERE phone_number = ? AND phone_verified = 1 AND status = 'active' LIMIT 1`
      )
        .bind(phoneCheck.normalized)
        .first<{ id: string; phone_channel: string | null }>();
      if (!found) return json({ ok: false, error: 'PHONE_NOT_FOUND' }, 404);

      const verifiedChannel: PhoneChannel =
        found.phone_channel === 'whatsapp' || found.phone_channel === 'sms'
          ? found.phone_channel
          : 'telegram';
      const preferred = resolvePreferredPhoneChannel(verifiedChannel, phoneConfig);
      return json({
        ok: true,
        normalizedPhone: phoneCheck.normalized,
        maskedPhone: maskPhoneWorker(phoneCheck.normalized),
        verifiedChannel,
        recommendedChannel: preferred.selected,
        matchedVerifiedChannel: preferred.matchedVerified,
        activeChannels: getActivePhoneChannels(phoneConfig),
        simulationMode: false,
      });
    }

    if (path === '/api/auth/recover/phone/send' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; channel?: PhoneChannel };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid) return json({ ok: false, error: 'INVALID_PHONE' }, 400);

      const allowed = await checkRateLimit(
        env.SESSION_KV,
        `recover_phone_send:${clientIp ?? 'anon'}:${phoneCheck.normalized}`,
        5,
        600
      );
      if (!allowed) return json({ ok: false, error: 'RATE_LIMITED' }, 429);

      const phoneConfig = getPhoneChannelsConfig(env);
      if (!phoneConfig.anyEnabled) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 503);
      }

      const found = await env.AUTH_DB.prepare(
        `SELECT id, phone_channel FROM users
         WHERE phone_number = ? AND phone_verified = 1 AND status = 'active' LIMIT 1`
      )
        .bind(phoneCheck.normalized)
        .first<{ id: string; phone_channel: string | null }>();
      if (!found) return json({ ok: false, error: 'PHONE_NOT_FOUND' }, 404);

      const verifiedChannel: PhoneChannel =
        found.phone_channel === 'whatsapp' || found.phone_channel === 'sms'
          ? found.phone_channel
          : 'telegram';
      const preferred = resolvePreferredPhoneChannel(verifiedChannel, phoneConfig);
      const chosenChannel: PhoneChannel | null =
        body.channel === 'whatsapp' || body.channel === 'telegram' || body.channel === 'sms'
          ? phoneConfig[body.channel]
            ? body.channel
            : null
          : preferred.selected;
      if (!chosenChannel) {
        return json({ ok: false, error: 'CHANNEL_NOT_CONFIGURED' }, 400);
      }

      const code = generateNumericOtp(6);
      const codeHash = await sha256Hex(code);
      await env.SESSION_KV.put(
        `recover_phone_otp:${phoneCheck.normalized}`,
        JSON.stringify({ userId: found.id, channel: chosenChannel, codeHash, attempts: 0 }),
        { expirationTtl: 600 }
      );

      const delivered = await dispatchPhoneOtp(env, chosenChannel, phoneCheck.normalized, code);
      if (!delivered) {
        await env.SESSION_KV.delete(`recover_phone_otp:${phoneCheck.normalized}`);
        return json({ ok: false, error: 'PHONE_DELIVERY_FAILED' }, 503);
      }

      return json({
        ok: true,
        normalizedPhone: phoneCheck.normalized,
        destination: maskPhoneWorker(phoneCheck.normalized),
        channel: chosenChannel,
        verifiedChannel,
      });
    }

    if (path === '/api/auth/recover/phone/verify' && request.method === 'POST') {
      const body = (await request.json()) as { phone?: string; code?: string };
      const phoneCheck = validatePhoneNumber(body.phone ?? '');
      if (!phoneCheck.valid || !body.code?.trim()) {
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      const key = `recover_phone_otp:${phoneCheck.normalized}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'CODE_EXPIRED' }, 400);

      const rec = JSON.parse(raw) as {
        userId: string;
        channel: PhoneChannel;
        codeHash: string;
        attempts: number;
      };
      if (rec.attempts >= 5) {
        await env.SESSION_KV.delete(key);
        return json({ ok: false, error: 'TOO_MANY_ATTEMPTS' }, 429);
      }

      const candidateHash = await sha256Hex(body.code.trim());
      if (!constantTimeEqualString(candidateHash, rec.codeHash)) {
        await env.SESSION_KV.put(key, JSON.stringify({ ...rec, attempts: rec.attempts + 1 }), {
          expirationTtl: 600,
        });
        return json({ ok: false, error: 'INVALID_CODE' }, 400);
      }

      await env.SESSION_KV.delete(key);
      const publicUser = await loadPublicUserById(env, rec.userId);
      if (!publicUser) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);

      const sessionToken = randomToken(32);
      await env.SESSION_KV.put(
        `sess:${await sha256Hex(sessionToken)}`,
        JSON.stringify({
          userId: rec.userId,
          username: String(publicUser.username),
          vzMail: String(publicUser.vzMail),
          amr: ['recovery_phone', rec.channel],
          createdAt: Date.now(),
          expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 14,
        }),
        { expirationTtl: 60 * 60 * 24 * 14 }
      );

      const resetToken = randomToken(24);
      await env.SESSION_KV.put(
        `recover_reset:${await sha256Hex(resetToken)}`,
        JSON.stringify({ userId: rec.userId }),
        { expirationTtl: 600 }
      );

      return json(
        {
          ok: true,
          recovered: true,
          channel: rec.channel,
          token: sessionToken,
          resetToken,
          user: publicUser,
        },
        200,
        { 'Set-Cookie': buildSessionCookie(sessionToken) }
      );
    }

    if (path === '/api/auth/recover/phone/reset-password' && request.method === 'POST') {
      const body = (await request.json()) as { resetToken?: string; newPassword?: string };
      if (!body.resetToken || typeof body.resetToken !== 'string') {
        return json({ ok: false, error: 'RESET_TOKEN_EXPIRED' }, 400);
      }
      const key = `recover_reset:${await sha256Hex(body.resetToken)}`;
      const raw = await env.SESSION_KV.get(key);
      if (!raw) return json({ ok: false, error: 'RESET_TOKEN_EXPIRED' }, 400);
      const { userId } = JSON.parse(raw) as { userId: string };

      const pwCheck = evaluatePasswordStrength(body.newPassword ?? '');
      if (!pwCheck.valid) return json({ ok: false, error: 'WEAK_PASSWORD' }, 400);

      const passwordHash = await hashPasswordWorker(body.newPassword!);
      await env.AUTH_DB.prepare(
        `UPDATE users SET password_hash = ?, password_enabled = 1, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND status = 'active'`
      )
        .bind(passwordHash, userId)
        .run();

      await env.SESSION_KV.delete(key);
      const publicUser = await loadPublicUserById(env, userId);
      if (!publicUser) return json({ ok: false, error: 'ACCOUNT_NOT_FOUND' }, 404);
      return json({ ok: true, user: publicUser });
    }

    if (path === '/api/auth/session' && request.method === 'GET') {
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) {
        return json({ authenticated: false, user: null }, 200, { 'Cache-Control': 'no-store' });
      }
      return json(
        {
          authenticated: true,
          user: auth.user,
          amr: auth.session.amr ?? [],
        },
        200,
        { 'Cache-Control': 'no-store' }
      );
    }

    if (path === '/api/auth/logout' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const token = readSessionToken(request);
      if (token) {
        await env.SESSION_KV.delete(`sess:${await sha256Hex(token)}`);
      }
      return json({ ok: true }, 200, {
        'Set-Cookie': 'vz_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0',
      });
    }

    if (path === '/api/oauth/client' && request.method === 'GET') {
      const clientId = url.searchParams.get('client_id') ?? '';
      const redirectUri = url.searchParams.get('redirect_uri') ?? '';
      const check = await resolveOAuthClientRedirect(env, clientId, redirectUri);
      if (!check.valid || !check.client) {
        return json({ ok: false, error: check.reason }, 400);
      }
      return json({
        ok: true,
        client: {
          clientId: check.client.clientId,
          name: check.client.name,
          domain: check.client.domain,
          description: check.client.description,
          firstParty: check.client.firstParty,
        },
      });
    }

    if (path === '/api/oauth/consent' && request.method === 'POST') {
      if (!verifySameOriginMutation(request, issuer)) {
        return json({ ok: false, error: 'FORBIDDEN' }, 403);
      }
      const auth = await loadAuthenticatedSessionUser(request, env);
      if (!auth) {
        return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
      }

      const body = (await request.json()) as {
        clientId?: string;
        redirectUri?: string;
        scope?: string;
        state?: string;
        codeChallenge?: string;
        nonce?: string;
        approve?: boolean;
      };

      const check = await resolveOAuthClientRedirect(env, body.clientId ?? '', body.redirectUri ?? '');
      if (!check.valid || !check.client) {
        return json({ ok: false, error: check.reason }, 400);
      }

      const targetUrl = new URL(body.redirectUri!);
      if (!body.approve) {
        targetUrl.searchParams.set('error', 'access_denied');
        if (body.state) targetUrl.searchParams.set('state', body.state);
        return json({ ok: true, redirectUrl: targetUrl.toString() });
      }

      const requestedScopes = (body.scope || 'openid profile email')
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedSet = new Set(check.client.allowedScopes);
      const grantedScopes = requestedScopes.filter((s) => allowedSet.has(s));
      const finalScopes = grantedScopes.length > 0 ? grantedScopes : ['openid'];

      try {
        if (check.client.firstParty) {
          await env.AUTH_DB.prepare(
            `INSERT OR IGNORE INTO oauth_clients (
              client_id, client_name, service_domain, description_id, description_en,
              client_type, redirect_uris_json, allowed_scopes_json, first_party
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`
          )
            .bind(
              check.client.clientId,
              check.client.name,
              check.client.domain,
              check.client.description.id,
              check.client.description.en,
              check.client.clientType,
              JSON.stringify(check.client.redirectUris),
              JSON.stringify(check.client.allowedScopes)
            )
            .run();
        }
        await env.AUTH_DB.prepare(
          `INSERT INTO oauth_consents (user_id, client_id, scopes_json, granted_at)
           VALUES (?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(user_id, client_id) DO UPDATE SET
             scopes_json = excluded.scopes_json,
             granted_at = CURRENT_TIMESTAMP`
        )
          .bind(auth.session.userId, check.client.clientId, JSON.stringify(finalScopes))
          .run();
      } catch {
        // Do not block authorization if D1 consent persistence fails transiently
      }

      const code = randomToken(24);
      await env.SESSION_KV.put(
        `oauth_code:${code}`,
        JSON.stringify({
          userId: auth.session.userId,
          clientId: check.client.clientId,
          redirectUri: body.redirectUri!,
          scope: finalScopes.join(' '),
          codeChallenge: body.codeChallenge || undefined,
          nonce: body.nonce || undefined,
        }),
        { expirationTtl: 120 }
      );

      targetUrl.searchParams.set('code', code);
      if (body.state) targetUrl.searchParams.set('state', body.state);
      return json({ ok: true, code, redirectUrl: targetUrl.toString() });
    }

    // OAuth Authorize redirect helper (validates client against D1 oauth_clients before serving SPA)
    if (path === '/oauth/authorize' && request.method === 'GET') {
      const clientId = url.searchParams.get('client_id') ?? '';
      const redirectUri = url.searchParams.get('redirect_uri') ?? '';
      const check = await resolveOAuthClientRedirect(env, clientId, redirectUri);
      if (!check.valid) {
        return json({ error: 'invalid_request', error_description: check.reason }, 400);
      }
      // Serve SPA UI which renders the login/consent experience seamlessly
      return env.ASSETS.fetch(new Request(new URL('/', url.origin), request));
    }

    // Fallback: serve React SPA static assets with noindex & security headers
    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      headers.set(k, v);
    }
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  },

  async scheduled(_controller: CfScheduledController, env: Env): Promise<void> {
    // Prune audit events older than 90 days to preserve D1 10 GB budget
    await env.AUTH_DB.prepare(
      `DELETE FROM audit_events WHERE created_at < datetime('now', '-90 days')`
    ).run();
  },
};

export { buildTotpOtpauthUri, generateBase32Secret };
