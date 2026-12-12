/**
 * Shared Plug-and-Play Social OAuth 2.0 / OIDC Engine for VZ Accounts (accounts.vz.gay)
 *
 * Uses pure Web Standards (`fetch`, `URL`, `crypto.subtle`) so the exact same code runs
 * natively on Cloudflare Workers AND Node.js Express local dev server.
 *
 * Supported External Providers (13 + Legacy Auth0):
 *  - google, facebook, x, github
 *  - apple, microsoft, tiktok, amazon, yahoo, linkedin, line, vk, yandex
 */

import { base64UrlEncode, type PhoneChannel } from './authCore';

export const PHONE_CHANNELS: readonly PhoneChannel[] = ['whatsapp', 'telegram', 'sms'] as const;

export type PhoneVerificationCategory = 'otp' | 'missed_call' | 'reverse_otp';
export type PhoneOtpDeliveryChannel = PhoneChannel | 'voice_call';
export type ReverseOtpChannel = PhoneChannel;

export interface PhoneChannelsConfig {
  whatsapp: boolean;
  telegram: boolean;
  sms: boolean;
  anyEnabled: boolean;
  simulationMode: boolean;
}

export interface PhoneVerificationMethodsConfig {
  otp: {
    whatsapp: boolean;
    telegram: boolean;
    sms: boolean;
    voiceCall: boolean;
    anyEnabled: boolean;
  };
  missedCall: {
    enabled: boolean;
  };
  reverseOtp: {
    whatsapp: boolean;
    telegram: boolean;
    sms: boolean;
    anyEnabled: boolean;
  };
  anyEnabled: boolean;
  simulationMode: boolean;
}

export const OAUTH_SOCIAL_PROVIDERS = [
  'google',
  'facebook',
  'x',
  'github',
  'apple',
  'microsoft',
  'tiktok',
  'amazon',
  'yahoo',
  'linkedin',
  'line',
  'vk',
  'yandex',
] as const;

export type OAuthSocialProvider = (typeof OAUTH_SOCIAL_PROVIDERS)[number];
export type SocialProvider = OAuthSocialProvider | 'auth0';

export const PRIMARY_SOCIAL_PROVIDERS: readonly OAuthSocialProvider[] = [
  'google',
  'yandex',
  'microsoft',
  'facebook',
] as const;

export const EXTENDED_SOCIAL_PROVIDERS: readonly OAuthSocialProvider[] = [
  'x',
  'github',
  'tiktok',
  'amazon',
  'yahoo',
  'linkedin',
  'line',
  'apple',
  'vk',
] as const;

/**
 * Providers that remain hidden in the UI until their OAuth secrets are configured
 * (e.g., paid Apple Developer Program or region-restricted VK ID).
 */
export const SECRET_GATED_SOCIAL_PROVIDERS: readonly OAuthSocialProvider[] = [
  'apple',
  'vk',
] as const;

export function getVisibleExtendedSocialProviders(
  config: Partial<Record<OAuthSocialProvider, boolean>>
): OAuthSocialProvider[] {
  return EXTENDED_SOCIAL_PROVIDERS.filter(
    (provider) => !SECRET_GATED_SOCIAL_PROVIDERS.includes(provider) || Boolean(config[provider])
  );
}

export interface SocialEnvSource {
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  FACEBOOK_CLIENT_ID?: string;
  FACEBOOK_CLIENT_SECRET?: string;
  FACEBOOK_SCOPES?: string;
  X_CLIENT_ID?: string;
  X_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  APPLE_CLIENT_ID?: string;
  APPLE_CLIENT_SECRET?: string;
  APPLE_TEAM_ID?: string;
  APPLE_KEY_ID?: string;
  APPLE_PRIVATE_KEY?: string;
  MICROSOFT_CLIENT_ID?: string;
  MICROSOFT_CLIENT_SECRET?: string;
  TIKTOK_CLIENT_KEY?: string;
  TIKTOK_CLIENT_SECRET?: string;
  TIKTOK_SCOPES?: string;
  AMAZON_CLIENT_ID?: string;
  AMAZON_CLIENT_SECRET?: string;
  YAHOO_CLIENT_ID?: string;
  YAHOO_CLIENT_SECRET?: string;
  LINKEDIN_CLIENT_ID?: string;
  LINKEDIN_CLIENT_SECRET?: string;
  LINE_CLIENT_ID?: string;
  LINE_CLIENT_SECRET?: string;
  VK_CLIENT_ID?: string;
  VK_CLIENT_SECRET?: string;
  YANDEX_CLIENT_ID?: string;
  YANDEX_CLIENT_SECRET?: string;
  YANDEX_SCOPES?: string;
  AUTH0_ISSUER_URL?: string;
  AUTH0_CLIENT_ID?: string;
  VITE_AUTH0_CLIENT_ID?: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_BOT_USERNAME?: string;
  TELEGRAM_WEBHOOK_SECRET?: string;
  WHATSAPP_CLOUD_TOKEN?: string;
  WHATSAPP_PHONE_NUMBER_ID?: string;
  WHATSAPP_REVERSE_NUMBER?: string;
  WHATSAPP_APP_SECRET?: string;
  WHATSAPP_WEBHOOK_VERIFY_TOKEN?: string;
  SMS_GATEWAY_URL?: string;
  SMS_GATEWAY_API_KEY?: string;
  SMS_REVERSE_NUMBER?: string;
  VOICE_OTP_GATEWAY_URL?: string;
  VOICE_OTP_API_KEY?: string;
  MISSED_CALL_GATEWAY_URL?: string;
  MISSED_CALL_API_KEY?: string;
  REVERSE_OTP_WEBHOOK_SECRET?: string;
}

export function getPhoneChannelsConfig(
  env: SocialEnvSource,
  options?: { allowLocalSimulation?: boolean }
): PhoneChannelsConfig {
  const whatsapp = Boolean(
    env.WHATSAPP_CLOUD_TOKEN?.trim() && env.WHATSAPP_PHONE_NUMBER_ID?.trim()
  );
  const telegram = Boolean(env.TELEGRAM_BOT_TOKEN?.trim());
  const sms = Boolean(env.SMS_GATEWAY_URL?.trim() && env.SMS_GATEWAY_API_KEY?.trim());
  const hasReal = whatsapp || telegram || sms;

  if (!hasReal && options?.allowLocalSimulation) {
    return {
      whatsapp: true,
      telegram: true,
      sms: true,
      anyEnabled: true,
      simulationMode: true,
    };
  }

  return {
    whatsapp,
    telegram,
    sms,
    anyEnabled: hasReal,
    simulationMode: false,
  };
}

export function getActivePhoneChannels(config: PhoneChannelsConfig): PhoneChannel[] {
  return PHONE_CHANNELS.filter((channel) => Boolean(config[channel]));
}

export function getPhoneVerificationMethodsConfig(
  env: SocialEnvSource,
  options?: { allowLocalSimulation?: boolean }
): PhoneVerificationMethodsConfig {
  const otpWhatsapp = Boolean(
    env.WHATSAPP_CLOUD_TOKEN?.trim() && env.WHATSAPP_PHONE_NUMBER_ID?.trim()
  );
  const otpTelegram = Boolean(env.TELEGRAM_BOT_TOKEN?.trim());
  const otpSms = Boolean(env.SMS_GATEWAY_URL?.trim() && env.SMS_GATEWAY_API_KEY?.trim());
  const otpVoiceCall = Boolean(
    env.VOICE_OTP_GATEWAY_URL?.trim() && env.VOICE_OTP_API_KEY?.trim()
  );
  const otpAny = otpWhatsapp || otpTelegram || otpSms || otpVoiceCall;

  const missedCallEnabled = Boolean(
    env.MISSED_CALL_GATEWAY_URL?.trim() && env.MISSED_CALL_API_KEY?.trim()
  );

  const reverseWhatsapp = Boolean(
    env.WHATSAPP_REVERSE_NUMBER?.trim() &&
      (env.WHATSAPP_APP_SECRET?.trim() || env.REVERSE_OTP_WEBHOOK_SECRET?.trim())
  );
  const reverseTelegram = Boolean(
    env.TELEGRAM_BOT_TOKEN?.trim() &&
      env.TELEGRAM_BOT_USERNAME?.trim() &&
      env.TELEGRAM_WEBHOOK_SECRET?.trim()
  );
  const reverseSms = Boolean(
    env.SMS_REVERSE_NUMBER?.trim() && env.REVERSE_OTP_WEBHOOK_SECRET?.trim()
  );
  const reverseAny = reverseWhatsapp || reverseTelegram || reverseSms;

  const hasReal = otpAny || missedCallEnabled || reverseAny;

  if (!hasReal && options?.allowLocalSimulation) {
    return {
      otp: {
        whatsapp: true,
        telegram: true,
        sms: true,
        voiceCall: true,
        anyEnabled: true,
      },
      missedCall: {
        enabled: true,
      },
      reverseOtp: {
        whatsapp: true,
        telegram: true,
        sms: true,
        anyEnabled: true,
      },
      anyEnabled: true,
      simulationMode: true,
    };
  }

  return {
    otp: {
      whatsapp: otpWhatsapp,
      telegram: otpTelegram,
      sms: otpSms,
      voiceCall: otpVoiceCall,
      anyEnabled: otpAny,
    },
    missedCall: {
      enabled: missedCallEnabled,
    },
    reverseOtp: {
      whatsapp: reverseWhatsapp,
      telegram: reverseTelegram,
      sms: reverseSms,
      anyEnabled: reverseAny,
    },
    anyEnabled: hasReal,
    simulationMode: false,
  };
}

export function getActivePhoneVerificationCategories(
  config: PhoneVerificationMethodsConfig | undefined
): PhoneVerificationCategory[] {
  if (!config || !config.anyEnabled) return [];
  const categories: PhoneVerificationCategory[] = [];
  if (config.otp.anyEnabled) categories.push('otp');
  if (config.missedCall.enabled) categories.push('missed_call');
  if (config.reverseOtp.anyEnabled) categories.push('reverse_otp');
  return categories;
}

export function getActiveOtpDeliveryChannels(
  config: PhoneVerificationMethodsConfig | undefined
): PhoneOtpDeliveryChannel[] {
  if (!config) return [];
  const list: PhoneOtpDeliveryChannel[] = [];
  if (config.otp.whatsapp) list.push('whatsapp');
  if (config.otp.telegram) list.push('telegram');
  if (config.otp.sms) list.push('sms');
  if (config.otp.voiceCall) list.push('voice_call');
  return list;
}

export function getActiveReverseOtpChannels(
  config: PhoneVerificationMethodsConfig | undefined
): ReverseOtpChannel[] {
  if (!config) return [];
  const list: ReverseOtpChannel[] = [];
  if (config.reverseOtp.whatsapp) list.push('whatsapp');
  if (config.reverseOtp.telegram) list.push('telegram');
  if (config.reverseOtp.sms) list.push('sms');
  return list;
}

export function extractReverseOtpCode(rawText: string | null | undefined): string | null {
  if (!rawText) return null;
  const match = rawText.toUpperCase().match(/\bVZ-?(\d{6})\b/);
  if (!match) return null;
  return `VZ-${match[1]}`;
}

export function buildReverseOtpDeepLink(
  channel: ReverseOtpChannel,
  destination: string,
  code: string
): string {
  const cleanCode = code.trim().toUpperCase();
  if (channel === 'whatsapp') {
    const digits = destination.replace(/[^0-9]/g, '');
    return `https://wa.me/${digits}?text=${encodeURIComponent(cleanCode)}`;
  }
  if (channel === 'telegram') {
    const bot = destination.trim().replace(/^@+/, '');
    return `https://t.me/${encodeURIComponent(bot)}?start=${encodeURIComponent(cleanCode)}`;
  }
  const smsNumber = destination.replace(/[^0-9+]/g, '');
  return `sms:${smsNumber}?body=${encodeURIComponent(cleanCode)}`;
}

export async function computeHmacSha256Hex(secret: string, rawBody: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(rawBody));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function resolvePreferredPhoneChannel(
  verifiedChannel: PhoneChannel | null | undefined,
  config: PhoneChannelsConfig
): { selected: PhoneChannel | null; matchedVerified: boolean } {
  const active = getActivePhoneChannels(config);
  if (active.length === 0) {
    return { selected: null, matchedVerified: false };
  }
  if (verifiedChannel && active.includes(verifiedChannel)) {
    return { selected: verifiedChannel, matchedVerified: true };
  }
  return { selected: active[0], matchedVerified: false };
}

export interface NormalizedSocialProfile {
  provider: OAuthSocialProvider;
  providerSub: string;
  email: string;
  firstName: string;
  lastName: string;
  preferredHandle: string;
  birthDate?: string;
  gender?: 'female' | 'male' | 'prefer_not_to_say';
  birthPlace?: string;
}

/**
 * Parses Facebook (`MM/DD/YYYY`, `YYYY-MM-DD`, or `MM/DD`) or OIDC `birthdate`
 * strings into a validated ISO `YYYY-MM-DD` date string (must be >= 13 years old).
 */
export function parseSocialBirthdayToIso(rawBirthday: unknown): string | undefined {
  if (typeof rawBirthday !== 'string') return undefined;
  const trimmed = rawBirthday.trim();
  if (!trimmed) return undefined;

  let year = 0;
  let month = 0;
  let day = 0;

  // Format 1: MM/DD/YYYY (Facebook Graph API `user_birthday` standard format)
  const mdy = trimmed.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (mdy) {
    month = Number(mdy[1]);
    day = Number(mdy[2]);
    year = Number(mdy[3]);
  } else {
    // Format 2: YYYY-MM-DD (OIDC standard `birthdate`)
    const ymd = trimmed.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if (ymd) {
      year = Number(ymd[1]);
      month = Number(ymd[2]);
      day = Number(ymd[3]);
    } else {
      // Format 3: YYYY only (4 digits) -> fallback to Jan 1 of that year
      const yOnly = trimmed.match(/^(\d{4})$/);
      if (yOnly) {
        year = Number(yOnly[1]);
        month = 1;
        day = 1;
      } else {
        return undefined;
      }
    }
  }

  if (year < 1900 || month < 1 || month > 12 || day < 1 || day > 31) {
    return undefined;
  }
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return undefined;
  }
  const now = new Date();
  let age = now.getUTCFullYear() - year;
  const mDiff = now.getUTCMonth() - (month - 1);
  if (mDiff < 0 || (mDiff === 0 && now.getUTCDate() < day)) {
    age -= 1;
  }
  if (age < 13 || age > 125) {
    return undefined;
  }
  return `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

export function parseSocialGender(
  rawGender: unknown
): 'female' | 'male' | 'prefer_not_to_say' | undefined {
  if (typeof rawGender !== 'string') return undefined;
  const normalized = rawGender.trim().toLowerCase();
  if (normalized === 'female' || normalized === 'perempuan' || normalized === 'wanita') {
    return 'female';
  }
  if (normalized === 'male' || normalized === 'laki-laki' || normalized === 'pria') {
    return 'male';
  }
  return undefined;
}

export function isOAuthSocialProvider(val: string): val is OAuthSocialProvider {
  return (OAUTH_SOCIAL_PROVIDERS as readonly string[]).includes(val);
}

export function isAnySocialProvider(val: string): val is SocialProvider {
  return val === 'auth0' || isOAuthSocialProvider(val);
}

export function getProviderCredentials(
  env: SocialEnvSource,
  provider: OAuthSocialProvider
): { clientId?: string; clientSecret?: string; ready: boolean } {
  switch (provider) {
    case 'google':
      return {
        clientId: env.GOOGLE_CLIENT_ID,
        clientSecret: env.GOOGLE_CLIENT_SECRET,
        ready: Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
      };
    case 'facebook':
      return {
        clientId: env.FACEBOOK_CLIENT_ID,
        clientSecret: env.FACEBOOK_CLIENT_SECRET,
        ready: Boolean(env.FACEBOOK_CLIENT_ID && env.FACEBOOK_CLIENT_SECRET),
      };
    case 'x':
      return {
        clientId: env.X_CLIENT_ID,
        clientSecret: env.X_CLIENT_SECRET,
        ready: Boolean(env.X_CLIENT_ID && env.X_CLIENT_SECRET),
      };
    case 'github':
      return {
        clientId: env.GITHUB_CLIENT_ID,
        clientSecret: env.GITHUB_CLIENT_SECRET,
        ready: Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET),
      };
    case 'apple': {
      const hasStaticSecret = Boolean(env.APPLE_CLIENT_SECRET);
      const hasKeySignMaterial = Boolean(
        env.APPLE_TEAM_ID && env.APPLE_KEY_ID && env.APPLE_PRIVATE_KEY
      );
      return {
        clientId: env.APPLE_CLIENT_ID,
        clientSecret: env.APPLE_CLIENT_SECRET,
        ready: Boolean(env.APPLE_CLIENT_ID && (hasStaticSecret || hasKeySignMaterial)),
      };
    }
    case 'microsoft':
      return {
        clientId: env.MICROSOFT_CLIENT_ID,
        clientSecret: env.MICROSOFT_CLIENT_SECRET,
        ready: Boolean(env.MICROSOFT_CLIENT_ID && env.MICROSOFT_CLIENT_SECRET),
      };
    case 'tiktok':
      return {
        clientId: env.TIKTOK_CLIENT_KEY,
        clientSecret: env.TIKTOK_CLIENT_SECRET,
        ready: Boolean(env.TIKTOK_CLIENT_KEY && env.TIKTOK_CLIENT_SECRET),
      };
    case 'amazon':
      return {
        clientId: env.AMAZON_CLIENT_ID,
        clientSecret: env.AMAZON_CLIENT_SECRET,
        ready: Boolean(env.AMAZON_CLIENT_ID && env.AMAZON_CLIENT_SECRET),
      };
    case 'yahoo':
      return {
        clientId: env.YAHOO_CLIENT_ID,
        clientSecret: env.YAHOO_CLIENT_SECRET,
        ready: Boolean(env.YAHOO_CLIENT_ID && env.YAHOO_CLIENT_SECRET),
      };
    case 'linkedin':
      return {
        clientId: env.LINKEDIN_CLIENT_ID,
        clientSecret: env.LINKEDIN_CLIENT_SECRET,
        ready: Boolean(env.LINKEDIN_CLIENT_ID && env.LINKEDIN_CLIENT_SECRET),
      };
    case 'line':
      return {
        clientId: env.LINE_CLIENT_ID,
        clientSecret: env.LINE_CLIENT_SECRET,
        ready: Boolean(env.LINE_CLIENT_ID && env.LINE_CLIENT_SECRET),
      };
    case 'vk':
      return {
        clientId: env.VK_CLIENT_ID,
        clientSecret: env.VK_CLIENT_SECRET,
        ready: Boolean(env.VK_CLIENT_ID),
      };
    case 'yandex':
      return {
        clientId: env.YANDEX_CLIENT_ID,
        clientSecret: env.YANDEX_CLIENT_SECRET,
        ready: Boolean(env.YANDEX_CLIENT_ID && env.YANDEX_CLIENT_SECRET),
      };
  }
}

export function getSocialConfigStatus(
  env: SocialEnvSource,
  options?: { allowLocalSimulation?: boolean }
): Record<OAuthSocialProvider, boolean> & {
  legacyAuthUrl: string;
  legacyOAuthReady: boolean;
  phoneChannels: PhoneChannelsConfig;
} {
  const legacyAuthUrl = (env.AUTH0_ISSUER_URL || 'https://legacy.accounts.vz.gay').replace(/\/+$/, '');
  return {
    google: getProviderCredentials(env, 'google').ready,
    facebook: getProviderCredentials(env, 'facebook').ready,
    x: getProviderCredentials(env, 'x').ready,
    github: getProviderCredentials(env, 'github').ready,
    apple: getProviderCredentials(env, 'apple').ready,
    microsoft: getProviderCredentials(env, 'microsoft').ready,
    tiktok: getProviderCredentials(env, 'tiktok').ready,
    amazon: getProviderCredentials(env, 'amazon').ready,
    yahoo: getProviderCredentials(env, 'yahoo').ready,
    linkedin: getProviderCredentials(env, 'linkedin').ready,
    line: getProviderCredentials(env, 'line').ready,
    vk: getProviderCredentials(env, 'vk').ready,
    yandex: getProviderCredentials(env, 'yandex').ready,
    legacyAuthUrl,
    legacyOAuthReady: Boolean(env.VITE_AUTH0_CLIENT_ID || env.AUTH0_CLIENT_ID || legacyAuthUrl),
    phoneChannels: getPhoneChannelsConfig(env, options),
  };
}

export function buildProviderAuthorizeUrl(
  provider: OAuthSocialProvider,
  env: SocialEnvSource,
  params: {
    state: string;
    codeChallenge: string;
    redirectUri: string;
    deviceId: string;
  }
): string | null {
  const creds = getProviderCredentials(env, provider);
  if (!creds.ready || !creds.clientId) return null;

  let authUrl: URL;
  switch (provider) {
    case 'google':
      authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'openid email profile');
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('prompt', 'select_account');
      return authUrl.toString();

    case 'facebook': {
      authUrl = new URL('https://www.facebook.com/v21.0/dialog/oauth');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      const fbScopes =
        env.FACEBOOK_SCOPES && env.FACEBOOK_SCOPES.trim()
          ? env.FACEBOOK_SCOPES.trim()
          : 'email,public_profile';
      authUrl.searchParams.set('scope', fbScopes);
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();
    }

    case 'x':
      authUrl = new URL('https://x.com/i/oauth2/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'users.read tweet.read users.email offline.access');
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      return authUrl.toString();

    case 'github':
      authUrl = new URL('https://github.com/login/oauth/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('scope', 'read:user user:email');
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();

    case 'apple':
      authUrl = new URL('https://appleid.apple.com/auth/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('response_mode', 'form_post');
      authUrl.searchParams.set('scope', 'name email');
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();

    case 'microsoft':
      authUrl = new URL('https://login.microsoftonline.com/common/oauth2/v2.0/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('response_mode', 'query');
      authUrl.searchParams.set('scope', 'openid profile email User.Read');
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('prompt', 'select_account');
      return authUrl.toString();

    case 'tiktok': {
      authUrl = new URL('https://www.tiktok.com/v2/auth/authorize/');
      authUrl.searchParams.set('client_key', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      const tiktokScopes =
        env.TIKTOK_SCOPES && env.TIKTOK_SCOPES.trim()
          ? env.TIKTOK_SCOPES.trim()
          : 'user.info.basic';
      authUrl.searchParams.set('scope', tiktokScopes);
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      return authUrl.toString();
    }

    case 'amazon':
      authUrl = new URL('https://www.amazon.com/ap/oa');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'profile');
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();

    case 'yahoo':
      authUrl = new URL('https://api.login.yahoo.com/oauth2/request_auth');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'openid profile email');
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();

    case 'linkedin':
      authUrl = new URL('https://www.linkedin.com/oauth/v2/authorization');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'openid profile email');
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();

    case 'line':
      authUrl = new URL('https://access.line.me/oauth2/v2.1/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'profile openid email');
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      return authUrl.toString();

    case 'vk':
      authUrl = new URL('https://id.vk.com/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'vkid.personal_info email');
      authUrl.searchParams.set('state', params.state);
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('device_id', params.deviceId);
      return authUrl.toString();

    case 'yandex': {
      authUrl = new URL('https://oauth.yandex.com/authorize');
      authUrl.searchParams.set('client_id', creds.clientId);
      authUrl.searchParams.set('redirect_uri', params.redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      const yandexScopes =
        env.YANDEX_SCOPES && env.YANDEX_SCOPES.trim()
          ? env.YANDEX_SCOPES.trim()
          : 'login:email login:info login:birthday';
      authUrl.searchParams.set('scope', yandexScopes);
      authUrl.searchParams.set('state', params.state);
      return authUrl.toString();
    }
  }
}

function encodeBase64Ascii(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function decodeJwtPayloadUnsafe<T>(jwt: string): T | null {
  try {
    const parts = jwt.split('.');
    if (parts.length < 2) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    return null;
  }
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const cleaned = pem
    .replace(/\\n/g, '\n')
    .replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function generateAppleClientSecret(env: SocialEnvSource): Promise<string> {
  if (env.APPLE_CLIENT_SECRET) {
    return env.APPLE_CLIENT_SECRET;
  }
  if (!env.APPLE_CLIENT_ID || !env.APPLE_TEAM_ID || !env.APPLE_KEY_ID || !env.APPLE_PRIVATE_KEY) {
    throw new Error('apple_secret_missing');
  }
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(env.APPLE_PRIVATE_KEY),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'ES256', kid: env.APPLE_KEY_ID, typ: 'JWT' };
  const payload = {
    iss: env.APPLE_TEAM_ID,
    iat: now,
    exp: now + 300,
    aud: 'https://appleid.apple.com',
    sub: env.APPLE_CLIENT_ID,
  };
  const enc = new TextEncoder();
  const h64 = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const p64 = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const signingInput = `${h64}.${p64}`;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    enc.encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function splitDisplayName(rawName: string | undefined, fallback = 'Pengguna'): {
  firstName: string;
  lastName: string;
} {
  const parts = (rawName || fallback).trim().split(/\s+/).filter(Boolean);
  return {
    firstName: parts[0] || fallback,
    lastName: parts.slice(1).join(' '),
  };
}

export async function exchangeProviderCodeForProfile(
  provider: OAuthSocialProvider,
  env: SocialEnvSource,
  params: {
    code: string;
    codeVerifier: string;
    redirectUri: string;
    deviceId?: string;
    appleUserJson?: string;
  }
): Promise<
  | { ok: true; profile: NormalizedSocialProfile }
  | { ok: false; error: 'SOCIAL_LOGIN_FAILED' | 'SOCIAL_EMAIL_UNVERIFIED' }
> {
  const creds = getProviderCredentials(env, provider);
  if (!creds.ready || !creds.clientId) {
    return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
  }

  try {
    switch (provider) {
      case 'google': {
        const tokenResp = await fetch('https://oauth2.googleapis.com/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            redirect_uri: params.redirectUri,
            code_verifier: params.codeVerifier,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const infoResp = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!infoResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const info = (await infoResp.json()) as {
          sub?: string;
          email?: string;
          email_verified?: boolean;
          given_name?: string;
          family_name?: string;
          name?: string;
        };
        if (!info.sub || !info.email || info.email_verified !== true) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const split = splitDisplayName(info.name);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: info.sub,
            email: info.email,
            firstName: info.given_name || split.firstName,
            lastName: info.family_name || split.lastName,
            preferredHandle: '',
          },
        };
      }

      case 'facebook': {
        const tokenUrl = new URL('https://graph.facebook.com/v21.0/oauth/access_token');
        tokenUrl.searchParams.set('client_id', creds.clientId);
        tokenUrl.searchParams.set('client_secret', creds.clientSecret!);
        tokenUrl.searchParams.set('redirect_uri', params.redirectUri);
        tokenUrl.searchParams.set('code', params.code);
        const tokenResp = await fetch(tokenUrl.toString());
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const meUrl = new URL('https://graph.facebook.com/v21.0/me');
        meUrl.searchParams.set(
          'fields',
          'id,name,first_name,last_name,email,birthday,gender,hometown,location'
        );
        meUrl.searchParams.set('access_token', tokenJson.access_token);
        const meResp = await fetch(meUrl.toString());
        if (!meResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const me = (await meResp.json()) as {
          id?: string;
          email?: string;
          first_name?: string;
          last_name?: string;
          name?: string;
          birthday?: string;
          gender?: string;
          hometown?: { id?: string; name?: string };
          location?: { id?: string; name?: string };
        };
        if (!me.id || !me.email) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const split = splitDisplayName(me.name);
        const birthDate = parseSocialBirthdayToIso(me.birthday);
        const gender = parseSocialGender(me.gender);
        const rawPlace = (me.hometown?.name || me.location?.name || '').trim().slice(0, 80);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: me.id,
            email: me.email,
            firstName: me.first_name || split.firstName,
            lastName: me.last_name || split.lastName,
            preferredHandle: '',
            ...(birthDate ? { birthDate } : {}),
            ...(gender ? { gender } : {}),
            ...(rawPlace ? { birthPlace: rawPlace } : {}),
          },
        };
      }

      case 'x': {
        const basicAuth = encodeBase64Ascii(`${creds.clientId}:${creds.clientSecret!}`);
        const tokenResp = await fetch('https://api.x.com/2/oauth2/token', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${basicAuth}`,
          },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            redirect_uri: params.redirectUri,
            code_verifier: params.codeVerifier,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const meResp = await fetch(
          'https://api.x.com/2/users/me?user.fields=id,name,username,confirmed_email',
          {
            headers: { Authorization: `Bearer ${tokenJson.access_token}` },
          }
        );
        if (!meResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const meJson = (await meResp.json()) as {
          data?: { id?: string; name?: string; username?: string; confirmed_email?: string };
        };
        const me = meJson.data;
        if (!me?.id) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const split = splitDisplayName(me.name || me.username);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: me.id,
            email: me.confirmed_email || `${me.id}@x-user.accounts.vz.gay`,
            firstName: split.firstName,
            lastName: split.lastName,
            preferredHandle: me.username || '',
          },
        };
      }

      case 'github': {
        const tokenResp = await fetch('https://github.com/login/oauth/access_token', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: new URLSearchParams({
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            code: params.code,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const ghHeaders = {
          Authorization: `Bearer ${tokenJson.access_token}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'vzaccounts',
        };
        const userResp = await fetch('https://api.github.com/user', { headers: ghHeaders });
        if (!userResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const ghUser = (await userResp.json()) as {
          id?: number;
          login?: string;
          name?: string;
          email?: string | null;
        };
        if (!ghUser.id) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        let verifiedEmail = '';
        const emailsResp = await fetch('https://api.github.com/user/emails', { headers: ghHeaders });
        if (emailsResp.ok) {
          const emails = (await emailsResp.json()) as Array<{
            email: string;
            primary: boolean;
            verified: boolean;
          }>;
          verifiedEmail =
            emails.find((e) => e.primary && e.verified)?.email ||
            emails.find((e) => e.verified)?.email ||
            '';
        }
        if (!verifiedEmail && ghUser.email) verifiedEmail = ghUser.email;
        if (!verifiedEmail) return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };

        const split = splitDisplayName(ghUser.name || ghUser.login);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: String(ghUser.id),
            email: verifiedEmail,
            firstName: split.firstName,
            lastName: split.lastName,
            preferredHandle: ghUser.login || '',
          },
        };
      }

      case 'apple': {
        const clientSecret = await generateAppleClientSecret(env);
        const tokenResp = await fetch('https://appleid.apple.com/auth/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: clientSecret,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { id_token?: string };
        if (!tokenJson.id_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        // Token was just received directly from Apple's TLS token endpoint
        const claims = decodeJwtPayloadUnsafe<{
          sub?: string;
          email?: string;
          email_verified?: boolean | string;
        }>(tokenJson.id_token);
        if (!claims?.sub || !claims.email) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const emailVerified = claims.email_verified === true || claims.email_verified === 'true';
        if (!emailVerified) return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };

        let firstName = '';
        let lastName = '';
        if (params.appleUserJson) {
          try {
            const parsedUser = JSON.parse(params.appleUserJson) as {
              name?: { firstName?: string; lastName?: string };
            };
            firstName = parsedUser.name?.firstName || '';
            lastName = parsedUser.name?.lastName || '';
          } catch {
            // ignore malformed optional Apple user payload
          }
        }
        return {
          ok: true,
          profile: {
            provider,
            providerSub: claims.sub,
            email: claims.email,
            firstName: firstName || claims.email.split('@')[0] || 'Pengguna',
            lastName,
            preferredHandle: '',
          },
        };
      }

      case 'microsoft': {
        const tokenResp = await fetch(
          'https://login.microsoftonline.com/common/oauth2/v2.0/token',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              grant_type: 'authorization_code',
              code: params.code,
              client_id: creds.clientId,
              client_secret: creds.clientSecret!,
              redirect_uri: params.redirectUri,
              code_verifier: params.codeVerifier,
              scope: 'openid profile email User.Read',
            }).toString(),
          }
        );
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const meResp = await fetch('https://graph.microsoft.com/v1.0/me', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!meResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const me = (await meResp.json()) as {
          id?: string;
          mail?: string | null;
          userPrincipalName?: string;
          givenName?: string;
          surname?: string;
          displayName?: string;
        };
        const email = me.mail || (me.userPrincipalName?.includes('@') ? me.userPrincipalName : '');
        if (!me.id || !email) return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        const split = splitDisplayName(me.displayName);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: me.id,
            email,
            firstName: me.givenName || split.firstName,
            lastName: me.surname || split.lastName,
            preferredHandle: '',
          },
        };
      }

      case 'tiktok': {
        const tokenResp = await fetch('https://open.tiktokapis.com/v2/oauth/token/', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            client_key: creds.clientId,
            client_secret: creds.clientSecret!,
            code: params.code,
            grant_type: 'authorization_code',
            redirect_uri: params.redirectUri,
            code_verifier: params.codeVerifier,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as {
          access_token?: string;
          open_id?: string;
        };
        if (!tokenJson.access_token || !tokenJson.open_id) {
          return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        }

        const tiktokScopes =
          env.TIKTOK_SCOPES && env.TIKTOK_SCOPES.trim()
            ? env.TIKTOK_SCOPES.trim()
            : 'user.info.basic';
        const includeUsernameField = tiktokScopes
          .split(',')
          .map((s) => s.trim())
          .includes('user.info.profile');
        const primaryFields = includeUsernameField
          ? 'open_id,union_id,display_name,username'
          : 'open_id,union_id,display_name';

        let userResp = await fetch(
          `https://open.tiktokapis.com/v2/user/info/?fields=${primaryFields}`,
          {
            headers: { Authorization: `Bearer ${tokenJson.access_token}` },
          }
        );
        if (!userResp.ok && includeUsernameField) {
          userResp = await fetch(
            'https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,display_name',
            {
              headers: { Authorization: `Bearer ${tokenJson.access_token}` },
            }
          );
        }
        let displayName = 'Pengguna TikTok';
        let username = '';
        let sub = tokenJson.open_id;
        if (userResp.ok) {
          const userJson = (await userResp.json()) as {
            data?: {
              user?: {
                open_id?: string;
                union_id?: string;
                display_name?: string;
                username?: string;
              };
            };
          };
          const u = userJson.data?.user;
          if (u?.union_id || u?.open_id) sub = u.union_id || u.open_id || sub;
          if (u?.display_name) displayName = u.display_name;
          if (u?.username) username = u.username;
        }
        const split = splitDisplayName(displayName);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: sub,
            email: `${sub.replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 48)}@tiktok-user.accounts.vz.gay`,
            firstName: split.firstName,
            lastName: split.lastName,
            preferredHandle: username,
          },
        };
      }

      case 'amazon': {
        const tokenResp = await fetch('https://api.amazon.com/auth/o2/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const meResp = await fetch('https://api.amazon.com/user/profile', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!meResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const me = (await meResp.json()) as { user_id?: string; email?: string; name?: string };
        if (!me.user_id || !me.email) return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        const split = splitDisplayName(me.name);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: me.user_id,
            email: me.email,
            firstName: split.firstName,
            lastName: split.lastName,
            preferredHandle: '',
          },
        };
      }

      case 'yahoo': {
        const basicAuth = encodeBase64Ascii(`${creds.clientId}:${creds.clientSecret!}`);
        const tokenResp = await fetch('https://api.login.yahoo.com/oauth2/get_token', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${basicAuth}`,
          },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const infoResp = await fetch('https://api.login.yahoo.com/openid/v1/userinfo', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!infoResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const info = (await infoResp.json()) as {
          sub?: string;
          email?: string;
          email_verified?: boolean;
          given_name?: string;
          family_name?: string;
          name?: string;
          nickname?: string;
        };
        if (!info.sub || !info.email || info.email_verified === false) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const split = splitDisplayName(info.name);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: info.sub,
            email: info.email,
            firstName: info.given_name || split.firstName,
            lastName: info.family_name || split.lastName,
            preferredHandle: info.nickname || '',
          },
        };
      }

      case 'linkedin': {
        const tokenResp = await fetch('https://www.linkedin.com/oauth/v2/accessToken', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const infoResp = await fetch('https://api.linkedin.com/v2/userinfo', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!infoResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const info = (await infoResp.json()) as {
          sub?: string;
          email?: string;
          email_verified?: boolean;
          given_name?: string;
          family_name?: string;
          name?: string;
        };
        if (!info.sub || !info.email || info.email_verified === false) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const split = splitDisplayName(info.name);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: info.sub,
            email: info.email,
            firstName: info.given_name || split.firstName,
            lastName: info.family_name || split.lastName,
            preferredHandle: '',
          },
        };
      }

      case 'line': {
        const tokenResp = await fetch('https://api.line.me/oauth2/v2.1/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            redirect_uri: params.redirectUri,
            code_verifier: params.codeVerifier,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as {
          access_token?: string;
          id_token?: string;
        };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        let sub = '';
        let email = '';
        let displayName = '';

        if (tokenJson.id_token) {
          const verifyResp = await fetch('https://api.line.me/oauth2/v2.1/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              id_token: tokenJson.id_token,
              client_id: creds.clientId,
            }).toString(),
          });
          if (verifyResp.ok) {
            const verified = (await verifyResp.json()) as {
              sub?: string;
              email?: string;
              name?: string;
            };
            sub = verified.sub || '';
            email = verified.email || '';
            displayName = verified.name || '';
          }
        }

        if (!sub || !displayName) {
          const profResp = await fetch('https://api.line.me/v2/profile', {
            headers: { Authorization: `Bearer ${tokenJson.access_token}` },
          });
          if (profResp.ok) {
            const prof = (await profResp.json()) as { userId?: string; displayName?: string };
            sub = sub || prof.userId || '';
            displayName = displayName || prof.displayName || '';
          }
        }

        if (!sub) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const split = splitDisplayName(displayName || 'Pengguna LINE');
        return {
          ok: true,
          profile: {
            provider,
            providerSub: sub,
            email: email || `${sub.replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 48)}@line-user.accounts.vz.gay`,
            firstName: split.firstName,
            lastName: split.lastName,
            preferredHandle: '',
          },
        };
      }

      case 'vk': {
        const tokenBody = new URLSearchParams({
          grant_type: 'authorization_code',
          code: params.code,
          client_id: creds.clientId,
          redirect_uri: params.redirectUri,
          code_verifier: params.codeVerifier,
          device_id: params.deviceId || 'vzaccounts-web',
        });
        if (creds.clientSecret) {
          tokenBody.set('client_secret', creds.clientSecret);
        }
        const tokenResp = await fetch('https://id.vk.com/oauth2/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: tokenBody.toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as {
          access_token?: string;
          user_id?: number | string;
        };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const infoResp = await fetch('https://id.vk.com/oauth2/user_info', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            client_id: creds.clientId,
            access_token: tokenJson.access_token,
          }).toString(),
        });
        if (!infoResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const infoJson = (await infoResp.json()) as {
          user?: {
            user_id?: string | number;
            first_name?: string;
            last_name?: string;
            email?: string;
          };
        };
        const u = infoJson.user;
        const sub = String(u?.user_id || tokenJson.user_id || '');
        if (!sub) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        return {
          ok: true,
          profile: {
            provider,
            providerSub: sub,
            email: u?.email || `${sub}@vk-user.accounts.vz.gay`,
            firstName: u?.first_name || 'Pengguna VK',
            lastName: u?.last_name || '',
            preferredHandle: '',
          },
        };
      }

      case 'yandex': {
        const tokenResp = await fetch('https://oauth.yandex.com/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code: params.code,
            client_id: creds.clientId,
            client_secret: creds.clientSecret!,
            redirect_uri: params.redirectUri,
          }).toString(),
        });
        if (!tokenResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };

        const infoResp = await fetch('https://login.yandex.ru/info?format=json', {
          headers: { Authorization: `OAuth ${tokenJson.access_token}` },
        });
        if (!infoResp.ok) return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
        const info = (await infoResp.json()) as {
          id?: string;
          login?: string;
          default_email?: string;
          first_name?: string;
          last_name?: string;
          real_name?: string;
          birthday?: string;
          sex?: string | null;
        };
        if (!info.id || !info.default_email) {
          return { ok: false, error: 'SOCIAL_EMAIL_UNVERIFIED' };
        }
        const split = splitDisplayName(info.real_name || info.login);
        const birthDate = parseSocialBirthdayToIso(info.birthday);
        const gender = parseSocialGender(info.sex);
        return {
          ok: true,
          profile: {
            provider,
            providerSub: info.id,
            email: info.default_email,
            firstName: info.first_name || split.firstName,
            lastName: info.last_name || split.lastName,
            preferredHandle: info.login || '',
            ...(birthDate ? { birthDate } : {}),
            ...(gender ? { gender } : {}),
          },
        };
      }
    }
  } catch {
    return { ok: false, error: 'SOCIAL_LOGIN_FAILED' };
  }
}
