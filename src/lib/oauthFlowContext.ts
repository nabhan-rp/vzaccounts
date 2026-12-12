import { VZ_ECOSYSTEM_OAUTH_CLIENTS, type VzOAuthClient } from './authCore';
import type { OAuthClientInfo } from './apiClient';
import type { OAuthRequestParams } from '../components/OAuthConsentView';

export const PENDING_OAUTH_STORAGE_KEY = 'vz_pending_oauth_v1';
export const ORIGIN_SERVICE_STORAGE_KEY = 'vz_origin_service_v1';
export const OAUTH_CONTEXT_TTL_MS = 15 * 60 * 1000; // 15 minutes

export interface StoredPendingOAuth extends OAuthRequestParams {
  createdAt: number;
}

export interface OriginServiceContext {
  clientId: string;
  name: string;
  domain: string;
  launchUrl: string;
  createdAt: number;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const IGNORED_ORIGIN_HOSTS = new Set([
  'accounts.vz.gay',
  'legacy.accounts.vz.gay',
  'www.vz.gay',
  'vz.gay',
]);

const SUBDOMAIN_DISPLAY_NAMES: Record<string, string> = {
  'links.vz.gay': 'VZ Links',
  'docs.vz.gay': 'VZ Docs',
  'sheets.vz.gay': 'VZ Sheets',
  'presentations.vz.gay': 'VZ Presentations',
  'forms.vz.gay': 'VZ Forms',
  'talk.vz.gay': 'VZ Talk',
  'room.vz.gay': 'VZ Room',
  'cast.vz.gay': 'VZ Cast',
  'books.vz.gay': 'VZ Books',
  'comic.vz.gay': 'VZ Comic',
  'manga.vz.gay': 'VZ Manga',
  'health.vz.gay': 'VZ Health',
  'play.vz.gay': 'VZ Play',
};

function getDefaultSessionStorage(): StorageLike | null {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage;
    }
  } catch {
    // Ignore restricted storage environments (private browsing / sandboxed iframes)
  }
  return null;
}

function isTrustedVzServiceHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  if (!host || IGNORED_ORIGIN_HOSTS.has(host)) return false;
  return host.endsWith('.vz.gay') || host.endsWith('.imy.li');
}

function sanitizeDomain(domain: string): string {
  const cleaned = domain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
  if (!cleaned || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned)) {
    return 'www.vz.gay';
  }
  return cleaned;
}

/**
 * Resolves a safe HTTPS launch URL for a VZ or registered OAuth service.
 * Blocks javascript:, data:, http: (non-HTTPS), and arbitrary untrusted origins.
 */
export function buildSafeServiceLaunchUrl(
  rawUrl: string | null | undefined,
  fallbackDomain: string
): string {
  const safeDomain = sanitizeDomain(fallbackDomain);
  const canonicalFallback = `https://${safeDomain}`;

  if (!rawUrl || typeof rawUrl !== 'string') {
    return canonicalFallback;
  }

  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') {
      return canonicalFallback;
    }
    const host = parsed.hostname.toLowerCase();
    if (host === safeDomain || isTrustedVzServiceHostname(host)) {
      // Strip callback paths (/auth/callback, /api/auth/callback...) so users land on the service app root
      const isCallbackPath = /\/(api\/)?auth\/(callback|oidc)/i.test(parsed.pathname);
      if (isCallbackPath) {
        return `https://${host}`;
      }
      return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname}${parsed.search}`;
    }
  } catch {
    // Fall through to canonical domain URL
  }

  return canonicalFallback;
}

function findEcosystemClientByIdOrHost(hint: string): {
  client: VzOAuthClient;
  matchedHost?: string;
} | null {
  const normalized = hint.trim().toLowerCase();
  if (!normalized) return null;

  // 1. Direct clientId match (e.g. "vzconvert" or short alias "convert")
  for (const client of VZ_ECOSYSTEM_OAUTH_CLIENTS) {
    if (client.clientId === normalized || client.clientId === `vz${normalized}`) {
      return { client };
    }
  }

  // 2. Hostname match against client.domain or registered redirectUris
  const hostCandidate = normalized.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  if (!hostCandidate) return null;

  for (const client of VZ_ECOSYSTEM_OAUTH_CLIENTS) {
    if (client.domain.toLowerCase() === hostCandidate) {
      return { client, matchedHost: hostCandidate };
    }
    for (const uri of client.redirectUris) {
      try {
        const uriHost = new URL(uri).hostname.toLowerCase();
        if (uriHost === hostCandidate) {
          return { client, matchedHost: hostCandidate };
        }
      } catch {
        // Ignore invalid static URI
      }
    }
  }

  return null;
}

/**
 * Parses standard OIDC / OAuth 2.1 authorization parameters from a URL search string.
 */
export function parseOAuthRequestFromSearch(search: string): OAuthRequestParams | null {
  const qs = new URLSearchParams(search);
  const clientId = qs.get('client_id')?.trim();
  const redirectUri = qs.get('redirect_uri')?.trim();
  if (!clientId || !redirectUri) return null;

  try {
    const parsed = new URL(redirectUri);
    const isLocalhost =
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
    if (parsed.protocol !== 'https:' && !isLocalhost) {
      return null;
    }
  } catch {
    return null;
  }

  return {
    clientId,
    redirectUri,
    scope: qs.get('scope')?.trim() || 'openid profile email',
    state: qs.get('state') || '',
    codeChallenge: qs.get('code_challenge') || '',
    nonce: qs.get('nonce') || '',
  };
}

/**
 * Detects whether the current URL query string is returning from an Auth0 redirect callback
 * (?code=...&state=... without client_id/redirect_uri).
 */
export function isAuth0CallbackSearch(search: string): boolean {
  const qs = new URLSearchParams(search);
  return Boolean(qs.get('code') && qs.get('state') && !qs.get('client_id'));
}

export function createOriginServiceFromOAuthClient(
  client: OAuthClientInfo,
  redirectUri?: string | null,
  nowMs = Date.now()
): OriginServiceContext {
  let effectiveDomain = sanitizeDomain(client.domain);
  let effectiveName = client.name;

  if (redirectUri) {
    try {
      const parsed = new URL(redirectUri);
      if (parsed.protocol === 'https:' && isTrustedVzServiceHostname(parsed.hostname)) {
        const host = parsed.hostname.toLowerCase();
        effectiveDomain = host;
        if (SUBDOMAIN_DISPLAY_NAMES[host]) {
          effectiveName = SUBDOMAIN_DISPLAY_NAMES[host];
        }
      }
    } catch {
      // Keep canonical client metadata
    }
  }

  return {
    clientId: client.clientId,
    name: effectiveName,
    domain: effectiveDomain,
    launchUrl: buildSafeServiceLaunchUrl(redirectUri, effectiveDomain),
    createdAt: nowMs,
  };
}

/**
 * Resolves the originating VZ ecosystem service from:
 * 1) Active validated OAuth client
 * 2) Explicit URL hints (?service=, ?client_id=, ?return_to=, ?continue=)
 * 3) Trusted *.vz.gay browser referrer
 *
 * Returns null when the user visited accounts.vz.gay directly (so AccountHub keeps www.vz.gay).
 */
export function resolveOriginServiceFromHint(
  params: {
    search?: string;
    referrer?: string;
    oauthClient?: OAuthClientInfo | null;
    oauthRedirectUri?: string | null;
  },
  nowMs = Date.now()
): OriginServiceContext | null {
  if (params.oauthClient) {
    return createOriginServiceFromOAuthClient(
      params.oauthClient,
      params.oauthRedirectUri,
      nowMs
    );
  }

  const qs = new URLSearchParams(params.search || '');
  const returnToRaw = qs.get('return_to') || qs.get('continue') || '';
  const serviceHint = (qs.get('service') || qs.get('client_id') || qs.get('app') || '').trim();

  // 1. Explicit service / client_id query hint
  if (serviceHint) {
    const match = findEcosystemClientByIdOrHost(serviceHint);
    if (match && !IGNORED_ORIGIN_HOSTS.has(match.matchedHost || match.client.domain)) {
      const domain = match.matchedHost || match.client.domain;
      const name =
        (match.matchedHost && SUBDOMAIN_DISPLAY_NAMES[match.matchedHost]) || match.client.name;
      return {
        clientId: match.client.clientId,
        name,
        domain,
        launchUrl: buildSafeServiceLaunchUrl(returnToRaw || null, domain),
        createdAt: nowMs,
      };
    }
  }

  // 2. Validated return_to / continue URL on a trusted VZ service domain
  if (returnToRaw) {
    try {
      const parsed = new URL(returnToRaw);
      if (parsed.protocol === 'https:' && isTrustedVzServiceHostname(parsed.hostname)) {
        const host = parsed.hostname.toLowerCase();
        const match = findEcosystemClientByIdOrHost(host);
        if (match) {
          const name = SUBDOMAIN_DISPLAY_NAMES[host] || match.client.name;
          return {
            clientId: match.client.clientId,
            name,
            domain: host,
            launchUrl: buildSafeServiceLaunchUrl(returnToRaw, host),
            createdAt: nowMs,
          };
        }
        const sub = host.split('.')[0];
        const inferredName = `VZ ${sub.charAt(0).toUpperCase()}${sub.slice(1)}`;
        return {
          clientId: `vz${sub}`,
          name: inferredName,
          domain: host,
          launchUrl: buildSafeServiceLaunchUrl(returnToRaw, host),
          createdAt: nowMs,
        };
      }
    } catch {
      // Ignore malformed return_to
    }
  }

  // 3. Trusted browser referrer from a VZ service (e.g. https://convert.vz.gay/)
  if (params.referrer) {
    try {
      const parsed = new URL(params.referrer);
      if (parsed.protocol === 'https:' && isTrustedVzServiceHostname(parsed.hostname)) {
        const host = parsed.hostname.toLowerCase();
        const match = findEcosystemClientByIdOrHost(host);
        if (match) {
          const name = SUBDOMAIN_DISPLAY_NAMES[host] || match.client.name;
          return {
            clientId: match.client.clientId,
            name,
            domain: host,
            launchUrl: `https://${host}`,
            createdAt: nowMs,
          };
        }
      }
    } catch {
      // Ignore malformed referrer
    }
  }

  return null;
}

export function savePendingOAuthRequest(
  params: OAuthRequestParams,
  storage: StorageLike | null = getDefaultSessionStorage(),
  nowMs = Date.now()
): void {
  if (!storage) return;
  try {
    const payload: StoredPendingOAuth = {
      ...params,
      createdAt: nowMs,
    };
    storage.setItem(PENDING_OAUTH_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota errors
  }
}

export function loadPendingOAuthRequest(
  storage: StorageLike | null = getDefaultSessionStorage(),
  nowMs = Date.now()
): OAuthRequestParams | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(PENDING_OAUTH_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredPendingOAuth>;
    if (
      !parsed ||
      typeof parsed.clientId !== 'string' ||
      typeof parsed.redirectUri !== 'string' ||
      typeof parsed.createdAt !== 'number' ||
      nowMs - parsed.createdAt > OAUTH_CONTEXT_TTL_MS ||
      parsed.createdAt > nowMs + 60_000
    ) {
      storage.removeItem(PENDING_OAUTH_STORAGE_KEY);
      return null;
    }

    // Re-validate redirect URI protocol before restoring
    const parsedUri = new URL(parsed.redirectUri);
    const isLocalhost =
      parsedUri.protocol === 'http:' &&
      (parsedUri.hostname === 'localhost' || parsedUri.hostname === '127.0.0.1');
    if (parsedUri.protocol !== 'https:' && !isLocalhost) {
      storage.removeItem(PENDING_OAUTH_STORAGE_KEY);
      return null;
    }

    return {
      clientId: parsed.clientId,
      redirectUri: parsed.redirectUri,
      scope: typeof parsed.scope === 'string' && parsed.scope.trim() ? parsed.scope : 'openid profile email',
      state: typeof parsed.state === 'string' ? parsed.state : '',
      codeChallenge: typeof parsed.codeChallenge === 'string' ? parsed.codeChallenge : '',
      nonce: typeof parsed.nonce === 'string' ? parsed.nonce : '',
    };
  } catch {
    try {
      storage.removeItem(PENDING_OAUTH_STORAGE_KEY);
    } catch {
      // Ignore
    }
    return null;
  }
}

export function clearPendingOAuthRequest(
  storage: StorageLike | null = getDefaultSessionStorage()
): void {
  if (!storage) return;
  try {
    storage.removeItem(PENDING_OAUTH_STORAGE_KEY);
  } catch {
    // Ignore
  }
}

export function saveOriginServiceContext(
  ctx: OriginServiceContext,
  storage: StorageLike | null = getDefaultSessionStorage()
): void {
  if (!storage) return;
  try {
    storage.setItem(ORIGIN_SERVICE_STORAGE_KEY, JSON.stringify(ctx));
  } catch {
    // Ignore storage errors
  }
}

export function loadOriginServiceContext(
  storage: StorageLike | null = getDefaultSessionStorage(),
  nowMs = Date.now()
): OriginServiceContext | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(ORIGIN_SERVICE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<OriginServiceContext>;
    if (
      !parsed ||
      typeof parsed.clientId !== 'string' ||
      typeof parsed.name !== 'string' ||
      typeof parsed.domain !== 'string' ||
      typeof parsed.launchUrl !== 'string' ||
      typeof parsed.createdAt !== 'number' ||
      nowMs - parsed.createdAt > OAUTH_CONTEXT_TTL_MS ||
      parsed.createdAt > nowMs + 60_000
    ) {
      storage.removeItem(ORIGIN_SERVICE_STORAGE_KEY);
      return null;
    }

    const safeDomain = sanitizeDomain(parsed.domain);
    if (IGNORED_ORIGIN_HOSTS.has(safeDomain)) {
      storage.removeItem(ORIGIN_SERVICE_STORAGE_KEY);
      return null;
    }

    return {
      clientId: parsed.clientId,
      name: parsed.name.trim(),
      domain: safeDomain,
      launchUrl: buildSafeServiceLaunchUrl(parsed.launchUrl, safeDomain),
      createdAt: parsed.createdAt,
    };
  } catch {
    try {
      storage.removeItem(ORIGIN_SERVICE_STORAGE_KEY);
    } catch {
      // Ignore
    }
    return null;
  }
}

export function clearOriginServiceContext(
  storage: StorageLike | null = getDefaultSessionStorage()
): void {
  if (!storage) return;
  try {
    storage.removeItem(ORIGIN_SERVICE_STORAGE_KEY);
  } catch {
    // Ignore
  }
}
