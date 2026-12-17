import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  VZ_ECOSYSTEM_OAUTH_CLIENTS,
  appendSocialLinkResultParams,
  buildOidcCorsHeaders,
  buildTotpOtpauthUri,
  derivePkceChallengeS256,
  evaluateLogin2faPolicy,
  evaluateOAuthTokenClientAuth,
  evaluateOneTimeUsernameClaim,
  evaluatePasswordStrength,
  extractOriginFromUri,
  generateBase32Secret,
  generateRecoveryPhrase,
  generateTotpCode,
  generateUsernameSuggestions,
  isTrustedOidcOrigin,
  isValidExternalEmail,
  parseOidcPrivateJwk,
  resolveSafePostLogoutRedirect,
  resolveSafeReturnTo,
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
} from './authCore';
import { checkReservedUsername } from './reservedUsernames';
import {
  OAUTH_SOCIAL_PROVIDERS,
  PRIMARY_SOCIAL_PROVIDERS,
  buildProviderAuthorizeUrl,
  buildReverseOtpDeepLink,
  computeHmacSha256Hex,
  extractReverseOtpCode,
  getActiveOtpDeliveryChannels,
  getActivePhoneChannels,
  getActivePhoneVerificationCategories,
  getActiveReverseOtpChannels,
  getPhoneChannelsConfig,
  getPhoneVerificationMethodsConfig,
  getSocialConfigStatus,
  getVisibleExtendedSocialProviders,
  isAnySocialProvider,
  isOAuthSocialProvider,
  parseSocialBirthdayToIso,
  parseSocialGender,
  resolvePreferredPhoneChannel,
  type SocialEnvSource,
} from './socialOAuth';
import {
  filterPhoneCountries,
  parsePhoneNumber,
} from './phoneCountries';
import { isThemeMode, resolveTheme } from './theme';
import {
  OAUTH_CONTEXT_TTL_MS,
  buildSafeServiceLaunchUrl,
  clearOriginServiceContext,
  clearPendingOAuthRequest,
  createOriginServiceFromOAuthClient,
  isAuth0CallbackSearch,
  loadOriginServiceContext,
  loadPendingOAuthRequest,
  parseOAuthRequestFromSearch,
  resolveOriginServiceFromHint,
  saveOriginServiceContext,
  savePendingOAuthRequest,
  type StorageLike,
} from './oauthFlowContext';

test('username validation enforces rules and blocks vzbuilder/vzmail reserved & anti-abuse handles', () => {
  assert.equal(validateUsername('budi.santoso').valid, true);
  assert.equal(validateUsername('budi.santoso').vzMail, 'budi.santoso@imy.li');
  assert.equal(validateUsername('nadia_putri26').valid, true);

  // Reserved handles synchronized with vzmail, vzmenfess & vzbuilder/lib/domainRules.ts
  const blockedSamples = [
    // Mail RFC & Admin/Auth
    'admin',
    'postmaster',
    'support',
    'security',
    'auth0',
    'cpanel',
    'login.verify',
    'admin_panel',
    // Infrastructure & DNS patterns
    'cname',
    'dmarc',
    'turnstile',
    'ns1',
    'api2',
    'www3',
    'app-status',
    '123456',
    // VZ Ecosystem & Founder Anti-Impersonation
    'vz_mail',
    'vz-builder',
    'vz.official',
    'nabhan',
    'nabhan.rp',
    'wisatamasalalu',
    'my.wisatamasalalu',
    'jajanserver',
    // Government & Public Institutions
    'polri',
    'polri.resmi',
    'kemenkeu',
    'komdigi',
    'mahkamah.agung',
    'tni_ad',
    'bpjs',
    'coretax',
    'cekbansos',
    // Public Figures
    'jokowi',
    'jokowi_id',
    'prabowo',
    'soekarno',
    'srimulyani',
    // Finance, Banks, Fintech & Major Brands
    'bca',
    'bca.resmi',
    'my_bca',
    'brimo',
    'gopay',
    'shopee',
    'google',
    'whatsapp.official',
    'openai',
    'cloudflare',
    // Illegal Content, Gambling & Phishing
    'slotgacor88',
    'maxwin777',
    'judol_pro',
    'phishing',
    'undian.resmi',
  ];

  for (const handle of blockedSamples) {
    const res = validateUsername(handle);
    assert.equal(res.valid, false, `Expected "${handle}" to be blocked`);
    assert.equal(res.reason, 'RESERVED', `Expected "${handle}" reason to be RESERVED`);
  }

  // Punycode prefix blocked by both format rule and reserved pattern guard
  assert.equal(validateUsername('xn--phish').valid, false);
  assert.equal(checkReservedUsername('xn--phish').isReserved, true);
  assert.equal(checkReservedUsername('xn--phish').ruleId, 'punycode');

  // Format constraints
  assert.equal(validateUsername('ab').reason, 'TOO_SHORT');
  assert.equal(validateUsername('.bad').reason, 'EDGE_SEPARATOR');
  assert.equal(validateUsername('a..b').reason, 'CONSECUTIVE_SEPARATOR');
});

test('external email validation requires pre-existing non-@imy.li email', () => {
  assert.equal(isValidExternalEmail('budi@gmail.com').valid, true);
  assert.equal(isValidExternalEmail('budi@imy.li').valid, false);
  assert.equal(isValidExternalEmail('budi@imy.li').reason, 'VZ_MAIL_NOT_ALLOWED');
  assert.equal(isValidExternalEmail('not-an-email').reason, 'INVALID_FORMAT');
});

test('username suggestions generate clean valid candidates', () => {
  const suggestions = generateUsernameSuggestions('Nadia', 'Putri', 'Santoso');
  assert.ok(suggestions.length >= 2);
  for (const s of suggestions) {
    assert.equal(validateUsername(s).valid, true);
  }
});

test('birth date validation rejects impossible dates, future dates, and underage users', () => {
  const ref = new Date('2026-12-08T00:00:00Z');
  assert.equal(validateBirthDate(15, 8, 2000, ref).valid, true);
  assert.equal(validateBirthDate(15, 8, 2000, ref).isoDate, '2000-08-15');
  assert.equal(validateBirthDate(31, 2, 2000, ref).reason, 'INVALID_DATE');
  assert.equal(validateBirthDate(1, 1, 2028, ref).reason, 'FUTURE_DATE');
  assert.equal(validateBirthDate(1, 1, 2020, ref).reason, 'TOO_YOUNG');
});

test('password strength evaluator classifies weak and strong passwords', () => {
  assert.equal(evaluatePasswordStrength('abc').valid, false);
  assert.equal(evaluatePasswordStrength('password').valid, false);
  const strong = evaluatePasswordStrength('KopiPagi#2026');
  assert.equal(strong.valid, true);
  assert.equal(strong.level, 'strong');
});

test('login 2FA policy: passwordless ALWAYS skips 2FA, password enforces 2FA when enabled', () => {
  const passwordless = evaluateLogin2faPolicy({
    authMethod: 'passwordless_email',
    enabled2faMethods: ['totp', 'recovery_phrase', 'phone_otp'],
  });
  assert.equal(passwordless.requires2fa, false);
  assert.equal(passwordless.reason, 'PASSWORDLESS_SKIPS_2FA');

  const passkey = evaluateLogin2faPolicy({
    authMethod: 'passwordless_passkey',
    enabled2faMethods: ['totp'],
  });
  assert.equal(passkey.requires2fa, false);

  const pwWith2fa = evaluateLogin2faPolicy({
    authMethod: 'password',
    enabled2faMethods: ['totp', 'recovery_email'],
  });
  assert.equal(pwWith2fa.requires2fa, true);
  assert.deepEqual(pwWith2fa.availableMethods, ['totp', 'recovery_email']);

  const pwNo2fa = evaluateLogin2faPolicy({
    authMethod: 'password',
    enabled2faMethods: [],
  });
  assert.equal(pwNo2fa.requires2fa, false);
});

test('RFC 6238 TOTP code generation and verification work accurately', async () => {
  const secret = generateBase32Secret(20);
  const now = 1765248000000;
  const code = await generateTotpCode(secret, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(await verifyTotpCode(secret, code, now), true);
  assert.equal(await verifyTotpCode(secret, code, now + 29_000), true);
  assert.equal(await verifyTotpCode(secret, '000000', now + 120_000), false);

  const uri = buildTotpOtpauthUri({ accountLabel: 'nadia@imy.li', secret });
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(uri.includes(`secret=${secret}`));
});

test('12-word recovery phrase generates 12 unique words and verifies selected indices', () => {
  const words = generateRecoveryPhrase();
  assert.equal(words.length, 12);
  assert.equal(new Set(words).size, 12);

  const valid = verifyRecoveryPhraseWords(words, [
    { index: 0, word: words[0] },
    { index: 5, word: words[5].toUpperCase() },
    { index: 11, word: ` ${words[11]} ` },
  ]);
  assert.equal(valid, true);

  const invalid = verifyRecoveryPhraseWords(words, [{ index: 0, word: 'salah' }]);
  assert.equal(invalid, false);
});

test('PKCE S256 derivation & OAuth redirect URI exact matching', async () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = await derivePkceChallengeS256(verifier);
  assert.equal(await verifyPkceS256(verifier, challenge), true);
  assert.equal(await verifyPkceS256('wrong-verifier-length-xxxxxxxxxxxxxxxxxxxxxxxxxxx', challenge), false);

  const ok = validateOAuthRedirect(
    'vzmail',
    'https://mail.vz.gay/auth/callback',
    VZ_ECOSYSTEM_OAUTH_CLIENTS
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.client?.name, 'VZ Mail');

  const openRedirect = validateOAuthRedirect(
    'vzmail',
    'https://evil.example.com/callback',
    VZ_ECOSYSTEM_OAUTH_CLIENTS
  );
  assert.equal(openRedirect.valid, false);
  assert.equal(openRedirect.reason, 'REDIRECT_URI_MISMATCH');

  const nurdbOk = validateOAuthRedirect(
    'vznurdb',
    'https://nurdb.vz.gay/api/auth/callback',
    VZ_ECOSYSTEM_OAUTH_CLIENTS
  );
  assert.equal(nurdbOk.valid, true);
  assert.equal(nurdbOk.client?.name, 'VZ NurDB');
  assert.deepEqual(nurdbOk.client?.allowedScopes, ['openid', 'profile', 'email']);

  const nurdbBad = validateOAuthRedirect(
    'vznurdb',
    'https://nurdb.vz.gay/auth/callback',
    VZ_ECOSYSTEM_OAUTH_CLIENTS
  );
  assert.equal(nurdbBad.valid, false);
  assert.equal(nurdbBad.reason, 'REDIRECT_URI_MISMATCH');

  const myAccountOk = validateOAuthRedirect(
    'vzmyaccount',
    'https://myaccount.vz.gay/auth/callback',
    VZ_ECOSYSTEM_OAUTH_CLIENTS
  );
  assert.equal(myAccountOk.valid, true);
  assert.ok(myAccountOk.client?.allowedScopes.includes('vz.security'));

  assert.equal(
    validateOAuthRedirect('vzdesk', 'https://docs.vz.gay/auth/callback', VZ_ECOSYSTEM_OAUTH_CLIENTS)
      .valid,
    true
  );
  assert.equal(
    validateOAuthRedirect(
      'vzlibrary',
      'https://books.vz.gay/auth/callback',
      VZ_ECOSYSTEM_OAUTH_CLIENTS
    ).valid,
    true
  );
  assert.equal(
    validateOAuthRedirect(
      'vzfithealth',
      'https://health.vz.gay/auth/callback',
      VZ_ECOSYSTEM_OAUTH_CLIENTS
    ).valid,
    true
  );
  assert.equal(
    validateOAuthRedirect('vzpay', 'https://pay.vz.gay/auth/callback', VZ_ECOSYSTEM_OAUTH_CLIENTS)
      .valid,
    true
  );
});

test('phone number normalization converts Indonesian 08xx to +628xx', () => {
  const idPhone = validatePhoneNumber('0812-3456-7890');
  assert.equal(idPhone.valid, true);
  assert.equal(idPhone.normalized, '+6281234567890');
  assert.equal(validatePhoneNumber('123').valid, false);
});

test('one-time username claim enforces eligibility and retired tombstone anti-reuse', () => {
  const deniedIneligible = evaluateOneTimeUsernameClaim({
    currentUsername: 'user4821',
    candidateUsername: 'raka.wijaya',
    oneTimeEligible: false,
    takenByAnotherUser: false,
    isRetiredTombstone: false,
  });
  assert.equal(deniedIneligible.allowed, false);
  assert.equal(deniedIneligible.reason, 'USERNAME_CLAIM_NOT_ELIGIBLE');

  const deniedRetired = evaluateOneTimeUsernameClaim({
    currentUsername: 'user4821',
    candidateUsername: 'old.handle',
    oneTimeEligible: true,
    takenByAnotherUser: false,
    isRetiredTombstone: true,
  });
  assert.equal(deniedRetired.allowed, false);
  assert.equal(deniedRetired.reason, 'USERNAME_RETIRED');

  const deniedTaken = evaluateOneTimeUsernameClaim({
    currentUsername: 'user4821',
    candidateUsername: 'nadia.putri',
    oneTimeEligible: true,
    takenByAnotherUser: true,
    isRetiredTombstone: false,
  });
  assert.equal(deniedTaken.allowed, false);
  assert.equal(deniedTaken.reason, 'TAKEN');

  const deniedReserved = evaluateOneTimeUsernameClaim({
    currentUsername: 'user4821',
    candidateUsername: 'bca.official',
    oneTimeEligible: true,
    takenByAnotherUser: false,
    isRetiredTombstone: false,
  });
  assert.equal(deniedReserved.allowed, false);
  assert.equal(deniedReserved.reason, 'RESERVED');

  const okClaim = evaluateOneTimeUsernameClaim({
    currentUsername: 'user4821',
    candidateUsername: 'raka.wijaya',
    oneTimeEligible: true,
    takenByAnotherUser: false,
    isRetiredTombstone: false,
  });
  assert.equal(okClaim.allowed, true);
  assert.equal(okClaim.normalized, 'raka.wijaya');
  assert.equal(okClaim.vzMail, 'raka.wijaya@imy.li');
  assert.equal(okClaim.retireOldUsername, 'user4821');
});

test('plug-and-play social OAuth engine detects config and builds authorize URLs for all 13 providers', () => {
  assert.equal(OAUTH_SOCIAL_PROVIDERS.length, 13);
  assert.equal(isOAuthSocialProvider('apple'), true);
  assert.equal(isOAuthSocialProvider('tiktok'), true);
  assert.equal(isOAuthSocialProvider('vk'), true);
  assert.equal(isOAuthSocialProvider('auth0'), false);
  assert.equal(isAnySocialProvider('auth0'), true);
  assert.equal(isAnySocialProvider('unknown_provider'), false);

  // Empty env reports all 13 providers false
  const emptyStatus = getSocialConfigStatus({});
  for (const p of OAUTH_SOCIAL_PROVIDERS) {
    assert.equal(emptyStatus[p], false);
    assert.equal(
      buildProviderAuthorizeUrl(p, {}, {
        state: 'st_1',
        codeChallenge: 'cc_1',
        redirectUri: `https://accounts.vz.gay/api/auth/social/${p}/callback`,
        deviceId: 'dev_1',
      }),
      null
    );
  }

  // Populated env enables all 13 providers and emits valid protocol-specific authorize URLs
  const fullEnv: SocialEnvSource = {
    GOOGLE_CLIENT_ID: 'g_id',
    GOOGLE_CLIENT_SECRET: 'g_sec',
    FACEBOOK_CLIENT_ID: 'fb_id',
    FACEBOOK_CLIENT_SECRET: 'fb_sec',
    X_CLIENT_ID: 'x_id',
    X_CLIENT_SECRET: 'x_sec',
    GITHUB_CLIENT_ID: 'gh_id',
    GITHUB_CLIENT_SECRET: 'gh_sec',
    APPLE_CLIENT_ID: 'gay.vz.accounts.web',
    APPLE_CLIENT_SECRET: 'apple_jwt_secret',
    MICROSOFT_CLIENT_ID: 'ms_id',
    MICROSOFT_CLIENT_SECRET: 'ms_sec',
    TIKTOK_CLIENT_KEY: 'tt_key',
    TIKTOK_CLIENT_SECRET: 'tt_sec',
    AMAZON_CLIENT_ID: 'amz_id',
    AMAZON_CLIENT_SECRET: 'amz_sec',
    YAHOO_CLIENT_ID: 'yh_id',
    YAHOO_CLIENT_SECRET: 'yh_sec',
    LINKEDIN_CLIENT_ID: 'li_id',
    LINKEDIN_CLIENT_SECRET: 'li_sec',
    LINE_CLIENT_ID: 'ln_id',
    LINE_CLIENT_SECRET: 'ln_sec',
    VK_CLIENT_ID: 'vk_id',
    YANDEX_CLIENT_ID: 'yx_id',
    YANDEX_CLIENT_SECRET: 'yx_sec',
  };

  const fullStatus = getSocialConfigStatus(fullEnv);
  for (const p of OAUTH_SOCIAL_PROVIDERS) {
    assert.equal(fullStatus[p], true, `Expected ${p} to be ready`);
    const raw = buildProviderAuthorizeUrl(p, fullEnv, {
      state: 'state_xyz',
      codeChallenge: 'pkce_challenge_123',
      redirectUri: `https://accounts.vz.gay/api/auth/social/${p}/callback`,
      deviceId: 'device_abc',
    });
    assert.ok(raw, `Expected authorize URL for ${p}`);
    const parsed = new URL(raw!);
    assert.equal(parsed.searchParams.get('state'), 'state_xyz');
    assert.equal(
      parsed.searchParams.get('redirect_uri'),
      `https://accounts.vz.gay/api/auth/social/${p}/callback`
    );

    if (p === 'apple') {
      assert.equal(parsed.searchParams.get('response_mode'), 'form_post');
    }
    if (p === 'tiktok') {
      assert.equal(parsed.searchParams.get('client_key'), 'tt_key');
      assert.equal(parsed.searchParams.get('code_challenge_method'), 'S256');
    }
    if (p === 'vk') {
      assert.equal(parsed.searchParams.get('device_id'), 'device_abc');
      assert.equal(parsed.searchParams.get('code_challenge_method'), 'S256');
    }
    if (p === 'microsoft' || p === 'line' || p === 'google' || p === 'x') {
      assert.equal(parsed.searchParams.get('code_challenge'), 'pkce_challenge_123');
    }
  }

  // Verify Facebook custom scopes (e.g. user_birthday,user_gender,user_hometown) and demographic parsers
  const fbWithBirthdayUrl = buildProviderAuthorizeUrl(
    'facebook',
    {
      ...fullEnv,
      FACEBOOK_SCOPES: 'email,public_profile,user_birthday,user_gender,user_hometown',
    },
    {
      state: 'st_fb',
      codeChallenge: 'cc_fb',
      redirectUri: 'https://accounts.vz.gay/api/auth/social/facebook/callback',
      deviceId: 'dev_fb',
    }
  );
  assert.ok(fbWithBirthdayUrl);
  assert.equal(
    new URL(fbWithBirthdayUrl!).searchParams.get('scope'),
    'email,public_profile,user_birthday,user_gender,user_hometown'
  );

  assert.equal(parseSocialBirthdayToIso('08/15/2000'), '2000-08-15');
  assert.equal(parseSocialBirthdayToIso('1999-05-09'), '1999-05-09');
  assert.equal(parseSocialBirthdayToIso('2001'), '2001-01-01');
  assert.equal(parseSocialBirthdayToIso('08/15'), undefined); // missing year
  assert.equal(parseSocialBirthdayToIso('01/01/2023'), undefined); // underage (<13)
  assert.equal(parseSocialGender('male'), 'male');
  assert.equal(parseSocialGender('Female'), 'female');
  assert.equal(parseSocialGender('other'), undefined);

  // Verify TikTok custom scopes (optional user.info.profile)
  const ttWithProfileUrl = buildProviderAuthorizeUrl(
    'tiktok',
    {
      ...fullEnv,
      TIKTOK_SCOPES: 'user.info.basic,user.info.profile',
    },
    {
      state: 'st_tt',
      codeChallenge: 'cc_tt',
      redirectUri: 'https://accounts.vz.gay/api/auth/social/tiktok/callback',
      deviceId: 'dev_tt',
    }
  );
  assert.ok(ttWithProfileUrl);
  assert.equal(
    new URL(ttWithProfileUrl!).searchParams.get('scope'),
    'user.info.basic,user.info.profile'
  );

  // Verify Yandex requests birthday + info + email by default and supports custom override
  const yandexDefaultUrl = buildProviderAuthorizeUrl('yandex', fullEnv, {
    state: 'st_yx',
    codeChallenge: 'cc_yx',
    redirectUri: 'https://accounts.vz.gay/api/auth/social/yandex/callback',
    deviceId: 'dev_yx',
  });
  assert.ok(yandexDefaultUrl);
  assert.equal(
    new URL(yandexDefaultUrl!).searchParams.get('scope'),
    'login:email login:info login:birthday'
  );
  const yandexCustomUrl = buildProviderAuthorizeUrl(
    'yandex',
    { ...fullEnv, YANDEX_SCOPES: 'login:email login:info' },
    {
      state: 'st_yx2',
      codeChallenge: 'cc_yx2',
      redirectUri: 'https://accounts.vz.gay/api/auth/social/yandex/callback',
      deviceId: 'dev_yx2',
    }
  );
  assert.ok(yandexCustomUrl);
  assert.equal(new URL(yandexCustomUrl!).searchParams.get('scope'), 'login:email login:info');

  // Verify primary top-4 includes Yandex and secret-gated providers (Apple, VK) hide when unconfigured
  assert.deepEqual([...PRIMARY_SOCIAL_PROVIDERS], ['google', 'yandex', 'microsoft', 'facebook']);
  assert.deepEqual(getVisibleExtendedSocialProviders({ apple: false, vk: false }), [
    'x',
    'github',
    'tiktok',
    'amazon',
    'yahoo',
    'linkedin',
    'line',
  ]);
  assert.deepEqual(getVisibleExtendedSocialProviders({ apple: true, vk: false }), [
    'x',
    'github',
    'tiktok',
    'amazon',
    'yahoo',
    'linkedin',
    'line',
    'apple',
  ]);
  assert.deepEqual(getVisibleExtendedSocialProviders({ apple: true, vk: true }), [
    'x',
    'github',
    'tiktok',
    'amazon',
    'yahoo',
    'linkedin',
    'line',
    'apple',
    'vk',
  ]);
});

test('OIDC client registration validator enforces strict ID, HTTPS redirect URI, and scope rules', () => {
  const valid = validateOAuthClientRegistration({
    clientId: ' VZStore ',
    clientName: 'VZ Store',
    serviceDomain: 'https://store.vz.gay/path',
    clientType: 'confidential',
    redirectUris: [
      'https://store.vz.gay/api/auth/callback',
      'https://store.vz.gay/api/auth/callback',
      'http://localhost:3000/api/auth/callback',
    ],
    allowedScopes: ['profile', 'email'],
    firstParty: true,
    ownerUserId: 'vzu_owner_1',
  });
  assert.equal(valid.valid, true);
  if (valid.valid) {
    assert.equal(valid.client.clientId, 'vzstore');
    assert.equal(valid.client.serviceDomain, 'store.vz.gay');
    assert.equal(valid.client.clientType, 'confidential');
    assert.deepEqual(valid.client.redirectUris, [
      'https://store.vz.gay/api/auth/callback',
      'http://localhost:3000/api/auth/callback',
    ]);
    assert.deepEqual(valid.client.allowedScopes, ['openid', 'profile', 'email']);
    assert.equal(valid.client.firstParty, true);
    assert.equal(valid.client.ownerUserId, 'vzu_owner_1');
  }

  // Reject invalid clientId
  const badId = validateOAuthClientRegistration({
    clientId: '../evil',
    clientName: 'Bad',
    serviceDomain: 'evil.vz.gay',
    redirectUris: ['https://evil.vz.gay/cb'],
  });
  assert.equal(badId.valid, false);
  if (!badId.valid) assert.equal(badId.reason, 'INVALID_CLIENT_ID');

  // Reject insecure http:// non-localhost redirect URI
  const insecureUri = validateOAuthClientRegistration({
    clientId: 'vzapp1',
    clientName: 'VZ App',
    serviceDomain: 'app.vz.gay',
    redirectUris: ['http://app.vz.gay/callback'],
  });
  assert.equal(insecureUri.valid, false);
  if (!insecureUri.valid) assert.equal(insecureUri.reason, 'INSECURE_REDIRECT_URI');

  // Reject wildcard and fragment redirect URIs
  const wildcardUri = validateOAuthClientRegistration({
    clientId: 'vzapp2',
    clientName: 'VZ App',
    serviceDomain: 'app.vz.gay',
    redirectUris: ['https://*.vz.gay/callback'],
  });
  assert.equal(wildcardUri.valid, false);
  if (!wildcardUri.valid) assert.equal(wildcardUri.reason, 'INVALID_REDIRECT_URI');

  const fragmentUri = validateOAuthClientRegistration({
    clientId: 'vzapp3',
    clientName: 'VZ App',
    serviceDomain: 'app.vz.gay',
    redirectUris: ['https://app.vz.gay/callback#frag'],
  });
  assert.equal(fragmentUri.valid, false);
  if (!fragmentUri.valid) assert.equal(fragmentUri.reason, 'REDIRECT_URI_FRAGMENT_NOT_ALLOWED');

  // Reject unsupported scopes
  const badScope = validateOAuthClientRegistration({
    clientId: 'vzapp4',
    clientName: 'VZ App',
    serviceDomain: 'app.vz.gay',
    redirectUris: ['https://app.vz.gay/callback'],
    allowedScopes: ['openid', 'admin.root'],
  });
  assert.equal(badScope.valid, false);
  if (!badScope.valid) assert.equal(badScope.reason, 'UNSUPPORTED_SCOPE');
});

test('phone recovery channels are hidden in production when secrets are empty and auto-detect verified channel', () => {
  // Production mode (allowLocalSimulation omitted/false) with no secrets -> hidden completely
  const prodEmpty = getPhoneChannelsConfig({});
  assert.deepEqual(prodEmpty, {
    whatsapp: false,
    telegram: false,
    sms: false,
    anyEnabled: false,
    simulationMode: false,
  });
  assert.deepEqual(getActivePhoneChannels(prodEmpty), []);
  assert.deepEqual(resolvePreferredPhoneChannel('whatsapp', prodEmpty), {
    selected: null,
    matchedVerified: false,
  });

  // Production mode with only WhatsApp + Telegram secrets -> only those 2 active, SMS hidden
  const prodPartial = getPhoneChannelsConfig({
    WHATSAPP_CLOUD_TOKEN: 'wa_tok',
    WHATSAPP_PHONE_NUMBER_ID: '123456',
    TELEGRAM_BOT_TOKEN: 'tg_bot',
  });
  assert.equal(prodPartial.whatsapp, true);
  assert.equal(prodPartial.telegram, true);
  assert.equal(prodPartial.sms, false);
  assert.equal(prodPartial.anyEnabled, true);
  assert.equal(prodPartial.simulationMode, false);
  assert.deepEqual(getActivePhoneChannels(prodPartial), ['whatsapp', 'telegram']);

  // Verified channel auto-detection prefers matching active channel and falls back cleanly if inactive
  assert.deepEqual(resolvePreferredPhoneChannel('telegram', prodPartial), {
    selected: 'telegram',
    matchedVerified: true,
  });
  assert.deepEqual(resolvePreferredPhoneChannel('sms', prodPartial), {
    selected: 'whatsapp',
    matchedVerified: false,
  });

  // Incomplete WhatsApp secret (missing phone number ID) stays disabled
  const prodIncompleteWa = getPhoneChannelsConfig({
    WHATSAPP_CLOUD_TOKEN: 'wa_tok_only',
  });
  assert.equal(prodIncompleteWa.whatsapp, false);
  assert.equal(prodIncompleteWa.anyEnabled, false);

  // Local preview simulation enables all 3 channels when secrets are empty
  const localSim = getSocialConfigStatus({}, { allowLocalSimulation: true }).phoneChannels;
  assert.equal(localSim.anyEnabled, true);
  assert.equal(localSim.simulationMode, true);
  assert.deepEqual(getActivePhoneChannels(localSim), ['whatsapp', 'telegram', 'sms']);
  assert.deepEqual(resolvePreferredPhoneChannel('whatsapp', localSim), {
    selected: 'whatsapp',
    matchedVerified: true,
  });
});

test('theme helper validates modes and resolves light, dark, and system preferences', () => {
  assert.equal(isThemeMode('light'), true);
  assert.equal(isThemeMode('dark'), true);
  assert.equal(isThemeMode('system'), true);
  assert.equal(isThemeMode('sepia'), false);

  assert.equal(resolveTheme('light', true), 'light');
  assert.equal(resolveTheme('dark', false), 'dark');
  assert.equal(resolveTheme('system', true), 'dark');
  assert.equal(resolveTheme('system', false), 'light');
});

test('OIDC CORS allowlist echoes trusted VZ/registered origins without wildcard on token/userinfo endpoints', () => {
  assert.equal(isTrustedOidcOrigin('https://convert.vz.gay'), true);
  assert.equal(isTrustedOidcOrigin('https://myaccount.vz.gay'), true);
  assert.equal(isTrustedOidcOrigin('https://vz.gay'), true);
  assert.equal(isTrustedOidcOrigin('https://mail.imy.li'), true);
  assert.equal(isTrustedOidcOrigin('https://evil-vz.gay'), false);
  assert.equal(isTrustedOidcOrigin('https://vz.gay.evil.example'), false);
  assert.equal(isTrustedOidcOrigin('http://convert.vz.gay'), false);
  assert.equal(isTrustedOidcOrigin('null'), false);
  assert.equal(isTrustedOidcOrigin('http://localhost:3000'), false);
  assert.equal(isTrustedOidcOrigin('http://localhost:3000', undefined, { allowLocalhost: true }), true);
  assert.equal(
    isTrustedOidcOrigin('https://partner.example.com', ['https://partner.example.com']),
    true
  );
  assert.equal(extractOriginFromUri('https://convert.vz.gay/auth/callback'), 'https://convert.vz.gay');
  assert.equal(extractOriginFromUri('javascript:alert(1)'), null);

  const convertHeaders = buildOidcCorsHeaders({ origin: 'https://convert.vz.gay' });
  assert.equal(convertHeaders['Access-Control-Allow-Origin'], 'https://convert.vz.gay');
  assert.equal(convertHeaders.Vary, 'Origin');
  assert.equal(convertHeaders['Access-Control-Allow-Credentials'], undefined);

  const evilHeaders = buildOidcCorsHeaders({ origin: 'https://evil.example' });
  assert.equal(evilHeaders['Access-Control-Allow-Origin'], undefined);
  assert.equal(evilHeaders.Vary, 'Origin');

  const metadataHeaders = buildOidcCorsHeaders({ origin: 'https://convert.vz.gay', publicMetadata: true });
  assert.equal(metadataHeaders['Access-Control-Allow-Origin'], '*');
});

test('OIDC JWK parser handles raw/base64 EC P-256 keys safely and post-logout redirect prevents open redirects', () => {
  const sampleJwk = { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', d: 'ghi' };
  const rawJson = JSON.stringify(sampleJwk);
  const b64Json = Buffer.from(rawJson, 'utf8').toString('base64');

  assert.deepEqual(parseOidcPrivateJwk(rawJson), sampleJwk);
  assert.deepEqual(parseOidcPrivateJwk(b64Json), sampleJwk);
  assert.equal(parseOidcPrivateJwk('not-valid-jwk'), null);
  assert.equal(parseOidcPrivateJwk(JSON.stringify({ kty: 'RSA', n: '1', e: 'AQAB' })), null);
  assert.equal(parseOidcPrivateJwk(undefined), null);

  assert.equal(
    resolveSafePostLogoutRedirect('https://convert.vz.gay/dashboard', 'https://accounts.vz.gay'),
    'https://convert.vz.gay/dashboard'
  );
  assert.equal(
    resolveSafePostLogoutRedirect('https://evil.example/phish', 'https://accounts.vz.gay'),
    'https://accounts.vz.gay/'
  );
  assert.equal(
    resolveSafePostLogoutRedirect('javascript:alert(1)', 'https://accounts.vz.gay'),
    'https://accounts.vz.gay/'
  );
});

test('social link return_to validation blocks open redirects and serializes linked social identities cleanly', () => {
  assert.equal(
    resolveSafeReturnTo('https://myaccount.vz.gay/security?tab=signin', 'https://accounts.vz.gay'),
    'https://myaccount.vz.gay/security?tab=signin'
  );
  assert.equal(
    resolveSafeReturnTo('https://evil.example/steal', 'https://accounts.vz.gay'),
    null
  );
  assert.equal(
    resolveSafeReturnTo('javascript:alert(1)', 'https://accounts.vz.gay'),
    null
  );
  assert.equal(
    resolveSafeReturnTo('http://myaccount.vz.gay/security', 'https://accounts.vz.gay'),
    null
  );

  const okUrl = appendSocialLinkResultParams('https://myaccount.vz.gay/security?tab=signin', {
    provider: 'google',
    linked: true,
  });
  const okParsed = new URL(okUrl);
  assert.equal(okParsed.searchParams.get('tab'), 'signin');
  assert.equal(okParsed.searchParams.get('linked'), 'google');
  assert.equal(okParsed.searchParams.get('link_status'), 'ok');

  const errUrl = appendSocialLinkResultParams('https://myaccount.vz.gay/security', {
    provider: 'github',
    error: 'SOCIAL_ALREADY_LINKED',
  });
  const errParsed = new URL(errUrl);
  assert.equal(errParsed.searchParams.get('link_error'), 'SOCIAL_ALREADY_LINKED');
  assert.equal(errParsed.searchParams.get('provider'), 'github');

  const serialized = serializeSocialIdentityRow(
    { provider: 'google', provider_email: 'nadia@gmail.com', linked_at: '2026-12-11T10:00:00Z' },
    'fallback@example.com'
  );
  assert.deepEqual(serialized, {
    provider: 'google',
    email: 'nadia@gmail.com',
    providerEmail: 'nadia@gmail.com',
    linkedAt: '2026-12-11T10:00:00Z',
  });
});

test('connected apps serializer resolves first-party fallback metadata and sanitizes third-party domains', () => {
  // First-party service with null LEFT JOIN metadata falls back cleanly to static registry
  const convertApp = serializeConnectedAppRow({
    client_id: 'vzconvert',
    scopes_json: '["openid","profile","email"]',
    granted_at: '2026-12-11T12:00:00Z',
    client_name: null,
    service_domain: null,
    first_party: null,
  });
  assert.equal(convertApp.clientId, 'vzconvert');
  assert.equal(convertApp.name, 'VZ Convert');
  assert.equal(convertApp.domain, 'convert.vz.gay');
  assert.equal(convertApp.firstParty, true);
  assert.deepEqual(convertApp.scopes, ['openid', 'profile', 'email']);
  assert.equal(convertApp.grantedAt, '2026-12-11T12:00:00Z');
  assert.equal(convertApp.lastUsedAt, '2026-12-11T12:00:00Z');

  // Third-party app strips scheme/path and rejects javascript: injection
  const thirdParty = serializeConnectedAppRow({
    client_id: 'marimenulis',
    scopes_json: '["openid","profile"]',
    granted_at: '2026-11-19T08:00:00Z',
    client_name: 'MariMenulis Web',
    service_domain: 'https://marimenulisweb.vercel.app/login',
    first_party: 0,
  });
  assert.equal(thirdParty.firstParty, false);
  assert.equal(thirdParty.domain, 'marimenulisweb.vercel.app');

  const maliciousDomain = serializeConnectedAppRow({
    client_id: 'badapp',
    scopes_json: 'invalid-json',
    granted_at: '2026-12-11T00:00:00Z',
    client_name: 'Bad App',
    service_domain: 'javascript:alert(1)',
    first_party: 0,
  });
  assert.equal(maliciousDomain.domain, 'www.vz.gay');
  assert.deepEqual(maliciousDomain.scopes, ['openid', 'profile', 'email']);
});

test('OAuth flow context persists across Auth0/social redirects, expires after TTL, and blocks unsafe URLs', () => {
  const backing = new Map<string, string>();
  const mockStorage: StorageLike = {
    getItem: (k) => backing.get(k) ?? null,
    setItem: (k, v) => {
      backing.set(k, v);
    },
    removeItem: (k) => {
      backing.delete(k);
    },
  };

  const now = 1_765_500_000_000;
  const parsed = parseOAuthRequestFromSearch(
    '?client_id=vzconvert&redirect_uri=https%3A%2F%2Fconvert.vz.gay%2Fauth%2Fcallback&scope=openid%20profile%20email&state=st_123'
  );
  assert.ok(parsed);
  assert.equal(parsed?.clientId, 'vzconvert');
  assert.equal(parsed?.redirectUri, 'https://convert.vz.gay/auth/callback');
  assert.equal(parsed?.state, 'st_123');

  // Reject javascript: or non-https non-localhost redirect URIs
  assert.equal(
    parseOAuthRequestFromSearch('?client_id=vzconvert&redirect_uri=javascript%3Aalert(1)'),
    null
  );
  assert.equal(
    parseOAuthRequestFromSearch('?client_id=vzconvert&redirect_uri=http%3A%2F%2Fconvert.vz.gay%2Fauth%2Fcallback'),
    null
  );

  // Detect Auth0 redirect callback vs OIDC authorize request
  assert.equal(isAuth0CallbackSearch('?code=abc123&state=auth0state'), true);
  assert.equal(
    isAuth0CallbackSearch('?client_id=vzconvert&redirect_uri=https%3A%2F%2Fconvert.vz.gay%2Fauth%2Fcallback'),
    false
  );

  // Save & restore pending OAuth request across full-page redirect within 15-min TTL
  savePendingOAuthRequest(parsed!, mockStorage, now);
  const restored = loadPendingOAuthRequest(mockStorage, now + 5 * 60_000);
  assert.deepEqual(restored, parsed);

  // Expire cleanly after 15 minutes
  const expired = loadPendingOAuthRequest(mockStorage, now + OAUTH_CONTEXT_TTL_MS + 1000);
  assert.equal(expired, null);

  // Re-save and clear explicitly on approval / full sign-out
  savePendingOAuthRequest(parsed!, mockStorage, now);
  clearPendingOAuthRequest(mockStorage);
  assert.equal(loadPendingOAuthRequest(mockStorage, now + 1000), null);
});

test('origin service resolver maps VZ services accurately, strips callback paths, and keeps direct visits null', () => {
  const backing = new Map<string, string>();
  const mockStorage: StorageLike = {
    getItem: (k) => backing.get(k) ?? null,
    setItem: (k, v) => {
      backing.set(k, v);
    },
    removeItem: (k) => {
      backing.delete(k);
    },
  };
  const now = 1_765_500_000_000;

  // 1. Direct visit to accounts.vz.gay -> null (AccountHub stays default www.vz.gay)
  assert.equal(resolveOriginServiceFromHint({ search: '', referrer: '' }, now), null);
  assert.equal(
    resolveOriginServiceFromHint({ search: '', referrer: 'https://www.vz.gay/' }, now),
    null
  );
  assert.equal(
    resolveOriginServiceFromHint({ search: '', referrer: 'https://accounts.vz.gay/' }, now),
    null
  );
  assert.equal(
    resolveOriginServiceFromHint({ search: '?return_to=https://evil.example/phish', referrer: '' }, now),
    null
  );

  // 2. Derived from validated OAuth client (VZ Convert callback strips /auth/callback -> https://convert.vz.gay)
  const fromClient = createOriginServiceFromOAuthClient(
    {
      clientId: 'vzconvert',
      name: 'VZ Convert',
      domain: 'convert.vz.gay',
      description: { id: 'Konversi berkas', en: 'File converter' },
      firstParty: true,
    },
    'https://convert.vz.gay/auth/callback',
    now
  );
  assert.equal(fromClient.name, 'VZ Convert');
  assert.equal(fromClient.launchUrl, 'https://convert.vz.gay');

  // 3. Subdomain alias under multi-domain client (links.vz.gay under vzmail -> VZ Links)
  const fromLinksClient = createOriginServiceFromOAuthClient(
    {
      clientId: 'vzmail',
      name: 'VZ Mail',
      domain: 'mail.vz.gay',
      description: { id: 'Mail & Links', en: 'Mail & Links' },
      firstParty: true,
    },
    'https://links.vz.gay/auth/callback',
    now
  );
  assert.equal(fromLinksClient.name, 'VZ Links');
  assert.equal(fromLinksClient.domain, 'links.vz.gay');
  assert.equal(fromLinksClient.launchUrl, 'https://links.vz.gay');

  // 4. Lightweight ?service=vzconvert and trusted referrer
  const fromQuery = resolveOriginServiceFromHint({ search: '?service=vzconvert' }, now);
  assert.equal(fromQuery?.name, 'VZ Convert');
  assert.equal(fromQuery?.launchUrl, 'https://convert.vz.gay');

  const fromReferrer = resolveOriginServiceFromHint(
    { search: '', referrer: 'https://convert.vz.gay/video-to-mp3' },
    now
  );
  assert.equal(fromReferrer?.name, 'VZ Convert');
  assert.equal(fromReferrer?.launchUrl, 'https://convert.vz.gay');

  // 5. Safe launch URL blocks javascript: and external open redirects
  assert.equal(
    buildSafeServiceLaunchUrl('javascript:alert(1)', 'convert.vz.gay'),
    'https://convert.vz.gay'
  );
  assert.equal(
    buildSafeServiceLaunchUrl('https://evil.example/steal', 'convert.vz.gay'),
    'https://convert.vz.gay'
  );
  assert.equal(
    buildSafeServiceLaunchUrl('https://convert.vz.gay/tool?fmt=webp', 'convert.vz.gay'),
    'https://convert.vz.gay/tool?fmt=webp'
  );

  // 6. Session storage round-trip and clear
  saveOriginServiceContext(fromClient, mockStorage);
  assert.equal(loadOriginServiceContext(mockStorage, now + 1000)?.name, 'VZ Convert');
  assert.equal(loadOriginServiceContext(mockStorage, now + OAUTH_CONTEXT_TTL_MS + 1000), null);
  saveOriginServiceContext(fromClient, mockStorage);
  clearOriginServiceContext(mockStorage);
  assert.equal(loadOriginServiceContext(mockStorage, now + 1000), null);
});

test('VK-style phone registration enforces strict secret-gating and normalizes phone identifiers', () => {
  // Production without phone secrets -> phone registration tab stays completely hidden
  const noSecrets = getPhoneChannelsConfig({});
  assert.equal(noSecrets.anyEnabled, false);
  assert.deepEqual(getActivePhoneChannels(noSecrets), []);

  // Production with only SMS secrets -> only SMS channel appears
  const smsOnly = getPhoneChannelsConfig({
    SMS_GATEWAY_URL: 'https://sms.example.com/send',
    SMS_GATEWAY_API_KEY: 'secret_key_123',
  });
  assert.equal(smsOnly.anyEnabled, true);
  assert.equal(smsOnly.simulationMode, false);
  assert.deepEqual(getActivePhoneChannels(smsOnly), ['sms']);

  // Production with WhatsApp + SMS -> WhatsApp and SMS appear, Telegram hidden
  const waAndSms = getPhoneChannelsConfig({
    WHATSAPP_CLOUD_TOKEN: 'wa_token',
    WHATSAPP_PHONE_NUMBER_ID: '100200300',
    SMS_GATEWAY_URL: 'https://sms.example.com/send',
    SMS_GATEWAY_API_KEY: 'secret_key_123',
  });
  assert.deepEqual(getActivePhoneChannels(waAndSms), ['whatsapp', 'sms']);

  // Phone identifier normalization for registration & login lookup
  assert.deepEqual(validatePhoneNumber('0819-8765-4321'), {
    valid: true,
    normalized: '+6281987654321',
  });
  assert.deepEqual(validatePhoneNumber('+62 819 8765 4321'), {
    valid: true,
    normalized: '+6281987654321',
  });
  assert.deepEqual(validatePhoneNumber('+1 415 555 2671'), {
    valid: true,
    normalized: '+14155552671',
  });
  assert.equal(validatePhoneNumber('budi@gmail.com').valid, false);
  assert.equal(validatePhoneNumber('budi.santoso').valid, false);
});

test('3-category phone verification (OTP/Voice, Missed Call, Reverse OTP) enforces strict secret-gating, deep links & HMAC signatures', async () => {
  // 1. Production with zero secrets -> all 3 categories hidden
  const emptyProd = getPhoneVerificationMethodsConfig({});
  assert.equal(emptyProd.anyEnabled, false);
  assert.equal(emptyProd.simulationMode, false);
  assert.deepEqual(getActivePhoneVerificationCategories(emptyProd), []);
  assert.deepEqual(getActiveOtpDeliveryChannels(emptyProd), []);
  assert.deepEqual(getActiveReverseOtpChannels(emptyProd), []);

  // 2. Production with ONLY Telegram Reverse OTP secrets -> otp (telegram) + reverse_otp (telegram), missed_call hidden
  const telegramReverseOnly = getPhoneVerificationMethodsConfig({
    TELEGRAM_BOT_TOKEN: '123456:ABC',
    TELEGRAM_BOT_USERNAME: 'vz_verify_bot',
    TELEGRAM_WEBHOOK_SECRET: 'tg_hook_sec_99',
  });
  assert.equal(telegramReverseOnly.anyEnabled, true);
  assert.equal(telegramReverseOnly.missedCall.enabled, false);
  assert.deepEqual(getActivePhoneVerificationCategories(telegramReverseOnly), ['otp', 'reverse_otp']);
  assert.deepEqual(getActiveOtpDeliveryChannels(telegramReverseOnly), ['telegram']);
  assert.deepEqual(getActiveReverseOtpChannels(telegramReverseOnly), ['telegram']);

  // 3. Production with ONLY WhatsApp Reverse OTP (no Cloud token, just inbound number + app secret)
  const waReverseOnly = getPhoneVerificationMethodsConfig({
    WHATSAPP_REVERSE_NUMBER: '+6281122334455',
    WHATSAPP_APP_SECRET: 'meta_app_secret_123',
  });
  assert.equal(waReverseOnly.anyEnabled, true);
  assert.deepEqual(getActivePhoneVerificationCategories(waReverseOnly), ['reverse_otp']);
  assert.deepEqual(getActiveOtpDeliveryChannels(waReverseOnly), []);
  assert.deepEqual(getActiveReverseOtpChannels(waReverseOnly), ['whatsapp']);

  // 4. Production with Voice Call OTP + Missed Call + SMS Reverse OTP
  const voiceAndMissed = getPhoneVerificationMethodsConfig({
    VOICE_OTP_GATEWAY_URL: 'https://voice.example.com/call',
    VOICE_OTP_API_KEY: 'v_key',
    MISSED_CALL_GATEWAY_URL: 'https://citcall.example.com/missed',
    MISSED_CALL_API_KEY: 'mc_key',
    SMS_REVERSE_NUMBER: '+6289900011122',
    REVERSE_OTP_WEBHOOK_SECRET: 'sms_hook_sec',
  });
  assert.deepEqual(getActivePhoneVerificationCategories(voiceAndMissed), [
    'otp',
    'missed_call',
    'reverse_otp',
  ]);
  assert.deepEqual(getActiveOtpDeliveryChannels(voiceAndMissed), ['voice_call']);
  assert.deepEqual(getActiveReverseOtpChannels(voiceAndMissed), ['sms']);

  // 5. Local simulation enables all 3 categories and all channels
  const localAll = getPhoneVerificationMethodsConfig({}, { allowLocalSimulation: true });
  assert.equal(localAll.simulationMode, true);
  assert.deepEqual(getActivePhoneVerificationCategories(localAll), [
    'otp',
    'missed_call',
    'reverse_otp',
  ]);
  assert.deepEqual(getActiveOtpDeliveryChannels(localAll), [
    'whatsapp',
    'telegram',
    'sms',
    'voice_call',
  ]);
  assert.deepEqual(getActiveReverseOtpChannels(localAll), ['whatsapp', 'telegram', 'sms']);

  // 6. Reverse OTP code extractor handles Telegram /start payloads, lowercase & surrounding text
  assert.equal(extractReverseOtpCode('/start VZ-482910'), 'VZ-482910');
  assert.equal(extractReverseOtpCode('Halo kode saya vz482910 ya'), 'VZ-482910');
  assert.equal(extractReverseOtpCode('Tidak ada kode di sini'), null);
  assert.equal(extractReverseOtpCode('VZ-12345'), null);

  // 7. Reverse OTP deep-link builders produce safe protocol URLs
  assert.equal(
    buildReverseOtpDeepLink('whatsapp', '+62 811-2233-4455', 'VZ-123456'),
    'https://wa.me/6281122334455?text=VZ-123456'
  );
  assert.equal(
    buildReverseOtpDeepLink('telegram', '@vz_verify_bot', 'VZ-123456'),
    'https://t.me/vz_verify_bot?start=VZ-123456'
  );
  assert.equal(
    buildReverseOtpDeepLink('sms', '+6289900011122', 'VZ-123456'),
    'sms:+6289900011122?body=VZ-123456'
  );

  // 8. WebCrypto HMAC-SHA256 produces deterministic 64-hex digests
  const digest = await computeHmacSha256Hex('my-webhook-secret', '{"entry":[]}');
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(digest, await computeHmacSha256Hex('my-webhook-secret', '{"entry":[]}'));
  assert.notEqual(digest, await computeHmacSha256Hex('wrong-secret', '{"entry":[]}'));
});

test('international phone engine auto-corrects local 08xx, handles US/EU parentheses, switches country, and enforces country regex', () => {
  // 1. Indonesia WA/Telegram/VK-style local auto-correct (`08...` -> strips leading 0, formats `812-3456-7890`)
  const idLocal = parsePhoneNumber('0812-3456-7890', 'ID', { interactive: true });
  assert.equal(idLocal.valid, true);
  assert.equal(idLocal.country.iso2, 'ID');
  assert.equal(idLocal.formattedNational, '812-3456-7890');
  assert.equal(idLocal.e164, '+6281234567890');

  // Redundant dial code paste `6281234567890` in ID mode does NOT double-prefix `+6262...`
  const idRedundant = parsePhoneNumber('6281234567890', 'ID', { interactive: true });
  assert.equal(idRedundant.valid, true);
  assert.equal(idRedundant.formattedNational, '812-3456-7890');
  assert.equal(idRedundant.e164, '+6281234567890');

  // Indonesian landline with parentheses `(021) 555-1234`
  const idLandline = parsePhoneNumber('(021) 555-1234', 'ID');
  assert.equal(idLandline.valid, true);
  assert.equal(idLandline.e164, '+62215551234');

  // Invalid Indonesian mobile starting with `080...` is rejected by ID regex
  assert.equal(parsePhoneNumber('08012345678', 'ID').valid, false);

  // 2. US parentheses formats auto-switch from ID -> US and format `(415) 555-2671`
  const usPlus = parsePhoneNumber('+1 (415) 555-2671', 'ID', { interactive: true });
  assert.equal(usPlus.valid, true);
  assert.equal(usPlus.country.iso2, 'US');
  assert.equal(usPlus.countryDetected, true);
  assert.equal(usPlus.formattedNational, '(415) 555-2671');
  assert.equal(usPlus.e164, '+14155552671');

  const usOneParen = parsePhoneNumber('1 (415) 555-2671', 'ID', { interactive: true });
  assert.equal(usOneParen.valid, true);
  assert.equal(usOneParen.country.iso2, 'US');
  assert.equal(usOneParen.e164, '+14155552671');

  const usLocalParen = parsePhoneNumber('(415) 555-2671', 'US', { interactive: true });
  assert.equal(usLocalParen.valid, true);
  assert.equal(usLocalParen.formattedNational, '(415) 555-2671');
  assert.equal(usLocalParen.e164, '+14155552671');

  // Strict NANP regex rejects invalid US area/exchange codes starting with 0 or 1
  assert.equal(parsePhoneNumber('+1 (015) 555-2671', 'US').valid, false);
  assert.equal(parsePhoneNumber('+1 (415) 155-2671', 'US').valid, false);

  // 3. UK & Germany parenthesized trunk `(0)` stripped cleanly on paste
  const ukParen = parsePhoneNumber('+44 (0) 7911 123456', 'ID', { interactive: true });
  assert.equal(ukParen.valid, true);
  assert.equal(ukParen.country.iso2, 'GB');
  assert.equal(ukParen.e164, '+447911123456');

  const deParen = parsePhoneNumber('+49 (0) 151 23456789', 'ID', { interactive: true });
  assert.equal(deParen.valid, true);
  assert.equal(deParen.country.iso2, 'DE');
  assert.equal(deParen.e164, '+4915123456789');

  // 4. International `00` exit prefix (Singapore) & Russian `8 (912) 345-67-89`
  const sgDoubleZero = parsePhoneNumber('0065 8123 4567', 'ID');
  assert.equal(sgDoubleZero.valid, true);
  assert.equal(sgDoubleZero.country.iso2, 'SG');
  assert.equal(sgDoubleZero.e164, '+6581234567');

  const ruTrunk8 = parsePhoneNumber('8 (912) 345-67-89', 'RU', { interactive: true });
  assert.equal(ruTrunk8.valid, true);
  assert.equal(ruTrunk8.country.iso2, 'RU');
  assert.equal(ruTrunk8.formattedNational, '(912) 345-67-89');
  assert.equal(ruTrunk8.e164, '+79123456789');

  // 5. Backend validatePhoneNumber handles both formatted user input & bare webhook digits
  assert.deepEqual(validatePhoneNumber('+1 (415) 555-2671'), {
    valid: true,
    normalized: '+14155552671',
  });
  assert.deepEqual(validatePhoneNumber('+44 (0) 7911 123456'), {
    valid: true,
    normalized: '+447911123456',
  });
  assert.deepEqual(validatePhoneNumber('14155552671'), {
    valid: true,
    normalized: '+14155552671',
  });
  assert.deepEqual(validatePhoneNumber('447911123456'), {
    valid: true,
    normalized: '+447911123456',
  });
  assert.equal(validatePhoneNumber('+1 (015) 555-2671').valid, false);
  assert.equal(validatePhoneNumber('abc-123-4567').valid, false);

  // 6. Country search filter works by localized name, ISO2, and dial code
  assert.ok(filterPhoneCountries('amerika', 'id').some((c) => c.iso2 === 'US'));
  assert.ok(filterPhoneCountries('+44', 'en').some((c) => c.iso2 === 'GB'));
  assert.ok(filterPhoneCountries('id', 'id').some((c) => c.iso2 === 'ID'));
});

test('synced VZ ecosystem OAuth clients cover vzstudio, codeplace, vzlibrary /api/auth/callback, confidential clients, and vzdesk 23 URIs', () => {
  // 1. VZ Studio (new repo)
  assert.equal(validateOAuthRedirect('vzstudio', 'https://studio.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzstudio', 'https://photo.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzstudio', 'https://photos.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzstudio', 'https://media.vz.gay/auth/callback').valid, true);

  // 2. VZ CodePlace (`codeplace` primary ID + root origin callback, plus `vzcodeplace` alias)
  assert.equal(validateOAuthRedirect('codeplace', 'https://codeplace.vz.gay').valid, true);
  assert.equal(validateOAuthRedirect('codeplace', 'https://codeplace.vz.gay/').valid, true);
  assert.equal(validateOAuthRedirect('codeplace', 'https://codeplace.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzcodeplace', 'https://codeplace.vz.gay').valid, true);

  // 3. VZ Library (all 6 hosts with both /api/auth/callback and /auth/callback + confidential)
  const vzlibrary = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === 'vzlibrary');
  assert.equal(vzlibrary?.clientType, 'confidential');
  for (const host of ['library', 'books', 'comic', 'manga', 'science', 'knowledge']) {
    assert.equal(
      validateOAuthRedirect('vzlibrary', `https://${host}.vz.gay/api/auth/callback`).valid,
      true
    );
    assert.equal(
      validateOAuthRedirect('vzlibrary', `https://${host}.vz.gay/auth/callback`).valid,
      true
    );
  }

  // 4. Upgraded confidential clients (`vzshares`, `vztour`, `vznurdb`, `vzbuilder`, `vzprofile`, `vzpay`, `vzforum`, `vzjournal`)
  for (const cid of ['vzshares', 'vztour', 'vznurdb', 'vzbuilder', 'vzprofile', 'vzpay', 'vzforum', 'vzjournal']) {
    const rec = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === cid);
    assert.equal(rec?.clientType, 'confidential', `${cid} should be confidential`);
  }
  assert.equal(validateOAuthRedirect('vzshares', 'https://shares.vz.gay/api/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzshares', 'https://shares.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzshares', 'https://share.vz.gay/api/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vzshares', 'https://share.vz.gay/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vznurdb', 'https://nurdb.vz.gay/api/auth/callback').valid, true);
  assert.equal(validateOAuthRedirect('vznurdb', 'https://nurdb.vz.gay/auth/callback').valid, false);
  assert.equal(validateOAuthRedirect('vzads', 'https://ads.vz.gay/auth/callback/').valid, true);
  assert.equal(
    validateOAuthRedirect('vzwonderplace', 'https://wonderplace.vz.gay/auth/callback').valid,
    true
  );
  assert.equal(
    validateOAuthRedirect('vzwonderplace', 'https://wonderplace.vz.gay/login-with.php?provider=Auth0')
      .valid,
    true
  );

  // 5. VZ Desk 23 redirect URIs pass validateOAuthClientRegistration (limit raised from 20 -> 50)
  const vzdesk = VZ_ECOSYSTEM_OAUTH_CLIENTS.find((c) => c.clientId === 'vzdesk');
  assert.ok(vzdesk && vzdesk.redirectUris.length === 23);
  const deskReg = validateOAuthClientRegistration({
    clientId: vzdesk.clientId,
    clientName: vzdesk.name,
    serviceDomain: vzdesk.domain,
    descriptionId: vzdesk.description.id,
    descriptionEn: vzdesk.description.en,
    clientType: 'confidential',
    redirectUris: vzdesk.redirectUris,
    allowedScopes: vzdesk.allowedScopes,
    firstParty: true,
  });
  assert.equal(deskReg.valid, true);

  // 51 redirect URIs still rejected
  const tooMany = validateOAuthClientRegistration({
    clientId: 'vzbulk',
    clientName: 'VZ Bulk',
    serviceDomain: 'bulk.vz.gay',
    redirectUris: Array.from({ length: 51 }, (_, i) => `https://s${i}.vz.gay/auth/callback`),
  });
  assert.equal(tooMany.valid, false);
  if (!tooMany.valid) assert.equal(tooMany.reason, 'TOO_MANY_REDIRECT_URIS');
});

test('evaluateOAuthTokenClientAuth enforces confidential client secrets, catches unprovisioned D1 secret drift, and requires PKCE fallback', () => {
  assert.deepEqual(
    evaluateOAuthTokenClientAuth({
      clientType: 'confidential',
      hasClientSecretHash: true,
      clientSecretProvided: true,
      clientSecretMatches: true,
      hasPkceChallenge: true,
      pkceVerified: true,
    }),
    { ok: true }
  );

  assert.deepEqual(
    evaluateOAuthTokenClientAuth({
      clientType: 'confidential',
      hasClientSecretHash: true,
      clientSecretProvided: true,
      clientSecretMatches: true,
      hasPkceChallenge: false,
      pkceVerified: false,
    }),
    { ok: true }
  );

  const missingSecret = evaluateOAuthTokenClientAuth({
    clientType: 'confidential',
    hasClientSecretHash: true,
    clientSecretProvided: false,
    clientSecretMatches: false,
    hasPkceChallenge: true,
    pkceVerified: true,
  });
  assert.equal(missingSecret.ok, false);
  if (!missingSecret.ok) {
    assert.equal(missingSecret.status, 401);
    assert.equal(missingSecret.error, 'invalid_client');
  }

  const badSecret = evaluateOAuthTokenClientAuth({
    clientType: 'confidential',
    hasClientSecretHash: true,
    clientSecretProvided: true,
    clientSecretMatches: false,
    hasPkceChallenge: true,
    pkceVerified: true,
  });
  assert.equal(badSecret.ok, false);
  if (!badSecret.ok) {
    assert.equal(badSecret.status, 401);
    assert.equal(badSecret.error, 'invalid_client');
  }

  const driftSecret = evaluateOAuthTokenClientAuth({
    clientType: 'confidential',
    hasClientSecretHash: false,
    clientSecretProvided: true,
    clientSecretMatches: false,
    hasPkceChallenge: true,
    pkceVerified: true,
  });
  assert.equal(driftSecret.ok, false);
  if (!driftSecret.ok) {
    assert.equal(driftSecret.status, 401);
    assert.equal(driftSecret.error, 'invalid_client');
    assert.match(driftSecret.errorDescription, /client_secret_hash/);
  }

  assert.deepEqual(
    evaluateOAuthTokenClientAuth({
      clientType: 'confidential',
      hasClientSecretHash: false,
      clientSecretProvided: false,
      clientSecretMatches: false,
      hasPkceChallenge: true,
      pkceVerified: true,
    }),
    { ok: true }
  );

  const noProof = evaluateOAuthTokenClientAuth({
    clientType: 'public',
    hasClientSecretHash: false,
    clientSecretProvided: false,
    clientSecretMatches: false,
    hasPkceChallenge: false,
    pkceVerified: false,
  });
  assert.equal(noProof.ok, false);
  if (!noProof.ok) {
    assert.equal(noProof.status, 400);
    assert.equal(noProof.error, 'invalid_grant');
  }
});

test('cloudflare/schema.sql and cloudflare/migration-sync-oauth-clients.sql stay 100% in sync with VZ_ECOSYSTEM_OAUTH_CLIENTS', () => {
  const rootDir = process.cwd();
  const sqlFiles = [
    path.join(rootDir, 'cloudflare', 'schema.sql'),
    path.join(rootDir, 'cloudflare', 'migration-sync-oauth-clients.sql'),
  ];

  for (const filePath of sqlFiles) {
    const content = fs.readFileSync(filePath, 'utf8');
    assert.match(content, /ON CONFLICT\(client_id\) DO UPDATE SET/);
    assert.match(content, /WHEN oauth_clients\.client_secret_hash IS NOT NULL THEN 'confidential'/);
    assert.match(content, /CREATE INDEX IF NOT EXISTS idx_users_phone_number ON users \(phone_number\)/);

    const parsedClients = new Map<string, { clientType: string; redirectUris: string[] }>();
    const tupleRegex =
      /\('([a-z0-9._-]+)',\s*'[^']*',\s*'[^']*',\s*'[^']*',\s*'[^']*',\s*'(public|confidential)',\s*'(\[[^\]]*\])'/g;
    for (const m of content.matchAll(tupleRegex)) {
      parsedClients.set(m[1], {
        clientType: m[2],
        redirectUris: JSON.parse(m[3]) as string[],
      });
    }

    assert.equal(
      parsedClients.size,
      VZ_ECOSYSTEM_OAUTH_CLIENTS.length,
      `${path.basename(filePath)} client count mismatch`
    );
    for (const c of VZ_ECOSYSTEM_OAUTH_CLIENTS) {
      const row = parsedClients.get(c.clientId);
      assert.ok(row, `${c.clientId} missing in ${path.basename(filePath)}`);
      assert.equal(row.clientType, c.clientType, `${c.clientId} client_type mismatch`);
      assert.deepEqual(row.redirectUris, c.redirectUris, `${c.clientId} redirect_uris mismatch`);
    }
  }
});







