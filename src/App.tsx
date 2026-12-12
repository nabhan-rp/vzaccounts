import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useAuth0 } from '@auth0/auth0-react';
import type { AccountType } from './lib/authCore';
import {
  apiRequest,
  clearSessionToken,
  setSessionToken,
  type OAuthClientInfo,
  type PublicUser,
} from './lib/apiClient';
import type { Locale } from './lib/i18n';
import {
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
  type OriginServiceContext,
} from './lib/oauthFlowContext';
import { AccountHub } from './components/AccountHub';
import { LoginFlow } from './components/LoginFlow';
import { OAuthConsentView, type OAuthRequestParams } from './components/OAuthConsentView';
import { RegisterFlow } from './components/RegisterFlow';
import { ThemeProvider } from './lib/ThemeContext';

type AppView = 'login' | 'register';

export default function App() {
  return (
    <ThemeProvider>
      <AppContent />
    </ThemeProvider>
  );
}

function AppContent() {
  const {
    isAuthenticated: isAuth0Authenticated,
    isLoading: isAuth0Loading,
    user: auth0User,
    getAccessTokenSilently,
    logout: auth0Logout,
  } = useAuth0();
  const auth0BridgeAttemptedRef = useRef(false);

  const [locale, setLocale] = useState<Locale>(() => {
    const lang = new URLSearchParams(window.location.search).get('hl');
    return lang === 'en' ? 'en' : 'id';
  });
  const [view, setView] = useState<AppView>(() => {
    const params = new URLSearchParams(window.location.search);
    const hint = (params.get('screen_hint') || params.get('mode') || '').toLowerCase();
    return window.location.pathname.includes('signup') ||
      window.location.pathname.includes('register') ||
      hint === 'signup' ||
      hint === 'register'
      ? 'register'
      : 'login';
  });
  const [accountType, setAccountType] = useState<AccountType>('personal');
  const [user, setUser] = useState<PublicUser | null>(null);
  const [bootLoading, setBootLoading] = useState(true);
  const [auth0Bridging, setAuth0Bridging] = useState(false);

  const isAuth0Callback = useMemo(() => isAuth0CallbackSearch(window.location.search), []);

  const initialOAuthParams = useMemo(() => {
    const fromUrl = parseOAuthRequestFromSearch(window.location.search);
    if (fromUrl) {
      savePendingOAuthRequest(fromUrl);
      return fromUrl;
    }
    return loadPendingOAuthRequest();
  }, []);

  const initialOriginService = useMemo(() => {
    const fromHint = resolveOriginServiceFromHint({
      search: window.location.search,
      referrer: typeof document !== 'undefined' ? document.referrer : '',
    });
    if (fromHint) {
      saveOriginServiceContext(fromHint);
      return fromHint;
    }
    return loadOriginServiceContext();
  }, []);

  const [oauthParams, setOAuthParams] = useState<OAuthRequestParams | null>(initialOAuthParams);
  const [oauthClient, setOAuthClient] = useState<OAuthClientInfo | null>(null);
  const [originService, setOriginService] = useState<OriginServiceContext | null>(
    initialOriginService
  );
  const [suspendedOAuth, setSuspendedOAuth] = useState<{
    params: OAuthRequestParams;
    client: OAuthClientInfo;
  } | null>(null);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  useEffect(() => {
    let active = true;
    (async () => {
      const sessionRes = await apiRequest<{ authenticated: boolean; user: PublicUser | null }>(
        '/api/auth/session'
      );
      if (active && sessionRes.ok && sessionRes.data.authenticated && sessionRes.data.user) {
        setUser(sessionRes.data.user);
      }

      if (initialOAuthParams) {
        const clientRes = await apiRequest<{ ok: boolean; client?: OAuthClientInfo }>(
          `/api/oauth/client?client_id=${encodeURIComponent(
            initialOAuthParams.clientId
          )}&redirect_uri=${encodeURIComponent(initialOAuthParams.redirectUri)}`
        );
        if (active && clientRes.ok && clientRes.data.client) {
          setOAuthClient(clientRes.data.client);
          const derived = createOriginServiceFromOAuthClient(
            clientRes.data.client,
            initialOAuthParams.redirectUri
          );
          setOriginService(derived);
          saveOriginServiceContext(derived);
        } else if (active) {
          // Prune invalid or expired client request so it cannot trap the user
          setOAuthParams(null);
          setOAuthClient(null);
          clearPendingOAuthRequest();
        }
      }

      if (active) setBootLoading(false);
    })();
    return () => {
      active = false;
    };
  }, [initialOAuthParams]);

  // Bridge completed Auth0 SPA login (Legacy VZ Account) into native VZ session
  useEffect(() => {
    if (bootLoading || user || !isAuth0Authenticated || !auth0User || auth0BridgeAttemptedRef.current) {
      return;
    }
    auth0BridgeAttemptedRef.current = true;
    setAuth0Bridging(true);
    let active = true;
    (async () => {
      try {
        const accessToken = await getAccessTokenSilently();
        const bridgeRes = await apiRequest<{ ok: boolean; token?: string; user?: PublicUser }>(
          '/api/auth/social/auth0/bridge',
          {
            method: 'POST',
            body: { accessToken },
          }
        );
        if (active && bridgeRes.ok && bridgeRes.data.user) {
          if (bridgeRes.data.token) setSessionToken(bridgeRes.data.token);
          setUser(bridgeRes.data.user);
          if (window.location.search.includes('code=') && window.location.search.includes('state=')) {
            window.history.replaceState({}, '', window.location.pathname);
          }
        }
      } catch {
        // Keep the user cleanly on the VZ login screen if silent token retrieval fails
      } finally {
        if (active) setAuth0Bridging(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [bootLoading, user, isAuth0Authenticated, auth0User, getAccessTokenSilently]);

  function flushContextBeforeExternalRedirect() {
    if (oauthParams) {
      savePendingOAuthRequest(oauthParams);
    }
    if (originService) {
      saveOriginServiceContext(originService);
    }
  }

  async function handleSignOut(options: { preserveOAuthContext?: boolean } = {}) {
    const preserve = Boolean(options.preserveOAuthContext);
    if (preserve) {
      flushContextBeforeExternalRedirect();
    } else {
      clearPendingOAuthRequest();
      clearOriginServiceContext();
      setOAuthParams(null);
      setOAuthClient(null);
      setOriginService(null);
      setSuspendedOAuth(null);
    }
    await apiRequest('/api/auth/logout', { method: 'POST' });
    clearSessionToken();
    setUser(null);
    setView('login');
    auth0BridgeAttemptedRef.current = false;
    if (isAuth0Authenticated) {
      auth0Logout({ logoutParams: { returnTo: window.location.origin } });
    }
  }

  if (bootLoading || (isAuth0Callback && isAuth0Loading) || auth0Bridging) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F0F4F9] p-6">
        <div
          aria-label="Memuat Akun VZ"
          className="h-9 w-9 animate-spin rounded-full border-3 border-[#D3E3FD] border-t-[#0B57D0]"
        />
      </div>
    );
  }

  const targetServiceName = oauthClient?.name || originService?.name || null;

  // Signed in + active valid OAuth request -> Consent screen directly (no Account Hub transit)
  if (user && oauthParams && oauthClient) {
    return (
      <OAuthConsentView
        locale={locale}
        onLocaleChange={setLocale}
        user={user}
        client={oauthClient}
        params={oauthParams}
        onSwitchAccount={() => handleSignOut({ preserveOAuthContext: true })}
        onApproved={() => {
          clearPendingOAuthRequest();
          setSuspendedOAuth(null);
        }}
        onCancelLocal={(alreadyApproved) => {
          const derived = createOriginServiceFromOAuthClient(oauthClient, oauthParams.redirectUri);
          setOriginService(derived);
          saveOriginServiceContext(derived);
          setSuspendedOAuth(alreadyApproved ? null : { params: oauthParams, client: oauthClient });
          clearPendingOAuthRequest();
          setOAuthParams(null);
          setOAuthClient(null);
          window.history.replaceState({}, '', '/');
        }}
      />
    );
  }

  // Signed in -> Consumer Account Hub (with dynamic "Buka <Service>" CTA if originated from a VZ service)
  if (user) {
    return (
      <AccountHub
        locale={locale}
        onLocaleChange={setLocale}
        user={user}
        originService={originService}
        onResumeConsent={
          suspendedOAuth
            ? () => {
                savePendingOAuthRequest(suspendedOAuth.params);
                setOAuthParams(suspendedOAuth.params);
                setOAuthClient(suspendedOAuth.client);
              }
            : null
        }
        onUserUpdated={setUser}
        onSignOut={() => handleSignOut({ preserveOAuthContext: false })}
      />
    );
  }

  // Registration multi-step flow
  if (view === 'register') {
    return (
      <RegisterFlow
        locale={locale}
        onLocaleChange={setLocale}
        accountType={accountType}
        targetServiceName={targetServiceName}
        onBackToLogin={() => setView('login')}
        onSuccess={(createdUser) => {
          setUser(createdUser);
          setView('login');
        }}
      />
    );
  }

  // Default Login flow
  return (
    <LoginFlow
      locale={locale}
      onLocaleChange={setLocale}
      oauthClient={oauthClient}
      targetServiceName={targetServiceName}
      onBeforeExternalRedirect={flushContextBeforeExternalRedirect}
      onStartRegister={(type) => {
        setAccountType(type);
        setView('register');
      }}
      onAuthenticated={(signedInUser) => {
        setUser(signedInUser);
      }}
    />
  );
}
