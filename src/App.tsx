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
import { AccountHub } from './components/AccountHub';
import { LoginFlow } from './components/LoginFlow';
import { OAuthConsentView, type OAuthRequestParams } from './components/OAuthConsentView';
import { RegisterFlow } from './components/RegisterFlow';
import { ThemeProvider } from './lib/ThemeContext';

type AppView = 'login' | 'register';

function parseOAuthParams(): OAuthRequestParams | null {
  const qs = new URLSearchParams(window.location.search);
  const clientId = qs.get('client_id');
  const redirectUri = qs.get('redirect_uri');
  if (!clientId || !redirectUri) return null;
  return {
    clientId,
    redirectUri,
    scope: qs.get('scope') || 'openid profile email',
    state: qs.get('state') || '',
    codeChallenge: qs.get('code_challenge') || '',
    nonce: qs.get('nonce') || '',
  };
}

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
    user: auth0User,
    getAccessTokenSilently,
    logout: auth0Logout,
  } = useAuth0();
  const auth0BridgeAttemptedRef = useRef(false);

  const [locale, setLocale] = useState<Locale>(() => {
    const lang = new URLSearchParams(window.location.search).get('hl');
    return lang === 'en' ? 'en' : 'id';
  });
  const [view, setView] = useState<AppView>(() =>
    window.location.pathname.includes('signup') || window.location.pathname.includes('register')
      ? 'register'
      : 'login'
  );
  const [accountType, setAccountType] = useState<AccountType>('personal');
  const [user, setUser] = useState<PublicUser | null>(null);
  const [bootLoading, setBootLoading] = useState(true);

  const initialOAuthParams = useMemo(() => parseOAuthParams(), []);
  const [oauthParams, setOAuthParams] = useState<OAuthRequestParams | null>(initialOAuthParams);
  const [oauthClient, setOAuthClient] = useState<OAuthClientInfo | null>(null);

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
      }
    })();
    return () => {
      active = false;
    };
  }, [bootLoading, user, isAuth0Authenticated, auth0User, getAccessTokenSilently]);

  async function handleSignOut() {
    await apiRequest('/api/auth/logout', { method: 'POST' });
    clearSessionToken();
    setUser(null);
    setView('login');
    auth0BridgeAttemptedRef.current = false;
    if (isAuth0Authenticated) {
      auth0Logout({ logoutParams: { returnTo: window.location.origin } });
    }
  }

  if (bootLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F0F4F9] p-6">
        <div
          aria-label="Memuat Akun VZ"
          className="h-9 w-9 animate-spin rounded-full border-3 border-[#D3E3FD] border-t-[#0B57D0]"
        />
      </div>
    );
  }

  // Signed in + active valid OAuth request -> Consent screen
  if (user && oauthParams && oauthClient) {
    return (
      <OAuthConsentView
        locale={locale}
        onLocaleChange={setLocale}
        user={user}
        client={oauthClient}
        params={oauthParams}
        onSwitchAccount={handleSignOut}
        onCancelLocal={() => {
          setOAuthParams(null);
          setOAuthClient(null);
          window.history.replaceState({}, '', '/');
        }}
      />
    );
  }

  // Signed in directly at accounts.vz.gay -> Consumer Account Hub
  if (user) {
    return (
      <AccountHub
        locale={locale}
        onLocaleChange={setLocale}
        user={user}
        onUserUpdated={setUser}
        onSignOut={handleSignOut}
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
