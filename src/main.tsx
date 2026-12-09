import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Auth0Provider } from '@auth0/auth0-react';
import App from './App.tsx';
import './index.css';

const auth0Domain = import.meta.env.VITE_AUTH0_DOMAIN || 'legacy.accounts.vz.gay';
const auth0ClientId = import.meta.env.VITE_AUTH0_CLIENT_ID || 'PqjsixbM2v5m1x9BWakveyXx8GuXj0Im';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Auth0Provider
      domain={auth0Domain}
      clientId={auth0ClientId}
      authorizationParams={{
        redirect_uri: window.location.origin,
      }}
      cacheLocation="memory"
      useRefreshTokens={false}
    >
      <App />
    </Auth0Provider>
  </StrictMode>
);
