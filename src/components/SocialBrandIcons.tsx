import {
  EXTENDED_SOCIAL_PROVIDERS,
  PRIMARY_SOCIAL_PROVIDERS,
  SECRET_GATED_SOCIAL_PROVIDERS,
  getVisibleExtendedSocialProviders,
  type OAuthSocialProvider,
} from '../lib/socialOAuth';

export {
  EXTENDED_SOCIAL_PROVIDERS,
  PRIMARY_SOCIAL_PROVIDERS,
  SECRET_GATED_SOCIAL_PROVIDERS,
  getVisibleExtendedSocialProviders,
};

export const SOCIAL_PROVIDER_LABELS: Record<OAuthSocialProvider, string> = {
  google: 'Google',
  facebook: 'Facebook',
  x: 'X',
  github: 'GitHub',
  apple: 'Apple',
  microsoft: 'Microsoft',
  tiktok: 'TikTok',
  amazon: 'Amazon',
  yahoo: 'Yahoo',
  linkedin: 'LinkedIn',
  line: 'LINE',
  vk: 'VK',
  yandex: 'Yandex',
};

export function SocialProviderIcon({ provider }: { provider: OAuthSocialProvider }) {
  switch (provider) {
    case 'google':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="#4285F4"
            d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
          />
          <path
            fill="#34A853"
            d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
          />
          <path
            fill="#FBBC05"
            d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"
          />
          <path
            fill="#EA4335"
            d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
          />
        </svg>
      );

    case 'facebook':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="#1877F2"
            d="M24 12.073C24 5.405 18.627 0 12 0S0 5.405 0 12.073C0 18.1 4.388 23.094 10.125 24v-8.437H7.078v-3.49h3.047V9.41c0-3.025 1.792-4.697 4.533-4.697 1.312 0 2.686.236 2.686.236v2.971H15.83c-1.491 0-1.956.93-1.956 1.886v2.267h3.328l-.532 3.49h-2.796V24C19.612 23.094 24 18.1 24 12.073z"
          />
        </svg>
      );

    case 'x':
      return (
        <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="currentColor"
            d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"
          />
        </svg>
      );

    case 'github':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="currentColor"
            fillRule="evenodd"
            clipRule="evenodd"
            d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z"
          />
        </svg>
      );

    case 'apple':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="currentColor"
            d="M16.365 12.66c-.015-2.46 2.01-3.645 2.1-3.705-1.14-1.665-2.925-1.89-3.555-1.92-1.5-.15-2.94.885-3.705.885-.765 0-1.95-.87-3.21-.84-1.65.03-3.18.96-4.02 2.43-1.725 2.985-.435 7.41 1.23 9.84.825 1.185 1.8 2.52 3.09 2.475 1.245-.045 1.71-.81 3.21-.81s1.92.81 3.225.78c1.335-.03 2.175-1.2 2.985-2.385.945-1.38 1.335-2.715 1.35-2.79-.03-.015-2.685-1.035-2.7-3.96zM13.92 5.415c.69-.84 1.155-1.995 1.02-3.165-.99.045-2.205.66-2.91 1.485-.63.72-1.185 1.905-1.035 3.045 1.11.09 2.235-.54 2.925-1.365z"
          />
        </svg>
      );

    case 'microsoft':
      return (
        <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <rect x="1" y="1" width="10" height="10" fill="#F25022" />
          <rect x="13" y="1" width="10" height="10" fill="#7FBA00" />
          <rect x="1" y="13" width="10" height="10" fill="#00A4EF" />
          <rect x="13" y="13" width="10" height="10" fill="#FFB900" />
        </svg>
      );

    case 'tiktok':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="currentColor"
            d="M19.59 6.69a4.83 4.83 0 0 1-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 0 1-5.2 1.74 2.89 2.89 0 0 1 2.31-4.64c.298 0 .593.048.87.14V9.4a6.33 6.33 0 0 0-.87-.06A6.34 6.34 0 0 0 3.14 15.7a6.34 6.34 0 0 0 10.86 4.43 6.3 6.3 0 0 0 1.82-4.43V8.7a8.26 8.26 0 0 0 4.77 1.52V6.79a4.9 4.9 0 0 1-1-.1z"
          />
        </svg>
      );

    case 'amazon':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="currentColor"
            d="M14.37 15.17c-.45-.63-.9-.98-.9-2.01V9.79c0-1.43.11-2.74-.96-3.73-.86-.8-2.25-1.08-3.34-1.08-2.11 0-4.45.79-4.94 3.39-.05.28.15.43.33.47l2.14.23c.2-.01.35-.21.39-.42.19-.94.96-1.39 1.84-1.39.48 0 1.02.18 1.3.61.33.49.29 1.15.29 1.71v.31c-1.34.15-3.09.25-4.34.81-1.45.64-2.46 1.94-2.46 3.86 0 2.46 1.54 3.69 3.53 3.69 1.68 0 2.61-.4 3.91-1.71.43.62.58.92 1.37 1.58.17.09.38.08.53-.05l1.39-1.22c.16-.14.13-.36-.08-.68zm-3.85-2.07c0 .95.02 1.74-.46 2.59-.39.69-1.01 1.11-1.7 1.11-.95 0-1.5-.72-1.5-1.79 0-2.1 1.88-2.48 3.66-2.48v.57z"
          />
          <path
            fill="#FF9900"
            d="M19.86 17.51c-2.22 1.64-5.44 2.51-8.21 2.51-3.89 0-7.4-1.44-10.04-3.84-.21-.19-.02-.45.23-.3 2.86 1.66 6.39 2.66 10.04 2.66 2.46 0 5.17-.51 7.66-1.57.37-.16.69.25.32.54zm.92-1.05c-.28-.36-1.88-.17-2.6-.09-.22.03-.25-.16-.05-.3 1.27-.9 3.36-.64 3.6-.34.24.31-.06 2.41-1.26 3.42-.19.16-.37.07-.29-.13.27-.68.88-2.2.6-2.56z"
          />
        </svg>
      );

    case 'yahoo':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <rect width="24" height="24" rx="5" fill="#6001D2" />
          <path
            fill="#FFFFFF"
            d="M5.4 6.5h3.1l2.4 5.3 2.4-5.3h3l-4.5 9.1v3.4h-2.5v-3.4L5.4 6.5zm12.3 1.1h2.4l-1.1 5.6h-1.8l.5-5.6zm-.9 7.1a1.3 1.3 0 1 1 2.6 0 1.3 1.3 0 0 1-2.6 0z"
          />
        </svg>
      );

    case 'linkedin':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <path
            fill="#0A66C2"
            d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 1 1 0-4.124 2.062 2.062 0 0 1 0 4.124zM7.119 20.452H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"
          />
        </svg>
      );

    case 'line':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <rect width="24" height="24" rx="5.5" fill="#06C755" />
          <path
            fill="#FFFFFF"
            d="M19.2 11.2c0-3.3-3.2-6-7.2-6s-7.2 2.7-7.2 6c0 3 2.6 5.4 6.2 5.9.2.1.6.2.6.4.1.2 0 .6 0 .8l-.1.6c0 .2-.2.8.7.4.9-.4 4.8-2.8 6.5-4.8.4-.5.5-1.3.5-3.3z"
          />
        </svg>
      );

    case 'vk':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <rect width="24" height="24" rx="5.5" fill="#0077FF" />
          <path
            fill="#FFFFFF"
            d="M12.78 16.5c-4.97 0-7.8-3.41-7.92-9.08h2.49c.08 4.16 1.91 5.93 3.36 6.29V7.42h2.34v3.59c1.43-.15 2.93-1.79 3.43-3.59h2.34a6.94 6.94 0 0 1-3.2 4.53 7.18 7.18 0 0 1 3.74 4.55h-2.58c-.55-1.72-1.93-3.05-3.75-3.23v3.23h-.25z"
          />
        </svg>
      );

    case 'yandex':
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
          <circle cx="12" cy="12" r="11" fill="#FC3F1D" />
          <path
            fill="#FFFFFF"
            d="M13.38 18h2.14V6h-3.11c-2.97 0-4.53 1.52-4.53 3.77 0 1.76.83 2.86 2.41 3.84L7.6 18h2.32l2.9-4.76-1.08-.73c-1.15-.78-1.72-1.41-1.72-2.81 0-1.2.85-2.01 2.43-2.01h.93V18z"
          />
        </svg>
      );
  }
}
