import React, { useEffect, useRef, useState } from 'react';
import { useTheme } from '../lib/ThemeContext';

interface TurnstileApi {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string;
      theme?: 'light' | 'dark' | 'auto';
      language?: string;
      callback?: (token: string) => void;
      'expired-callback'?: () => void;
      'error-callback'?: () => void;
    }
  ) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

let turnstileScriptPromise: Promise<TurnstileApi | null> | null = null;

function loadTurnstileScript(): Promise<TurnstileApi | null> {
  if (typeof window === 'undefined') return Promise.resolve(null);
  if (window.turnstile) return Promise.resolve(window.turnstile);
  if (turnstileScriptPromise) return turnstileScriptPromise;

  turnstileScriptPromise = new Promise((resolve) => {
    const existing = document.querySelector<HTMLScriptElement>(
      'script[src*="challenges.cloudflare.com/turnstile/v0/api.js"]'
    );
    if (existing) {
      const check = () => resolve(window.turnstile ?? null);
      existing.addEventListener('load', check, { once: true });
      existing.addEventListener('error', () => resolve(null), { once: true });
      window.setTimeout(check, 2500);
      return;
    }

    const script = document.createElement('script');
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    script.async = true;
    script.defer = true;
    script.onload = () => resolve(window.turnstile ?? null);
    script.onerror = () => resolve(null);
    document.head.appendChild(script);
  });

  return turnstileScriptPromise;
}

interface TurnstileWidgetProps {
  siteKey: string;
  locale: 'id' | 'en';
  resetKey?: number;
  onToken: (token: string) => void;
  onExpire?: () => void;
  onError?: () => void;
}

export function TurnstileWidget({
  siteKey,
  locale,
  resetKey = 0,
  onToken,
  onExpire,
  onError,
}: TurnstileWidgetProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const widgetIdRef = useRef<string | null>(null);
  const callbacksRef = useRef({ onToken, onExpire, onError });
  callbacksRef.current = { onToken, onExpire, onError };

  const { resolvedTheme } = useTheme();
  const [loadFailed, setLoadFailed] = useState(false);

  useEffect(() => {
    if (!siteKey) return;
    let cancelled = false;
    setLoadFailed(false);

    loadTurnstileScript().then((api) => {
      if (cancelled) return;
      if (!api || !containerRef.current) {
        setLoadFailed(true);
        callbacksRef.current.onError?.();
        return;
      }

      if (widgetIdRef.current) {
        try {
          api.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
        widgetIdRef.current = null;
      }

      containerRef.current.innerHTML = '';
      try {
        widgetIdRef.current = api.render(containerRef.current, {
          sitekey: siteKey,
          theme: resolvedTheme === 'dark' ? 'dark' : 'light',
          language: locale,
          callback: (token: string) => {
            callbacksRef.current.onToken(token);
          },
          'expired-callback': () => {
            callbacksRef.current.onToken('');
            callbacksRef.current.onExpire?.();
          },
          'error-callback': () => {
            callbacksRef.current.onToken('');
            callbacksRef.current.onError?.();
          },
        });
      } catch {
        setLoadFailed(true);
        callbacksRef.current.onError?.();
      }
    });

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey, resolvedTheme, locale]);

  useEffect(() => {
    if (resetKey === 0) return;
    if (widgetIdRef.current && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore
      }
    }
  }, [resetKey]);

  if (!siteKey) return null;

  return (
    <div className="space-y-1.5">
      <div ref={containerRef} className="min-h-[65px]" />
      {loadFailed && (
        <p className="text-xs text-[#B3261E] dark:text-[#F2B8B5]">
          {locale === 'id'
            ? 'Verifikasi keamanan Cloudflare Turnstile gagal dimuat. Nonaktifkan pemblokir skrip lalu muat ulang halaman.'
            : 'Cloudflare Turnstile verification failed to load. Disable script blockers and reload.'}
        </p>
      )}
    </div>
  );
}
