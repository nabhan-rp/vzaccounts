export type ReservedCategory =
  | 'mail_rfc'
  | 'support_ops'
  | 'infrastructure'
  | 'legal_brand';

export interface ReservedUsernameCheck {
  isReserved: boolean;
  canonical: string;
  matchedTerm: string | null;
  category: ReservedCategory | null;
}

/**
 * Unified reserved username list synchronized with vzmail (@imy.li)
 * and vzmenfess ecosystem handles.
 */
export const RESERVED_USERNAMES_BY_CATEGORY: Record<
  ReservedCategory,
  readonly string[]
> = {
  mail_rfc: [
    'admin',
    'administrator',
    'postmaster',
    'hostmaster',
    'webmaster',
    'abuse',
    'noc',
    'security',
    'sec',
    'mailerdaemon',
    'noreply',
    'donotreply',
    'bounce',
    'bounces',
    'newsletter',
    'news',
    'marketing',
    'notifications',
    'notify',
    'alerts',
    'alert',
    'info',
    'contact',
    'hello',
    'sales',
    'billing',
    'invoice',
    'invoices',
    'payments',
    'finance',
    'hr',
    'jobs',
    'careers',
    'press',
    'media',
    'pr',
  ],
  support_ops: [
    'cs',
    'customerservice',
    'customercare',
    'help',
    'helpdesk',
    'support',
    'service',
    'services',
    'care',
    'feedback',
    'complaints',
    'trust',
    'safety',
    'verify',
    'verification',
    'official',
    'staff',
    'team',
    'owner',
    'founder',
    'ceo',
    'cto',
    'mod',
    'moderator',
    'moderasi',
    'sysadmin',
    'operator',
    'root',
    'system',
    'bot',
    'daemon',
    'guest',
    'anonim',
    'anonymous',
    'nobody',
    'null',
    'undefined',
  ],
  infrastructure: [
    'www',
    'api',
    'app',
    'apps',
    'auth',
    'account',
    'accounts',
    'myaccount',
    'myaccounts',
    'profile',
    'profiles',
    'login',
    'signin',
    'signup',
    'register',
    'oauth',
    'oidc',
    'sso',
    'mail',
    'webmail',
    'smtp',
    'imap',
    'pop',
    'ftp',
    'cdn',
    'static',
    'assets',
    'status',
    'uptime',
    'dev',
    'developer',
    'developers',
    'docs',
    'platform',
    'console',
    'dashboard',
    'portal',
    'gateway',
    'proxy',
    'relay',
    'dns',
    'ns1',
    'ns2',
    'mx',
    'localhost',
    'staging',
    'test',
  ],
  legal_brand: [
    'vz',
    'vzgay',
    'vzmail',
    'vzlinks',
    'vzforum',
    'vzmenfess',
    'vzrtc',
    'vzcast',
    'vzroom',
    'vztalk',
    'vzdesk',
    'vzbuilder',
    'vzsupport',
    'vzjournal',
    'vzlibrary',
    'vzfiles',
    'vzshares',
    'vzpay',
    'vzwork',
    'vzprofile',
    'vzaccounts',
    'vzauth',
    'imyli',
    'legal',
    'privacy',
    'terms',
    'dmca',
    'copyright',
    'trademark',
    'compliance',
    'policy',
    'policies',
  ],
};

const RESERVED_LOOKUP = new Map<string, ReservedCategory>();
for (const [category, terms] of Object.entries(RESERVED_USERNAMES_BY_CATEGORY) as [
  ReservedCategory,
  readonly string[],
][]) {
  for (const term of terms) {
    RESERVED_LOOKUP.set(term, category);
  }
}

export function normalizeCanonicalHandle(raw: string): string {
  return raw
    .trim()
    .replace(/^@+/, '')
    .toLowerCase()
    .replace(/[._-]+/g, '');
}

export function checkReservedUsername(raw: string): ReservedUsernameCheck {
  const cleaned = raw.trim().replace(/^@+/, '').toLowerCase();
  const canonical = normalizeCanonicalHandle(cleaned);

  const exactCategory = RESERVED_LOOKUP.get(cleaned);
  if (exactCategory) {
    return {
      isReserved: true,
      canonical,
      matchedTerm: cleaned,
      category: exactCategory,
    };
  }

  const canonicalCategory = RESERVED_LOOKUP.get(canonical);
  if (canonicalCategory) {
    return {
      isReserved: true,
      canonical,
      matchedTerm: canonical,
      category: canonicalCategory,
    };
  }

  return {
    isReserved: false,
    canonical,
    matchedTerm: null,
    category: null,
  };
}
