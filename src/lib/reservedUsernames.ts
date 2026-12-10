export type ReservedCategory =
  | 'infrastructure_dns'
  | 'mail_rfc'
  | 'admin_auth_support'
  | 'vz_ecosystem'
  | 'government_public_institutions'
  | 'public_figures'
  | 'finance_brands'
  | 'sensitive_abuse_tlds'
  | 'pattern_guard';

export interface ReservedUsernameCheck {
  isReserved: boolean;
  canonical: string;
  matchedTerm: string | null;
  category: ReservedCategory | null;
  ruleId: string | null;
}

/**
 * Unified reserved & anti-abuse username catalog synchronized with:
 * - `nabhan-rp/vzbuilder` (`lib/domainRules.ts` — subdomain anti-abuse, impersonation,
 *   government institutions, public figures, banks/fintech, big brands, & internal VZ terms)
 * - `nabhan-rp/vzmail` (`@imy.li` RFC role handles & mail infrastructure)
 * - `nabhan-rp/vzmenfess` & `profile.vz.gay` (link-in-bio & public profile handles)
 *
 * Because a VZ Account username simultaneously reserves `@username`, `username@imy.li`,
 * and link-in-bio / public profile slugs, blocking these terms at registration and
 * 1x username claim protects the entire VZ ecosystem in one place.
 */
export const RESERVED_USERNAMES_BY_CATEGORY: Record<
  Exclude<ReservedCategory, 'pattern_guard'>,
  readonly string[]
> = {
  infrastructure_dns: [
    'www', 'api', 'graphql', 'grpc', 'ws', 'wss', 'socket', 'rpc',
    'v1', 'v2', 'v3', 'ns', 'ns1', 'ns2', 'ns3', 'ns4', 'ns5', 'ns6', 'ns7', 'ns8',
    'dns', 'doh', 'cname', 'cnames', 'aname', 'alias', 'aliases', 'txt', 'srv',
    'ptr', 'soa', 'caa', 'naptr', 'dnskey', 'ds', 'nsec', 'nsec3', 'rrsig',
    'tlsa', 'sshfp', 'svcb', 'https', 'dnssec', 'ddns', 'dyndns', 'rdap',
    'anycast', 'unicast', 'multicast', 'bgp', 'asn', 'peering', 'ix', 'ixp',
    'reverse', 'arpa', 'in-addr',
    'cdn', 'static', 'assets', 'media', 'files', 'storage', 'r2', 's3', 'd1', 'kv',
    'do', 'durable', 'durable-objects', 'queues', 'queue', 'hyperdrive', 'vectorize',
    'ai-gateway', 'turnstile', 'challenge', 'captcha', 'cloudflared', 'argo', 'warp',
    'zerotrust', 'zero-trust', 'access', 'pages', 'opennext', 'wrangler', 'miniflare', 'workerd',
    'custom-domain', 'customdomain', 'custom-domains', 'customdomains',
    'domain', 'domains', 'subdomain', 'subdomains', 'hostname', 'hostnames',
    'host', 'hosts', 'zone', 'zones', 'route', 'routes', 'router', 'routing',
    'fallback', 'fallback-origin', 'tunnel', 'tunnels',
    'well-known', 'security-txt', 'ads-txt', 'app-ads-txt', 'humans-txt',
    'favicon', 'manifest', 'service-worker', 'sw', 'bot', 'bots', 'crawler', 'spider',
    'proxy', 'worker', 'workers', 'edge', 'gateway', 'ingress', 'origin',
    'lb', 'mirror', 'relay', 'resolver', 'waf', 'firewall', 'bastion',
    'ftp', 'sftp', 'ssh', 'vpn', 'wpad', 'isatap', 'teredo',
    'intranet', 'extranet', 'corp', 'localhost', 'local', 'internal',
    'webhook', 'webhooks', 'cron', 'rss', 'sitemap', 'robots',
    'cache', 'db', 'database', 'sql', 'redis', 'git', 'ci', 'cd',
    'k8s', 'docker', 'registry', 'backup', 'backups', 'logs', 'log',
    'audit', 'telemetry', 'analytics', 'status', 'health', 'monitor', 'metrics',
    'grafana', 'prometheus', 'kibana', 'elastic', 'elasticsearch', 'jaeger',
    'sentry', 'datadog', 'newrelic', 'uptime', 'ping', 'healthcheck', 'health-check',
    'heartbeat', 'readiness', 'liveness', 'debug', 'trace', 'profiler',
    'phpmyadmin', 'pgadmin', 'adminer', 'mongo', 'mongodb', 'postgres', 'postgresql',
    'mysql', 'mariadb', 'sqlite', 'supabase', 'pocketbase', 'directus', 'strapi', 'ghost',
    'wp', 'wp-admin', 'wp-login', 'wp-json', 'wp-content', 'xmlrpc', 'joomla', 'drupal',
    'laravel', 'nextjs', 'nuxt', 'remix', 'astro', 'vite', 'jenkins', 'gitlab-ci',
    'actions', 'runner', 'runners', 'harbor', 'consul', 'nomad', 'terraform', 'ansible',
    'kubernetes', 'helm', 'argocd', 'rancher', 'portainer', 'traefik', 'nginx', 'apache',
    'caddy', 'haproxy', 'envoy', 'squid', 'varnish',
    'upload', 'uploads', 'img', 'images', 'download', 'downloads',
    'update', 'updates', 'install', 'setup', 'config', 'settings',
    'app', 'apps', 'mobile', 'amp', 'server', 'servers',
    'dev', 'developer', 'developers', 'staging', 'stage', 'test', 'sandbox', 'beta', 'alpha', 'preview',
    'noc',
  ],

  mail_rfc: [
    'mail', 'webmail', 'email', 'emails', 'smtp', 'imap', 'pop', 'pop3', 'mx', 'mx1', 'mx2', 'mx3',
    'postmaster', 'hostmaster', 'webmaster', 'noreply', 'no-reply', 'donotreply', 'mailerdaemon',
    'autodiscover', 'autoconfig', 'mta-sts', 'tls-rpt', 'dane', 'dkim', 'spf', 'dmarc', 'bimi',
    'acme', 'cert', 'certs', 'ssl', 'tls', 'pki', 'ocsp', 'crl',
    'postfix', 'dovecot', 'exim', 'roundcube', 'rainloop', 'snappymail', 'zimbra', 'mailcow',
    'mailgun', 'sendgrid', 'postmark', 'ses', 'brevo', 'sendinblue', 'resend', 'listmonk', 'mautic',
    'bounce', 'bounces', 'unsubscribe', 'newsletter', 'news', 'marketing', 'alerts', 'alert',
    'notifications', 'notify', 'info', 'contact', 'hello', 'sales', 'billing', 'invoice', 'invoices',
    'payments', 'finance', 'hr', 'jobs', 'careers', 'press', 'pr',
  ],

  admin_auth_support: [
    'admin', 'administrator', 'moderator', 'mod', 'moderasi', 'sysadmin', 'operator',
    'root', 'system', 'sys', 'sistem', 'daemon', 'guest', 'anonim', 'anonymous', 'nobody',
    'auth', 'auth0', 'clerk', 'keycloak', 'authentik', 'authelia',
    'accounts', 'account', 'myaccount', 'myaccounts', 'profiles',
    'login', 'signin', 'signup', 'register', 'logout', 'signout',
    'sso', 'oauth', 'oauth2', 'oidc', 'saml',
    'verify', 'verification', 'confirm', 'reset', 'recovery', 'password', 'passwd',
    'token', 'callback', 'redirect', 'mfa', '2fa',
    'cpanel', 'whm', 'plesk', 'panel', 'dashboard', 'console',
    'security', 'sec', 'abuse', 'dmca', 'copyright', 'trademark', 'compliance',
    'policy', 'policies', 'legal', 'privacy', 'terms', 'tos', 'whois',
    'support', 'help', 'helpdesk', 'docs', 'ticket', 'tickets',
    'cs', 'customerservice', 'customercare', 'service', 'services', 'care', 'livechat',
    'pay', 'payment', 'checkout', 'pricing', 'plans', 'pro', 'premium', 'enterprise',
    'partners', 'affiliate', 'about', 'faq', 'community', 'forum', 'wiki',
    'changelog', 'roadmap', 'feedback', 'complaints', 'report', 'trust', 'safety',
    'official', 'officials', 'staff', 'team', 'owner', 'founder', 'ceo', 'cto',
    'explore', 'discover', 'trending', 'featured', 'directory', 'templates', 'themes', 'plugins', 'bayar',
    'constructor', 'prototype', 'null', 'undefined', 'true', 'false', 'nan',
  ],

  vz_ecosystem: [
    'vz', 'vzgay', 'vzmail', 'vzlinks', 'vzforum', 'vzmenfess', 'vzrtc', 'vzcast', 'vzroom', 'vztalk',
    'vzdesk', 'vzbuilder', 'vz-builder', 'vzsupport', 'vzjournal', 'vzlibrary', 'vzfiles', 'vzshares',
    'vzpay', 'vzwork', 'vzprofile', 'vzaccounts', 'vzauth', 'vzdev', 'vzplatform', 'vznurdb', 'vzdashboard',
    'imyli',
    'builder', 'business', 'work', 'biz',
    'desk', 'view', 'pub', 'sheets', 'presentations', 'forms', 'diary',
    'craft', 'design', 'motion', 'draw', 'flowcharts', 'math',
    'ekonometrics', 'econometrics', 'groups', 'contacts',
    'search', 'file', 'links', 'link', 'lynk', 'ads', 'profile',
    'codeplace', 'code', 'cloud', 'platform', 'tools', 'nurdb',
    'play', 'game', 'games', 'wonderplace', 'menfess',
    'film', 'music', 'photo', 'comic', 'manga',
    'culture', 'books', 'library', 'journal', 'green', 'fit',
    'talk', 'room', 'cast',
    'religion', 'religi', 'spiritual', 'consiousness', 'consciousness',
    '21zone',
    'vault', 'data', 'disk', 'drive', 'nic', 'portal', 'home', 'go',
    'blog', 'blogs', 'go-blog', 'goblog', 'site', 'sites', 'web', 'webs', 'website', 'websites',
    'jajanserver', 'jajanservers', 'skripx', 'qiospay', 'qioslink', 'qioslink-demo',
    'omnipostai', 'omnipost', 'lovelogicai', 'lovelogicalai', 'wiyataxlms',
    'lensastudio', 'lensa-studio', 'marimenulis', 'mari-menulis',
    'republikjomokerto', 'jomokerto', 'myvault', 'ciphervaultpro',
    'pdftoblade', 'bladegenerator', 'directqr', 'inkframeflipbook', 'inkframe',
    'reaksi-cepat', 'reaksicepat', 'semangatliterasi',
    'wisatamasalalu', 'wisata-masalalu', 'wisata-masa-lalu',
    'ai-wisatamasalalu', 'wisatamasalalu-ai', 'wisatamasalalu-id',
    'wisatamasalalu-web', 'wisatamasalalu-hub',
    'nabhan', 'nabhanrp', 'nabhanrafli', 'nabhanraflipratama', 'raflipratama',
    'narprastore', 'narpra', 'narpradigital', 'visionzinc',
    'unul', 'unul-ai', 'unulai', 'enki', 'anf', 'anis',
    'jajanan', 'kaca', 'kopi', 'orgz',
    'demo', 'selfhost', 'reseller-demo', 'marketplace', 'store-admin', 'editorial-admin',
  ],

  government_public_institutions: [
    'gov', 'govt', 'govs', 'police', 'polices', 'polisi', 'polri',
    'militer', 'military', 'militaries', 'tni', 'tni-ad', 'tni-al', 'tni-au',
    'presiden', 'wapres', 'istana', 'istananegara', 'setneg', 'setkab', 'kabinet', 'ri1',
    'dpr', 'dpr-ri', 'dprri', 'mpr', 'mpr-ri', 'mprri', 'dpd', 'dpd-ri', 'dpdri',
    'bpk', 'bpkp', 'mahkamahagung', 'mahkamah-agung', 'mahkamahkonstitusi', 'mahkamah-konstitusi',
    'kejaksaan', 'kejagung', 'kpu', 'bawaslu', 'dkpp', 'kpk', 'ombudsman', 'komnasham', 'komnas-ham',
    'kominfo', 'komdigi', 'kemkominfo', 'kemenkomdigi', 'kemnaker', 'kemkes', 'kemenkes',
    'kemenkeu', 'kemendikbud', 'kemendikbudristek', 'kemdikbud', 'kemendagri', 'kemlu', 'kemenlu',
    'kemhan', 'kemenhan', 'kemenag', 'kemenhub', 'kemensos', 'kemenkop', 'kemenkopukm',
    'kemenpora', 'kemenparekraf', 'kemenperin', 'kemendag', 'kementan', 'kemenlhk',
    'kemenkumham', 'kemenkum', 'kemenpan', 'kemenpanrb', 'kemendesa', 'kemenbumn',
    'kemenpppa', 'kemenesdm', 'kemenpupr', 'kemenatr', 'kemenko', 'bappenas', 'bkpm',
    'bnn', 'bnpt', 'bnpb', 'basarnas', 'bmkg', 'bpom', 'bps', 'brin', 'bulog', 'bssn', 'bin',
    'bpjs', 'bpjskesehatan', 'bpjsketenagakerjaan', 'pajak', 'djp', 'coretax',
    'efaktur', 'emeterai', 'prakerja', 'bansos', 'cekbansos', 'sscasn',
    'cpns', 'bkn', 'dukcapil', 'imigrasi', 'satusehat', 'pertamina', 'mypertamina', 'pln', 'pdam',
    'telkom', 'telkomsel', 'indihome', 'indosat', 'smartfren',
    'kai', 'posindonesia', 'jne', 'jnt', 'sicepat', 'anteraja',
  ],

  public_figures: [
    'soekarno', 'sukarno', 'soeharto', 'suharto', 'habibie', 'bjhabibie',
    'gusdur', 'abdurrahmanwahid', 'megawati', 'megawatisoekarnoputri',
    'sby', 'susilobambangyudhoyono', 'jokowi', 'jokowidodo',
    'prabowo', 'prabowosubianto', 'gibran', 'gibranrakabuming',
    'anies', 'aniesbaswedan', 'ganjar', 'ganjarpranowo', 'mahfud', 'mahfudmd',
    'kaesang', 'puan', 'puanmaharani', 'airlangga', 'srimulyani', 'erickthohir',
    'luhut', 'bahlil', 'ahok', 'ridwankamil', 'khofifah',
  ],

  finance_brands: [
    'bri', 'brimo', 'bni', 'bjb', 'bca', 'mybca', 'my-bca', 'mybank', 'my-bank',
    'bankjateng', 'bank-jateng', 'mandiri', 'livin', 'bsi', 'btn', 'cimb',
    'danamon', 'permata', 'ocbc', 'maybank', 'panin', 'seabank',
    'bankjago', 'jago', 'neobank', 'jenius', 'allobank',
    'bankindonesia', 'ojk', 'lps', 'pegadaian',
    'dana', 'ovo', 'gopay', 'linkaja', 'shopeepay', 'qris', 'bifast',
    'midtrans', 'tripay', 'duitku', 'xendit', 'doku', 'flip',
    'duit', 'pinjamduit', 'pinjam-duit', 'adakami', 'ada-kami',
    'kredivo', 'akulaku', 'indodana', 'kreditpintar', 'easycash',
    'paylater', 'spaylater',
    'indodax', 'tokocrypto', 'pintu', 'ajaib', 'bibit', 'stockbit',
    'paypal', 'stripe', 'wise', 'binance', 'metamask',
    'gojek', 'grab', 'shopee', 'tokopedia', 'blibli', 'bli-bli',
    'lazada', 'bukalapak', 'traveloka', 'tiket', 'amazon', 'shopify',
    'google', 'googles', 'gmail', 'youtube', 'firebase', 'gemini',
    'meta', 'facebook', 'instagram', 'threads', 'whatsapp', 'whatsapps',
    'microsoft', 'azure', 'office365', 'outlook', 'github', 'linkedin',
    'apple', 'iphone', 'ios', 'mac', 'ipod', 'itunes', 'icloud',
    'twitter', 'tiktok', 'telegram', 'discord', 'reddit', 'line', 'dubsmash', 'dubmash',
    'openai', 'chatgpt', 'claude', 'cloudflare', 'vercel', 'netlify', 'aws', 'gitlab',
    'netflix', 'spotify', 'twitch', 'steam', 'roblox', 'garena',
    'yahoo', 'zoom', 'slack', 'notion', 'canva', 'adobe', 'dropbox', 'wordpress',
    'samsung', 'nokia', 'blackberry', 'xos', 'lenovo', 'asus', 'acer', 'hp',
    'toshiba', 'polytron', 'sharp',
    'aqua', 'le-minerale', 'leminerale', 'kfc', 'mcd', 'mcdonalds', 'mc-donalds',
    'mcdonals', 'mc-donals', 'adidas',
  ],

  sensitive_abuse_tlds: [
    'ooo', 'or', 'id', 'org', 'com', 'net', 'gay', 'to', 'ac', 'ai', 'my', 'me',
    'or-id', 'ac-id', 'go-id', 'co-id', 'web-id', 'sch-id', 'mil-id',
    'video', 'videos', 'movie', 'movies', 'chat', 'chats',
    'office', 'offices', 'real', 'reals',
    'studio', 'studios', 'porn', 'porns', 'crime', 'crimes', 'drug', 'drugs',
    'phising', 'phishing',
  ],
};

/**
 * Multi-layer pattern guards ported from `nabhan-rp/vzbuilder/lib/domainRules.ts`
 * and evaluated against separator-normalized handles (`.` and `_` mapped to `-`)
 * so variants like `bca.resmi`, `jokowi_id`, `vz.official`, `slotgacor88`, or `123456`
 * are consistently blocked across Accounts, VZ Mail (`@imy.li`), and Link-in-Bio profiles.
 */
export const RESERVED_PATTERN_RULES: ReadonlyArray<{
  id: string;
  regex: RegExp;
  category: ReservedCategory;
}> = [
  { id: 'punycode', regex: /^xn--/, category: 'infrastructure_dns' },
  { id: 'vz_brand_prefix', regex: /^vz-/, category: 'vz_ecosystem' },
  { id: 'nameserver_pattern', regex: /^ns\d+$/, category: 'infrastructure_dns' },
  {
    id: 'numbered_infra',
    regex: /^(www|api|cdn|mx|mail|smtp|app|web|edge|node|srv|server|db|cache)\d+$/,
    category: 'infrastructure_dns',
  },
  {
    id: 'infra_suffix',
    regex: /-(admin|auth|sso|internal|system|api|mail|webmail|status|health|cpanel)$/,
    category: 'infrastructure_dns',
  },
  {
    id: 'infra_prefix',
    regex: /^(admin|auth|sso|internal|system|cpanel|webmail)-/,
    category: 'infrastructure_dns',
  },
  {
    id: 'dns_system_infrastructure',
    regex:
      /^(cname|cnames|aname|alias|aliases|txt|srv|ptr|soa|caa|naptr|dnskey|dnssec|ddns|dyndns|rdap|dns|doh|ns|mx|smtp|imap|pop|pop3|dkim|spf|dmarc|bimi|mta-sts|tls-rpt|dane|acme|ssl|tls|pki|ocsp|crl|wpad|isatap|teredo|autodiscover|autoconfig|whois|d1|kv|r2|turnstile|cloudflared|wrangler|opennext|workerd|miniflare|zerotrust|zero-trust|hyperdrive|vectorize|well-known|custom-domain|customdomain|custom-domains|customdomains|fallback-origin|phpmyadmin|pgadmin|adminer|wp-admin|wp-login|wp-json|xmlrpc|grafana|prometheus|kibana|traefik|haproxy|postfix|dovecot|roundcube|mailcow)(-|$)|-(cname|cnames|aname|txt|srv|ptr|soa|caa|naptr|dnskey|dnssec|ddns|dyndns|rdap|dns|doh|dkim|spf|dmarc|bimi|acme|ssl|tls|pki|ocsp|d1|kv|r2|turnstile|cloudflared|wrangler|opennext|workerd|miniflare|zerotrust|zero-trust|hyperdrive|vectorize|well-known|phpmyadmin|pgadmin|adminer|wp-admin|wp-login|wp-json|xmlrpc|grafana|prometheus|kibana|traefik|haproxy|postfix|dovecot|roundcube|mailcow)$/,
    category: 'infrastructure_dns',
  },
  {
    id: 'judol_illegal_content',
    regex:
      /(slot|gacor|maxwin|togel|judol|judi|casino|kasino|sbobet|bokep|porn|hentai|xxx|openbo|phishing|phising|carding|ransomware)/,
    category: 'sensitive_abuse_tlds',
  },
  {
    id: 'brand_impersonation',
    regex:
      /(^|-)(bca|bri|bni|mandiri|brimo|livin|dana|ovo|gopay|shopeepay|shopee|tokopedia|gojek|grab|whatsapp|instagram|facebook|google|apple|icloud|microsoft|paypal|binance|kominfo|komdigi|bpjs|pajak|djp|polri|pertamina|pln)(-|$)/,
    category: 'finance_brands',
  },
  {
    id: 'phishing_lure',
    regex: /(^|-)(login|signin|verify|verifikasi|reset-password|helpdesk|bansos|cekbansos|undian)(-|$)/,
    category: 'sensitive_abuse_tlds',
  },
  {
    id: 'numeric_only',
    regex: /^\d+$/,
    category: 'pattern_guard',
  },
  {
    id: 'ecosystem_project_impersonation',
    regex:
      /(wisatamasalalu|wisata-masa-lalu|wisata-masalalu|wiyataxlms|lovelogicai|omnipostai|jajanserver|narprastore|visionzinc|ciphervaultpro|inkframeflipbook|republikjomokerto)/,
    category: 'vz_ecosystem',
  },
  {
    id: 'government_institution_impersonation',
    regex:
      /(^|-)(dpr|dpr-ri|dprri|mpr|mpr-ri|mprri|dpd|dpd-ri|dpdri|bpk|bpkp|kpu|bawaslu|dkpp|kpk|ombudsman|komnasham|komnas-ham|mahkamahagung|mahkamah-agung|mahkamahkonstitusi|mahkamah-konstitusi|kejaksaan|kejagung|presiden|wapres|istana|istananegara|setneg|setkab|bappenas|bkpm|kemnaker|kemkes|kemenkes|kemenkeu|kemendikbud|kemendikbudristek|kemdikbud|kemendagri|kemlu|kemenlu|kemhan|kemenhan|kemenag|kemenhub|kemensos|kemenkop|kemenkopukm|kemenpora|kemenparekraf|kemenperin|kemendag|kementan|kemenlhk|kemenkumham|kemenkum|kemenpan|kemenpanrb|kemendesa|kemenbumn|kemenpppa|kemenesdm|kemenpupr|kemenatr|kemenkomdigi|kemenko|bnn|bnpt|bnpb|basarnas|bmkg|bpom|bps|brin|bulog|bssn|bin|dukcapil|imigrasi|bkn|sscasn|cpns|prakerja|satusehat|coretax|tni|polri)(-|$)/,
    category: 'government_public_institutions',
  },
  {
    id: 'public_figure_impersonation',
    regex:
      /(^|-)(soekarno|sukarno|soeharto|suharto|habibie|bjhabibie|gusdur|abdurrahmanwahid|megawati|megawatisoekarnoputri|sby|susilobambangyudhoyono|jokowi|jokowidodo|prabowo|prabowosubianto|gibran|gibranrakabuming|anies|aniesbaswedan|ganjar|ganjarpranowo|mahfud|mahfudmd|kaesang|puanmaharani|airlangga|srimulyani|erickthohir|luhut|bahlil|ahok|ridwankamil|khofifah)(-|$)/,
    category: 'public_figures',
  },
];

const RESERVED_LOOKUP = new Map<string, ReservedCategory>();
for (const [category, terms] of Object.entries(RESERVED_USERNAMES_BY_CATEGORY) as [
  Exclude<ReservedCategory, 'pattern_guard'>,
  readonly string[],
][]) {
  for (const term of terms) {
    const normalized = term.trim().toLowerCase();
    if (!RESERVED_LOOKUP.has(normalized)) {
      RESERVED_LOOKUP.set(normalized, category);
    }
    const stripped = normalized.replace(/[._-]+/g, '');
    if (stripped && !RESERVED_LOOKUP.has(stripped)) {
      RESERVED_LOOKUP.set(stripped, category);
    }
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
  const hyphenated = cleaned.replace(/[._]+/g, '-');
  const canonical = normalizeCanonicalHandle(cleaned);

  if (!cleaned) {
    return {
      isReserved: false,
      canonical,
      matchedTerm: null,
      category: null,
      ruleId: null,
    };
  }

  // 1. Evaluate multi-layer security, anti-abuse, impersonation, and infrastructure patterns first
  for (const rule of RESERVED_PATTERN_RULES) {
    if (rule.regex.test(hyphenated) || (canonical !== hyphenated && rule.regex.test(canonical))) {
      return {
        isReserved: true,
        canonical,
        matchedTerm: cleaned,
        category: rule.category,
        ruleId: rule.id,
      };
    }
  }

  // 2. Exact match against raw, hyphen-normalized, or separator-stripped canonical lookup
  for (const candidate of [cleaned, hyphenated, canonical]) {
    const matchedCategory = RESERVED_LOOKUP.get(candidate);
    if (matchedCategory) {
      return {
        isReserved: true,
        canonical,
        matchedTerm: candidate,
        category: matchedCategory,
        ruleId: 'global_reserved',
      };
    }
  }

  return {
    isReserved: false,
    canonical,
    matchedTerm: null,
    category: null,
    ruleId: null,
  };
}
