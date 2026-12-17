-- Cloudflare D1 Schema for VZ Accounts (accounts.vz.gay)
-- Dedicated identity database isolated from application-specific databases.
-- Apply via: npx wrangler d1 execute vzaccounts-db --remote --file=./cloudflare/schema.sql

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  vz_mail TEXT NOT NULL UNIQUE COLLATE NOCASE,
  primary_email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  primary_email_verified INTEGER NOT NULL DEFAULT 0,
  first_name TEXT NOT NULL,
  middle_name TEXT DEFAULT NULL,
  last_name TEXT DEFAULT NULL,
  birth_place TEXT DEFAULT NULL,
  birth_date TEXT NOT NULL,
  gender TEXT NOT NULL DEFAULT 'prefer_not_to_say'
    CHECK (gender IN ('female', 'male', 'prefer_not_to_say', 'custom')),
  custom_gender TEXT DEFAULT NULL,
  account_type TEXT NOT NULL DEFAULT 'personal'
    CHECK (account_type IN ('personal', 'organization', 'business')),
  password_hash TEXT DEFAULT NULL,
  password_enabled INTEGER NOT NULL DEFAULT 1,
  recovery_email TEXT DEFAULT NULL COLLATE NOCASE,
  recovery_email_verified INTEGER NOT NULL DEFAULT 0,
  phone_number TEXT DEFAULT NULL,
  phone_channel TEXT DEFAULT 'telegram'
    CHECK (phone_channel IN ('telegram', 'whatsapp', 'sms')),
  phone_verified INTEGER NOT NULL DEFAULT 0,
  telegram_chat_id TEXT DEFAULT NULL,
  vz_mail_activated INTEGER NOT NULL DEFAULT 0,
  vz_mail_activated_at TEXT DEFAULT NULL,
  one_time_username_eligible INTEGER NOT NULL DEFAULT 0,
  one_time_username_claimed_at TEXT DEFAULT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'suspended', 'deleted')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);
CREATE INDEX IF NOT EXISTS idx_users_vz_mail ON users (vz_mail);
CREATE INDEX IF NOT EXISTS idx_users_primary_email ON users (primary_email);
CREATE INDEX IF NOT EXISTS idx_users_phone_number ON users (phone_number);

-- Permanently Retired Usernames (Anti-Reuse Tombstone)
-- Blocks re-registration of previous handles after a 1x username claim or account deletion
CREATE TABLE IF NOT EXISTS retired_usernames (
  username TEXT PRIMARY KEY COLLATE NOCASE,
  user_id TEXT NOT NULL,
  replaced_by_username TEXT DEFAULT NULL,
  reason TEXT NOT NULL DEFAULT 'username_claimed'
    CHECK (reason IN ('username_claimed', 'deleted')),
  retired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_retired_usernames_user ON retired_usernames (user_id, retired_at DESC);

-- 2FA & Sign-In Methods (managed directly or via Service Binding RPC from myaccount.vz.gay)
CREATE TABLE IF NOT EXISTS user_2fa_methods (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  method_type TEXT NOT NULL
    CHECK (method_type IN ('totp', 'recovery_email', 'recovery_phrase', 'passkey', 'phone_otp')),
  label TEXT NOT NULL,
  secret_hash TEXT DEFAULT NULL,
  secret_encrypted TEXT DEFAULT NULL,
  credential_id TEXT DEFAULT NULL UNIQUE,
  public_key_jwk TEXT DEFAULT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  verified_at TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_2fa_user ON user_2fa_methods (user_id, method_type, enabled);

-- Social Login Identities (All 13 External OAuth Providers + Legacy Auth0)
CREATE TABLE IF NOT EXISTS social_identities (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (
    provider IN (
      'google', 'facebook', 'x', 'github',
      'apple', 'microsoft', 'tiktok', 'amazon',
      'yahoo', 'linkedin', 'line', 'vk', 'yandex',
      'auth0'
    )
  ),
  provider_sub TEXT NOT NULL,
  provider_email TEXT DEFAULT NULL COLLATE NOCASE,
  linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (provider, provider_sub),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_social_user ON social_identities (user_id);

-- Registered OIDC / OAuth 2.1 Clients across the 64+ VZ.GAY Ecosystem Services & dev.vz.gay Apps
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  service_domain TEXT NOT NULL,
  description_id TEXT NOT NULL,
  description_en TEXT NOT NULL,
  client_type TEXT NOT NULL DEFAULT 'public' CHECK (client_type IN ('public', 'confidential')),
  client_secret_hash TEXT DEFAULT NULL,
  redirect_uris_json TEXT NOT NULL DEFAULT '[]',
  allowed_scopes_json TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  first_party INTEGER NOT NULL DEFAULT 1,
  owner_user_id TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_oauth_clients_owner ON oauth_clients (owner_user_id, created_at DESC);

-- User OAuth Consent Grants
CREATE TABLE IF NOT EXISTS oauth_consents (
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scopes_json TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  granted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, client_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
);

-- Security Audit Events (pruned periodically via Cron Trigger)
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  user_id TEXT DEFAULT NULL,
  event_type TEXT NOT NULL,
  ip_hash TEXT DEFAULT NULL,
  user_agent TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_events (user_id, created_at DESC);

-- Seed & Idempotently Sync First-Party VZ Ecosystem OIDC Clients (cross-checked with github.com/nabhan-rp)
-- Uses ON CONFLICT(client_id) DO UPDATE so re-applying schema.sql updates redirect URIs & client metadata
-- while STRICTLY PRESERVING existing `client_secret_hash`, `owner_user_id`, and any manually upgraded confidential status.
INSERT INTO oauth_clients (
  client_id, client_name, service_domain, description_id, description_en, client_type, redirect_uris_json, allowed_scopes_json, first_party
) VALUES
  ('vzportal', 'VZ Portal', 'www.vz.gay', 'Portal utama layanan ekosistem VZ', 'Main portal for VZ ecosystem services', 'public', '["https://www.vz.gay/auth/callback","https://vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzmyaccount', 'Kelola Akun VZ', 'myaccount.vz.gay', 'Dasbor pengaturan profil, keamanan, dan privasi akun Anda', 'Dashboard for managing your profile, security, and privacy', 'public', '["https://myaccount.vz.gay/auth/callback"]', '["openid","profile","email","vz.security"]', 1),
  ('vzprofile', 'VZ Profile', 'profile.vz.gay', 'Halaman profil publik akun VZ Anda', 'Your public VZ profile page', 'confidential', '["https://profile.vz.gay/api/auth/callback/vz","https://profile.vz.gay/auth/callback"]', '["openid","profile"]', 1),
  ('vzmail', 'VZ Mail', 'mail.vz.gay', 'Layanan email @imy.li dan tautan pendek VZ', '@imy.li email and VZ shortlink service', 'public', '["https://mail.vz.gay/auth/callback","https://links.vz.gay/auth/callback"]', '["openid","profile","email","vz.mail"]', 1),
  ('vzpay', 'VZ Pay', 'pay.vz.gay', 'Gerbang pembayaran dan transaksi ekosistem VZ', 'VZ ecosystem payment gateway and billing transactions', 'confidential', '["https://pay.vz.gay/auth/callback","https://pay.vz.gay/api/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzdev', 'VZ Developer Console', 'dev.vz.gay', 'Konsol pengembang aplikasi OIDC dan API ekosistem VZ', 'Developer console for VZ OIDC apps and APIs', 'public', '["https://dev.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzplatform', 'VZ Platform', 'platform.vz.gay', 'Portal platform, katalog layanan, dan integrasi ekosistem VZ', 'Platform portal, service catalog, and VZ ecosystem integrations', 'public', '["https://platform.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzforum', 'VZ Forum', 'forum.vz.gay', 'Forum diskusi komunitas dan bantuan resmi VZ', 'Official VZ community and support forum', 'confidential', '["https://forum.vz.gay/auth/oidc","https://forum.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzmenfess', 'VZ Menfess', 'menfess.vz.gay', 'Pesan anonim dan kotak tanya-jawab VZ', 'Anonymous messaging and Q&A inbox', 'public', '["https://menfess.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzrtc', 'VZ RTC (Talk, Room & Cast)', 'rtc.vz.gay', 'Panggilan suara, konferensi video, dan siaran podcast', 'Voice calls, video rooms, and live podcasts', 'public', '["https://rtc.vz.gay/auth/callback","https://talk.vz.gay/auth/callback","https://room.vz.gay/auth/callback","https://cast.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzdesk', 'VZ Desk', 'desk.vz.gay', 'Ruang kerja dokumen, tabel, presentasi, formulir, dan produktivitas VZ', 'Documents, spreadsheets, presentations, forms, and office suite', 'public', '["https://desk.vz.gay/auth/callback","https://docs.vz.gay/auth/callback","https://sheets.vz.gay/auth/callback","https://presentations.vz.gay/auth/callback","https://forms.vz.gay/auth/callback","https://diary.vz.gay/auth/callback","https://press.vz.gay/auth/callback","https://flowcharts.vz.gay/auth/callback","https://draw.vz.gay/auth/callback","https://craft.vz.gay/auth/callback","https://design.vz.gay/auth/callback","https://motion.vz.gay/auth/callback","https://math.vz.gay/auth/callback","https://ekonometrics.vz.gay/auth/callback","https://metrics.vz.gay/auth/callback","https://chat.vz.gay/auth/callback","https://groups.vz.gay/auth/callback","https://contacts.vz.gay/auth/callback","https://data.vz.gay/auth/callback","https://cite.vz.gay/auth/callback","https://anf.vz.gay/auth/callback","https://view.vz.gay/auth/callback","https://pub.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzbuilder', 'VZ Builder', 'builder.vz.gay', 'Pembuat situs web, blog, dan halaman bisnis instan VZ', 'Instant website, blog, and business page builder', 'confidential', '["https://builder.vz.gay/api/auth/callback/vz","https://builder.vz.gay/auth/callback","https://business.vz.gay/api/auth/callback/vz","https://business.vz.gay/auth/callback","https://go-blog.vz.gay/api/auth/callback/vz","https://go-blog.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzlibrary', 'VZ Library', 'library.vz.gay', 'Perpustakaan terpadu buku, komik, manga, dan artikel sains VZ', 'Unified library for books, comics, manga, and science articles', 'confidential', '["https://library.vz.gay/api/auth/callback","https://library.vz.gay/auth/callback","https://books.vz.gay/api/auth/callback","https://books.vz.gay/auth/callback","https://comic.vz.gay/api/auth/callback","https://comic.vz.gay/auth/callback","https://manga.vz.gay/api/auth/callback","https://manga.vz.gay/auth/callback","https://science.vz.gay/api/auth/callback","https://science.vz.gay/auth/callback","https://knowledge.vz.gay/api/auth/callback","https://knowledge.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzjournal', 'VZ Journal', 'journal.vz.gay', 'Publikasi jurnal ilmiah dan riset terbuka', 'Open scholarly journal publishing platform', 'confidential', '["https://journal.vz.gay/auth/callback","https://jurnal.vz.gay/auth/callback","https://ojs.journal.vz.gay/auth/callback","https://ojs.jurnal.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzfithealth', 'VZ Fit & Health', 'fit.vz.gay', 'Portal kebugaran, olahraga, dan kesehatan VZ', 'Fitness, workout, and health portal', 'public', '["https://fit.vz.gay/auth/callback","https://health.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzculture', 'VZ Culture', 'culture.vz.gay', 'Portal budaya Nusantara dan dunia VZ', 'Indonesian archipelago and global culture portal', 'public', '["https://culture.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vztour', 'VZ Tour', 'tour.vz.gay', 'Pariwisata, peta perjalanan, komunitas, dan pemesanan VZ', 'Travel, maps, community, and bookings portal', 'confidential', '["https://tour.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzgreen', 'VZ Green', 'green.vz.gay', 'Komunitas aktivis ekologis dan perlindungan alam VZ', 'Environmental protection and ecological activist community', 'public', '["https://green.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzgames', 'VZ Games', 'games.vz.gay', 'Portal permainan interaktif ekosistem VZ', 'Interactive games portal in the VZ ecosystem', 'public', '["https://games.vz.gay/auth/callback","https://game.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzapp', 'VZ App & Play Hub', 'app.vz.gay', 'Direktori aplikasi dan hub layanan ekosistem VZ', 'VZ ecosystem app directory and service hub', 'public', '["https://app.vz.gay/auth/callback","https://play.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzconvert', 'VZ Convert', 'convert.vz.gay', 'Layanan konversi berkas dan kode pemrograman VZ', 'File and programming code conversion service', 'public', '["https://convert.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzfiles', 'VZ Files', 'files.vz.gay', 'Layanan berbagi berkas sementara ekosistem VZ', 'Temporary file sharing service in the VZ ecosystem', 'public', '["https://files.vz.gay/auth/callback","https://file.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzads', 'VZ Ads', 'ads.vz.gay', 'Platform periklanan dan kampanye ekosistem VZ', 'Advertising and campaign platform in the VZ ecosystem', 'public', '["https://ads.vz.gay/auth/callback","https://ads.vz.gay/auth/callback/"]', '["openid","profile","email"]', 1),
  ('codeplace', 'VZ CodePlace', 'codeplace.vz.gay', 'Platform kode sumber terbuka dan marketplace pengembang VZ', 'Open-source code repository and developer marketplace', 'public', '["https://codeplace.vz.gay","https://codeplace.vz.gay/","https://codeplace.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzcodeplace', 'VZ CodePlace', 'codeplace.vz.gay', 'Platform kode sumber terbuka dan marketplace pengembang VZ', 'Open-source code repository and developer marketplace', 'public', '["https://codeplace.vz.gay","https://codeplace.vz.gay/","https://codeplace.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzai', 'VZ AI', 'ai.vz.gay', 'Layanan dan portal kecerdasan buatan ekosistem VZ', 'VZ ecosystem AI portal and interactive chat services', 'public', '["https://ai.vz.gay/auth/callback","https://chat.ai.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzsupport', 'VZ Support', 'support.vz.gay', 'Pusat bantuan dan tiket dukungan VZ', 'VZ help center and support tickets', 'public', '["https://support.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzwork', 'VZ Work', 'work.vz.gay', 'Ruang kerja tim dan CRM bisnis VZ', 'Team workspace and business CRM', 'public', '["https://work.vz.gay/auth/callback","https://biz.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vznurdb', 'VZ NurDB', 'nurdb.vz.gay', 'Database dan layanan aplikasi VZ NurDB', 'VZ NurDB database and application service', 'confidential', '["https://nurdb.vz.gay/api/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzwonderplace', 'VZ Wonderplace', 'wonderplace.vz.gay', 'Panel pengelolaan klien dan akun hosting VZ', 'Client and hosting account management portal', 'public', '["https://wonderplace.vz.gay/auth/callback","https://wonderplace.vz.gay/login-with.php?provider=Auth0"]', '["openid","profile","email"]', 1),
  ('vzsearch', 'VZ Search', 'search.vz.gay', 'Mesin pencari terbuka ekosistem VZ', 'Open search engine in the VZ ecosystem', 'public', '["https://search.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzstudio', 'VZ Studio', 'studio.vz.gay', 'Studio kreatif multimedia, foto, desain, dan penyuntingan VZ', 'VZ multimedia creative studio for photo, design, and editing', 'public', '["https://studio.vz.gay/auth/callback","https://photo.vz.gay/auth/callback","https://photos.vz.gay/auth/callback","https://media.vz.gay/auth/callback"]', '["openid","profile","email"]', 1),
  ('vzshares', 'VZ Shares', 'shares.vz.gay', 'Distribusi dan berbagi berkas multi-mirror ekosistem VZ', 'Multi-mirror file distribution and sharing in the VZ ecosystem', 'confidential', '["https://shares.vz.gay/api/auth/callback","https://shares.vz.gay/auth/callback","https://share.vz.gay/api/auth/callback","https://share.vz.gay/auth/callback"]', '["openid","profile","email"]', 1)
ON CONFLICT(client_id) DO UPDATE SET
  client_name = excluded.client_name,
  service_domain = excluded.service_domain,
  description_id = excluded.description_id,
  description_en = excluded.description_en,
  client_type = CASE
    WHEN oauth_clients.client_secret_hash IS NOT NULL THEN 'confidential'
    ELSE excluded.client_type
  END,
  redirect_uris_json = excluded.redirect_uris_json,
  allowed_scopes_json = excluded.allowed_scopes_json,
  first_party = 1,
  updated_at = CURRENT_TIMESTAMP
WHERE oauth_clients.first_party = 1;
