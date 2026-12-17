-- Idempotent D1 Migration: Sync First-Party OIDC Clients, Confidential Types & Phone Index
-- Safe to run repeatedly on existing production `vzaccounts-db`.
--
-- Apply via:
--   npx wrangler d1 execute vzaccounts-db --remote --file=./cloudflare/migration-sync-oauth-clients.sql
--
-- Guarantees:
--   1. STRICTLY PRESERVES all existing `client_secret_hash` and `owner_user_id` values.
--   2. NEVER downgrades a client that already has `client_secret_hash` back to 'public'.
--   3. NEVER modifies third-party / developer apps (`first_party = 0`).
--   4. Adds missing first-party clients (`vzstudio`, `codeplace`) and missing callback URIs
--      (`vzlibrary` /api/auth/callback, `codeplace` origin callback, `vznurdb`, `vzads`).

CREATE INDEX IF NOT EXISTS idx_users_phone_number ON users (phone_number);

INSERT INTO oauth_clients (
  client_id, client_name, service_domain, description_id, description_en,
  client_type, redirect_uris_json, allowed_scopes_json, first_party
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

-- ============================================================================
-- Provisioning / Rotating `client_secret_hash` for Confidential Clients
-- ============================================================================
-- Whenever a VZ service sets a client secret in its Cloudflare Worker secrets
-- (e.g. `VZ_OIDC_CLIENT_SECRET`, `VZ_ACCOUNTS_CLIENT_SECRET`, `VZACCOUNTS_CLIENT_SECRET`),
-- the SHA-256 hex digest of that exact secret MUST be stored in `oauth_clients.client_secret_hash`.
--
-- Option A (Recommended — generates & stores hash atomically via Internal RPC from Terminal/curl):
--   POST https://accounts.vz.gay/internal/v1/oauth-clients/rotate-secret
--   Header: X-VZ-Internal-Secret: <INTERNAL_RPC_SECRET>
--   Body:   { "clientId": "vzlibrary", "upgradeToConfidential": true }
--   (Or pass `"clientSecret": "<your-32+-char-secret>"` to bind an existing secret.)
--
-- Option B (Direct D1 SQL using lowercase SHA-256 hex of the secret):
--   UPDATE oauth_clients
--   SET client_type = 'confidential',
--       client_secret_hash = '<lowercase-64-char-sha256-hex>',
--       updated_at = CURRENT_TIMESTAMP
--   WHERE client_id = 'vzlibrary';
--
-- Diagnostic check (see which confidential clients still have NULL secret hash):
--   SELECT client_id, client_type,
--          CASE WHEN client_secret_hash IS NOT NULL THEN 'CONFIGURED' ELSE 'PKCE_ONLY_UNTIL_SET' END AS secret_state
--   FROM oauth_clients
--   WHERE first_party = 1
--   ORDER BY client_type DESC, client_id ASC;
