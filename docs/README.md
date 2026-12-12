# Dokumentasi Internal — VZ Accounts (`accounts.vz.gay`)

> **Catatan Internal Repo:** Folder `/docs` ini khusus untuk panduan setup dan operasional di repository GitHub. Folder ini **tidak** di-bundle ke `./dist` dan tidak tampil di UI publik `accounts.vz.gay`.

## Daftar Panduan

1. **[Panduan Setup OAuth & Social Login (`./oauth-setup.md`)](./oauth-setup.md)**
   - Utama: **Google**, **Apple**, **Microsoft**, **Facebook** *(termasuk auto-fill tanggal lahir `user_birthday`, gender `user_gender`, & kota asal `user_hometown`)*
   - Tambahan (Plug & Play): **X / Twitter**, **GitHub**, **TikTok**, **Amazon**, **Yahoo**, **LinkedIn**, **LINE**, **VK / VKontakte**, **Yandex**
   - Akun VZ Lama — **Auth0 React SPA SDK** (`legacy.accounts.vz.gay`)
   - Ringkasan `wrangler secret put` & Cloudflare Email Sending (`security@noreply.vz.gay`)
2. **[Panduan Setup & Referensi API Verifikasi Nomor Telepon (`./phone-verification-api.md`)](./phone-verification-api.md)**
   - 3 Kategori utama (*secret-gated*): **Kode OTP** (WhatsApp, Telegram, SMS, Telepon Suara), **Missed Call / Flash Call** (Citcall / Sinch), dan **Kirim Teks / Reverse OTP** (gratis via Telegram Bot & WhatsApp Cloud API, plus SMS masuk)
   - Normalisasi & validasi regex nomor telepon internasional (lokal `08...`, tanda kurung US `+1 (415)...`, trunk `(0)` UK/EU, dll.)
   - Kontrak lengkap REST API pendaftaran, pemulihan akun, 2FA keamanan, webhook masuk, dan perintah `wrangler secret put`

## Ringkasan Deploy Cloudflare Workers

```bash
# 1. Buat D1 & KV (sekali saja saat setup awal)
npx wrangler d1 create vzaccounts-db
npx wrangler kv namespace create SESSION_KV

# 2. Isi database_id & id KV di wrangler.toml, lalu jalankan migrasi skema D1
npx wrangler d1 execute vzaccounts-db --remote --file=cloudflare/schema.sql

# 3. Build frontend SPA & deploy Worker ke accounts.vz.gay/*
npm run build
npx wrangler deploy
```

> **Migrasi Tabel `social_identities` (jika D1 sudah dibuat sebelumnya):**
> Jika Anda sudah pernah menerapkan `cloudflare/schema.sql` versi lama sebelum penambahan seluruh 13 penyedia OAuth eksternal, jalankan migrasi tabel `social_identities` di D1 (lihat [`oauth-setup.md`](./oauth-setup.md#15-migrasi-d1-jika-vzaccounts-db-sudah-dibuat-sebelumnya)).

## Mendaftarkan Klien OIDC Ekosistem VZ (`oauth_clients`)

Daftar klien OIDC tersimpan di dua tempat yang saling sinkron:

1. **Seed D1 produksi:** `cloudflare/schema.sql` (bagian `INSERT OR IGNORE INTO oauth_clients`) — dibaca langsung secara live dari database `vzaccounts-db` oleh Worker (`cloudflare/worker-accounts.ts`).
2. **Fallback & preview lokal:** `src/lib/authCore.ts` (`VZ_ECOSYSTEM_OAUTH_CLIENTS`).

Klien **`vzmyaccount`** (`myaccount.vz.gay`), **`vzdev`** (`dev.vz.gay`), **`vzplatform`** (`platform.vz.gay`), dan **`vznurdb`** (`nurdb.vz.gay`) sudah terdaftar otomatis di kedua file tersebut:

| `client_id` | Domain | Redirect URI | Scopes | Tipe |
| --- | --- | --- | --- | --- |
| `vzmyaccount` | `myaccount.vz.gay` | `https://myaccount.vz.gay/auth/callback` | `openid`, `profile`, `email`, `vz.security` | `public` (PKCE S256) |
| `vzdev` | `dev.vz.gay` | `https://dev.vz.gay/auth/callback` | `openid`, `profile`, `email` | `public` (PKCE S256) |
| `vzplatform` | `platform.vz.gay` | `https://platform.vz.gay/auth/callback` | `openid`, `profile`, `email` | `public` (PKCE S256) |
| `vznurdb` | `nurdb.vz.gay` | `https://nurdb.vz.gay/api/auth/callback` | `openid`, `profile`, `email` | `public` (PKCE S256) / `confidential` |

### Jika `vzaccounts-db` sudah dibuat sebelumnya

Jalankan perintah berikut untuk menambahkan layanan baru langsung ke D1 produksi (mode `public` PKCE S256):

```bash
npx wrangler d1 execute vzaccounts-db --remote --command "INSERT OR REPLACE INTO oauth_clients (client_id, client_name, service_domain, description_id, description_en, client_type, redirect_uris_json, allowed_scopes_json, first_party) VALUES ('vznurdb', 'VZ NurDB', 'nurdb.vz.gay', 'Database dan layanan aplikasi VZ NurDB', 'VZ NurDB database and application service', 'public', '[\"https://nurdb.vz.gay/api/auth/callback\"]', '[\"openid\",\"profile\",\"email\"]', 1);"
```

### Opsional: Ubah `vznurdb` ke mode `confidential` (dengan `VZACCOUNTS_CLIENT_SECRET`)

Hitung hash SHA-256 hex dari `VZACCOUNTS_CLIENT_SECRET`, lalu simpan ke kolom `client_secret_hash` (Worker memverifikasi `client_secret` dari body maupun HTTP Basic Auth):

```bash
# 1. Buat SHA-256 hex dari secret Anda
printf '%s' 'ISI_VZACCOUNTS_CLIENT_SECRET_ANDA' | sha256sum

# 2. Update baris vznurdb di D1 menjadi confidential
npx wrangler d1 execute vzaccounts-db --remote --command "UPDATE oauth_clients SET client_type = 'confidential', client_secret_hash = 'HASIL_SHA256_HEX_64_KARAKTER' WHERE client_id = 'vznurdb';"
```

### Sinkronisasi Service Binding `myaccount.vz.gay` (`vzdashboard`) & `mail.vz.gay` (`vzmail`)

Worker `vzaccounts` mendukung Service Binding internal dari `vzdashboard`, `vzmail`, `vzdev`, dan `vzplatform` (`env.VZACCOUNTS`) dengan header **`X-VZ-Internal-Secret`** (maupun `X-VZ-Service-Secret`) yang dicocokkan terhadap secret **`INTERNAL_RPC_SECRET`** yang sama di seluruh Worker, melayani:
- `POST /internal/v1/security/overview` — mengembalikan ringkasan keamanan, status `vz_mail_activated`, `one_time_username_eligible`, dan daftar `retiredUsernames`.
- `POST /internal/v1/security/password-toggle` — mengaktifkan/menonaktifkan login kata sandi.
- `POST /internal/v1/username/claim` — klaim 1× ganti username dari `myaccount.vz.gay` (`{ userId, username }`) dengan pencatatan permanen handle lama ke tabel `retired_usernames` (anti-reuse) agar `vzaccounts-db` dan `vzdashboard-db` selalu sinkron.
- `POST /internal/v1/mail/activate` — menandai kotak masuk `@imy.li` aktif (`{ userId, acceptTerms: true }`) saat pengguna opt-in di `mail.vz.gay` atau `myaccount.vz.gay`.
- `POST /internal/v1/profile/public-core` — data publik inti untuk `profile.vz.gay`.
- `POST /oauth/token` & `GET /oauth/userinfo` — menerbitkan klaim `vz_mail`, `vz_mail_activated`, dan `one_time_username_eligible`.

### RPC Internal Manajemen Klien OIDC (untuk `dev.vz.gay` & `platform.vz.gay`)

Worker `dev.vz.gay` dan `platform.vz.gay` cukup menambahkan Service Binding berikut di `wrangler.toml`:

```toml
[[services]]
binding = "VZACCOUNTS"
service = "vzaccounts"
```

Lalu kirim header `X-VZ-Internal-Secret: <INTERNAL_RPC_SECRET>` ke endpoint berikut (semua respons memakai `Cache-Control: no-store` dan **tidak pernah** mengekspos `client_secret_hash`):

| Method & Path | Fungsi | Parameter / Body Utama |
| --- | --- | --- |
| `GET /internal/v1/oauth-clients` | Daftar seluruh klien OIDC terdaftar | Query opsional: `?firstParty=1\|0`, `?ownerUserId=vzu_...`, `?search=...` |
| `GET /internal/v1/oauth-clients/:clientId` | Detail 1 klien OIDC | Path param `clientId` |
| `POST /internal/v1/oauth-clients/upsert` | Buat baru (`201`) atau perbarui (`200`) klien OIDC | `{ clientId, clientName, serviceDomain, descriptionId?, descriptionEn?, clientType: "public"\|"confidential", redirectUris: string[], allowedScopes?: string[], firstParty?: boolean, ownerUserId?: string, generateSecret?: boolean, clientSecret?: string, actorUserId?: string }` |
| `POST /internal/v1/oauth-clients/rotate-secret` | Rotasi `client_secret` klien `confidential` (dikembalikan sekali saja dalam bentuk `vzcs_...`) | `{ clientId, upgradeToConfidential?: boolean, clientSecret?: string, ownerUserId?: string, actorUserId?: string }` |
| `POST /internal/v1/oauth-clients/delete` | Hapus klien OIDC beserta consent terkait | `{ clientId, ownerUserId?: string, force?: boolean, actorUserId?: string }` |

**Catatan keamanan bawaan:**
- `redirectUris` wajib HTTPS (kecuali `http://localhost` / `http://127.0.0.1`), tanpa wildcard (`*`) dan tanpa fragmen (`#`).
- `allowedScopes` dibatasi ke allowlist resmi (`openid`, `profile`, `email`, `vz.mail`, `vz.security`, `vz.profile`, `offline_access`).
- Jika klien `confidential` baru dibuat (atau `generateSecret: true`), Worker membuat secret acak 256-bit berawalan `vzcs_...`, menyimpan hanya hash SHA-256 hex ke kolom `client_secret_hash`, dan mengembalikan plaintext secret **satu kali saja** pada respons tersebut. Saat memperbarui `redirectUris` tanpa rotasi, hash secret lama tetap utuh.
- Klien inti (`vzportal`, `vzmyaccount`, `vzdev`, `vzplatform`) dilindungi dari penghapusan tidak sengaja (`CORE_CLIENT_PROTECTED`) kecuali `force: true` dikirim eksplisit.
- Jika `ownerUserId` dikirim pada `upsert`, `rotate-secret`, atau `delete`, kepemilikan aplikasi diverifikasi langsung di sisi server (`403 FORBIDDEN` jika tidak cocok).

> **Catatan `VZMAIL` Service Binding (`wrangler.toml`):**
> Binding `VZMAIL` bersifat opsional (dikomentari sementara sampai repo `vzmail` selesai dimigrasi) dan hanya dipanggil secara non-blocking ketika pengguna benar-benar menyetujui opt-in `@imy.li`, tidak pernah otomatis saat Social Login.


