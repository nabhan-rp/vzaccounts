# Panduan Setup OAuth API & Social Login — `accounts.vz.gay`

Dokumen internal ini berisi langkah lengkap plug-and-play untuk mendaftarkan dan mengonfigurasi **seluruh 13 penyedia Social Login eksternal** + **Akun VZ Lama (Auth0 React SPA SDK)** pada **VZ Accounts** (`accounts.vz.gay`).

Cukup isi secret penyedia mana saja yang ingin diaktifkan lewat `npx wrangler secret put ...` — Worker & UI akan otomatis mendeteksi penyedia yang aktif tanpa perlu ubah kode.

---

## Ringkasan Callback URL Produksi (Plug & Play)

| Penyedia | Alur OAuth / OIDC | Callback / Redirect URI Produksi | Secret Worker (`wrangler secret put`) |
| --- | --- | --- | --- |
| **Google** | OAuth 2.0 + PKCE (S256) | `https://accounts.vz.gay/api/auth/social/google/callback` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| **Facebook** | OAuth 2.0 (Meta Graph v21) | `https://accounts.vz.gay/api/auth/social/facebook/callback` | `FACEBOOK_CLIENT_ID`, `FACEBOOK_CLIENT_SECRET` |
| **X / Twitter** | OAuth 2.0 + PKCE (S256) | `https://accounts.vz.gay/api/auth/social/x/callback` | `X_CLIENT_ID`, `X_CLIENT_SECRET` |
| **GitHub** | OAuth 2.0 App | `https://accounts.vz.gay/api/auth/social/github/callback` | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` |
| **Apple** | OIDC (`POST form_post`, ES256) | `https://accounts.vz.gay/api/auth/social/apple/callback` | `APPLE_CLIENT_ID` + (`APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` atau `APPLE_CLIENT_SECRET`) |
| **Microsoft** | Entra / Identity v2.0 + PKCE | `https://accounts.vz.gay/api/auth/social/microsoft/callback` | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| **TikTok** | Login Kit v2 + PKCE (`client_key`) | `https://accounts.vz.gay/api/auth/social/tiktok/callback` | `TIKTOK_CLIENT_KEY`, `TIKTOK_CLIENT_SECRET` |
| **Amazon** | Login with Amazon (LWA) | `https://accounts.vz.gay/api/auth/social/amazon/callback` | `AMAZON_CLIENT_ID`, `AMAZON_CLIENT_SECRET` |
| **Yahoo** | Yahoo OpenID Connect | `https://accounts.vz.gay/api/auth/social/yahoo/callback` | `YAHOO_CLIENT_ID`, `YAHOO_CLIENT_SECRET` |
| **LinkedIn** | Sign in with LinkedIn (OIDC) | `https://accounts.vz.gay/api/auth/social/linkedin/callback` | `LINKEDIN_CLIENT_ID`, `LINKEDIN_CLIENT_SECRET` |
| **LINE** | LINE Login v2.1 OIDC + PKCE | `https://accounts.vz.gay/api/auth/social/line/callback` | `LINE_CLIENT_ID`, `LINE_CLIENT_SECRET` |
| **VK / VKontakte** | VK ID OAuth 2.1 + PKCE + `device_id` | `https://accounts.vz.gay/api/auth/social/vk/callback` | `VK_CLIENT_ID` *(opsional `VK_CLIENT_SECRET`)* |
| **Yandex** | Yandex ID OAuth 2.0 | `https://accounts.vz.gay/api/auth/social/yandex/callback` | `YANDEX_CLIENT_ID`, `YANDEX_CLIENT_SECRET` |
| **Akun VZ Lama (Auth0)** | Auth0 React SPA SDK (`@auth0/auth0-react`) | `https://accounts.vz.gay/` | Publik di `[vars]` (`legacy.accounts.vz.gay`, client `PqjsixbM2v5m1x9BWakveyXx8GuXj0Im`) |

> **URL Legal Standar untuk Semua Portal Developer:**
> - **Homepage / Website URL:** `https://accounts.vz.gay`
> - **Privacy Policy URL:** `https://vz.gay/legal/privacy`
> - **Terms of Service URL:** `https://vz.gay/legal/terms`
> - **Support / Data Deletion URL:** `https://support.vz.gay`

> **Catatan Development Lokal:** Untuk pengujian di `http://localhost:3000`, Anda bisa menambahkan versi `http://localhost:3000/api/auth/social/<provider>/callback` pada dashboard penyedia dan mengisi nilainya di file `.env` lokal (jangan pernah commit `.env` ke GitHub).

---

## 1. Google OAuth 2.0

1. Buka **[Google Cloud Console — Credentials](https://console.cloud.google.com/apis/credentials)**.
2. Konfigurasikan **OAuth consent screen** (*External*, domain terotorisasi `vz.gay`, scope `openid`, `email`, `profile`, lalu publikasikan ke **In Production**).
3. Buat **OAuth client ID** → tipe **Web application**:
   - **Authorized JavaScript origins:** `https://accounts.vz.gay`
   - **Authorized redirect URIs:** `https://accounts.vz.gay/api/auth/social/google/callback`
4. Simpan secret:
```bash
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
```

---

## 2. Facebook Login (Meta for Developers)

1. Buka **[Meta for Developers](https://developers.facebook.com/apps/)** → **Create App** → use case **Authenticate and request data from users with Facebook Login** (*Sesuaikan kasus penggunaan → Login Facebook*).
2. Aktifkan permission dasar wajib:
   - **`email`** (membaca alamat email utama)
   - **`public_profile`** (otomatis aktif: membaca ID, nama depan, nama belakang)
3. **Opsional — Auto-Fill Tanggal Lahir, Gender & Kota Asal (`user_birthday`, `user_gender`, `user_hometown`, `user_location`):**
   - Worker `vzaccounts` sudah otomatis meminta field `id,name,first_name,last_name,email,birthday,gender,hometown,location` ke Meta Graph API v21.0 dan langsung meng-auto-fill kolom **`birth_date`** (`YYYY-MM-DD`), **`gender`** (`male`/`female`), serta **`birth_place`** di database `users` jika data tersebut dikembalikan oleh Facebook.
   - Di halaman **Izin dan fitur** Meta Dashboard Anda, klik **Tambahkan** pada:
     - **`user_birthday`** (tanggal lahir lengkap `MM/DD/YYYY` → otomatis dikonversi ke `YYYY-MM-DD`)
     - **`user_gender`** (jenis kelamin → otomatis mengisi `male` / `female`)
     - **`user_hometown`** atau **`user_location`** (kota asal → otomatis mengisi tempat lahir/domisili)
   - *Catatan Kebijakan Meta App Review:*
     - Permission **`email`** dan **`public_profile`** langsung berstatus *Siap untuk pengujian / Standard Access* dan bisa dipakai publik saat aplikasi **Live** tanpa perlu App Review video.
     - Permission tambahan (**`user_birthday`**, **`user_gender`**, **`user_hometown`**) langsung berfungsi untuk akun **Admin / Developer / Tester** aplikasi Anda, namun untuk pengguna publik umum Meta mewajibkan pengajuan **App Review** (*Verifikasi Bisnis & Peninjauan Aplikasi*).
     - Supaya login publik tidak pernah gagal sebelum App Review disetujui, scope default di Worker disetel aman ke `email,public_profile`. Jika Anda ingin langsung meminta izin tanggal lahir/gender/kota asal pada layar persetujuan Facebook, cukup tambahkan variabel `FACEBOOK_SCOPES`:
       ```bash
       npx wrangler secret put FACEBOOK_SCOPES
       # Isi dengan: email,public_profile,user_birthday,user_gender,user_hometown
       ```
     - *(Jangan centang `user_friends`, `user_likes`, `user_photos`, `user_posts`, atau `user_videos` karena tidak dibutuhkan untuk autentikasi dan justru memperlambat/mempersulit App Review Meta).*
4. Buka **Facebook Login → Settings** → **Valid OAuth Redirect URIs:**
   - `https://accounts.vz.gay/api/auth/social/facebook/callback`
5. Isi **App Domains** (`accounts.vz.gay`), **Privacy Policy** (`https://vz.gay/legal/privacy`), dan aktifkan **App Mode: Live**.
6. Simpan secret:
```bash
npx wrangler secret put FACEBOOK_CLIENT_ID
npx wrangler secret put FACEBOOK_CLIENT_SECRET
```

---

## 3. X / Twitter OAuth 2.0 (PKCE)

1. Buka **[X Developer Portal](https://developer.x.com/en/portal/dashboard)** → **User authentication settings**:
   - **App permissions:** `Read`
   - **Request email from users:** **ON**
   - **Type of App:** `Web App, Automated App or Bot` (*Confidential client*)
   - **Callback URI:** `https://accounts.vz.gay/api/auth/social/x/callback`
   - **Website URL:** `https://accounts.vz.gay`, **Terms:** `https://vz.gay/legal/terms`, **Privacy:** `https://vz.gay/legal/privacy`
2. Salin **OAuth 2.0 Client ID** dan **Client Secret** (bukan API Key v1.1).
3. Simpan secret:
```bash
npx wrangler secret put X_CLIENT_ID
npx wrangler secret put X_CLIENT_SECRET
```

---

## 4. GitHub OAuth App

1. Buka **[GitHub Developer Settings — OAuth Apps](https://github.com/settings/developers)** → **New OAuth App**.
2. **Homepage URL:** `https://accounts.vz.gay`
3. **Authorization callback URL:** `https://accounts.vz.gay/api/auth/social/github/callback`
4. Scope otomatis `read:user user:email` (Worker juga mengambil email primer terverifikasi dari `/user/emails` meskipun private).
5. Simpan secret:
```bash
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
```

---

## 5. Sign in with Apple (`form_post` + ES256)

Apple mewajibkan `response_mode=form_post` saat meminta `name email` (endpoint callback Worker sudah mendukung `POST application/x-www-form-urlencoded`) serta `client_secret` berbentuk JWT ES256 yang ditandatangani dengan kunci `.p8`. Worker **otomatis menandatangani JWT ES256 setiap request** memakai Web Crypto (`crypto.subtle`) sehingga Anda tidak perlu merotasi token manual setiap 6 bulan!

1. Buka **[Apple Developer — Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/identifiers/list/serviceId)** (membutuhkan akun Apple Developer Program):
   - Buat **App ID** (aktifkan capability **Sign in with Apple**).
   - Buat **Services ID** (mis. `gay.vz.accounts.web`) → inilah nilai `APPLE_CLIENT_ID`.
   - Klik **Configure** pada Sign in with Apple di Services ID:
     - **Domains and Subdomains:** `accounts.vz.gay`
     - **Return URLs:** `https://accounts.vz.gay/api/auth/social/apple/callback`
2. Buka menu **Keys** → buat key baru dengan **Sign in with Apple** aktif:
   - Catat **Key ID** (`APPLE_KEY_ID`) dan unduh file `.p8` (`APPLE_PRIVATE_KEY`).
   - Catat **Team ID** 10-karakter Anda di pojok kanan atas akun Apple Developer (`APPLE_TEAM_ID`).
3. Simpan secret ke Worker:
```bash
npx wrangler secret put APPLE_CLIENT_ID      # Services ID, mis. gay.vz.accounts.web
npx wrangler secret put APPLE_TEAM_ID        # 10-char Apple Team ID
npx wrangler secret put APPLE_KEY_ID         # 10-char Key ID
npx wrangler secret put APPLE_PRIVATE_KEY    # Isi lengkap file AuthKey_XXXX.p8
```
*(Alternatif: jika Anda men-generate JWT secret eksternal, cukup set `APPLE_CLIENT_ID` dan `APPLE_CLIENT_SECRET`.)*

---

## 6. Microsoft (Microsoft Entra / Identity Platform v2.0)

1. Buka **[Microsoft Entra Admin Center — App registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade)** → **New registration**.
2. **Name:** `VZ Account`
3. **Supported account types:** Pilih **Accounts in any organizational directory and personal Microsoft accounts** (agar akun Outlook/Hotmail/Live dan akun kerja/sekolah sama-sama bisa login).
4. **Redirect URI (Web):** `https://accounts.vz.gay/api/auth/social/microsoft/callback`
5. Di halaman app, buka **Certificates & secrets** → buat **New client secret** dan salin **Value**-nya (bukan Secret ID).
6. Pastikan permission **Microsoft Graph → `User.Read`**, **`openid`**, **`profile`**, **`email`** tersedia (default sudah aktif).
7. Simpan secret:
```bash
npx wrangler secret put MICROSOFT_CLIENT_ID      # Application (client) ID
npx wrangler secret put MICROSOFT_CLIENT_SECRET  # Client secret Value
```

---

## 7. TikTok (Login Kit v2 + PKCE)

TikTok menggunakan parameter `client_key` (bukan `client_id`), PKCE S256, dan scope `user.info.basic`. Karena TikTok tidak membagikan alamat email pada scope dasar, backend VZ Accounts otomatis membuat identitas email terisolasi berbasis `union_id`/`open_id` dan menautkannya secara aman ke `social_identities`.

1. Buka **[TikTok for Developers](https://developers.tiktok.com/apps/)** → **Create an app** (tipe **Web**).
2. Jika domain `accounts.vz.gay` belum di-deploy sehingga belum bisa merekam video demo *Production*, aktifkan tab **Sandbox** di bagian atas terlebih dahulu:
   - Pada **Basic information**: isi App icon (`1024x1024`), Category, Description, Terms (`https://vz.gay/legal/terms`), Privacy (`https://vz.gay/legal/privacy`), dan centang **Web** (`https://accounts.vz.gay`).
   - Pada **Products**, klik **Add products → Login Kit** — otomatis mengaktifkan **`user.info.basic`** dan memunculkan kolom **Web → Redirect URI**: isi `https://accounts.vz.gay/api/auth/social/tiktok/callback`.
   - *(Opsional)* Scope `user.info.profile` hanya perlu jika ingin mengambil `@username` TikTok sekaligus (atur `TIKTOK_SCOPES="user.info.basic,user.info.profile"`); jika tidak, cukup `user.info.basic` saja.
   - Daftarkan akun TikTok pribadi Anda di **Target Users**, lalu klik **Apply changes** (kunci Sandbox langsung siap dipakai tanpa video demo).
3. Setelah `accounts.vz.gay` live, verifikasi domain di **URL properties**, rekam video demo `.mp4` di Sandbox, unggah di tab **Production → App review**, lalu **Submit for review**.
4. Simpan **Client Key** dan **Client Secret**:
```bash
npx wrangler secret put TIKTOK_CLIENT_KEY
npx wrangler secret put TIKTOK_CLIENT_SECRET
```

---

## 8. Amazon (Login with Amazon)

1. Buka **[Amazon Developer Console — Login with Amazon](https://developer.amazon.com/loginwithamazon/console/site/lwa/overview.html)** → **Create a New Security Profile**.
2. Isi **Security Profile Name** (`VZ Account`), **Description**, dan **Consent Privacy Notice URL** (`https://vz.gay/legal/privacy`).
3. Buka tab **Web Settings** → klik **Edit**:
   - **Allowed Origins:** `https://accounts.vz.gay`
   - **Allowed Return URLs:** `https://accounts.vz.gay/api/auth/social/amazon/callback`
4. Salin **Client ID** dan **Client Secret** dari tab **Web Settings**, lalu simpan:
```bash
npx wrangler secret put AMAZON_CLIENT_ID
npx wrangler secret put AMAZON_CLIENT_SECRET
```

---

## 9. Yahoo OpenID Connect

1. Buka **[Yahoo Developer Network — My Apps](https://developer.yahoo.com/apps/)** → **Create an App**.
2. **Application Name:** `VZ Account`, **Application Type:** `Web Application`.
3. **Redirect URI(s):** `https://accounts.vz.gay/api/auth/social/yahoo/callback`
4. Pada **API Permissions**, centang **OpenID Connect Permissions** → **`Email`** dan **`Profile`**.
5. Salin **Client ID** dan **Client Secret**, lalu simpan:
```bash
npx wrangler secret put YAHOO_CLIENT_ID
npx wrangler secret put YAHOO_CLIENT_SECRET
```

---

## 10. LinkedIn (Sign in with LinkedIn using OpenID Connect)

1. Buka **[LinkedIn Developer Portal](https://www.linkedin.com/developers/apps)** → **Create app**.
2. Buka tab **Products** → klik **Request access** pada **Sign in with LinkedIn using OpenID Connect** (otomatis disetujui dan mengaktifkan scope `openid`, `profile`, `email`).
3. Buka tab **Auth** → **OAuth 2.0 settings → Authorized redirect URLs for your app**:
   - `https://accounts.vz.gay/api/auth/social/linkedin/callback`
4. Salin **Client ID** dan **Primary Client Secret**, lalu simpan:
```bash
npx wrangler secret put LINKEDIN_CLIENT_ID
npx wrangler secret put LINKEDIN_CLIENT_SECRET
```

---

## 11. LINE Login v2.1 (OIDC + PKCE)

1. Buka **[LINE Developers Console](https://developers.line.biz/console/)** → pilih/buat Provider → buat channel **LINE Login**.
2. Di tab **LINE Login**, tambahkan **Callback URL**:
   - `https://accounts.vz.gay/api/auth/social/line/callback`
3. Di tab **Basic settings**, buka bagian **OpenID Connect → Email address permission** → klik **Apply** agar izin scope `email` aktif (jika tidak diminta, Worker tetap bisa login via `userId` dengan fallback identitas terisolasi).
4. Ubah status channel dari *Developing* ke **Published**.
5. Salin **Channel ID** (`LINE_CLIENT_ID`) dan **Channel secret** (`LINE_CLIENT_SECRET`), lalu simpan:
```bash
npx wrangler secret put LINE_CLIENT_ID
npx wrangler secret put LINE_CLIENT_SECRET
```

---

## 12. VK / VKontakte (VK ID OAuth 2.1 + PKCE)

VK telah memigrasikan login eksternal ke **VK ID** (`id.vk.com/authorize`, `id.vk.com/oauth2/auth`, `id.vk.com/oauth2/user_info`) dengan PKCE S256 dan `device_id`.

1. Buka **[VK ID Developer Portal](https://id.vk.com/about/business/go)** → buat aplikasi **Web**.
2. Atur **Base domain:** `accounts.vz.gay`
3. Atur **Trusted Redirect URL:** `https://accounts.vz.gay/api/auth/social/vk/callback`
4. Aktifkan akses scope **`vkid.personal_info`** dan **`email`**.
5. Salin **App ID** (`VK_CLIENT_ID`) dan (opsional) **Service/Client Secret** (`VK_CLIENT_SECRET`):
```bash
npx wrangler secret put VK_CLIENT_ID
npx wrangler secret put VK_CLIENT_SECRET  # Opsional untuk PKCE public web app
```

---

## 13. Yandex ID (OAuth 2.0)

1. Buka **[Yandex OAuth Console](https://oauth.yandex.com/)** → **Create app** → pilih **For authorization of users**.
2. Pada **Permissions for accessing user data (Basic)**, centang 3 izin berikut:
   - `login:birthday` (*Access to date of birth* — otomatis mengisi tanggal lahir)
   - `login:email` (*Access to email address*)
   - `login:info` (*Access to username, first name and surname, gender* — otomatis mengisi nama, username, dan jenis kelamin)
3. Pada **Redirect URI**, masukkan:
   - `https://accounts.vz.gay/api/auth/social/yandex/callback`
   *(Pada **Suggest Hostname**, isi `https://accounts.vz.gay` tanpa wildcard `*`)*.
4. Salin **ClientID** dan **Client secret**, lalu simpan:
```bash
npx wrangler secret put YANDEX_CLIENT_ID
npx wrangler secret put YANDEX_CLIENT_SECRET
```

---

## 14. Akun VZ Lama — Auth0 React SPA SDK (`legacy.accounts.vz.gay`)

Tombol **Masuk dengan Akun VZ Lama** terintegrasi langsung dengan SDK resmi `@auth0/auth0-react` (`Auth0Provider` + `useAuth0()`):

- **Custom Domain / Tenant Domain:** `legacy.accounts.vz.gay`
- **Client ID:** `PqjsixbM2v5m1x9BWakveyXx8GuXj0Im`
- **Application Type:** `Single Page Application (SPA)` (`Token Endpoint Authentication Method: None`)
- **Allowed Callback URLs / Logout URLs / Web Origins:** `https://accounts.vz.gay/`

Setelah login di `https://legacy.accounts.vz.gay`, frontend meneruskan token ke `POST /api/auth/social/auth0/bridge` yang memverifikasi token langsung ke `https://legacy.accounts.vz.gay/userinfo`, memastikan `email_verified === true`, lalu menautkan akun ke `social_identities` (`provider = 'auth0'`).

---

## 15. Migrasi D1 (Jika `vzaccounts-db` Sudah Dibuat Sebelumnya)

Jika database `vzaccounts-db` sudah dibuat dengan skema lama sebelum penambahan seluruh 13 penyedia, jalankan SQL ini agar `CHECK` constraint pada `social_identities` diperbarui tanpa kehilangan data:

```sql
PRAGMA foreign_keys = OFF;

CREATE TABLE social_identities_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN (
    'google', 'facebook', 'x', 'github',
    'apple', 'microsoft', 'tiktok', 'amazon',
    'yahoo', 'linkedin', 'line', 'vk', 'yandex',
    'auth0'
  )),
  provider_sub TEXT NOT NULL,
  provider_email TEXT DEFAULT NULL COLLATE NOCASE,
  linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (provider, provider_sub),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

INSERT INTO social_identities_new SELECT * FROM social_identities;
DROP TABLE social_identities;
ALTER TABLE social_identities_new RENAME TO social_identities;
CREATE INDEX IF NOT EXISTS idx_social_user ON social_identities (user_id);

PRAGMA foreign_keys = ON;
```

---

## 16. Checklist Cloudflare Email Sending (`security@noreply.vz.gay`)

1. Buka **Cloudflare Dashboard → Compute → Email Service → Email Sending → Onboard Domain**.
2. Masukkan **`noreply.vz.gay`** (agar MX apex `vz.gay` di Spaceship tidak tersentuh).
3. Setujui pembuatan otomatis record MX/SPF (`cf-bounce.noreply.vz.gay`), DKIM (`cf-bounce._domainkey.noreply.vz.gay`), dan DMARC (`_dmarc.noreply.vz.gay`).
4. Tunggu status **Active / Verified**, lalu `npx wrangler deploy`.

---

## 17. Panduan Setup Kanal OTP Telepon 2FA (Gratis / Free-Tier)

> **Dokumentasi Lengkap API Nomor Telepon:** Untuk panduan lengkap seluruh 3 kategori (**OTP & Telepon Suara**, **Missed Call / Flash Call**, dan **Kirim Teks / Reverse OTP** beserta webhook & referensi endpoint pendaftaran/pemulihan/2FA), lihat **[`./phone-verification-api.md`](./phone-verification-api.md)**.

Ketiga kanal pengiriman OTP telepon di bawah ini bersifat **opsional** — Anda bebas mengaktifkan salah satu saja (misalnya Telegram saja yang 100% gratis tanpa kuota, atau ditambah WhatsApp Cloud API).

### 17.1. Telegram Bot API (`TELEGRAM_BOT_TOKEN`) — 100% Gratis Tanpa Batas

1. Buka aplikasi **Telegram** atau web **[https://t.me/BotFather](https://t.me/BotFather)** (akun resmi `@BotFather` bercentang biru).
2. Kirim perintah **`/newbot`**.
3. Masukkan nama tampilan bot, misalnya: `VZ Accounts Security`.
4. Masukkan username bot (wajib diakhiri `bot`), misalnya: `vzaccounts_otp_bot`.
5. `@BotFather` akan memberikan **HTTP API Token** (format: `1234567890:AAH...`).
6. Simpan token tersebut ke Worker:
   ```bash
   npx wrangler secret put TELEGRAM_BOT_TOKEN
   ```
   *(Pengguna yang memilih kanal Telegram di pengaturan 2FA cukup memulai chat `/start` ke bot tersebut dan memasukkan Chat ID / nomor yang terhubung).*

### 17.2. WhatsApp Cloud API (`WHATSAPP_CLOUD_TOKEN` & `WHATSAPP_PHONE_NUMBER_ID`) — Meta Free Tier

Menggunakan platform **Meta for Developers** yang sama dengan Facebook Login Anda:

1. Buka **[Meta for Developers — My Apps](https://developers.facebook.com/apps/)**.
2. Buat aplikasi tipe **Business** (atau buka aplikasi bisnis Anda) → tambahkan produk **WhatsApp** → buka menu **WhatsApp → API Setup (Pengaturan API)**.
3. Di halaman **API Setup**, Anda akan langsung melihat:
   - **Phone number ID (ID Nomor Telepon)** — deretan angka 15 digit (mis. `109876543210123`). Inilah nilai untuk **`WHATSAPP_PHONE_NUMBER_ID`**.
   - **Temporary access token** (berlaku 24 jam untuk tes awal).
4. Untuk **Token Permanen (`WHATSAPP_CLOUD_TOKEN`)** agar tidak kedaluwarsa setiap 24 jam:
   - Buka **[Meta Business Suite / Business Settings](https://business.facebook.com/settings/system-users)** → **Users → System Users**.
   - Klik **Add** → buat System User dengan peran **Admin**.
   - Klik **Add Assets** → pilih **Apps** → pilih aplikasi WhatsApp Anda → aktifkan **Full Control**.
   - Klik **Generate New Token** → pilih aplikasi Anda → pilih masa berlaku **Never (Tidak pernah kedaluwarsa)** → centang izin **`whatsapp_business_messaging`** dan **`whatsapp_business_management`** → salin tokennya.
5. Simpan kedua nilai tersebut ke Worker:
   ```bash
   npx wrangler secret put WHATSAPP_CLOUD_TOKEN
   npx wrangler secret put WHATSAPP_PHONE_NUMBER_ID
   ```

### 17.3. SMS Gateway (`SMS_GATEWAY_URL` & `SMS_GATEWAY_API_KEY`) — Webhook JSON Generik

Worker mengirim request `POST` berformat JSON (`{ "phone": "+628...", "message": "Kode verifikasi...", "key": "<SMS_GATEWAY_API_KEY>" }`) dengan header `Authorization: Bearer <SMS_GATEWAY_API_KEY>`. Anda bisa memakai salah satu layanan berikut:

- **Opsi A — Textbelt (Tanpa daftar / Free test key atau Self-Host Open Source):**
  - Web: **[https://textbelt.com/](https://textbelt.com/)** (atau repo self-host gratis di `https://github.com/typpo/textbelt`)
  - `SMS_GATEWAY_URL`: `https://textbelt.com/text`
  - `SMS_GATEWAY_API_KEY`: `textbelt` (kuota tes gratis) atau API key dari dashboard Textbelt.
- **Opsi B — Gateway Lokal Indonesia (Fonnte / Zenziva / Wablas / Nusasms) atau Custom Cloudflare Worker Relay:**
  - **Fonnte:** **[https://fonnte.com/](https://fonnte.com/)**
  - **Zenziva:** **[https://zenziva.id/](https://zenziva.id/)**
  - **Brevo Transactional SMS:** **[https://app.brevo.com/](https://app.brevo.com/)**
  - Masukkan endpoint HTTP POST JSON pilihan Anda ke `SMS_GATEWAY_URL` dan token autentikasinya ke `SMS_GATEWAY_API_KEY`:
    ```bash
    npx wrangler secret put SMS_GATEWAY_URL
    npx wrangler secret put SMS_GATEWAY_API_KEY
    ```

---

## 18. Ringkasan Semua Perintah `wrangler secret put`

```bash
# Inti keamanan & OIDC
npx wrangler secret put SESSION_SECRET
npx wrangler secret put OIDC_PRIVATE_JWK
npx wrangler secret put INTERNAL_RPC_SECRET
npx wrangler secret put TURNSTILE_SECRET_KEY

# Social Login Utama
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put FACEBOOK_CLIENT_ID
npx wrangler secret put FACEBOOK_CLIENT_SECRET
# Opsional jika ingin meminta user_birthday, user_gender, user_hometown di Facebook Login:
npx wrangler secret put FACEBOOK_SCOPES
npx wrangler secret put X_CLIENT_ID
npx wrangler secret put X_CLIENT_SECRET
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET

# Social Login Tambahan (aktifkan sesuai kebutuhan — plug & play)
npx wrangler secret put APPLE_CLIENT_ID
npx wrangler secret put APPLE_TEAM_ID
npx wrangler secret put APPLE_KEY_ID
npx wrangler secret put APPLE_PRIVATE_KEY
npx wrangler secret put MICROSOFT_CLIENT_ID
npx wrangler secret put MICROSOFT_CLIENT_SECRET
npx wrangler secret put TIKTOK_CLIENT_KEY
npx wrangler secret put TIKTOK_CLIENT_SECRET
npx wrangler secret put AMAZON_CLIENT_ID
npx wrangler secret put AMAZON_CLIENT_SECRET
npx wrangler secret put YAHOO_CLIENT_ID
npx wrangler secret put YAHOO_CLIENT_SECRET
npx wrangler secret put LINKEDIN_CLIENT_ID
npx wrangler secret put LINKEDIN_CLIENT_SECRET
npx wrangler secret put LINE_CLIENT_ID
npx wrangler secret put LINE_CLIENT_SECRET
npx wrangler secret put VK_CLIENT_ID
npx wrangler secret put VK_CLIENT_SECRET
npx wrangler secret put YANDEX_CLIENT_ID
npx wrangler secret put YANDEX_CLIENT_SECRET

# Opsional: Kanal OTP Telepon 2FA (Gratis / Free-Tier)
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put WHATSAPP_CLOUD_TOKEN
npx wrangler secret put WHATSAPP_PHONE_NUMBER_ID
npx wrangler secret put SMS_GATEWAY_URL
npx wrangler secret put SMS_GATEWAY_API_KEY
```
