# Panduan Setup & Referensi API Verifikasi Nomor Telepon — `accounts.vz.gay`

> **Catatan Internal Repo:** Dokumen ini berada di `/docs` (tidak di-bundle ke `./dist` dan tidak tampil di UI publik `accounts.vz.gay`).

Dokumen ini berisi panduan setup plug-and-play, kontrak gateway/webhook, dan referensi lengkap seluruh endpoint API verifikasi nomor telepon di **VZ Accounts** (`accounts.vz.gay`) — mencakup **pendaftaran akun (VK-style)**, **pemulihan akun**, dan **verifikasi 2 langkah (2FA)**.

---

## 1. Ringkasan 3 Kategori Utama & Perbandingan Biaya

Seluruh kategori dan kanal di bawah bersifat **secret-gated**: selama secret belum dipasang di Cloudflare Workers (`npx wrangler secret put ...`), kategori atau kanal tersebut **otomatis disembunyikan sepenuhnya** dari antarmuka produksi (pendaftaran tetap berjalan mulus dengan verifikasi email).

| Kategori | Kode API | Kanal | Model Biaya | Secret Worker Wajib |
| --- | --- | --- | --- | --- |
| **1. Kode OTP (Outbound)** | `otp` | `whatsapp` | Berbayar per pesan autentikasi Meta (free tier terbatas) | `WHATSAPP_CLOUD_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID` |
| **1. Kode OTP (Outbound)** | `otp` | `telegram` | **100% Gratis** (pengguna perlu chat `/start` bot dulu) | `TELEGRAM_BOT_TOKEN` |
| **1. Kode OTP (Outbound)** | `otp` | `sms` | Berbayar per SMS (Textbelt / Zenziva / Fonnte / Brevo / dll.) | `SMS_GATEWAY_URL`, `SMS_GATEWAY_API_KEY` |
| **1. Kode OTP (Outbound)** | `otp` | `voice_call` | Berbayar per panggilan suara (Twilio / Vonage / Sinch / SIP) | `VOICE_OTP_GATEWAY_URL`, `VOICE_OTP_API_KEY` |
| **2. Missed Call (Flash Call)** | `missed_call` | `missed_call` | Hemat (~50–70% lebih murah dari SMS, mis. **Citcall** / Sinch) | `MISSED_CALL_GATEWAY_URL`, `MISSED_CALL_API_KEY` |
| **3. Kirim Teks (Reverse OTP)** | `reverse_otp` | `telegram` | **100% Gratis Tanpa Batas** (deep link bot + tombol kontak asli) | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_BOT_USERNAME`, `TELEGRAM_WEBHOOK_SECRET` |
| **3. Kirim Teks (Reverse OTP)** | `reverse_otp` | `whatsapp` | **100% Gratis** (*user-initiated service conversation* Meta) | `WHATSAPP_REVERSE_NUMBER` + (`WHATSAPP_APP_SECRET` atau `REVERSE_OTP_WEBHOOK_SECRET`) + `WHATSAPP_WEBHOOK_VERIFY_TOKEN` |
| **3. Kirim Teks (Reverse OTP)** | `reverse_otp` | `sms` | Gratis masuk jika memakai modem/SMS gateway self-hosted | `SMS_REVERSE_NUMBER`, `REVERSE_OTP_WEBHOOK_SECRET` |

> **Rekomendasi Hemat / Gratis untuk Produksi:**
> Aktifkan **Reverse OTP Telegram** dan/atau **Reverse OTP WhatsApp** terlebih dahulu karena keduanya **gratis 100%** (pengguna yang mengirim kode `VZ-XXXXXX` ke bot/nomor Anda, lalu webhook otomatis menandai nomor terverifikasi).

---

## 2. Mekanisme Deteksi Konfigurasi (`GET /api/auth/social/config`)

Frontend membaca status aktif seluruh kategori dan kanal secara dinamis dari endpoint publik ini (tanpa mengekspos nilai secret).

### Contoh Respons (Sebagian Konfigurasi Aktif di Produksi)

```json
{
  "ok": true,
  "turnstileSiteKey": "0x4AAAAAAGWaOorjmzmCqhEP",
  "turnstileRequired": true,
  "phoneChannels": {
    "whatsapp": false,
    "telegram": true,
    "sms": false,
    "anyEnabled": true,
    "simulationMode": false
  },
  "phoneVerification": {
    "otp": {
      "whatsapp": false,
      "telegram": true,
      "sms": false,
      "voiceCall": false,
      "anyEnabled": true
    },
    "missedCall": {
      "enabled": false
    },
    "reverseOtp": {
      "whatsapp": true,
      "telegram": true,
      "sms": false,
      "anyEnabled": true
    },
    "anyEnabled": true,
    "simulationMode": false
  }
}
```

**Perilaku UI otomatis:**
- Jika `phoneVerification.anyEnabled === false`, tab **Nomor Telepon** di Step 3 pendaftaran tidak dirender sama sekali (hanya Email).
- Jika hanya 1 kategori yang aktif (misalnya hanya `reverseOtp.telegram`), selector 3 kategori tidak ditampilkan dan form langsung mengarah ke **Kirim Teks (Telegram)**.
- Di produksi (`cloudflare/worker-accounts.ts`), `simulationMode` **selalu `false`** dan tidak ada `previewCode` maupun endpoint simulasi.

---

## 3. Normalisasi, Auto-Correct & Validasi Regex Internasional

Seluruh endpoint nomor telepon (frontend `PhoneNumberInput` maupun backend `validatePhoneNumber` di Worker & Express) memakai mesin validasi yang sama (`src/lib/phoneCountries.ts` + `src/lib/authCore.ts`):

| Pola Input Pengguna | Negara Terdeteksi | Hasil Normalisasi E.164 | Keterangan |
| --- | --- | --- | --- |
| `0812-3456-7890` | 🇮🇩 Indonesia (`+62`) | `+6281234567890` | Awalan `0` otomatis dihapus (gaya WA/Telegram/VK) |
| `6281234567890` | 🇮🇩 Indonesia (`+62`) | `+6281234567890` | Tidak menggandakan menjadi `+6262...` |
| `(021) 555-1234` | 🇮🇩 Indonesia (`+62`) | `+62215551234` | Telepon rumah Indonesia dengan tanda kurung |
| `+1 (415) 555-2671` | 🇺🇸 Amerika Serikat (`+1`) | `+14155552671` | Selector otomatis berpindah ke 🇺🇸 `+1` & format `(415) 555-2671` |
| `1 (415) 555-2671` | 🇺🇸 Amerika Serikat (`+1`) | `+14155552671` | Otomatis mengenali NANP tanpa tanda `+` |
| `+44 (0) 7911 123456` | 🇬🇧 Britania Raya (`+44`) | `+447911123456` | Notasi trunk `(0)` otomatis dibersihkan |
| `+49 (0) 151 23456789` | 🇩🇪 Jerman (`+49`) | `+4915123456789` | Notasi trunk `(0)` otomatis dibersihkan |
| `0065 8123 4567` | 🇸🇬 Singapura (`+65`) | `+6581234567` | Prefiks keluar internasional `00` dikonversi ke `+` |
| `8 (912) 345-67-89` *(mode RU)* | 🇷🇺 Rusia (`+7`) | `+79123456789` | Awalan trunk `8` otomatis dikonversi |
| `14155552671` *(webhook WA)* | 🇺🇸 Amerika Serikat (`+1`) | `+14155552671` | Fallback angka E.164 tanpa `+` untuk payload webhook Meta |
| `+1 (015) 555-2671` | ❌ Ditolak | — | Gagal regex NANP (kode area tidak boleh diawali `0`/`1`) |
| `08012345678` | ❌ Ditolak | — | Gagal regex seluler Indonesia (`8[1-9]...`) |

> **Catatan Penyimpanan D1 (`cloudflare/schema.sql`):**
> Kolom `users.phone_number` selalu menyimpan format E.164 bersih (`+628...`, `+1415...`), sedangkan `users.phone_channel` dibatasi ke `('telegram', 'whatsapp', 'sms')` — metode `voice_call` dan `missed_call` otomatis dipetakan ke `'sms'` saat disimpan sehingga tidak perlu migrasi tabel D1.

---

## 4. Panduan Setup Penyedia & Webhook (Plug & Play)

### 4.1. Telegram Bot API (OTP + Reverse OTP Gratis 100%)

1. Buka **[https://t.me/BotFather](https://t.me/BotFather)** → kirim `/newbot`.
2. Buat nama bot (mis. `VZ Accounts Verification`) dan username berakhiran `bot` (mis. `vzaccounts_verify_bot`).
3. Simpan secret ke Worker:
   ```bash
   npx wrangler secret put TELEGRAM_BOT_TOKEN       # Token dari @BotFather (mis. 123456789:AAH...)
   npx wrangler secret put TELEGRAM_BOT_USERNAME    # Tanpa @, mis. vzaccounts_verify_bot
   npx wrangler secret put TELEGRAM_WEBHOOK_SECRET  # String acak 32+ karakter (mis. openssl rand -hex 24)
   ```
4. Daftarkan webhook Telegram sekali saja agar Telegram mengirim pesan masuk ke Worker:
   ```bash
   curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook" \
     -H "Content-Type: application/json" \
     -d '{
       "url": "https://accounts.vz.gay/api/webhooks/phone-verify/telegram",
       "secret_token": "<TELEGRAM_WEBHOOK_SECRET>",
       "allowed_updates": ["message"]
     }'
   ```
5. **Cara kerja anti-spoofing 2 langkah (otomatis di Worker):**
   - Pengguna klik tautan `https://t.me/<bot>?start=VZ-XXXXXX` di halaman pendaftaran.
   - Bot otomatis membalas dengan tombol native Telegram **`Bagikan Nomor Telepon Saya`** (`request_contact: true`).
   - Worker memverifikasi `contact.user_id === message.from.id` (tidak bisa membagikan kontak orang lain) dan mencocokkan nomor terverifikasi Telegram dengan nomor yang didaftarkan.

---

### 4.2. Meta WhatsApp Cloud API (OTP Keluar & Reverse OTP Gratis)

1. Buka **[Meta for Developers](https://developers.facebook.com/apps/)** → aplikasi **Business** → produk **WhatsApp**.
2. **Untuk Kategori 1 (OTP Keluar):**
   - Ambil **Phone Number ID** dari **WhatsApp → API Setup** (`WHATSAPP_PHONE_NUMBER_ID`).
   - Buat **Permanent System User Token** di **Meta Business Settings → System Users** dengan izin `whatsapp_business_messaging` & `whatsapp_business_management` (`WHATSAPP_CLOUD_TOKEN`).
3. **Untuk Kategori 3 (Reverse OTP — Gratis Pesan Masuk):**
   - Catat nomor WhatsApp bisnis Anda dalam format E.164 (`WHATSAPP_REVERSE_NUMBER`, mis. `+6281100008899`).
   - Ambil **App Secret** dari **App Settings → Basic** (`WHATSAPP_APP_SECRET`) — Worker memverifikasi header `X-Hub-Signature-256` (HMAC-SHA256) pada setiap webhook Meta.
   - Buat token verifikasi webhook acak (`WHATSAPP_WEBHOOK_VERIFY_TOKEN`).
   - Simpan secret:
     ```bash
     npx wrangler secret put WHATSAPP_REVERSE_NUMBER
     npx wrangler secret put WHATSAPP_APP_SECRET
     npx wrangler secret put WHATSAPP_WEBHOOK_VERIFY_TOKEN
     # Opsional jika ingin juga mengaktifkan OTP keluar:
     npx wrangler secret put WHATSAPP_CLOUD_TOKEN
     npx wrangler secret put WHATSAPP_PHONE_NUMBER_ID
     ```
   - Di Meta Dashboard → **WhatsApp → Configuration → Webhook**:
     - **Callback URL:** `https://accounts.vz.gay/api/webhooks/phone-verify/whatsapp`
     - **Verify Token:** isi sama persis dengan `WHATSAPP_WEBHOOK_VERIFY_TOKEN`
     - Klik **Verify and Save**, lalu **Subscribe** ke field **`messages`**.

---

### 4.3. SMS Gateway (OTP Keluar & Inbound SMS Reverse OTP)

- **OTP Keluar (`SMS_GATEWAY_URL` & `SMS_GATEWAY_API_KEY`):**
  Worker mengirim HTTP `POST` JSON ke `SMS_GATEWAY_URL`:
  ```json
  // Header: Authorization: Bearer <SMS_GATEWAY_API_KEY>
  {
    "phone": "+6281234567890",
    "message": "Kode verifikasi Akun VZ Anda: 482910. Berlaku 10 menit. Jangan bagikan kode ini kepada siapa pun.",
    "key": "<SMS_GATEWAY_API_KEY>"
  }
  ```
- **Inbound SMS Reverse OTP (`SMS_REVERSE_NUMBER` & `REVERSE_OTP_WEBHOOK_SECRET`):**
  Arahkan webhook SMS masuk dari gateway/modem Android Anda (mis. Traccar SMS Gateway, Android SMS Forwarder, atau Twilio Inbound SMS relay) ke `POST https://accounts.vz.gay/api/webhooks/phone-verify/sms` dengan header `Authorization: Bearer <REVERSE_OTP_WEBHOOK_SECRET>` atau `X-Webhook-Secret: <REVERSE_OTP_WEBHOOK_SECRET>`.

---

### 4.4. Voice Call OTP Gateway (`VOICE_OTP_GATEWAY_URL` & `VOICE_OTP_API_KEY`)

Worker mengirim HTTP `POST` JSON (wajib `https://` publik) ke endpoint gateway suara Anda (bisa berupa Cloudflare Worker adapter ke Twilio Voice, Vonage Voice, Sinch, atau SIP/TTS server):

```json
// POST <VOICE_OTP_GATEWAY_URL>
// Authorization: Bearer <VOICE_OTP_API_KEY>
// Content-Type: application/json
{
  "phone": "+6281234567890",
  "code": "482910",
  "language": "id-ID",
  "spoken_text": "Kode verifikasi Akun VZ Anda adalah 4 8 2 9 1 0. Sekali lagi, 4 8 2 9 1 0."
}
```

Gateway cukup merespons HTTP `2xx` jika panggilan suara berhasil dijadwalkan.

---

### 4.5. Missed Call / Flash Call Gateway (`MISSED_CALL_GATEWAY_URL` & `MISSED_CALL_API_KEY`)

Worker mengirim HTTP `POST` JSON (wajib `https://` publik) ke endpoint gateway missed call Anda (mis. **Citcall** atau Cloudflare Worker adapter ke Citcall / Sinch Flash Call):

**Request dari VZ Accounts ke Gateway Anda:**
```json
// POST <MISSED_CALL_GATEWAY_URL>
// Authorization: Bearer <MISSED_CALL_API_KEY>
// Content-Type: application/json
{
  "phone": "+6281234567890",
  "msisdn": "6281234567890",
  "gateway": "missed_call"
}
```

**Response JSON yang dikenali otomatis oleh VZ Accounts (pilih salah satu format field):**
```json
{
  "caller_id": "+622150988827",
  "expected_digits": "8827"
}
```
*(Worker otomatis mengenali field `expected_digits`, `expectedDigits`, `token` [format Citcall], `code`, `caller_id`, atau `callerId`. Jika gateway hanya mengembalikan `caller_id` penuh seperti `"+622150988827"` atau `token` Citcall, Worker otomatis mengambil 4 digit terakhir sebagai kode rahasia yang di-hash di KV dan menampilkan `maskedCallerPrefix` seperti `"+62215098••••"` kepada pengguna).*

---

## 5. Referensi Lengkap Endpoint API

Base URL produksi: **`https://accounts.vz.gay`**

### 5.1. Pendaftaran — Kategori 1: OTP & Telepon Suara

#### `POST /api/auth/register/phone-otp/send`
Mengirim kode OTP 6 digit lewat WhatsApp, Telegram, SMS, atau Telepon Suara.

- **Rate Limit:** 5 permintaan / 10 menit per IP dan per nomor telepon.
- **Turnstile:** Wajib jika `TURNSTILE_SECRET_KEY` terpasang.
- **TTL Kode:** 10 menit (`600s`), maks. 5 percobaan salah.

**Request Body:**
```json
{
  "phone": "+6281234567890",
  "channel": "whatsapp",
  "turnstileToken": "0.xxxx..."
}
```
*(Nilai `channel`: `"whatsapp"` | `"telegram"` | `"sms"` | `"voice_call"`).*

**Response `200 OK`:**
```json
{
  "ok": true,
  "phone": "+6281234567890",
  "channel": "whatsapp"
}
```

#### `POST /api/auth/register/phone-otp/verify`
Memverifikasi kode OTP 6 digit dan menerbitkan `verificationToken` (berlaku 30 menit) untuk menyelesaikan pendaftaran di `POST /api/auth/register/complete`.

**Request Body:**
```json
{
  "phone": "+6281234567890",
  "code": "482910"
}
```

**Response `200 OK`:**
```json
{
  "ok": true,
  "verificationToken": "tok_xxxx...",
  "emailVerificationToken": "tok_xxxx...",
  "contactType": "phone",
  "phone": "+6281234567890",
  "channel": "whatsapp",
  "recoveryPhrasePreview": ["kata1", "kata2", "..."],
  "recoveryChallengeIndices": [1, 5, 10]
}
```

---

### 5.2. Pendaftaran — Kategori 2: Missed Call (Flash Call)

#### `POST /api/auth/register/phone-missed-call/send`
Memicu panggilan missed call ke nomor pengguna (tidak perlu diangkat).

- **Rate Limit:** 5 permintaan / 10 menit per IP dan per nomor telepon.
- **TTL Kode:** 5 menit (`300s`), maks. 5 percobaan salah.

**Request Body:**
```json
{
  "phone": "+6281234567890",
  "turnstileToken": "0.xxxx..."
}
```

**Response `200 OK`:**
```json
{
  "ok": true,
  "phone": "+6281234567890",
  "digitsLength": 4,
  "maskedCallerPrefix": "+62215098••••"
}
```

#### `POST /api/auth/register/phone-missed-call/verify`
Memverifikasi 4–6 digit terakhir nomor pemanggil missed call.

**Request Body:**
```json
{
  "phone": "+6281234567890",
  "code": "8827"
}
```

**Response `200 OK`:** Sama dengan `/api/auth/register/phone-otp/verify` (menerbitkan `verificationToken` + pratinjau 12 kata pemulihan).

---

### 5.3. Pendaftaran — Kategori 3: Kirim Teks (Reverse OTP)

#### `POST /api/auth/register/phone-reverse/start`
Membuat sesi verifikasi Reverse OTP dan mengembalikan kode `VZ-XXXXXX` serta deep link 1-klik (`wa.me`, `t.me/<bot>?start=`, atau `sms:`).

- **Rate Limit:** 6 permintaan / 10 menit per IP dan per nomor telepon.
- **TTL Sesi:** 10 menit (`600s`).

**Request Body:**
```json
{
  "phone": "+6281234567890",
  "channel": "telegram",
  "turnstileToken": "0.xxxx..."
}
```
*(Nilai `channel`: `"whatsapp"` | `"telegram"` | `"sms"`).*

**Response `200 OK`:**
```json
{
  "ok": true,
  "sessionId": "sess_xxxx...",
  "code": "VZ-572882",
  "channel": "telegram",
  "destination": "@vzaccounts_verify_bot",
  "deepLink": "https://t.me/vzaccounts_verify_bot?start=VZ-572882",
  "expiresInSeconds": 600
}
```

#### `POST /api/auth/register/phone-reverse/status`
Dipanggil secara polling (tiap ~3,5 detik di UI) atau manual oleh tombol **Saya sudah kirim — Cek Verifikasi**.

**Request Body:**
```json
{
  "sessionId": "sess_xxxx..."
}
```

**Response `200 OK` (menunggu pesan masuk):**
```json
{
  "ok": true,
  "status": "pending"
}
```

**Response `200 OK` (terverifikasi oleh webhook):**
```json
{
  "ok": true,
  "status": "verified",
  "verificationToken": "tok_xxxx...",
  "emailVerificationToken": "tok_xxxx...",
  "contactType": "phone",
  "phone": "+6281234567890",
  "channel": "telegram",
  "recoveryPhrasePreview": ["kata1", "kata2", "..."],
  "recoveryChallengeIndices": [0, 4, 9]
}
```

---

### 5.4. Webhook Masuk Reverse OTP

#### `GET /api/webhooks/phone-verify/whatsapp`
Handshake verifikasi webhook Meta (`?hub.mode=subscribe&hub.verify_token=...&hub.challenge=...`). Mengembalikan `200 text/plain` berisi `hub.challenge` jika token cocok.

#### `POST /api/webhooks/phone-verify/whatsapp`
Menerima notifikasi pesan teks dari WhatsApp Cloud API.
- **Autentikasi Header:** `X-Hub-Signature-256: sha256=<HMAC_SHA256_HEX>` (menggunakan `WHATSAPP_APP_SECRET`) atau `Authorization: Bearer <REVERSE_OTP_WEBHOOK_SECRET>`.
- **Verifikasi:** Mengekstrak kode `VZ-XXXXXX` dari `entry[].changes[].value.messages[].text.body`, menormalisasi nomor pengirim `msg.from`, lalu mencocokkan keduanya dengan sesi Reverse OTP di KV.

#### `POST /api/webhooks/phone-verify/telegram`
Menerima update Bot API dari Telegram.
- **Autentikasi Header:** `X-Telegram-Bot-Api-Secret-Token: <TELEGRAM_WEBHOOK_SECRET>`.
- **Verifikasi 2 Langkah:**
  1. Pesan `/start VZ-XXXXXX` (atau `VZ-XXXXXX`) → bot membalas tombol `request_contact: true`.
  2. Kontak dibagikan → Worker memastikan `contact.user_id === from.id` dan nomor kontak cocok dengan nomor sesi.

#### `POST /api/webhooks/phone-verify/sms`
Menerima penerusan SMS masuk dari gateway SMS Anda.
- **Autentikasi Header:** `Authorization: Bearer <REVERSE_OTP_WEBHOOK_SECRET>` atau `X-Webhook-Secret: <REVERSE_OTP_WEBHOOK_SECRET>`.
- **Payload JSON yang diterima:**
  ```json
  {
    "from": "+6281234567890",
    "text": "VZ-572882"
  }
  ```
  *(Mendukung alias field `from`/`sender`/`phone` dan `text`/`message`/`body`).*

---

### 5.5. Pemulihan Akun via Nomor Telepon

Seluruh alur pemulihan telepon otomatis mendeteksi kanal yang sebelumnya pernah diverifikasi pengguna.

| Method & Endpoint | Body Utama | Fungsi & Respons Utama |
| --- | --- | --- |
| `POST /api/auth/recover/phone/lookup` | `{ "phone": "+62812..." }` | Mencari akun terverifikasi; mengembalikan `normalizedPhone`, `maskedPhone`, `verifiedChannel`, `recommendedChannel`, `activeChannels`. |
| `POST /api/auth/recover/phone/send` | `{ "phone": "+62812...", "channel": "whatsapp" }` | Mengirim OTP pemulihan 6 digit (TTL 10 menit, maks. 5/10 menit). |
| `POST /api/auth/recover/phone/verify` | `{ "phone": "+62812...", "code": "123456" }` | Memverifikasi OTP, membuat sesi login (`Set-Cookie` + `token`), serta menerbitkan `resetToken` (TTL 10 menit). |
| `POST /api/auth/recover/phone/reset-password` | `{ "resetToken": "...", "newPassword": "..." }` | Mengganti kata sandi akun memakai `resetToken` sekali pakai. |

---

### 5.6. Pengaturan Keamanan & 2FA Nomor Telepon (Sesi Login Aktif)

Membutuhkan cookie sesi / `Authorization: Bearer <sessionToken>` dan validasi same-origin (`Origin`/`Referer` cocok dengan `accounts.vz.gay`).

| Method & Endpoint | Body Utama | Fungsi |
| --- | --- | --- |
| `POST /api/account/security/phone/send` | `{ "phone": "+62812...", "channel": "whatsapp" }` | Mengirim OTP 6 digit untuk menautkan nomor telepon ke akun aktif. |
| `POST /api/account/security/phone/confirm` | `{ "code": "123456" }` | Mengonfirmasi OTP, menyimpan `phone_number` + `phone_verified = 1`, dan mengaktifkan metode 2FA `phone_otp`. |
| `DELETE /api/account/security/phone` | — | Menghapus nomor telepon dan menonaktifkan metode 2FA `phone_otp` dari akun. |

---

## 6. Daftar Kode Error Standar

| Kode Error | HTTP | Arti |
| --- | --- | --- |
| `INVALID_PHONE` | `400` | Nomor telepon tidak sesuai pola regex negara / format E.164 |
| `INVALID_CODE` | `400` | Kode OTP / digit missed call salah atau format tidak valid |
| `CODE_EXPIRED` | `400` | Kode OTP atau sesi missed call sudah kedaluwarsa |
| `REVERSE_OTP_PENDING` | `200` *(status)* | Pesan Reverse OTP belum masuk ke webhook |
| `REVERSE_OTP_EXPIRED` | `404` | Sesi Reverse OTP sudah kedaluwarsa (>10 menit) |
| `UNAUTHORIZED` | `401` | Signature/secret webhook atau sesi login tidak valid |
| `BOT_CHECK_FAILED` | `403` | Verifikasi Cloudflare Turnstile gagal atau tidak dikirim |
| `PHONE_ALREADY_REGISTERED` | `409` | Nomor telepon sudah terverifikasi pada Akun VZ lain |
| `RATE_LIMITED` | `429` | Terlalu banyak permintaan dalam 10 menit terakhir |
| `TOO_MANY_ATTEMPTS` | `429` | Percobaan salah melebihi batas (5×) — kode dihapus otomatis |
| `CHANNEL_NOT_CONFIGURED` | `503` | Secret untuk kategori/kanal yang diminta belum dipasang |
| `PHONE_DELIVERY_FAILED` | `503` | Gateway WhatsApp / Telegram / SMS / Voice gagal merespons |
| `MISSED_CALL_FAILED` | `503` | Gateway Missed Call gagal menjadwalkan panggilan |

---

## 7. Ringkasan Perintah `wrangler secret put`

Aktifkan hanya kategori dan kanal yang ingin Anda jalankan di produksi:

```bash
# === Kategori 1: Kode OTP Keluar (WhatsApp, Telegram, SMS, Telepon Suara) ===
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put WHATSAPP_CLOUD_TOKEN
npx wrangler secret put WHATSAPP_PHONE_NUMBER_ID
npx wrangler secret put SMS_GATEWAY_URL
npx wrangler secret put SMS_GATEWAY_API_KEY
npx wrangler secret put VOICE_OTP_GATEWAY_URL
npx wrangler secret put VOICE_OTP_API_KEY

# === Kategori 2: Missed Call / Flash Call (mis. Citcall / Sinch) ===
npx wrangler secret put MISSED_CALL_GATEWAY_URL
npx wrangler secret put MISSED_CALL_API_KEY

# === Kategori 3: Kirim Teks / Reverse OTP (Gratis di Telegram & WhatsApp) ===
npx wrangler secret put TELEGRAM_BOT_USERNAME
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put WHATSAPP_REVERSE_NUMBER
npx wrangler secret put WHATSAPP_APP_SECRET
npx wrangler secret put WHATSAPP_WEBHOOK_VERIFY_TOKEN
npx wrangler secret put SMS_REVERSE_NUMBER
npx wrangler secret put REVERSE_OTP_WEBHOOK_SECRET
```

### Pengujian Cepat Webhook Setelah Deploy

```bash
# 1. Cek kategori & kanal mana saja yang terdeteksi aktif
curl -s https://accounts.vz.gay/api/auth/social/config | jq '.phoneVerification'

# 2. Tes handshake WhatsApp Webhook (harus mengembalikan "test_challenge_123")
curl -i "https://accounts.vz.gay/api/webhooks/phone-verify/whatsapp?hub.mode=subscribe&hub.verify_token=<WHATSAPP_WEBHOOK_VERIFY_TOKEN>&hub.challenge=test_challenge_123"

# 3. Tes status webhook Telegram
curl -s "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/getWebhookInfo" | jq
```
