# Dokumentasi Internal — VZ Accounts (`accounts.vz.gay`)

> **Catatan Internal Repo:** Folder `/docs` ini khusus untuk panduan setup dan operasional di repository GitHub. Folder ini **tidak** di-bundle ke `./dist` dan tidak tampil di UI publik `accounts.vz.gay`.

## Daftar Panduan

1. **[Panduan Setup OAuth & Social Login (`./oauth-setup.md`)](./oauth-setup.md)**
   - Utama: **Google**, **Apple**, **Microsoft**, **Facebook**
   - Tambahan (Plug & Play): **X / Twitter**, **GitHub**, **TikTok**, **Amazon**, **Yahoo**, **LinkedIn**, **LINE**, **VK / VKontakte**, **Yandex**
   - Akun VZ Lama — **Auth0 React SPA SDK** (`legacy.accounts.vz.gay`)
   - Ringkasan `wrangler secret put` & Cloudflare Email Sending (`security@noreply.vz.gay`)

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
