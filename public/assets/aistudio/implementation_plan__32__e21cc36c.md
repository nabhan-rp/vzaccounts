# VZ Shares — Cloudflare Deployment Guide, SEO & Brand Disambiguation, AI Discovery, SSO Hardening, and Cross-Platform PWA

This plan upgrades VZ Shares (`shares.vz.gay`) into a search-discoverable, AI-crawler-ready, installable cross-platform Progressive Web App with strict production single sign-on security and a private, repository-only Cloudflare deployment handbook that never appears in the public interface.

## User Review & Critical Decisions

> [!IMPORTANT]
> Your three architectural choices from the clarification step have been locked in as the guiding specification for this release, ensuring complete alignment between search visibility, account security, and native device integration.

- **SEO Direction (Confirmed)**: Prioritize **Brand VZ Shares + Programmatic Mirror Pages + Raster PNG OpenGraph + Brand Disambiguation + `.vz*` Ecosystem Compatibility**, positioning `shares.vz.gay` cleanly under PT Galeri Langkah Bahagia Yuwana (`galbay`) and distinguishing VZ Shares across all search snippets.
- **SSO Security Posture (Confirmed)**: Enforce **Strict OIDC in Production, Sandbox Strictly Local Preview Only** — locking production and custom preview domains exclusively to verified VZ Accounts OIDC sessions while permitting local workspace preview sign-in only in isolated local development environments.
- **PWA Capability Scope (Confirmed)**: Deliver **Full PWA + Offline Shell + OS Share Target File Receiving**, enabling one-tap home-screen/desktop installation across Android, iOS, Windows, and macOS plus direct file sharing from the operating system share sheet into the parallel uploader.

---

## 1. Overview & Core Concept

- **What It Does**:
  1. **Private Infrastructure Runbook (Repo-Only)**: Adds an internal Cloudflare deployment guide stored strictly inside the project repository for operator provisioning (databases, caches, temporary transit storage, queues, durable objects, containers, service bindings, secrets, and `npm run cf:build` deployment) with zero exposure in any public web route or UI component.
  2. **Comprehensive SEO & Brand Disambiguation**: Adds dynamic raster PNG social preview cards (`1200x630`), programmatic category and per-host pages across the 841+ mirror catalog, complete bilingual (`id`/`en`/`x-default`) canonical and `hreflang` metadata, `sitemap.xml`, `robots.txt`, `noindex` protection on private share slugs and APIs, and structured Schema.org graphs connecting VZ Shares to the `vz.gay` SaaS ecosystem and `.vz*` package compatibility.
  3. **Full AI Crawler Endpoints**: Exposes clean machine-readable summaries at `/llms`, `/llms.txt`, `/llms-full`, `/llms-full.txt`, `/llvm`, `/llvm.txt`, `/llvm-full`, and `/llvm-full.txt` so AI search engines and developer agents parse accurate platform limits, `.vz*` protection rules, and public REST API specifications.
  4. **VZ Accounts SSO Security Audit & Remediation**: Audits and hardens every authentication, session, callback, and account endpoint—validating OIDC `nonce` and ID tokens, enforcing single-use state consumption, closing cross-site request forgery gaps on mutations, preventing isolate-level secret drift, and eliminating open-redirect or sandbox bypass paths.
  5. **Multi-OS, Multi-Browser PWA**: Ships a full Web App Manifest, dedicated standard and maskable PNG icons (including `180x180` iOS Safari Apple Touch Icon), an install button tailored for both Chromium prompt browsers and iOS Safari instructions, an offline fallback shell and connectivity banner, and OS-level Share Target plus `.vz*` file-handler integration.
- **Target Audience / Persona**: Software distributors, release engineers, VZ Desk creators sharing protected `.vz*` packages, mobile/desktop end users installing VZ Shares as a lightweight utility app, and search/AI indexing bots.
- **Key Value**: Transforms VZ Shares from a browser-only web tool into a production-hardened, search-dominant, natively shareable web application across desktop and mobile operating systems without exposing any internal server architecture to end users.

---

## 2. User Experience & Visual Design

- **Key User Flows**:
  1. **Programmatic Mirror Discovery (Search → Mirror Page → Upload)**: A visitor landing from search on a mirror category or individual host detail page sees real host specs (max size, retention duration, anonymity, direct CORS vs. relay routing, `.vz*` extension compatibility) alongside a direct action button that opens the uploader pre-configured for that host.
  2. **OS Share Sheet → Upload Workbench (PWA Share Target)**: After installing VZ Shares on Android, Windows, macOS, or compatible desktop browsers, a user shares a file from their native file manager or another app to **VZ Shares**. The Service Worker intercepts the shared multipart payload cleanly, hands the file directly into the Upload Workbench dropzone, runs `.vz*` compatibility inspection if applicable, and prepares instant multi-mirror distribution.
  3. **Cross-Browser Install & Offline Resilience**:
     - On Chromium desktop/Android/Edge, users see a clean single-line install button in the workspace header/action area that disappears once running in standalone app mode.
     - On iOS/iPadOS Safari (where native prompt events do not fire), tapping the install button opens a focused dialog showing exact Safari **Share → Add to Home Screen** steps.
     - When network connectivity drops, an unobtrusive bottom banner notifies the user that cached shell navigation is active, and uncached navigations gracefully render a branded offline screen with a retry control.
- **Visual Identity & Theme**:
  - *Aesthetic Direction*: High-trust utilitarian developer infrastructure — crisp hairline boundaries, quiet editorial spacing, zero decorative clutter, and strict bilingual clarity (`ID` / `EN`).
  - *Color Palette & Mood*: Preserves the dual light/dark neutral canvas (`--background` deep slate `#0F172A` in dark mode and crisp `#FFFFFF` in light mode) using the 60-30-10 rule: 60% neutral background canvas, 30% subdued structural card surfaces with 1px hairline borders, and 10% primary electric blue (`#2563EB`) concentrated on primary CTAs and active states. Semantic emerald, amber, and crimson are paired with explicit text labels for mirror status and security checks.
  - *Typography & Hierarchy*: Retains `Plus Jakarta Sans` for crisp display headings, `DM Sans` for scannable interface prose (15px–16px body, 12px–13px muted metadata), and `JetBrains Mono` with `tabular-nums` strictly for file sizes, throughput/retention figures, API paths, and short URLs. Headlines enforce balanced wrapping (`text-wrap: balance`) so display titles never leave single-word orphans.
  - *Component Styling & Layout*: Single-level card elevation across programmatic mirror pages and share cards (zero nested card-within-card boxes, zero thick left accent borders). Static mirror attributes (e.g., retention window, max upload cap, anonymous support) render as clean unboxed inline text separated by middots (`·`), reserving button/segmented styling strictly for interactive filters and actions. Top header adheres to the single-row three-zone contract (brand mark, 4 single-line navigation links, and compact action zone including install/sign-in triggers).
- **Interactive Feedback & Motion**:
  - Smooth compositor-only (`transform`, `opacity`) transitions settling within 200ms (`cubic-bezier(0.16, 1, 0.3, 1)`), respecting `prefers-reduced-motion`.
  - Immediate interactive states for offline detection, shared-file handoff progress, iOS install modal open/close, and real-time search/pagination on category mirror directories.

---

## 3. Key Product Decisions & Trade-Offs

- **Decision 1: Private Repository-Only Cloudflare Deployment Guide**
  - *Chosen Approach*: Author a dedicated internal deployment handbook stored strictly at the repository root outside all web-served directories, excluded from public navigation, sitemaps, AI crawler feeds, and HTML metadata.
  - *Why*: Satisfies operational deployment needs for Cloudflare Workers (`npm run cf:build`), storage bindings, queues, durable objects, containers, service bindings, and DNS routing while strictly honoring the rule that no internal server mechanics appear anywhere in the deployed website UI.
  - *Alternatives Considered*: Publishing a "Self-Host / DevOps" tab in the public documentation center — rejected because internal infrastructure details must never be exposed on the live public web interface.

- **Decision 2: Pure TypeScript Raster PNG OpenGraph Cards + Programmatic Mirror SEO**
  - *Chosen Approach*: Generate dynamic `1200x630` **PNG** images on the edge (zero native canvas/Wasm binary bloat for Workers compatibility) tailored per route—main brand, mirror category/host detail, and `.vz*` ecosystem compatibility—paired with dynamic `sitemap.xml`, `robots.txt`, `hreflang`, `X-Robots-Tag: noindex, nofollow` on `/s/*` user share links and `/api/*`, and rich Schema.org `@graph` structured data (`Organization`, `WebSite`, `WebApplication`, `BreadcrumbList`, `FAQPage`).
  - *Why*: Major messaging and social platforms (WhatsApp, Telegram, Discord, X, LinkedIn, Slack) ignore or fail to render SVG `og:image` previews. A lightweight pure-TypeScript PNG renderer guarantees crisp `image/png` cards within Cloudflare Worker CPU and bundle limits, while programmatic pages capture long-tail searches for specific hosts and `.vz*` file compatibility.
  - *Alternatives Considered*: Static single PNG fallback or SVG OpenGraph cards — rejected because SVG cards break social sharing previews and static images lose host-specific SEO context.

- **Decision 3: Complete Dual-Format AI Crawler Matrix (`/llms*` & `/llvm*`)**
  - *Chosen Approach*: Serve structured, canonical plain-text/markdown documents across all eight requested endpoints (`/llms`, `/llms.txt`, `/llms-full`, `/llms-full.txt`, `/llvm`, `/llvm.txt`, `/llvm-full`, `/llvm-full.txt`) using concise summary mode for the base endpoints and exhaustive catalog, `.vz*` policy matrix, retention breakdown, and public REST API schemas for `-full` variants—strictly omitting any private server/infrastructure internals.
  - *Why*: Ensures both standard LLM crawlers expecting `/llms.txt` and clients/agents querying extensionless or `/llvm*` aliases receive authoritative, hallucination-free product data matching the VZ ecosystem standard.
  - *Alternatives Considered*: Only serving `/llms.txt` — rejected because both `-full` and `llvm` variants were explicitly required for full crawler parity.

- **Decision 4: Strict Production OIDC SSO & Local-Only Preview Sandbox**
  - *Chosen Approach*: Enforce full OIDC cryptographic verification in production—validating state single-use consumption, ID token issuer/audience/nonce claims, strict canonical `APP_URL` redirect URIs, hardened cookie clearing on all error paths, strict origin/fetch-metadata validation on cookie-authenticated mutations, and safe relative redirect sanitization—while locking the local sandbox login strictly behind non-production local environments where no OIDC client secret exists and the host is neither `*.vz.gay` nor `*.workers.dev`.
  - *Why*: Eliminates isolate secret mismatch, replayable authorization states, CSRF on missing `Origin` headers, and accidental sandbox activation on deployed preview or production URLs while keeping local preview friction-free during development.
  - *Alternatives Considered*: Leaving fallback secret generation active in production isolates or disabling local preview completely — rejected due to cross-isolate session drops and broken local preview usability.

- **Decision 5: Native App Router PWA + Lightweight Offline Shell + OS Share Target**
  - *Chosen Approach*: Use Next.js native manifest support combined with a custom lightweight Service Worker (pre-caching static app-shell assets and offline page, network-first navigation with offline fallback, zero stale mutation caching, and a `POST` Share Target handler storing incoming OS-shared files briefly in browser Cache/IndexedDB storage before redirecting cleanly into the Upload Workbench), alongside custom crisp raster PNG icons (`192x192`, `512x512`, `512x512` maskable with 15% safe-zone padding, and `180x180` Apple Touch Icon).
  - *Why*: Avoids deprecated `next-pwa` build issues and heavy bundler overrides on `@opennextjs/cloudflare` while delivering true multi-OS installability, reliable offline navigation, and seamless OS Share Sheet file handoff across Windows, macOS, Android, and iOS.
  - *Alternatives Considered*: Manifest-only installability without a Service Worker — rejected because it cannot provide offline shell fallback or intercept OS `share_target` multipart file payloads.

---

## 4. Technical Architecture & Data Strategy *(Technical Reference)*

### Architecture & Component Diagram

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                         DISCOVERY & AI CRAWLERS                           │
│  robots.txt · sitemap.xml · /llms(.txt) · /llms-full(.txt) · /llvm*(.txt) │
│  Programmatic Mirror Pages (/hosts, category & detail routes) + JSON-LD   │
│  Dynamic 1200x630 Raster PNG OpenGraph Cards (Edge PNG Generator)         │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │
┌───────────────────────────────▼───────────────────────────────────────────┐
│                      EDGE SECURITY & ROUTING LAYER                        │
│  • X-Robots-Tag: noindex, nofollow on /s/* and /api/*                     │
│  • Strict Same-Origin & Sec-Fetch-Site CSRF Guard on Cookie Mutations     │
│  • Safe Relative Return-Path Validation (Blocks Open Redirects)           │
└───────┬───────────────────────────────────────────────────────┬───────────┘
        │                                                       │
┌───────▼───────────────────────────────────┐   ┌───────────────▼───────────┐
│        HARDENED VZ ACCOUNTS SSO           │   │   CROSS-PLATFORM PWA UI   │
│  • Canonical APP_URL Callback Enforcement │   │  • Web App Manifest +     │
│  • Single-Use OIDC State (Edge KV)        │   │    Maskable & iOS PNGs    │
│  • ID Token & Nonce Verification (JWKS)   │   │  • Service Worker Shell   │
│  • Production Rejects Sandbox Login;      │   │  • Share Target POST      │
│    Sandbox Restricted Strictly Local Dev  │   │    -> IndexedDB -> Upload │
│  • Per-Account Scoped Token & Vault Auth  │   │  • Install & Offline UI   │
└───────────────────────────────────────────┘   └───────────────────────────┘
```

### Data Model & State

- **OIDC & Session State**: Ephemeral transaction payload (`state`, `nonce`, `codeVerifier`, `returnTo`) stored in encrypted `HttpOnly` cookie and cross-checked with single-use state markers on the edge cache so callbacks cannot be replayed. Production sessions bind strictly to a configured session secret and verified VZ Accounts `sub` identifier; local sandbox sessions generate distinct per-email identifiers and never activate on deployed origins.
- **PWA Share Handoff Store**: When an OS shares files to the PWA Share Target endpoint, the Service Worker extracts the `FormData` file blobs, writes them into a dedicated temporary browser IndexedDB handoff queue keyed by a short handoff ID, and redirects the standalone window cleanly to the home uploader, which hydrates the files immediately into the queue and clears the temporary entry.
- **Programmatic SEO Mirror Metadata**: Derived directly from the unified 841+ mirror catalog, mapping categories, max sizes, retention windows, anonymous capability, CORS/direct upload readiness, and `.vz*` package compatibility into static/SSR-ready metadata and Schema.org structured graphs without duplicating static copy.

### Interactive Component & State Mapping

- **Header Install Control (`PWAInstallButton`)**: Listens for `beforeinstallprompt`, checks standalone display mode, renders an explicit install trigger on installable browsers or an iOS Safari guide modal trigger on iOS devices, and stays hidden once installed.
- **Connectivity Banner (`OfflineIndicator`)**: Subscribes to browser `online`/`offline` events and renders a non-intrusive notice only when offline, paired with Service Worker offline navigation fallback.
- **Share Target & File Handler Hydration (`UploadWorkbench`)**: Reads pending OS-shared files (from Share Target handoff ID or `window.launchQueue` file handlers for `.vz*` packages), populates the upload queue, runs automatic `.vz*` protection checks, and triggers real toast/status updates.
- **Programmatic Mirror Category & Detail Views**: Filterable category tabs, tabular metric summaries, and a direct `"Use This Mirror"` action linking straight into the Upload Workbench with that mirror pre-selected.

### Key Safeguards & Sequences (Security & Verification Plan)

- **Strict Server-Side Token & Secret Isolation**: Private OIDC client secrets, signing keys, and encrypted mirror vault credentials stay strictly in server runtime variables, never appearing in browser bundles or public documentation.
- **Authenticated Mutations & Cross-Site Protection**: All cookie-authenticated actions enforce matching origin or browser fetch-site verification alongside single-use OIDC state/nonce verification and validated relative redirects.
- **Verified Production Sandbox Lockout**: Automated HTTP proof checks and unit tests will confirm that production/deployed hostnames reject sandbox workspace sign-in (`403`), reject replayed or missing-nonce OIDC callbacks, enforce CSRF origin checks, and allow sandbox login exclusively under local non-production conditions.
