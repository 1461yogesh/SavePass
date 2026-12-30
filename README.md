# 🔐 SavePass — Zero-Knowledge Password Manager

> A futuristic, zero-knowledge password manager where every credential, note, and 2FA secret is encrypted client-side in your browser before it ever reaches the server.

## 📌 About

**SavePass** is a lightweight, zero-build password manager built with pure **HTML5, CSS3, Vanilla JavaScript (ES Modules)**, the **Web Crypto API**, and **Supabase**. It uses a **unified `/dashboard/` vault shell** so your non-extractable encryption key stays strictly in browser memory across unlocking, browsing, TOTP generation, health audits, and settings — never touching `localStorage`, `sessionStorage`, or the server.

## ✨ Key Features

* **True Zero-Knowledge Key Wrapping:** Random 256-bit Vault Key wrapped independently with PBKDF2-SHA256 (`310,000` iterations) under your Master Passphrase, Recovery Key, and optional Security Questions.

* **Account Recovery Without Losing Data:**

  * Downloadable one-time **Emergency Recovery Kit** (`.txt`)

  * Optional **2–3 Security Questions** recovery (answers never stored on the server)

  * Instant **Change Master Passphrase** (re-wraps the Vault Key without re-encrypting every item)

  * **Regenerate Recovery Key** & last-resort **Reset Vault**

* **Complete Auth & Clean Routing:** Email/Password, **Google OAuth**, Forgot Password, and Update Password with anti-FOUC route guards and subpath-safe extensionless URLs (`/login/`, `/signup/`, `/forgot-password/`, `/update-password/`, `/dashboard/`).

* **Built-in TOTP 2FA Authenticator:** Client-side RFC 6238 HMAC-SHA1 generator supporting Base32 secrets and `otpauth://` URIs with live 6-digit rotating codes and countdown bar.

* **Hardware-Bound Biometric Unlock:** Optional fingerprint / Face ID / Windows Hello quick-unlock via **WebAuthn PRF** (key wrapping stays bound to your device authenticator).

* **Vault Health & Security Score:** Scans your vault locally in memory for weak passwords, reused passwords, entries older than 90 days, and runs **Have I Been Pwned** k-Anonymity breach audits.

* **PWA & Encrypted Offline Read-Only Mode:** Installable app with Service Worker shell caching and an encrypted offline vault cache so you can view passwords even without internet.

* **Power-User UX:** `Ctrl+K` Command Palette, `Ctrl+L` instant lock, **Dark / Light / Cyber** themes, favorites, categories, password generator (rejection sampling), strength meter, **Duress Decoy Vault**, auto-lock timer, and clipboard auto-clear.

* **Portable Encrypted Backups:** Export and import `.savepass.json` backups encrypted with a separate backup passphrase.

## 🔒 Security Architecture

```
Master Passphrase / Recovery Key / Security Answers
                │
                ▼  PBKDF2-SHA256 (310,000 iterations + 32-byte random salt)
      Key Encryption Key (KEK)
                │
                ▼  AES-256-GCM Unwrap
     256-bit Vault Key (DEK)  ──►  Lives ONLY as non-extractable CryptoKey in RAM
                │
                ▼  AES-256-GCM (unique 12-byte IV per field)
    Encrypted Credentials, Notes & TOTP Secrets  ──►  Supabase PostgreSQL (RLS)

```

* **Server never sees plaintext:** Passwords, notes, TOTP secrets, and the master passphrase never leave your browser unencrypted.

* **Hardened PostgreSQL RLS:** Least-privilege grants (`anon` revoked), pinned `SET search_path = public` on `SECURITY DEFINER` triggers, `CHECK` constraints, and append-only `activity_logs`.

* **Client-side defenses:** Strict `http:`/`https:` URL filtering, HTML escaping, progressive brute-force cooldown (5s → 80s), PBKDF2 downgrade rejection on backup imports, constant-time verifier check, and `beforeunload` memory wiping.

* **Honest security boundary:** No browser app can protect against OS-level malware, compromised extensions, or keyloggers. Keep your device updated and save your Emergency Kit offline.

## 🛠️ Tech Stack

| Layer | Technology | 
| ----- | ----- | 
| Frontend | HTML5, CSS3, Vanilla JS (ES Modules) | 
| Cryptography | Web Crypto API (AES-256-GCM, PBKDF2-SHA256, HMAC-SHA1) | 
| Biometrics | WebAuthn API (Platform Authenticator + PRF) | 
| Backend & Auth | Supabase (PostgreSQL, Row Level Security, Email & Google OAuth) | 
| Breach Detection | Have I Been Pwned API (k-Anonymity, 5-char SHA-1 prefix) | 
| Offline / Install | PWA Manifest + Service Worker | 
| Hosting | Netlify / Cloudflare Pages / Vercel / GitHub Pages | 

## 📂 Project Structure

```
savepass/
├── index.html                  # Landing page
├── login/index.html            # Sign In (Email/Password + Google OAuth)
├── signup/index.html           # Registration
├── forgot-password/index.html  # Account password reset request
├── update-password/index.html  # Recovery-guarded password update
├── dashboard/index.html        # Unified Setup, Kit, Unlock, Vault, Health & Settings shell
├── css/style.css               # Dark / Light / Cyber theme system
├── js/
│   ├── config.js               # Supabase credentials & subpath-safe routing
│   ├── supabase.js             # Supabase client initialization
│   ├── auth.js                 # Auth actions, route guards & profile/reset helpers
│   ├── encryption.js           # AES-256-GCM key wrapping, PBKDF2 & generator
│   ├── vault.js                # CRUD, TOTP storage, offline cache & Health Score
│   ├── totp.js                 # RFC 6238 TOTP 2FA generator
│   ├── biometrics.js           # WebAuthn PRF biometric quick-unlock
│   ├── utils.js                # URL filtering, escaping, clipboard, rate limiter
│   └── dashboard.js            # Unified shell controller & Ctrl+K palette
├── assets/icon.svg             # App & favicon SVG
├── manifest.json               # PWA manifest
├── sw.js                       # Service Worker (app shell caching)
├── netlify.toml                # Security headers (CSP, X-Frame-Options, etc.)
└── schema.sql                  # Supabase database schema & RLS policies

```

## 🚀 Quick Start

### 1. Set up Supabase

1. Create a free project at [supabase.com](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com).

2. Open **SQL Editor**, paste `schema.sql`, and click **Run**.

### 2. Configure Credentials

Open `js/config.js` and replace the two placeholders with your values from **Supabase Dashboard → Project Settings → API**:

```
export const SUPABASE_CONFIG = {
  url: window.SAVEPASS_SUPABASE_URL || 'https://YOUR_PROJECT_ID.supabase.co',
  anonKey: window.SAVEPASS_SUPABASE_ANON_KEY || 'YOUR_SUPABASE_ANON_KEY',
};

```

### 3. Configure Auth Redirect URLs & Google OAuth

In **Supabase → Authentication → URL Configuration**:

* **Site URL:** `https://your-deployed-url`

* **Redirect URLs:** Add both:

  * `https://your-deployed-url/dashboard/`

  * `https://your-deployed-url/update-password/`

*(Optional)* For **Google OAuth** (**Authentication → Providers → Google**), enable Google with your OAuth Client ID & Secret, and add `https://<YOUR_PROJECT_ID>.supabase.co/auth/v1/callback` to your Google Cloud Console Authorized Redirect URIs.

### 4. Deploy (Free HTTPS)

* **Netlify:** Connect your repo with publish directory `.` (security headers from `netlify.toml` apply automatically).

* **Cloudflare Pages / Vercel / GitHub Pages:** Deploy the root folder directly — no build command needed. Folder routing works at both root domains and `/repo-name/` subpaths.

## 🧰 Troubleshooting

| Problem | What to Check | 
| ----- | ----- | 
| Warning banner about Supabase config | Replace the placeholders in `js/config.js` with your real Project URL and anon key. | 
| Google login or reset link fails | Verify `Site URL` and both `/dashboard/` and `/update-password/` Redirect URLs in Supabase. | 
| Biometric unlock unavailable | Requires HTTPS and a browser/authenticator supporting WebAuthn PRF (Chrome/Edge/Safari 18+). | 
| TOTP code shows `INVALID` | Ensure the secret is valid Base32 (`A–Z`, `2–7`) or a full `otpauth://totp/...` URI. | 
| Cannot edit in Offline Mode | Offline cache is read-only by design; reconnect to create, edit, or delete items. | 

## 👨‍💻 Author

**Yogesh Kumar**

GitHub: [@1461yogesh](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2F1461yogesh)

## 📄 License

MIT License — use freely, build on it, and stay secure.

*Built with zero-knowledge principles. Your secrets stay yours.*