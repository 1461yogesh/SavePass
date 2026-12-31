![SavePass project banner](assets/project-banner.svg)

<div align="center">
  <h1>🔐 SavePass</h1>
  <p><strong>A zero-knowledge password manager where every credential, note, and 2FA secret is encrypted client-side.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Frontend-HTML%20%7C%20CSS%20%7C%20JavaScript-E34F26?style=for-the-badge" alt="HTML CSS JavaScript" />
    <img src="https://img.shields.io/badge/Backend-Supabase-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase" />
    <img src="https://img.shields.io/badge/Crypto-Web%20Crypto%20API-6366F1?style=for-the-badge" alt="Web Crypto API" />
  </p>
</div>

---

## About the project

**SavePass** is a lightweight, zero-build password manager built with HTML5, CSS3, Vanilla JavaScript (ES Modules), the Web Crypto API, and Supabase. It uses a unified `/dashboard/` vault shell so your non-extractable encryption key stays strictly in browser memory across unlocking, browsing, TOTP generation, health audits, and settings—never touching `localStorage`, `sessionStorage`, or the server.

## Features and modules

| Module | Purpose |
|---|---|
| Zero-knowledge key wrapping | Random 256-bit Vault Key wrapped independently with PBKDF2-SHA256 (`310,000` iterations) |
| Account recovery | Emergency Recovery Kit (`.txt`), optional 2–3 Security Questions, instant passphrase change, and vault reset |
| Authentication and routing | Email/Password, Google OAuth, Forgot/Update Password, and clean extensionless routes |
| Built-in TOTP 2FA | Client-side RFC 6238 HMAC-SHA1 generator for Base32 secrets and `otpauth://` URIs |
| Biometric unlock | Optional fingerprint, Face ID, or Windows Hello quick-unlock via WebAuthn PRF |
| Vault health and breach audit | Scans locally for weak, reused, or old passwords plus Have I Been Pwned k-Anonymity checks |
| Offline PWA and backups | Installable app with encrypted read-only offline cache and portable `.savepass.json` backups |
| Power-user UX | `Ctrl+K` Command Palette, `Ctrl+L` instant lock, Dark/Light/Cyber themes, Duress Decoy Vault, and clipboard auto-clear |

## Technology stack

| Technology | Role |
|---|---|
| HTML5, CSS3, Vanilla JS (ES Modules) | Zero-build frontend and unified vault shell |
| Web Crypto API | AES-256-GCM encryption, PBKDF2-SHA256 key wrapping, HMAC-SHA1 TOTP |
| WebAuthn API (PRF) | Hardware-bound biometric quick-unlock |
| Supabase (Auth + PostgreSQL RLS) | Authentication, Google OAuth, and encrypted vault storage |
| Have I Been Pwned API | k-Anonymity breach audits (5-char SHA-1 prefix) |
| PWA Manifest + Service Worker | App shell caching and installability |
| Git and GitHub | Version control |

## Security architecture

```text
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

- Passwords, notes, TOTP secrets, and the master passphrase never leave your browser unencrypted.
- PostgreSQL enforces least-privilege RLS (`anon` revoked), pinned `SET search_path = public`, `CHECK` constraints, and append-only `activity_logs`.
- Client defenses include strict `http:`/`https:` URL filtering, HTML escaping, progressive brute-force cooldown (5s → 80s), PBKDF2 downgrade rejection, and `beforeunload` memory wiping.

## Project structure

```text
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
│   ├── auth.js                 # Auth actions, route guards & reset helpers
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

## Run locally

### 1. Clone the repository

```bash
git clone https://github.com/1461yogesh/SavePass.git
cd SavePass
```

### 2. Set up Supabase

1. Create a free project at [Supabase](https://supabase.com/).
2. Open **SQL Editor**, paste `schema.sql`, and click **Run**.
3. Open `js/config.js` and replace the placeholders with your **Project URL** and **anon/publishable key**:

```js
export const SUPABASE_CONFIG = {
  url: window.SAVEPASS_SUPABASE_URL || 'https://YOUR_PROJECT_ID.supabase.co',
  anonKey: window.SAVEPASS_SUPABASE_ANON_KEY || 'YOUR_SUPABASE_ANON_KEY',
};
```

### 3. Start a local web server

**Python**
```bash
python -m http.server 5500
```

Open [http://localhost:5500](http://localhost:5500).

## Troubleshooting

| Problem | What to check |
|---|---|
| Warning banner about Supabase config | Replace the placeholders in `js/config.js` with your real Project URL and anon key |
| Google login or reset link fails | Verify `Site URL` and both `/dashboard/` and `/update-password/` Redirect URLs in Supabase |
| Biometric unlock unavailable | Requires HTTPS and a browser/authenticator supporting WebAuthn PRF |
| TOTP code shows `INVALID` | Ensure the secret is valid Base32 (`A–Z`, `2–7`) or a full `otpauth://totp/...` URI |
| Cannot edit in Offline Mode | Offline cache is read-only by design; reconnect to create, edit, or delete items |

## Developer and license

**Developer:** [Yogesh Kumar](https://github.com/1461yogesh)  
**Repository:** [1461yogesh/SavePass](https://github.com/1461yogesh/SavePass)  
**License:** MIT

---

<div align="center">
  <strong>SavePass — Zero-Knowledge Security, Zero Build.</strong>
  <p><sub>Built with zero-knowledge principles. Your secrets stay yours.</sub></p>
</div>