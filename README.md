# SecureAuth — Secure Login System

A production-grade authentication system built with Flask, featuring:

- **Scrypt password hashing** (via Python `cryptography` library — memory-hard, salted)
- **SQLite database** with parameterised queries (zero SQL injection surface)
- **Session management** with cryptographic tokens, expiry, and per-session revocation
- **TOTP Two-Factor Authentication** (RFC 6238 — compatible with Google Authenticator, Authy)
- **Brute-force lockout** — 5 failed attempts → 60s lockout
- **Rate limiting** — per-IP on login and registration endpoints
- **CSRF protection** — token-per-session validated on every mutating request
- **Input validation** — username regex, SQL pattern detection, length bounds
- **Security headers** — CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- **Activity logging** — every auth event stored in SQLite with IP and timestamp

---

## Requirements

- Python 3.10+
- Flask (`pip install flask`)
- cryptography (`pip install cryptography`)

## Setup

```bash
# Install dependencies
pip install flask cryptography

# Run the server
python app.py
```

Open http://localhost:5000 in your browser.

## Project structure

```
secureauth/
├── app.py                  # Flask application — all backend logic
├── templates/
│   ├── index.html          # Login / register page
│   └── dashboard.html      # Authenticated dashboard
├── static/
│   ├── css/style.css       # Dark-theme stylesheet
│   └── js/
│       ├── auth.js         # Login/register/2FA client logic
│       └── dashboard.js    # Dashboard interactions
└── instance/
    └── auth.db             # SQLite database (auto-created)
```

## Security design

| Threat | Mitigation |
|--------|-----------|
| Password theft | Scrypt hashing (N=16384, r=8, p=1) with unique 128-bit salt per user |
| SQL injection | Parameterised queries throughout; SQL pattern blocklist on inputs |
| Brute force | 5-attempt lockout per username; IP-based rate limiting |
| Session hijacking | Cryptographic 64-char hex tokens; HttpOnly, SameSite=Lax cookies |
| CSRF | Per-session CSRF token validated on all POST endpoints |
| XSS | Content-Security-Policy header; input sanitisation |
| Clickjacking | X-Frame-Options: DENY |
| Account takeover | Optional TOTP 2FA (RFC 6238, ±1 step drift window) |
| Timing attacks | `hmac.compare_digest` for all hash/token comparisons |

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Login/register page |
| POST | `/api/register` | Create account |
| POST | `/api/login` | Authenticate |
| POST | `/api/verify-2fa` | Verify TOTP code |
| GET | `/dashboard` | Protected dashboard |
| POST | `/api/logout` | Destroy session |
| POST | `/api/revoke-session` | Revoke a specific session |
| GET | `/api/totp-current` | Current TOTP code (dev helper) |
| GET | `/api/me` | Current user info (JSON) |
