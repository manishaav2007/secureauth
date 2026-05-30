"""
SecureAuth - A production-grade secure login system
Features: Scrypt hashing, SQLite, session management, TOTP 2FA, rate limiting,
          SQL injection protection, input validation, CSRF protection
"""

import os
import re
import time
import hmac
import base64
import struct
import hashlib
import sqlite3
import secrets
import logging
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, g, abort
)
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend

# ── App setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB max body
)

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s %(message)s')
log = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(__file__), 'instance', 'auth.db')

# ── In-memory rate limiting ────────────────────────────────────────────────────
_rate_store: dict[str, list[float]] = {}

def rate_limit(key: str, max_requests: int, window_seconds: int) -> bool:
    """Returns True if request is allowed, False if rate-limited."""
    now = time.time()
    hits = _rate_store.get(key, [])
    hits = [t for t in hits if now - t < window_seconds]
    if len(hits) >= max_requests:
        return False
    hits.append(now)
    _rate_store[key] = hits
    return True

# ── Lockout tracking ───────────────────────────────────────────────────────────
_lockouts: dict[str, dict] = {}  # username -> {count, locked_until}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 60

def check_lockout(username: str) -> tuple[bool, int]:
    """Returns (is_locked, seconds_remaining)."""
    entry = _lockouts.get(username.lower())
    if not entry:
        return False, 0
    if entry.get('locked_until') and time.time() < entry['locked_until']:
        return True, int(entry['locked_until'] - time.time())
    return False, 0

def record_failed_attempt(username: str):
    key = username.lower()
    entry = _lockouts.setdefault(key, {'count': 0, 'locked_until': None})
    entry['count'] += 1
    if entry['count'] >= MAX_ATTEMPTS:
        entry['locked_until'] = time.time() + LOCKOUT_SECONDS
        log.warning(f"Account locked: {username} after {entry['count']} failed attempts")

def clear_lockout(username: str):
    _lockouts.pop(username.lower(), None)

# ── Database ───────────────────────────────────────────────────────────────────
def get_db() -> sqlite3.Connection:
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop('db', None)
    if db:
        db.close()

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT    NOT NULL UNIQUE COLLATE NOCASE,
            hash        TEXT    NOT NULL,
            salt        TEXT    NOT NULL,
            totp_secret TEXT,
            two_fa      INTEGER NOT NULL DEFAULT 0,
            created_at  TEXT    NOT NULL,
            last_login  TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token       TEXT    PRIMARY KEY,
            user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            ip          TEXT,
            user_agent  TEXT,
            created_at  TEXT    NOT NULL,
            expires_at  TEXT    NOT NULL,
            revoked     INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS activity_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
            event       TEXT    NOT NULL,
            detail      TEXT,
            ip          TEXT,
            created_at  TEXT    NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_token   ON sessions(token);
        CREATE INDEX IF NOT EXISTS idx_sessions_user    ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_activity_user    ON activity_log(user_id);
    """)
    db.commit()
    db.close()
    log.info("Database initialised at %s", DB_PATH)

# ── Password hashing (scrypt via cryptography library) ─────────────────────────
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
HASH_LEN = 32

def hash_password(password: str) -> tuple[str, str]:
    """Returns (hex_hash, hex_salt)."""
    salt = os.urandom(16)
    kdf = Scrypt(salt=salt, length=HASH_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                 backend=default_backend())
    key = kdf.derive(password.encode('utf-8'))
    return key.hex(), salt.hex()

def verify_password(password: str, stored_hash: str, stored_salt: str) -> bool:
    salt = bytes.fromhex(stored_salt)
    kdf = Scrypt(salt=salt, length=HASH_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                 backend=default_backend())
    try:
        key = kdf.derive(password.encode('utf-8'))
        return hmac.compare_digest(key.hex(), stored_hash)
    except Exception:
        return False

# ── TOTP (RFC 6238) — pure stdlib ─────────────────────────────────────────────
def _hotp(key_bytes: bytes, counter: int) -> int:
    msg = struct.pack('>Q', counter)
    h = hmac.new(key_bytes, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack('>I', h[offset:offset + 4])[0] & 0x7FFFFFFF
    return code % 10 ** 6

def totp_now(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32.upper().replace(' ', ''), casefold=True)
    counter = int(time.time()) // 30
    return f"{_hotp(key, counter):06d}"

def totp_verify(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verify with ±window time steps to handle clock drift."""
    key = base64.b32decode(secret_b32.upper().replace(' ', ''), casefold=True)
    counter = int(time.time()) // 30
    for step in range(-window, window + 1):
        expected = f"{_hotp(key, counter + step):06d}"
        if hmac.compare_digest(expected, code.strip()):
            return True
    return False

def gen_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode('utf-8')

def totp_otpauth_url(username: str, secret: str) -> str:
    import urllib.parse
    secret_clean = secret.replace(' ', '').upper()
    params = urllib.parse.urlencode({
        'secret': secret_clean,
        'issuer': 'SecureAuth',
        'algorithm': 'SHA1',
        'digits': 6,
        'period': 30,
    })
    return f"otpauth://totp/SecureAuth:{urllib.parse.quote(username)}?{params}"

# ── Input validation ───────────────────────────────────────────────────────────
USERNAME_RE = re.compile(r'^[A-Za-z0-9_\-\.]{3,32}$')
SQL_PATTERNS = re.compile(
    r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION|TRUNCATE|GRANT|REVOKE)\b"
    r"|--|;|/\*|\*/|xp_|0x[0-9A-Fa-f]+)",
    re.IGNORECASE
)

def validate_username(val: str) -> str | None:
    if not val or not val.strip():
        return "Username is required"
    if SQL_PATTERNS.search(val):
        return "Invalid characters in username"
    if not USERNAME_RE.match(val.strip()):
        return "Username must be 3–32 alphanumeric chars (_, -, . allowed)"
    return None

def validate_password(val: str) -> str | None:
    if not val:
        return "Password is required"
    if len(val) < 8:
        return "Password must be at least 8 characters"
    if len(val) > 128:
        return "Password too long (max 128 chars)"
    return None

def sanitize(val: str) -> str:
    return re.sub(r'[<>&"\']', lambda m: {
        '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;'
    }[m.group()], val)

# ── Activity logging ───────────────────────────────────────────────────────────
def log_event(user_id, event: str, detail: str = None):
    db = get_db()
    db.execute(
        "INSERT INTO activity_log (user_id, event, detail, ip, created_at) VALUES (?,?,?,?,?)",
        (user_id, event, detail, request.remote_addr, datetime.utcnow().isoformat())
    )
    db.commit()

# ── Auth helpers ───────────────────────────────────────────────────────────────
def current_user():
    token = session.get('token')
    if not token:
        return None
    db = get_db()
    row = db.execute("""
        SELECT u.*, s.expires_at, s.token
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND s.revoked = 0
    """, (token,)).fetchone()
    if not row:
        return None
    if datetime.fromisoformat(row['expires_at']) < datetime.utcnow():
        db.execute("UPDATE sessions SET revoked=1 WHERE token=?", (token,))
        db.commit()
        session.clear()
        return None
    return row

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user():
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated

# ── CSRF ───────────────────────────────────────────────────────────────────────
def generate_csrf() -> str:
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_hex(24)
    return session['_csrf']

def validate_csrf(token: str) -> bool:
    return hmac.compare_digest(session.get('_csrf', ''), token or '')

# ── Routes ─────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    user = current_user()
    if user:
        return redirect(url_for('dashboard'))
    csrf = generate_csrf()
    return render_template('index.html', csrf=csrf)

@app.route('/api/register', methods=['POST'])
def api_register():
    # Rate limit by IP
    if not rate_limit(f"reg:{request.remote_addr}", 5, 600):
        return jsonify(error="Too many registrations from this IP. Try again later."), 429

    data = request.get_json(silent=True) or {}
    if not validate_csrf(data.get('csrf')):
        return jsonify(error="Invalid CSRF token"), 403

    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    enable_2fa = bool(data.get('enable_2fa'))

    err = validate_username(username)
    if err:
        return jsonify(error=err), 400
    err = validate_password(password)
    if err:
        return jsonify(error=err), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if existing:
        return jsonify(error="Username already taken"), 409

    pw_hash, pw_salt = hash_password(password)
    totp_secret = gen_totp_secret() if enable_2fa else None

    db.execute(
        "INSERT INTO users (username, hash, salt, totp_secret, two_fa, created_at) VALUES (?,?,?,?,?,?)",
        (username, pw_hash, pw_salt, totp_secret, int(enable_2fa), datetime.utcnow().isoformat())
    )
    db.commit()
    user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()['id']
    log_event(user_id, 'REGISTER', f"2FA={'on' if enable_2fa else 'off'}")
    log.info(f"New user registered: {username}")

    resp = {'ok': True}
    if enable_2fa and totp_secret:
        resp['totp_secret'] = totp_secret
        resp['totp_url'] = totp_otpauth_url(username, totp_secret)
    return jsonify(resp)

@app.route('/api/login', methods=['POST'])
def api_login():
    if not rate_limit(f"login:{request.remote_addr}", 20, 60):
        return jsonify(error="Too many requests. Slow down."), 429

    data = request.get_json(silent=True) or {}
    if not validate_csrf(data.get('csrf')):
        return jsonify(error="Invalid CSRF token"), 403

    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if SQL_PATTERNS.search(username) or SQL_PATTERNS.search(password):
        log_event(None, 'SQLI_ATTEMPT', f"username={username[:60]}")
        log.warning(f"SQL injection attempt from {request.remote_addr}")
        return jsonify(error="Malicious input detected"), 400

    locked, secs = check_lockout(username)
    if locked:
        return jsonify(error=f"Account locked. Try again in {secs}s"), 423

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if not user or not verify_password(password, user['hash'], user['salt']):
        record_failed_attempt(username)
        locked, _ = check_lockout(username)
        attempts_left = MAX_ATTEMPTS - (_lockouts.get(username.lower(), {}).get('count', 0))
        log_event(user['id'] if user else None, 'LOGIN_FAIL', username[:60])
        msg = "Account locked due to too many failures." if locked else f"Invalid credentials. {max(0,attempts_left)} attempt(s) remaining."
        return jsonify(error=msg), 401

    clear_lockout(username)

    if user['two_fa']:
        # Store pending 2FA state in session (not yet authenticated)
        session['_2fa_pending'] = user['id']
        session['_2fa_username'] = username
        log_event(user['id'], 'LOGIN_2FA_REQUIRED')
        return jsonify(ok=True, require_2fa=True)

    # No 2FA — create session immediately
    token = _create_session(user['id'])
    log_event(user['id'], 'LOGIN_SUCCESS')
    db.execute("UPDATE users SET last_login=? WHERE id=?",
               (datetime.utcnow().isoformat(), user['id']))
    db.commit()
    return jsonify(ok=True, require_2fa=False)

@app.route('/api/verify-2fa', methods=['POST'])
def api_verify_2fa():
    pending_id = session.get('_2fa_pending')
    if not pending_id:
        return jsonify(error="No pending 2FA session"), 400

    data = request.get_json(silent=True) or {}
    code = (data.get('code') or '').strip().replace(' ', '')

    if not code or not code.isdigit() or len(code) != 6:
        return jsonify(error="Enter a valid 6-digit code"), 400

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (pending_id,)).fetchone()
    if not user or not user['totp_secret']:
        return jsonify(error="User not found"), 404

    if not totp_verify(user['totp_secret'], code):
        log_event(user['id'], '2FA_FAIL')
        return jsonify(error="Incorrect code. Check your authenticator app."), 401

    session.pop('_2fa_pending', None)
    session.pop('_2fa_username', None)

    token = _create_session(user['id'])
    db.execute("UPDATE users SET last_login=? WHERE id=?",
               (datetime.utcnow().isoformat(), user['id']))
    db.commit()
    log_event(user['id'], 'LOGIN_2FA_SUCCESS')
    return jsonify(ok=True)

def _create_session(user_id: int) -> str:
    token = secrets.token_hex(32)
    expires = (datetime.utcnow() + timedelta(hours=1)).isoformat()
    db = get_db()
    db.execute(
        "INSERT INTO sessions (token, user_id, ip, user_agent, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (token, user_id, request.remote_addr, request.user_agent.string[:200],
         datetime.utcnow().isoformat(), expires)
    )
    db.commit()
    session.clear()
    session['token'] = token
    session.permanent = True
    return token

@app.route('/api/logout', methods=['POST'])
@login_required
def api_logout():
    token = session.get('token')
    db = get_db()
    user = current_user()
    if token:
        db.execute("UPDATE sessions SET revoked=1 WHERE token=?", (token,))
        db.commit()
    if user:
        log_event(user['id'], 'LOGOUT')
    session.clear()
    return jsonify(ok=True)

@app.route('/dashboard')
@login_required
def dashboard():
    user = current_user()
    db = get_db()

    activity = db.execute(
        "SELECT event, detail, ip, created_at FROM activity_log WHERE user_id=? ORDER BY id DESC LIMIT 10",
        (user['id'],)
    ).fetchall()

    active_sessions = db.execute(
        "SELECT token, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id=? AND revoked=0 ORDER BY created_at DESC",
        (user['id'],)
    ).fetchall()

    csrf = generate_csrf()
    return render_template('dashboard.html', user=user, activity=activity,
                           active_sessions=active_sessions, csrf=csrf,
                           current_token=session.get('token', ''))

@app.route('/api/revoke-session', methods=['POST'])
@login_required
def api_revoke_session():
    data = request.get_json(silent=True) or {}
    if not validate_csrf(data.get('csrf')):
        return jsonify(error="Invalid CSRF token"), 403
    token = data.get('token', '')
    user = current_user()
    db = get_db()
    # Only revoke sessions belonging to this user
    db.execute("UPDATE sessions SET revoked=1 WHERE token=? AND user_id=?",
               (token, user['id']))
    db.commit()
    log_event(user['id'], 'SESSION_REVOKED', token[:16] + '…')
    return jsonify(ok=True)

@app.route('/api/me')
@login_required
def api_me():
    user = current_user()
    return jsonify({
        'username': user['username'],
        'two_fa': bool(user['two_fa']),
        'created_at': user['created_at'],
        'last_login': user['last_login'],
    })

@app.route('/api/totp-current')
@login_required
def api_totp_current():
    """Dev helper — returns current TOTP code for the logged-in user (only if 2FA enabled)."""
    user = current_user()
    if not user['two_fa'] or not user['totp_secret']:
        return jsonify(error="2FA not enabled"), 400
    code = totp_now(user['totp_secret'])
    remaining = 30 - (int(time.time()) % 30)
    return jsonify(code=code, remaining=remaining)

# ── Security headers ───────────────────────────────────────────────────────────
@app.after_request
def set_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-XSS-Protection'] = '1; mode=block'
    resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://fonts.gstatic.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:;"
    )
    return resp

# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    log.info("Starting SecureAuth server on http://localhost:5000")
    app.run(debug=False, host='0.0.0.0', port=5000)
