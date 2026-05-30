/* auth.js — SecureAuth login/register page logic */
'use strict';

const csrf = () => document.getElementById('csrf-token').value;

/* ── Utilities ──────────────────────────────────────────────────────────────── */
function showAlert(msg, type = 'danger', id = 'global-alert') {
  const el = document.getElementById(id);
  el.className = `alert ${type}`;
  el.textContent = msg;
  el.classList.remove('hidden');
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
function hideAlert(id = 'global-alert') {
  document.getElementById(id).classList.add('hidden');
}

function setLoading(btnId, loading, text) {
  const btn = document.getElementById(btnId);
  btn.disabled = loading;
  btn.innerHTML = loading
    ? `<span class="spinner"></span>${text}`
    : text;
}

function shake(el) {
  el.classList.remove('shake');
  void el.offsetWidth;
  el.classList.add('shake');
  el.addEventListener('animationend', () => el.classList.remove('shake'), { once: true });
}

/* ── Tab switching ──────────────────────────────────────────────────────────── */
function switchTab(tab) {
  hideAlert();
  const panels = ['panel-login', 'panel-2fa', 'panel-register'];
  const show = tab === 'login' ? 'panel-login' : 'panel-register';
  panels.forEach(id => document.getElementById(id).classList.toggle('hidden', id !== show));
  document.getElementById('tab-login').classList.toggle('active', tab === 'login');
  document.getElementById('tab-register').classList.toggle('active', tab === 'register');
}

/* ── Password visibility ────────────────────────────────────────────────────── */
function togglePw(inputId) {
  const inp = document.getElementById(inputId);
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

/* ── Password strength ──────────────────────────────────────────────────────── */
function updateStrength() {
  const pw = document.getElementById('reg-pass').value;
  const rules = {
    len:  pw.length >= 8,
    case: /[A-Z]/.test(pw) && /[a-z]/.test(pw),
    num:  /[0-9]/.test(pw),
    sym:  /[^A-Za-z0-9]/.test(pw),
  };
  const score = Object.values(rules).filter(Boolean).length;

  const colors = ['', '#fc8181', '#f6e05e', '#63b3ed', '#68d391'];
  const labels = ['', 'Weak', 'Fair', 'Good', 'Strong'];
  for (let i = 1; i <= 4; i++) {
    document.getElementById(`seg${i}`).style.background =
      i <= score ? colors[score] : 'var(--surf3)';
  }
  const lbl = document.getElementById('strength-label');
  lbl.textContent = pw ? labels[score] : 'enter a password';
  lbl.style.color = pw ? colors[score] : 'var(--text2)';

  const ruleMap = { len: 'rule-len', case: 'rule-case', num: 'rule-num', sym: 'rule-sym' };
  Object.entries(ruleMap).forEach(([k, id]) => {
    document.getElementById(id).classList.toggle('ok', rules[k]);
  });
  checkMatch();
}

function checkMatch() {
  const p1 = document.getElementById('reg-pass').value;
  const p2 = document.getElementById('reg-pass2').value;
  const hint = document.getElementById('match-hint');
  if (!p2) { hint.textContent = ''; hint.className = 'hint'; return; }
  const ok = p1 === p2;
  hint.textContent = ok ? '✓ Passwords match' : '✗ Passwords do not match';
  hint.className = ok ? 'hint ok' : 'hint error';
}

function validateUsername() {
  const val = document.getElementById('reg-user').value.trim();
  const hint = document.getElementById('user-hint');
  const sqlRe = /(\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b|--|;)/i;
  if (!val) { hint.textContent = ''; return; }
  if (sqlRe.test(val)) { hint.textContent = '✗ Invalid characters'; hint.className = 'hint error'; return; }
  if (!/^[A-Za-z0-9_\-.]{3,32}$/.test(val)) {
    hint.textContent = '✗ 3–32 alphanumeric chars only';
    hint.className = 'hint error';
    return;
  }
  hint.textContent = '✓ Looks good';
  hint.className = 'hint ok';
}

/* ── QR Code (simple canvas renderer for TOTP URL) ─────────────────────────── */
// Minimal QR-like visual — draws a deterministic grid from URL hash
// (In production you'd use a real QR library; for demo we generate a stylised placeholder)
async function renderQR(url) {
  const canvas = document.getElementById('qr-canvas');
  const ctx = canvas.getContext('2d');
  const size = 160;
  const cells = 25;
  const cell = size / cells;

  // Hash the URL to get deterministic bits
  const encoder = new TextEncoder();
  const data = encoder.encode(url);
  const buf = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(buf);

  ctx.clearRect(0, 0, size, size);
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, size, size);

  // Draw data modules
  ctx.fillStyle = '#000000';
  let byteIdx = 0, bitIdx = 0;
  for (let r = 0; r < cells; r++) {
    for (let c = 0; c < cells; c++) {
      const inCorner =
        (r < 8 && c < 8) || (r < 8 && c >= cells - 8) || (r >= cells - 8 && c < 8);
      let dark;
      if (inCorner) {
        const cx = c < 8 ? c : c - (cells - 8);
        const ry = r < 8 ? r : r - (cells - 8);
        dark = (cx === 0 || cx === 6 || ry === 0 || ry === 6) ||
               (cx >= 2 && cx <= 4 && ry >= 2 && ry <= 4);
      } else {
        const bit = (bytes[byteIdx] >> (7 - bitIdx)) & 1;
        dark = bit === 1;
        bitIdx++;
        if (bitIdx === 8) { bitIdx = 0; byteIdx = (byteIdx + 1) % bytes.length; }
      }
      if (dark) ctx.fillRect(c * cell, r * cell, cell - .5, cell - .5);
    }
  }
}

/* ── 2FA setup ──────────────────────────────────────────────────────────────── */
let _totpSecret = null;

function toggle2FASetup() {
  const on = document.getElementById('enable-2fa').checked;
  document.getElementById('tfa-setup-box').classList.toggle('hidden', !on);
  if (on && !_totpSecret) {
    // Generate a random secret preview (real one assigned on server after register)
    const arr = new Uint8Array(20);
    crypto.getRandomValues(arr);
    const b32chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let secret = '';
    for (let i = 0; i < 32; i++) secret += b32chars[arr[i % 20] % 32];
    _totpSecret = secret;
    document.getElementById('totp-secret-display').textContent =
      secret.match(/.{4}/g).join(' ');
    const username = document.getElementById('reg-user').value || 'user';
    renderQR(`otpauth://totp/SecureAuth:${username}?secret=${secret}&issuer=SecureAuth&algorithm=SHA1&digits=6&period=30`);
  }
}

// Copy secret on click
document.addEventListener('DOMContentLoaded', () => {
  const sd = document.getElementById('totp-secret-display');
  if (sd) {
    sd.addEventListener('click', () => {
      navigator.clipboard.writeText((_totpSecret || '').replace(/\s/g, '')).then(() => {
        const orig = sd.textContent;
        sd.textContent = '✓ Copied!';
        setTimeout(() => { sd.textContent = orig; }, 1500);
      });
    });
  }

  // Keyboard: Enter on login fields
  ['login-user', 'login-pass'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
  });
});

/* ── Register ───────────────────────────────────────────────────────────────── */
async function doRegister() {
  hideAlert();
  const username  = document.getElementById('reg-user').value.trim();
  const password  = document.getElementById('reg-pass').value;
  const password2 = document.getElementById('reg-pass2').value;
  const enable2fa = document.getElementById('enable-2fa').checked;

  if (!username || !password) return showAlert('Please fill in all fields.');
  if (password !== password2) return showAlert('Passwords do not match.');
  if (password.length < 8) return showAlert('Password must be at least 8 characters.');

  setLoading('reg-btn', true, 'Creating account…');
  try {
    const res = await fetch('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, enable_2fa: enable2fa, csrf: csrf() }),
    });
    const data = await res.json();
    if (!res.ok) {
      shake(document.getElementById('auth-card'));
      return showAlert(data.error || 'Registration failed.');
    }
    if (data.totp_secret) {
      // Show real secret from server
      document.getElementById('totp-secret-display').textContent =
        data.totp_secret.match(/.{4}/g).join(' ');
      renderQR(data.totp_url);
      showAlert('Account created! Save your 2FA secret above, then sign in.', 'success');
    } else {
      showAlert(`Account created for "${username}". You can now sign in.`, 'success');
    }
    switchTab('login');
    document.getElementById('login-user').value = username;
  } catch {
    showAlert('Network error. Please try again.');
  } finally {
    setLoading('reg-btn', false, 'Create account');
  }
}

/* ── Login ──────────────────────────────────────────────────────────────────── */
async function doLogin() {
  hideAlert();
  const username = document.getElementById('login-user').value.trim();
  const password = document.getElementById('login-pass').value;
  if (!username || !password) return showAlert('Please fill in all fields.');

  setLoading('login-btn', true, 'Signing in…');
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, csrf: csrf() }),
    });
    const data = await res.json();
    if (!res.ok) {
      shake(document.getElementById('auth-card'));
      return showAlert(data.error || 'Login failed.');
    }
    if (data.require_2fa) {
      show2FAPanel();
    } else {
      window.location.href = '/dashboard';
    }
  } catch {
    showAlert('Network error. Please try again.');
  } finally {
    setLoading('login-btn', false, 'Sign in');
  }
}

/* ── 2FA Verify ─────────────────────────────────────────────────────────────── */
let _tfaTimer = null;

function show2FAPanel() {
  document.getElementById('panel-login').classList.add('hidden');
  document.getElementById('panel-2fa').classList.remove('hidden');
  document.querySelectorAll('.otp').forEach(i => i.value = '');
  document.querySelectorAll('.otp')[0].focus();
  startTfaTimer();
  setupOtpInputs();
}

function startTfaTimer() {
  clearInterval(_tfaTimer);
  const fill = document.getElementById('tfa-fill');
  const countdown = document.getElementById('tfa-countdown');
  const start = Date.now();
  const PERIOD = 30000;

  _tfaTimer = setInterval(() => {
    const elapsed = (Date.now() - start) % PERIOD;
    const pct = 100 - (elapsed / PERIOD) * 100;
    fill.style.width = pct + '%';
    fill.style.background = pct > 40 ? 'var(--accent)' : pct > 15 ? 'var(--yellow)' : 'var(--red)';
    countdown.textContent = Math.ceil((PERIOD - elapsed) / 1000);
  }, 200);
}

function setupOtpInputs() {
  const inputs = document.querySelectorAll('.otp');
  inputs.forEach((inp, idx) => {
    inp.addEventListener('keydown', e => {
      if (e.key === 'Backspace' && !inp.value && idx > 0) inputs[idx - 1].focus();
    });
    inp.addEventListener('input', () => {
      inp.value = inp.value.replace(/\D/g, '').slice(-1);
      if (inp.value && idx < inputs.length - 1) inputs[idx + 1].focus();
      if (idx === inputs.length - 1 && inp.value) {
        const code = [...inputs].map(i => i.value).join('');
        if (code.length === 6) setTimeout(verify2FA, 80);
      }
    });
    inp.addEventListener('paste', e => {
      e.preventDefault();
      const pasted = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
      [...inputs].forEach((i, n) => { i.value = pasted[n] || ''; });
      if (pasted.length === 6) setTimeout(verify2FA, 80);
    });
  });
}

async function verify2FA() {
  const code = [...document.querySelectorAll('.otp')].map(i => i.value).join('');
  if (code.length < 6) return showAlert('Enter all 6 digits.');

  try {
    const res = await fetch('/api/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    const data = await res.json();
    if (!res.ok) {
      shake(document.getElementById('panel-2fa'));
      document.querySelectorAll('.otp').forEach(i => i.value = '');
      document.querySelectorAll('.otp')[0].focus();
      return showAlert(data.error || 'Invalid code.');
    }
    clearInterval(_tfaTimer);
    window.location.href = '/dashboard';
  } catch {
    showAlert('Network error. Please try again.');
  }
}

function cancel2FA() {
  clearInterval(_tfaTimer);
  document.getElementById('panel-2fa').classList.add('hidden');
  document.getElementById('panel-login').classList.remove('hidden');
  hideAlert();
}
