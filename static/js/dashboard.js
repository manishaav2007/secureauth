/* dashboard.js — SecureAuth dashboard logic */
'use strict';

const csrf = () => document.getElementById('csrf-token').value;
const has2fa = document.getElementById('has-2fa').value === '1';

function showAlert(msg, type = 'danger') {
  const el = document.getElementById('dash-alert');
  el.className = `alert ${type}`;
  el.textContent = msg;
  el.classList.remove('hidden');
}

/* ── Logout ─────────────────────────────────────────────────────────────────── */
async function doLogout() {
  const btn = document.getElementById('logout-btn');
  btn.disabled = true;
  btn.textContent = 'Signing out…';
  try {
    await fetch('/api/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csrf: csrf() }),
    });
  } finally {
    window.location.href = '/';
  }
}

/* ── Revoke session ──────────────────────────────────────────────────────────── */
async function revokeSession(token, btn) {
  btn.disabled = true;
  btn.textContent = 'Revoking…';
  try {
    const res = await fetch('/api/revoke-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, csrf: csrf() }),
    });
    if (res.ok) {
      const row = btn.closest('tr');
      row.style.transition = 'opacity .4s';
      row.style.opacity = '0';
      setTimeout(() => row.remove(), 400);
    } else {
      btn.disabled = false;
      btn.textContent = 'Revoke';
      showAlert('Failed to revoke session.');
    }
  } catch {
    btn.disabled = false;
    btn.textContent = 'Revoke';
    showAlert('Network error.');
  }
}

/* ── Live TOTP display ───────────────────────────────────────────────────────── */
async function refreshTOTP() {
  try {
    const res = await fetch('/api/totp-current');
    if (!res.ok) return;
    const { code, remaining } = await res.json();
    document.getElementById('totp-live-code').textContent = code.slice(0,3) + ' ' + code.slice(3);
    const fill = document.getElementById('totp-timer');
    const secs = document.getElementById('totp-secs');
    if (fill) fill.style.width = ((remaining / 30) * 100) + '%';
    if (secs) secs.textContent = remaining;
  } catch {
    /* silently ignore */
  }
}

if (has2fa) {
  refreshTOTP();
  setInterval(refreshTOTP, 1000);
}
