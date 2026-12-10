// auth.js — single shared admin login for index.html, queue.html, party.html
// Session lives in localStorage → survives page switches, new browser tabs, and restarts (7-day sliding expiry).
// Login / logout in one tab is mirrored live in every other open tab.

import { doc, getDoc }
  from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';

const STORE_KEY  = 'rooc_auth_v2';
const TTL_MS     = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_PW = 'admin1234';
const LEGACY     = '__legacy__';

// FNV-1a — must stay identical to the hash used when admins were registered
export function hashPw(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h * 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

// ─── Storage (localStorage with in-memory fallback) ───────────────────────────
const mem = { v: null };
const store = {
  get() { try { return localStorage.getItem(STORE_KEY); } catch (e) { return mem.v; } },
  set(v) { try { localStorage.setItem(STORE_KEY, v); } catch (e) { mem.v = v; } },
  del() { try { localStorage.removeItem(STORE_KEY); } catch (e) { mem.v = null; } },
};
function read() {
  try {
    const s = JSON.parse(store.get());
    if (s && s.key && s.exp > Date.now()) return s;
  } catch (e) {}
  return null;
}
function write(u) {
  store.set(JSON.stringify({ key: u.key, name: u.name, exp: Date.now() + TTL_MS }));
}

// ─── Modal styles (uses page CSS vars, with fallbacks) ────────────────────────
const CSS = `
.rl-overlay{display:none;position:fixed;inset:0;z-index:9999;background:rgba(5,7,18,.85);backdrop-filter:blur(4px);align-items:center;justify-content:center;padding:16px}
.rl-overlay.open{display:flex}
.rl-box{background:var(--bg2,#0f1220);border:1px solid var(--border,#2a3060);border-radius:10px;padding:32px 36px;width:100%;max-width:380px;box-sizing:border-box}
.rl-box h3{font-family:'Playfair Display',serif;font-size:20px;color:var(--gold2,#f5c842);margin:0 0 6px}
.rl-sub{font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--muted,#5a6488);margin:0 0 20px}
.rl-box label{display:block;font-family:'JetBrains Mono',monospace;font-size:11px;letter-spacing:2px;text-transform:uppercase;color:var(--muted,#5a6488);margin-bottom:6px}
.rl-box input{width:100%;box-sizing:border-box;background:var(--bg3,#161a2e);border:1px solid var(--border,#2a3060);color:var(--text,#d0d8f0);font-family:'JetBrains Mono',monospace;font-size:15px;padding:10px 12px;border-radius:4px;outline:none;margin-bottom:12px;transition:border-color .2s}
.rl-box input:focus{border-color:var(--gold,#c8952a)}
.rl-err{min-height:16px;margin-bottom:12px;font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--red,#ff4f6e)}
.rl-err.busy{color:var(--muted,#5a6488)}
.rl-actions{display:flex;gap:10px}
.rl-btn{flex:1;padding:10px 16px;font-family:'Inter',sans-serif;font-size:13px;font-weight:700;letter-spacing:1px;text-transform:uppercase;border-radius:4px;cursor:pointer;transition:all .15s}
.rl-btn.go{background:rgba(200,149,42,.15);border:1px solid var(--gold,#c8952a);color:var(--gold2,#f5c842)}
.rl-btn.go:hover{background:rgba(200,149,42,.28)}
.rl-btn.go:disabled{opacity:.5;cursor:default}
.rl-btn.no{flex:0 0 auto;background:none;border:1px solid var(--border,#2a3060);color:var(--muted,#5a6488)}
.rl-btn.no:hover{color:var(--text,#d0d8f0)}
.rl-hint{margin:14px 0 0;text-align:center;font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--muted,#5a6488)}
`;

// ─── Public API ───────────────────────────────────────────────────────────────
// onChange(user | null, reason)   reason: 'restore' | 'login' | 'logout' | 'sync'
export function createAuth({ db, onChange }) {
  let current = null;
  let modal = null;

  const same = (a, b) => (a ? a.key : null) === (b ? b.key : null);
  const pub  = (s) => (s ? { key: s.key, name: s.name } : null);

  function emit(u, why) {
    current = u;
    if (u) closeModal();
    try { onChange(u, why); } catch (e) { console.error('[auth] onChange failed:', e); }
  }

  async function verify(s) {
    if (s.key === LEGACY) return true;
    try { return (await getDoc(doc(db, 'admins', s.key))).exists(); }
    catch (e) { return true; }   // offline → keep session
  }

  async function checkCreds(username, password) {
    try {
      const snap = await getDoc(doc(db, 'auction', 'password'));
      if (password === (snap.exists() ? snap.data().value : DEFAULT_PW)) return { key: LEGACY, name: 'Admin' };
    } catch (e) {}
    if (!username) return null;
    try {
      const a = await getDoc(doc(db, 'admins', username.toLowerCase()));
      if (a.exists() && a.data().passwordHash === hashPw(password))
        return { key: username.toLowerCase(), name: a.data().username || username };
    } catch (e) {}
    return null;
  }

  // ── Modal ──
  function buildModal() {
    const st = document.createElement('style');
    st.textContent = CSS;
    document.head.appendChild(st);

    modal = document.createElement('div');
    modal.className = 'rl-overlay';
    modal.innerHTML = `
      <div class="rl-box">
        <h3>Admin Login</h3>
        <p class="rl-sub">One login for Auction · Queue · Party</p>
        <form autocomplete="on">
          <label>Username</label>
          <input type="text" name="username" autocomplete="username" placeholder="username">
          <label>Password</label>
          <input type="password" name="password" autocomplete="current-password" placeholder="••••••••">
          <div class="rl-err"></div>
          <div class="rl-actions">
            <button type="submit" class="rl-btn go">Login</button>
            <button type="button" class="rl-btn no">Cancel</button>
          </div>
        </form>
        <p class="rl-hint">Leave username blank to use the shared admin password</p>
      </div>`;
    document.body.appendChild(modal);

    const form = modal.querySelector('form');
    const user = form.elements.username;
    const pw   = form.elements.password;
    const err  = modal.querySelector('.rl-err');
    const go   = modal.querySelector('.rl-btn.go');
    let busy = false;

    modal.querySelector('.rl-btn.no').addEventListener('click', closeModal);
    modal.addEventListener('click', (e) => { if (e.target === modal) closeModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (busy) return;
      busy = true; go.disabled = true;
      err.className = 'rl-err busy'; err.textContent = 'Checking…';
      const u = await checkCreds(user.value.trim(), pw.value);
      busy = false; go.disabled = false;
      if (u) {
        write(u);
        pw.value = '';
        emit(u, 'login');
      } else {
        err.className = 'rl-err'; err.textContent = 'Incorrect username or password.';
        pw.value = ''; pw.focus();
      }
    });
  }

  function openLogin() {
    if (!modal) buildModal();
    const form = modal.querySelector('form');
    form.elements.username.value = '';
    form.elements.password.value = '';
    modal.querySelector('.rl-err').textContent = '';
    modal.classList.add('open');
    setTimeout(() => form.elements.username.focus(), 80);
  }
  function closeModal() { if (modal) modal.classList.remove('open'); }

  function logout() {
    store.del();
    emit(null, 'logout');
  }

  // ── Cross-tab sync ──
  window.addEventListener('storage', (e) => {
    if (e.key !== null && e.key !== STORE_KEY) return;
    const u = pub(read());
    if (!same(u, current)) emit(u, 'sync');
  });

  // ── Restore on load (async so the host page finishes initialising first) ──
  (async () => {
    await Promise.resolve();
    const s = read();
    if (s && await verify(s)) { write(s); emit(pub(s), 'restore'); }
    else { if (s) store.del(); emit(null, 'restore'); }
  })();

  return { openLogin, logout, get user() { return current; } };
}
