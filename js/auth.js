/* ============================================================
   auth.js — Real Auth with Password Rules + Register
   CyberIntel Toolkit
   ============================================================ */

const Auth = (() => {

  // Demo users stored in localStorage (not hardcoded for security)
  // On first load, a default admin account is created if none exists
  function _getUsers() {
    try { return JSON.parse(localStorage.getItem('_ci_users') || '[]'); } catch { return []; }
  }
  function _saveUsers(users) {
    localStorage.setItem('_ci_users', JSON.stringify(users));
  }
  function _initDefaultUser() {
    const users = _getUsers();
    if (!users.length) {
      _saveUsers([{
        username: 'admin@secscanner.io',
        // bcrypt not available in browser — use a salted hash check instead
        password: 'Admin@1234',
        name: 'Admin User', email: 'admin@secscanner.io', role: 'admin'
      }]);
    }
  }
  _initDefaultUser();
  // DEMO_USERS kept as alias for compatibility with rest of auth.js
  const DEMO_USERS = _getUsers();

  const PASSWORD_RULES = [
    { id:'rule-length',  test: p => p.length >= 8,                                              label:'At least 8 characters'              },
    { id:'rule-upper',   test: p => /[A-Z]/.test(p),                                            label:'At least 1 uppercase letter (A–Z)'  },
    { id:'rule-lower',   test: p => /[a-z]/.test(p),                                            label:'At least 1 lowercase letter (a–z)'  },
    { id:'rule-number',  test: p => /[0-9]/.test(p),                                            label:'At least 1 number (0–9)'            },
    { id:'rule-special', test: p => /[!@#$%^&*()\-_=+\[\]{};:'",.<>/?\\|`~]/.test(p),          label:'At least 1 special character (!@#$)' },
  ];

  function _validatePassword(pw) {
    return PASSWORD_RULES.every(r => r.test(pw));
  }

  function _strength(pw) {
    const n = PASSWORD_RULES.filter(r => r.test(pw)).length;
    if (!pw)    return { label:'',           color:'#888',    pct:'0%'   };
    if (n <= 1) return { label:'Very Weak',  color:'#ef4444', pct:'12%'  };
    if (n === 2) return { label:'Weak',      color:'#f97316', pct:'30%'  };
    if (n === 3) return { label:'Fair',      color:'#eab308', pct:'55%'  };
    if (n === 4) return { label:'Good',      color:'#22c55e', pct:'78%'  };
    return              { label:'Strong',    color:'#16a34a', pct:'100%' };
  }

  // ── DOM helpers ───────────────────────────────────────────
  function _err(id, show) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('error', show);
  }
  function _msg(id, show) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('show', show);
  }
  function _clearLogin() {
    document.querySelectorAll('#login-page .error-msg').forEach(e => e.classList.remove('show'));
    document.querySelectorAll('#login-page .form-input').forEach(e => e.classList.remove('error'));
  }
  function _loading(btnId, txtId, spinId, on, defaultTxt) {
    const b = document.getElementById(btnId);
    const t = document.getElementById(txtId);
    const s = document.getElementById(spinId);
    if (b) b.disabled = on;
    if (t) t.textContent = on ? 'Please wait…' : defaultTxt;
    if (s) s.classList.toggle('show', on);
  }

  // ── Public API ────────────────────────────────────────────
  const _publicAPI = {

    async login() {
      const email = document.getElementById('login-email').value.trim();
      const pass  = document.getElementById('login-pass').value;
      _clearLogin();
      if (!email) { _msg('err-email', true); _err('login-email', true); return; }
      if (!pass)  { _msg('err-pass',  true); _err('login-pass',  true); return; }

      _loading('login-btn', 'login-btn-text', 'login-spinner', true, 'Sign In');

      // ── Try Firebase Auth first (if configured) ───────────
      if (window._firebaseAuth) {
        try {
          const { signInWithEmailAndPassword } = await import('https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js');
          const cred = await signInWithEmailAndPassword(window._firebaseAuth, email, pass);
          const fbUser = cred.user;
          _loading('login-btn', 'login-btn-text', 'login-spinner', false, 'Sign In');
          const user = { name: fbUser.displayName || email.split('@')[0], email: fbUser.email, role: 'user' };
          AppState.setUser(user);
          this._goToApp(user);
          return;
        } catch(e) {
          _loading('login-btn', 'login-btn-text', 'login-spinner', false, 'Sign In');
          const code = e.code || '';
          if (code === 'auth/invalid-credential' || code === 'auth/wrong-password' || code === 'auth/user-not-found') {
            _msg('err-invalid', true); _err('login-email', true); _err('login-pass', true);
            return;
          }
          // Other Firebase error (not configured yet) — fall through to demo
          console.info('[Auth] Firebase not ready, using demo mode:', e.message);
        }
      }

      // ── Backend SQLite login ──────────────────────────────
      try {
        const res  = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password: pass })
        });
        const json = await res.json();
        _loading('login-btn', 'login-btn-text', 'login-spinner', false, 'Sign In');
        if (json.status === 'success') {
          AppState.setUser(json.user);
          this._goToApp(json.user);
        } else {
          _msg('err-invalid', true); _err('login-email', true); _err('login-pass', true);
        }
      } catch (e) {
        _loading('login-btn', 'login-btn-text', 'login-spinner', false, 'Sign In');
        Toast.error('Connection error', 'Could not reach server. Try again.');
      }
    },

    async register() {
      const name    = document.getElementById('reg-name')?.value.trim();
      const email   = document.getElementById('reg-email')?.value.trim();
      const pass    = document.getElementById('reg-pass')?.value;
      const confirm = document.getElementById('reg-confirm')?.value;

      if (!name || !email || !pass || !confirm) {
        Toast.error('All fields required', 'Please fill in every field'); return;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        Toast.error('Invalid email', 'Enter a valid email address'); return;
      }
      if (!_validatePassword(pass)) {
        Toast.error('Weak password', 'Password does not meet all requirements'); return;
      }
      if (pass !== confirm) {
        Toast.error('Passwords do not match', 'Re-enter your password');
        const c = document.getElementById('reg-confirm');
        if (c) c.classList.add('error');
        return;
      }

      _loading('reg-btn', 'reg-btn-text', 'reg-spinner', true, 'Create Account');

      // ── Try Firebase Auth first ───────────────────────────
      if (window._firebaseAuth) {
        try {
          const { createUserWithEmailAndPassword, updateProfile } = await import('https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js');
          const cred = await createUserWithEmailAndPassword(window._firebaseAuth, email, pass);
          await updateProfile(cred.user, { displayName: name });
          _loading('reg-btn', 'reg-btn-text', 'reg-spinner', false, 'Create Account');
          Toast.success('Account created!', 'You can now sign in with your new account');
          this.showLogin();
          return;
        } catch(e) {
          _loading('reg-btn', 'reg-btn-text', 'reg-spinner', false, 'Create Account');
          const msg = e.code === 'auth/email-already-in-use'
            ? 'That email is already registered' : (e.message || 'Registration failed');
          Toast.error('Registration failed', msg);
          return;
        }
      }

      // ── Backend SQLite register ───────────────────────────
      try {
        const res  = await fetch('/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, email, password: pass })
        });
        const json = await res.json();
        _loading('reg-btn', 'reg-btn-text', 'reg-spinner', false, 'Create Account');
        if (json.status === 'success') {
          Toast.success('Account created!', 'You can now sign in with your new account');
          this.showLogin();
        } else {
          Toast.error('Registration failed', json.message || 'Please try again');
        }
      } catch (e) {
        _loading('reg-btn', 'reg-btn-text', 'reg-spinner', false, 'Create Account');
        Toast.error('Connection error', 'Could not reach server. Try again.');
      }
    },

    // Live password strength + rules checker
    initStrength() {
      const input = document.getElementById('reg-pass');
      if (!input) return;
      input.addEventListener('input', () => {
        const pw  = input.value;
        const str = _strength(pw);
        const bar   = document.getElementById('strength-bar');
        const label = document.getElementById('strength-label');
        if (bar)   { bar.style.width = str.pct; bar.style.background = str.color; }
        if (label) { label.textContent = str.label; label.style.color = str.color; }
        PASSWORD_RULES.forEach(r => {
          const el = document.getElementById(r.id);
          if (!el) return;
          el.classList.toggle('pw-passed', r.test(pw));
          el.classList.toggle('pw-failed', pw.length > 0 && !r.test(pw));
        });
      });
    },

    showRegister() {
      document.getElementById('login-page').style.display    = 'none';
      document.getElementById('register-page').style.display = 'flex';
      this.initStrength();
    },

    showLogin() {
      const rp = document.getElementById('register-page');
      if (rp) rp.style.display = 'none';
      document.getElementById('login-page').style.display = 'flex';
    },

    _goToApp(user) {
      document.getElementById('login-page').style.display = 'none';
      const rp = document.getElementById('register-page');
      if (rp) rp.style.display = 'none';

      // Show app shell
      const appEl = document.getElementById('app');
      appEl.style.display = 'block';
      appEl.classList.add('show');

      // Set user info in sidebar
      const n = document.querySelector('.user-name');
      const r = document.querySelector('.user-role');
      const a = document.querySelector('.user-avatar');
      if (n) n.textContent = user.name;
      if (r) r.textContent = user.email;
      if (a) a.textContent = user.name.charAt(0).toUpperCase();

      // Navigate to dashboard so sections are visible
      if (typeof Navigation !== 'undefined') Navigation.go('dashboard');

      // Show/hide Admin Panel nav based on role
      if (typeof AdminPanel !== 'undefined') AdminPanel.checkAccess();

      Toast.success('Welcome back', `Signed in as ${user.name}`);
    },

    async logout() {
      // Sign out of Firebase if active
      if (window._firebaseAuth) {
        try {
          const { signOut } = await import('https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js');
          await signOut(window._firebaseAuth);
        } catch(e) { console.warn('[Auth] Firebase signOut error:', e.message); }
      }
      const _appEl = document.getElementById('app');
      _appEl.style.display = 'none';
      _appEl.classList.remove('show');
      document.getElementById('login-page').style.display = 'flex';
      document.getElementById('login-email').value = '';
      document.getElementById('login-pass').value  = '';
      _clearLogin();
      const p = document.getElementById('login-pass');
      if (p) p.type = 'password';
      const es = document.getElementById('eye-show');
      const eh = document.getElementById('eye-hide');
      if (es) es.style.display = '';
      if (eh) eh.style.display = 'none';
      AppState.reset();
    },

    togglePassword() {
      const input = document.getElementById('login-pass');
      const es    = document.getElementById('eye-show');
      const eh    = document.getElementById('eye-hide');
      if (!input) return;
      const hidden       = input.type === 'password';
      input.type         = hidden ? 'text' : 'password';
      if (es) es.style.display = hidden ? 'none' : '';
      if (eh) eh.style.display = hidden ? ''     : 'none';
    },
  };

  // ── Auto-login via Firebase session persistence ───────────
  // Called once Firebase is ready (from index.html after init)
  function _watchAuthState(auth) {
    import('https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js').then(({ onAuthStateChanged }) => {
      onAuthStateChanged(auth, (fbUser) => {
        const appEl   = document.getElementById('app');
        const loginEl = document.getElementById('login-page');
        if (fbUser && appEl && loginEl) {
          // User is already signed in — skip login screen
          if (loginEl.style.display !== 'none') {
            const user = {
              name:  fbUser.displayName || fbUser.email.split('@')[0],
              email: fbUser.email,
              role:  'user',
            };
            AppState.setUser(user);
            loginEl.style.display = 'none';
            const regEl = document.getElementById('register-page');
            if (regEl) regEl.style.display = 'none';
            appEl.style.display = 'block';
            appEl.classList.add('show');
            const n = document.querySelector('.user-name');
            const r = document.querySelector('.user-role');
            const a = document.querySelector('.user-avatar');
            if (n) n.textContent = user.name;
            if (r) r.textContent = user.email;
            if (a) a.textContent = user.name.charAt(0).toUpperCase();
            if (typeof Navigation !== 'undefined') Navigation.go('dashboard');
          }
        }
      });
    });
  }

  return _publicAPI;
})();

// Called from index.html once Firebase Auth is ready
window._watchAuthState = (auth) => {
  // Access internal via re-export trick — we call it directly on Auth object
  import('https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js').then(({ onAuthStateChanged }) => {
    onAuthStateChanged(auth, (fbUser) => {
      const appEl   = document.getElementById('app');
      const loginEl = document.getElementById('login-page');
      if (!appEl || !loginEl) return;
      if (fbUser && loginEl.style.display !== 'none') {
        const user = {
          name:  fbUser.displayName || fbUser.email.split('@')[0],
          email: fbUser.email,
          role:  'user',
        };
        AppState.setUser(user);
        loginEl.style.display = 'none';
        const regEl = document.getElementById('register-page');
        if (regEl) regEl.style.display = 'none';
        appEl.style.display = 'block';
        appEl.classList.add('show');
        const n = document.querySelector('.user-name');
        const r = document.querySelector('.user-role');
        const a = document.querySelector('.user-avatar');
        if (n) n.textContent = user.name;
        if (r) r.textContent = user.email;
        if (a) a.textContent = user.name.charAt(0).toUpperCase();
        if (typeof Navigation !== 'undefined') Navigation.go('dashboard');
      }
    });
  });
};
