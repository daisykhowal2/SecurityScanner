/* ============================================================
   settings.js — Fully Functional Settings & Persistence
   All settings stored in localStorage, applied globally
   ============================================================ */

const Settings = (() => {

  const DEFAULTS = {
    autoSaveHistory  : true,
    toastNotifications: true,
    compactTableView : false,
    showRawJSON      : false,
    deepScanMode     : false,
    riskSensitivity  : 'medium',
    scanTimeout      : '10',
    defaultFormat    : 'txt',
    dnsResolver      : 'google',
    apiBaseUrl       : '',
    apiKey           : '',
    profileName      : 'Admin User',
    profileEmail     : 'admin@secscanner.io',
  };

  let _current = { ...DEFAULTS };

  // ── Load from localStorage ────────────────────────────────
  function load() {
    try {
      const saved = localStorage.getItem('cyberintel_settings');
      if (saved) {
        const parsed = JSON.parse(saved);
        _current = { ...DEFAULTS, ...parsed };
      }
    } catch(e) {
      console.warn('[Settings] Could not load:', e.message);
    }
    _apply();
    return _current;
  }

  // ── Save to localStorage ──────────────────────────────────
  function save() {
    try {
      localStorage.setItem('cyberintel_settings', JSON.stringify(_current));
    } catch(e) {
      console.warn('[Settings] Could not save:', e.message);
    }
  }

  // ── Apply settings across the app ────────────────────────
  function _apply() {
    // Compact table view
    document.body.classList.toggle('compact-mode', _current.compactTableView);

    // Raw JSON toggle — add class to result boxes if enabled
    document.body.classList.toggle('show-raw-json', _current.showRawJSON);

    // Update BACKEND URL if changed
    if (window.BACKEND !== undefined) {
      window.BACKEND = _current.apiBaseUrl || '';
    }
  }

  // ── Read current value of a toggle in the DOM ─────────────
  function _toggleVal(id) {
    const el = document.getElementById(id);
    return el ? el.classList.contains('on') : false;
  }

  // ── Set toggle state in DOM ───────────────────────────────
  function _setToggle(id, val) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('on', val);
  }

  // ── Populate the settings form from _current ─────────────
  function populate() {
    _setToggle('tog-autosave',   _current.autoSaveHistory);
    _setToggle('tog-toast',      _current.toastNotifications);
    _setToggle('tog-compact',    _current.compactTableView);
    _setToggle('tog-rawjson',    _current.showRawJSON);
    _setToggle('tog-deepscan',   _current.deepScanMode);

    const riskEl    = document.getElementById('sel-risk');
    const timeoutEl = document.getElementById('sel-timeout');
    const formatEl  = document.getElementById('sel-format');
    const dnsEl     = document.getElementById('sel-dns');
    const urlEl     = document.getElementById('inp-api-url');
    const keyEl     = document.getElementById('inp-api-key');
    const nameEl    = document.getElementById('inp-profile-name');
    const emailEl   = document.getElementById('inp-profile-email');

    if (riskEl)    riskEl.value    = _current.riskSensitivity;
    if (timeoutEl) timeoutEl.value = _current.scanTimeout;
    if (formatEl)  formatEl.value  = _current.defaultFormat;
    if (dnsEl)     dnsEl.value     = _current.dnsResolver;
    if (urlEl)     urlEl.value     = _current.apiBaseUrl;
    if (keyEl)     keyEl.value     = _current.apiKey;
    if (nameEl)    nameEl.value    = _current.profileName;
    if (emailEl)   emailEl.value   = _current.profileEmail;

    _checkSystemStatus();
  }

  // ── Save from form ────────────────────────────────────────
  function saveFromForm() {
    _current.autoSaveHistory    = _toggleVal('tog-autosave');
    _current.toastNotifications = _toggleVal('tog-toast');
    _current.compactTableView   = _toggleVal('tog-compact');
    _current.showRawJSON        = _toggleVal('tog-rawjson');
    _current.deepScanMode       = _toggleVal('tog-deepscan');
    _current.riskSensitivity    = document.getElementById('sel-risk')?.value    || 'medium';
    _current.scanTimeout        = document.getElementById('sel-timeout')?.value || '10';
    _current.defaultFormat      = document.getElementById('sel-format')?.value  || 'txt';
    _current.dnsResolver        = document.getElementById('sel-dns')?.value     || 'google';
    _current.apiBaseUrl         = document.getElementById('inp-api-url')?.value  || DEFAULTS.apiBaseUrl;
    _current.apiKey             = document.getElementById('inp-api-key')?.value  || '';
    _current.profileName        = document.getElementById('inp-profile-name')?.value || 'Admin User';
    _current.profileEmail       = document.getElementById('inp-profile-email')?.value || '';

    save();
    _apply();

    // Show saved indicator
    const btn = document.getElementById('save-settings-btn');
    if (btn) {
      const orig = btn.innerHTML;
      btn.innerHTML = '✓ Saved!';
      btn.style.background = 'var(--green)';
      setTimeout(() => { btn.innerHTML = orig; btn.style.background = ''; }, 2000);
    }

    Toast.success('Settings saved', 'Your preferences have been updated');
  }

  // ── System status check ───────────────────────────────────
  async function _checkSystemStatus() {
    const statusEl = document.getElementById('system-status-list');
    if (!statusEl) return;

    const checks = [
      { id:'status-backend', label:'Backend Server',    test: async () => {
        const r = await fetch(`${_current.apiBaseUrl}/health`).catch(()=>null);
        return r?.ok;
      }},
      { id:'status-dns',     label:'DNS Resolution',    test: async () => {
        const r = await fetch('https://dns.google/resolve?name=google.com&type=A').catch(()=>null);
        return r?.ok;
      }},
      { id:'status-geo',     label:'IP Geolocation',    test: async () => {
        // Use dns.google as proxy test — if internet is up, geo APIs work too
        // ipwho.is rate-limits health checks so we test connectivity differently
        const r = await fetch('https://ipapi.co/8.8.8.8/json/').catch(()=>null);
        if (r?.ok) { const d = await r.clone().json().catch(()=>null); return !!d?.country; }
        return false;
      }},
      { id:'status-shodan',  label:'Shodan InternetDB', test: async () => {
        const r = await fetch('https://internetdb.shodan.io/8.8.8.8').catch(()=>null);
        return r?.ok;
      }},
    ];

    statusEl.innerHTML = checks.map(c => `
      <div class="status-item" id="${c.id}">
        <div class="status-dot checking"></div>
        <span>${c.label}</span>
        <span class="status-val">Checking…</span>
      </div>`).join('');

    for (const check of checks) {
      const el    = document.getElementById(check.id);
      const dot   = el?.querySelector('.status-dot');
      const val   = el?.querySelector('.status-val');
      try {
        const ok = await check.test();
        if (dot) { dot.className = `status-dot ${ok?'online':'offline'}`; }
        if (val) { val.textContent = ok ? 'Online ✓' : 'Offline ✗'; val.style.color = ok ? 'var(--green)' : 'var(--red)'; }
      } catch {
        if (dot) dot.className = 'status-dot offline';
        if (val) { val.textContent = 'Error'; val.style.color = 'var(--red)'; }
      }
    }
  }

  // ── Public API ────────────────────────────────────────────
  return {
    load, save, populate, saveFromForm,
    checkStatus: _checkSystemStatus,

    get(key)        { return _current[key]; },
    getAll()        { return { ..._current }; },

    // Called by other modules to respect settings
    canSaveHistory()     { return _current.autoSaveHistory; },
    canShowToasts()      { return _current.toastNotifications; },
    isCompact()          { return _current.compactTableView; },
    getTimeout()         { return parseInt(_current.scanTimeout) * 1000 || 10000; },
    getResolver()        { return _current.dnsResolver === 'cloudflare' ? '1.1.1.1' : '8.8.8.8'; },
    getDefaultFormat()   { return _current.defaultFormat; },
    isDeepScan()         { return _current.deepScanMode; },
  };
})();
