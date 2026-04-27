/* ============================================================
   app.js — Application Entry Point & Event Binding
   Security Scanner
   ============================================================
   Responsibilities:
     • Initialize all modules
     • Wire up all DOM event listeners
     • Bridge AppState events → UI updates
   ============================================================ */

document.addEventListener('DOMContentLoaded', () => {

  // ── Module Init ──────────────────────────────────────────

  Dashboard.init();
  Navigation.bindEvents();


  // ── AppState → Dashboard bridge ──────────────────────────
  // When a new entry is added to history, push it to the activity feed

  AppState.on('history:updated', (history) => {
    // The newest entry is always at index 0 after an add
    // We distinguish add vs delete/clear by checking if count grew
    const stats = AppState.getStats();
    if (history.length > 0 && stats.total === history.length) {
      Dashboard.addActivity(history[0]);
    }
  });


  // ── Login Page ───────────────────────────────────────────

  const loginEmailInput = document.getElementById('login-email');
  const loginPassInput  = document.getElementById('login-pass');
  const loginBtn        = document.getElementById('login-btn');
  const togglePassBtn   = document.getElementById('toggle-pass');

  if (loginBtn)       loginBtn.addEventListener('click',   () => Auth.login());
  if (loginEmailInput) loginEmailInput.addEventListener('keydown', e => { if (e.key === 'Enter') Auth.login(); });
  if (loginPassInput)  loginPassInput.addEventListener('keydown',  e => { if (e.key === 'Enter') Auth.login(); });
  if (togglePassBtn)  togglePassBtn.addEventListener('click', () => Auth.togglePassword());


  // ── Tools Page ───────────────────────────────────────────

  // Run buttons — one listener per tool
  ['whois', 'dns', 'ipgeo', 'port', 'ssl'].forEach(id => {
    const btn = document.getElementById(`${id}-btn`);
    if (btn && id !== 'ipgeo') btn.addEventListener('click', () => Tools.run(id));

    // Allow Enter key in input field
    const input = document.getElementById(`${id}-input`);
    if (input && id !== 'ipgeo') input.addEventListener('keydown', e => { if (e.key === 'Enter') Tools.run(id); });
    if (input && id === 'ipgeo') input.addEventListener('keydown', e => { if (e.key === 'Enter') IPGeoUI.run(); });
  });

  // Filter tabs
  let currentFilter = 'all';

  document.querySelectorAll('.filter-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      currentFilter = tab.dataset.filter || 'all';
      document.querySelectorAll('.filter-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      Tools.filter(currentFilter, document.getElementById('tool-search')?.value || '');
    });
  });

  // Tool search box
  const toolSearch = document.getElementById('tool-search');
  if (toolSearch) {
    toolSearch.addEventListener('input', () => {
      Tools.filter(currentFilter, toolSearch.value);
    });
  }


  // ── History Page ─────────────────────────────────────────

  const historySearch = document.getElementById('history-search');
  const historyFilter = document.getElementById('history-filter');
  const clearHistBtn  = document.getElementById('clear-history-btn');

  if (historySearch) historySearch.addEventListener('input', () => History.filter());
  if (historyFilter) historyFilter.addEventListener('change', () => History.filter());
  if (clearHistBtn)  clearHistBtn.addEventListener('click',  () => History.clearAll());

  // Modal close
  const modalOverlay = document.getElementById('detail-modal');
  const modalClose   = document.getElementById('modal-close-btn');

  if (modalClose)   modalClose.addEventListener('click', () => History.closeModal());
  if (modalOverlay) {
    modalOverlay.addEventListener('click', e => {
      if (e.target === modalOverlay) History.closeModal();
    });
  }


  // ── Reports Page ─────────────────────────────────────────

  const downloadBtn = document.getElementById('download-report-btn');
  if (downloadBtn) downloadBtn.addEventListener('click', () => Reports.download());


  // ── Settings Page ────────────────────────────────────────

  const saveSettingsBtn = document.getElementById('save-settings-btn');
  if (saveSettingsBtn) {
    saveSettingsBtn.addEventListener('click', () => {
      Toast.success('Settings saved', 'Your preferences have been updated.');
    });
  }

  const apiKeyToggle = document.getElementById('toggle-api-key');
  if (apiKeyToggle) {
    apiKeyToggle.addEventListener('click', () => {
      const inp = document.getElementById('api-key-input');
      if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
    });
  }


  // ── Populate settings when section opens ───────────────
  document.addEventListener('section:changed', (e) => {
    if (e.detail === 'settings' && typeof Settings !== 'undefined') {
      Settings.populate();
    }
    // Re-check backend status whenever user navigates to dashboard
    if (e.detail === 'dashboard' && typeof _checkSystemStatus !== 'undefined') {
      setTimeout(_checkSystemStatus, 300);
    }
  });


  // ── Register Page ──────────────────────────────────────────
  const regConfirm = document.getElementById('reg-confirm');
  if (regConfirm) regConfirm.addEventListener('keydown', e => { if (e.key === 'Enter') Auth.register(); });
  // Init password strength checker (runs when register page opens)
  Auth.initStrength();


  // ── Website Intelligence Page ────────────────────────────

  const wiInput = document.getElementById('wi-input');
  if (wiInput) {
    wiInput.addEventListener('keydown', e => { if (e.key === 'Enter') WIPage.run(); });
  }


  // ── Keyboard shortcut: Esc closes modal ─────────────────

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') History.closeModal();
  });

});
