/* ============================================================
   toast.js — Toast Notification System
   Security Scanner
   ============================================================ */

const Toast = (() => {

  const DURATION = 3500; // ms before auto-dismiss

  // SVG icons per type
  const ICONS = {
    success: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                <polyline points="20 6 9 17 4 12"/>
              </svg>`,
    error:   `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <line x1="18" y1="6" x2="6" y2="18"/>
                <line x1="6" y1="6" x2="18" y2="18"/>
              </svg>`,
    info:    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="16" x2="12" y2="12"/>
                <line x1="12" y1="8" x2="12.01" y2="8"/>
              </svg>`,
  };

  function _getContainer() {
    return document.getElementById('toast-container');
  }

  function _dismiss(toastEl) {
    toastEl.classList.add('fade-out');
    setTimeout(() => toastEl.remove(), 300);
  }

  // ── Public API ─────────────────────────────────────────────
  return {

    /**
     * Show a toast notification.
     * @param {'success'|'error'|'info'} type
     * @param {string} title  - Bold title text
     * @param {string} [sub]  - Optional subtitle
     */
    show(type, title, sub = '') {
      const container = _getContainer();
      if (!container) return;

      const toast = document.createElement('div');
      toast.className = `toast ${type}`;
      toast.innerHTML = `
        <div class="toast-icon">${ICONS[type] || ICONS.info}</div>
        <div>
          <div class="toast-text">${title}</div>
          ${sub ? `<div class="toast-sub">${sub}</div>` : ''}
        </div>
      `;

      container.appendChild(toast);

      // Auto-dismiss
      setTimeout(() => _dismiss(toast), DURATION);
    },

    success(title, sub)  { this.show('success', title, sub); },
    error(title, sub)    { this.show('error',   title, sub); },
    info(title, sub)     { this.show('info',    title, sub); },

  };

})();
