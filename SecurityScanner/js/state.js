/* ============================================================
   state.js — Centralized Application State
   Security Scanner
   ============================================================ */

const AppState = (() => {

  // ── Private state ──────────────────────────────────────────
  let _history = [];
  let _stats   = { total: 0, success: 0, errors: 0 };
  let _user    = { name: 'Admin User', email: 'admin@secscanner.io', role: 'admin' };

  // ── Listeners ─────────────────────────────────────────────
  const _listeners = {};

  function _emit(event, data) {
    if (_listeners[event]) {
      _listeners[event].forEach(fn => fn(data));
    }
  }

  // ── Public API ─────────────────────────────────────────────
  return {

    // Subscribe to a state event
    on(event, fn) {
      if (!_listeners[event]) _listeners[event] = [];
      _listeners[event].push(fn);
    },

    // ── History ──────────────────────────────────────────────

    getHistory() {
      return [..._history]; // return copy
    },

    addHistoryEntry(entry) {
      _history.unshift(entry);
      _stats.total++;
      _stats.success++;
      _emit('history:updated', _history);
      _emit('stats:updated', { ..._stats });

      // ── Firebase sync (non-blocking) ─────────────────────
      if (typeof window._addScan === 'function') {
        window._addScan({
          tool:      entry.tool,
          input:     entry.input,
          summary:   entry.result?.summary || '',
          timestamp: entry.timestamp,
        }).catch(err => console.warn('[Firebase] Write failed:', err));
      }
    },

    deleteHistoryEntry(id) {
      _history = _history.filter(e => e.id !== id);
      _emit('history:updated', _history);
    },

    clearHistory() {
      _history = [];
      _emit('history:updated', _history);
    },

    // ── Stats ─────────────────────────────────────────────────

    getStats() {
      return { ..._stats };
    },

    incrementError() {
      _stats.errors++;
      _emit('stats:updated', { ..._stats });
    },

    // ── User ──────────────────────────────────────────────────

    getUser() {
      return { ..._user };
    },

    setUser(data) {
      _user = { ..._user, ...data };
      _emit('user:updated', _user);
    },

    // ── Reset (on logout) ────────────────────────────────────

    reset() {
      _history = [];
      _stats   = { total: 0, success: 0, errors: 0 };
      _emit('state:reset');
    },

  };

})();
