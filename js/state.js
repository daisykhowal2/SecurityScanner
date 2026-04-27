/* ============================================================
   state.js — Centralized Application State
   Security Scanner — DB-backed history via /api/history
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

  // ── DB helpers ────────────────────────────────────────────

  function _getEmail() {
    return _user.email || '';
  }

  async function _dbSave(entry) {
    try {
      const res = await fetch('/api/history', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email:     _getEmail(),
          tool:      entry.tool,
          toolName:  entry.toolName,
          input:     entry.input,
          summary:   entry.result?.summary || '',
          result:    entry.result || {},
          timestamp: entry.timestamp,
        }),
      });
      const data = await res.json();
      if (data.status === 'success' && data.id) {
        const local = _history.find(e => e._tmpId === entry._tmpId);
        if (local) local.id = data.id;
      }
    } catch (err) {
      console.warn('[DB] Save failed:', err);
    }
  }

  async function _dbDelete(id) {
    try {
      await fetch(`/api/history/${id}?email=${encodeURIComponent(_getEmail())}`, {
        method: 'DELETE',
      });
    } catch (err) {
      console.warn('[DB] Delete failed:', err);
    }
  }

  async function _dbClear() {
    try {
      await fetch(`/api/history/clear?email=${encodeURIComponent(_getEmail())}`, {
        method: 'DELETE',
      });
    } catch (err) {
      console.warn('[DB] Clear failed:', err);
    }
  }

  // ── Public API ─────────────────────────────────────────────
  return {

    on(event, fn) {
      if (!_listeners[event]) _listeners[event] = [];
      _listeners[event].push(fn);
    },

    getHistory() {
      return [..._history];
    },

    async loadHistoryFromDB() {
      const email = _getEmail();
      if (!email) return;
      try {
        const res  = await fetch(`/api/history?email=${encodeURIComponent(email)}`);
        const data = await res.json();
        if (data.status === 'success') {
          _history = data.history.map(r => ({
            id:        r.id,
            tool:      r.tool,
            toolName:  r.tool_name,
            input:     r.input,
            result:    r.result || { summary: r.summary, rows: [] },
            timestamp: r.timestamp,
          }));
          _stats.total   = _history.length;
          _stats.success = _history.length;
          _emit('history:updated', _history);
          _emit('stats:updated', { ..._stats });
        }
      } catch (err) {
        console.warn('[DB] Load history failed:', err);
      }
    },

    addHistoryEntry(entry) {
      entry._tmpId = Date.now() + Math.random();
      if (!entry.id) entry.id = entry._tmpId;
      _history.unshift(entry);
      _stats.total++;
      _stats.success++;
      _emit('history:updated', _history);
      _emit('stats:updated', { ..._stats });
      _dbSave(entry);
    },

    deleteHistoryEntry(id) {
      _history = _history.filter(e => e.id !== id);
      _emit('history:updated', _history);
      _dbDelete(id);
    },

    clearHistory() {
      _history = [];
      _emit('history:updated', _history);
      _dbClear();
    },

    getStats() {
      return { ..._stats };
    },

    incrementError() {
      _stats.errors++;
      _emit('stats:updated', { ..._stats });
    },

    getUser() {
      return { ..._user };
    },

    setUser(data) {
      _user = { ..._user, ...data };
      _emit('user:updated', _user);
      // Load this user's history from DB right after login
      this.loadHistoryFromDB();
    },

    reset() {
      _history = [];
      _stats   = { total: 0, success: 0, errors: 0 };
      _emit('state:reset');
    },

  };

})();
