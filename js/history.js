/* ============================================================
   history.js — History Table, Filtering, Detail Modal
   Security Scanner
   ============================================================ */

const History = (() => {

  // ── Modal helpers ─────────────────────────────────────────

  function _openModal(entry) {
    const date    = new Date(entry.timestamp);
    const dateStr = date.toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });

    document.getElementById('modal-title').textContent = `${entry.toolName} — ${entry.input}`;
    document.getElementById('modal-body').innerHTML = `
      <div class="modal-meta">
        <div class="modal-meta-item">
          <div class="modal-meta-label">Tool</div>
          <div class="modal-meta-value">${entry.toolName}</div>
        </div>
        <div class="modal-meta-item">
          <div class="modal-meta-label">Input</div>
          <div class="modal-meta-value">${entry.input}</div>
        </div>
        <div class="modal-meta-item">
          <div class="modal-meta-label">Timestamp</div>
          <div class="modal-meta-value">${dateStr}</div>
        </div>
        <div class="modal-meta-item">
          <div class="modal-meta-label">Summary</div>
          <div class="modal-meta-value" style="font-size:11px">${entry.result.summary}</div>
        </div>
      </div>
      <div class="modal-result-block">
        <div class="modal-section-label">Full Result</div>
        ${entry.result.rows.map(r => `
          <div class="result-row">
            <span class="result-key">${r.k}</span>
            <span class="result-val ${r.cls || ''}">${r.v}</span>
          </div>
        `).join('')}
      </div>
    `;
    document.getElementById('detail-modal').classList.add('show');
  }

  // ── Table builder ─────────────────────────────────────────

  function _buildRow(entry) {
    const date    = new Date(entry.timestamp);
    const dateStr = date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
    const timeStr = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    const toolColors = {
      whois: 'chip-blue', dns: 'chip-green', ip: 'chip-cyan',
      ssl: 'chip-purple', shodan: 'chip-red', website: 'chip-pink',
    };
    const chipClass = toolColors[entry.tool] || 'chip-default';
    return `
      <tr data-id="${entry.id}" data-tool="${entry.tool}">
        <td><span class="tool-chip ${chipClass}">${entry.toolName}</span></td>
        <td class="truncate mono" title="${entry.input}" style="max-width:160px">${entry.input}</td>
        <td class="truncate" title="${entry.result.summary}" style="max-width:200px">${entry.result.summary}</td>
        <td class="mono" style="font-size:12px;color:var(--text-3);white-space:nowrap">${dateStr} ${timeStr}</td>
        <td>
          <div style="display:flex;gap:6px;">
            <button class="btn-ghost" onclick="History.viewDetail(${entry.id})">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                <circle cx="12" cy="12" r="3"/>
              </svg>
              View
            </button>
            <button class="btn-ghost danger" onclick="History.deleteEntry(${entry.id})" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="3 6 5 6 21 6"/>
                <path d="M19 6l-1 14H6L5 6"/>
              </svg>
            </button>
          </div>
        </td>
      </tr>
    `;
  }

  // ── Public API ─────────────────────────────────────────────
  return {

    /**
     * Render (or re-render) the history table with optional filtered data.
     * @param {Array} [filtered] - If omitted, renders full history from AppState.
     */
    render(filtered) {
      const data  = filtered !== undefined ? filtered : AppState.getHistory();
      const empty = document.getElementById('history-empty');
      const table = document.getElementById('history-table');
      const tbody = document.getElementById('history-tbody');

      if (!empty || !table || !tbody) return;

      if (data.length === 0) {
        empty.style.display = '';
        table.style.display = 'none';
        return;
      }

      empty.style.display = 'none';
      table.style.display = '';
      tbody.innerHTML     = data.map(_buildRow).join('');
    },

    /**
     * Apply search + tool filter and re-render.
     */
    filter() {
      const search = (document.getElementById('history-search')?.value || '').toLowerCase();
      const tool   = document.getElementById('history-filter')?.value || 'all';

      const filtered = AppState.getHistory().filter(e => {
        const matchTool   = tool === 'all' || e.tool === tool;
        const matchSearch = !search
          || e.input.toLowerCase().includes(search)
          || e.toolName.toLowerCase().includes(search)
          || e.result.summary.toLowerCase().includes(search);
        return matchTool && matchSearch;
      });

      this.render(filtered);
    },

    /**
     * Open the detail modal for a given entry ID.
     * @param {number} id
     */
    viewDetail(id) {
      const entry = AppState.getHistory().find(e => e.id === id);
      if (entry) _openModal(entry);
    },

    /**
     * Delete a single history entry.
     * @param {number} id
     */
    deleteEntry(id) {
      AppState.deleteHistoryEntry(id);
      this.filter(); // re-render with current filters
      Toast.info('Entry deleted', 'History entry removed');
    },

    /**
     * Clear all history entries.
     */
    clearAll() {
      if (AppState.getHistory().length === 0) {
        Toast.info('No history', 'Nothing to clear');
        return;
      }
      AppState.clearHistory();
      this.render();
      Toast.info('History cleared', 'All entries have been removed');
    },

    /**
     * Close the detail modal.
     */
    closeModal() {
      document.getElementById('detail-modal')?.classList.remove('show');
    },

  };

})();
