/* ============================================================
   dashboard.js — Dashboard Stats, Activity Feed, Mini Charts
   Security Scanner v2
   ============================================================ */

const Dashboard = (() => {

  // ── Activity feed ──────────────────────────────────────────
  function _appendActivity(entry) {
    const feed = document.getElementById('activity-feed');
    if (!feed) return;
    const placeholder = feed.querySelector('[data-placeholder]');
    if (placeholder) placeholder.remove();
    const time = new Date(entry.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const item = document.createElement('div');
    item.className = 'activity-item';
    item.innerHTML = `
      <div class="activity-dot ${entry.dotColor || 'blue'}"></div>
      <div>
        <div class="activity-text">
          Ran <strong>${entry.toolName}</strong> on <strong>${entry.input}</strong>
          — ${entry.result.summary}
        </div>
        <div class="activity-time">${time} today</div>
      </div>`;
    feed.prepend(item);
    // Keep max 8 items
    const items = feed.querySelectorAll('.activity-item');
    if (items.length > 8) items[items.length - 1].remove();
  }

  // ── Stats updater ──────────────────────────────────────────
  function _updateStats(stats) {
    const totalEl  = document.getElementById('ov-activity');
    const succEl   = document.getElementById('ov-success');
    const errEl    = document.getElementById('ov-errors');
    const errBadge = document.getElementById('ov-error-badge');
    if (totalEl)  totalEl.textContent  = stats.total;
    if (succEl)   succEl.textContent   = stats.success;
    if (errEl)    errEl.textContent    = stats.errors;
    if (errBadge) errBadge.textContent = stats.errors > 0 ? `↑ ${stats.errors}` : '0';
    _updateCharts();
  }

  // ── Mini charts ────────────────────────────────────────────
  function _updateCharts() {
    _renderActivityChart();
    _renderToolUsage();
  }

  function _renderActivityChart() {
    const wrap = document.getElementById('activity-bar-chart');
    if (!wrap) return;
    const history = AppState.getHistory();

    // Group scans into 7 hourly buckets (most recent hour = rightmost bar)
    const now    = Date.now();
    const HOUR   = 3600000;
    const vals   = Array(7).fill(0);
    history.forEach(entry => {
      const age = now - new Date(entry.timestamp).getTime();
      const bucket = Math.floor(age / HOUR); // 0 = last hour, 1 = 1-2h ago …
      if (bucket < 7) vals[6 - bucket]++;
    });

    const max = Math.max(...vals, 1);
    wrap.innerHTML = vals.map((v, i) => {
      const pct    = Math.round((v / max) * 100);
      const isNow  = i === vals.length - 1;
      const label  = i === 6 ? 'now' : `${6 - i}h ago`;
      return `<div class="bar-chart-bar accent"
                title="${v} scan(s) — ${label}"
                style="height:${Math.max(4, pct)}%;opacity:${0.35 + (i / (vals.length - 1)) * 0.65}"
                data-val="${v}"></div>`;
    }).join('');
  }

  function _renderToolUsage() {
    const wrap = document.getElementById('tool-usage-chart');
    if (!wrap) return;
    const history = AppState.getHistory();
    const counts = {};
    const labels = { whois:'WHOIS', dns:'DNS', ipgeo:'IP Geo', port:'Port', ssl:'SSL', 'website-intel':'WI' };
    history.forEach(e => { counts[e.tool] = (counts[e.tool] || 0) + 1; });
    const max = Math.max(...Object.values(counts), 1);
    const colors = { whois:'var(--accent)', dns:'var(--green)', ipgeo:'var(--yellow)',
                     port:'var(--red)', ssl:'var(--purple)', 'website-intel':'var(--accent)' };
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5);
    if (!entries.length) {
      wrap.innerHTML = '<div style="color:var(--text-3);font-size:12px;padding:8px 0">Run tools to see usage stats</div>';
      return;
    }
    wrap.innerHTML = entries.map(([tool, cnt]) => `
      <div class="usage-bar-item">
        <span class="usage-bar-name">${labels[tool] || tool}</span>
        <div class="usage-bar-track">
          <div class="usage-bar-fill" style="width:${Math.round(cnt/max*100)}%;background:${colors[tool]||'var(--accent)'}"></div>
        </div>
        <span class="usage-bar-val">${cnt}</span>
      </div>`).join('');
  }

  // ── Public API ─────────────────────────────────────────────
  return {
    init() {
      AppState.on('history:updated', (history) => {
        const stats = AppState.getStats();
        _updateStats(stats);
        if (history.length > 0) _appendActivity(history[0]);
      });
      AppState.on('stats:updated', _updateStats);
      _updateCharts();
    },

    addActivity(entry) { _appendActivity(entry); },
    refresh()          { _updateCharts(); },
  };
})();


/* ── Live system status checker ─────────────────────────────
   Runs on dashboard load. Pings /health to check if Flask
   backend is up, then updates SSL + Breach status dots.
   ─────────────────────────────────────────────────────────── */
async function _checkSystemStatus() {
  const sslDot = document.getElementById('status-ssl-dot');
  const sslVal = document.getElementById('status-ssl-val');
  if (!sslDot) return;

  const base = (window.location.port === '5500' || window.location.port === '5501')
    ? 'http://localhost:5000' : '';

  try {
    const r = await fetch(`${base}/health`, { signal: AbortSignal.timeout(4000) });
    const d = await r.json();
    if (d.status === 'ok') {
      sslDot.className = 'status-indicator online';
      if (sslVal) { sslVal.textContent = 'Operational'; sslVal.className = 'status-value text-green mono'; }
    } else { throw new Error('not ok'); }
  } catch {
    sslDot.className = 'status-indicator warning';
    if (sslVal) { sslVal.textContent = 'Start app.py'; sslVal.className = 'status-value text-yellow mono'; }
  }
}

// Run status check whenever dashboard becomes visible
const _origDashRender = typeof Dashboard !== 'undefined' && Dashboard.render;

// Auto-run status check when page loads (called from app.js nav)
if (typeof window !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    setTimeout(_checkSystemStatus, 800);
  });
}
