/* ============================================================
   advanced-pages.js — Page controllers for new features
   Security Scanner v2
   ============================================================ */

/* ── IP Geo UI Controller ─────────────────────────────────── */

const IPGeoUI = (() => {
  return {
    async run() {
      const input = document.getElementById('ipgeo-input');
      const btn   = document.getElementById('ipgeo-btn');
      const txt   = document.getElementById('ipgeo-btn-text');
      const spin  = document.getElementById('ipgeo-spinner');
      const statusEl  = document.getElementById('ipgeo-status');
      const resultBox = document.getElementById('ipgeo-result');
      const content   = document.getElementById('ipgeo-content');

      const value = input?.value?.trim();
      if (!value) {
        Toast.error('Input required', 'Please enter an IP address');
        input?.focus();
        return;
      }

      // Basic IP validation
      const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
      const ipv6 = /^[a-fA-F0-9:]+$/;
      if (!ipv4.test(value) && !ipv6.test(value)) {
        Toast.error('Invalid IP', 'Enter a valid IPv4 or IPv6 address (e.g. 8.8.8.8)');
        return;
      }

      // Set loading state
      if (btn)  btn.disabled = true;
      if (txt)  txt.textContent = 'Scanning…';
      if (spin) spin.classList.add('show');
      if (resultBox) resultBox.classList.remove('show');
      if (statusEl)  statusEl.textContent = 'Initializing…';
      if (statusEl)  statusEl.style.cssText = 'font-size:12px;color:var(--accent);font-family:var(--font-mono);padding:6px 0;display:block;';

      try {
        const result = await IPGeoMulti.run(value, content, statusEl);

        if (resultBox) resultBox.classList.add('show');
        if (statusEl)  statusEl.textContent = '';

        // Log to history
        AppState.addHistoryEntry({
          id: Date.now(), tool: 'ipgeo', toolName: 'IP Geolocation (Multi-Source)',
          dotColor: 'yellow', input: value,
          result: {
            rows: [
              { k: 'IP',       v: value },
              { k: 'Location', v: `${result.geo.city || '—'}, ${result.geo.country || '—'}` },
              { k: 'ISP',      v: result.geo.isp || '—' },
              { k: 'Risk',     v: `${result.risk.score}/100 (${result.risk.level})` },
              { k: 'Sources',  v: result.sources.join(', ') },
            ],
            summary: `${result.geo.city || '—'}, ${result.geo.country || '—'} — Risk: ${result.risk.level} (${result.risk.score})`,
          },
          timestamp: new Date().toISOString(),
        });

        Toast.success('IP Geolocation', `${result.sources.length} source(s) — Risk: ${result.risk.level}`);

      } catch (err) {
        if (statusEl) statusEl.textContent = 'Error: ' + err.message;
        Toast.error('Geolocation failed', err.message);
        AppState.incrementError();
      } finally {
        if (btn)  btn.disabled = false;
        if (txt)  txt.textContent = 'Run';
        if (spin) spin.classList.remove('show');
      }
    },
  };
})();


/* ── Website Intelligence Page Controller ────────────────── */

const WIPage = (() => {
  return {
    async run() {
      const input   = document.getElementById('wi-input');
      const btn     = document.getElementById('wi-btn');
      const txt     = document.getElementById('wi-btn-text');
      const spin    = document.getElementById('wi-spinner');
      const statusEl = document.getElementById('wi-status');
      const outputEl = document.getElementById('wi-output');

      let domain = input?.value?.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');

      if (!domain) {
        Toast.error('Input required', 'Please enter a domain name');
        input?.focus();
        return;
      }

      // Basic domain validation
      if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z]{2,})+$/.test(domain)) {
        Toast.error('Invalid domain', 'Enter a valid domain like example.com');
        return;
      }

      if (btn)  btn.disabled = true;
      if (txt)  txt.textContent = 'Analyzing…';
      if (spin) spin.classList.add('show');
      if (statusEl) statusEl.style.display = 'block';

      // Show loading animation inside output
      if (outputEl) {
        outputEl.innerHTML = `
          <div class="wi-placeholder">
            <div class="wi-placeholder-icon" style="animation: spin 1.5s linear infinite;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" width="24" height="24">
                <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
                <path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/>
              </svg>
            </div>
            <h3>Analyzing ${domain}…</h3>
            <p id="wi-progress-msg" style="color:var(--accent);font-family:var(--font-mono);font-size:12px"></p>
          </div>`;
      }

      try {
        const progressEl = document.getElementById('wi-progress-msg');

        const result = await WebsiteIntelligence.scan(domain, outputEl, progressEl);

        AppState.addHistoryEntry({
          id: Date.now(), tool: 'website-intel', toolName: 'Website Intelligence',
          dotColor: 'blue', input: domain,
          result: {
            rows: [
              { k: 'Domain',     v: domain },
              { k: 'Risk Score', v: `${result.risk.score}/100 (${result.risk.level})` },
              { k: 'SSL Grade',  v: result.ssl.grade },
              { k: 'Registrar',  v: result.whois.registrar },
              { k: 'Findings',   v: `${result.risk.findings.length} issue(s)` },
            ],
            summary: `Risk: ${result.risk.level} (${result.risk.score}) · SSL: ${result.ssl.grade} · ${result.risk.findings.length} finding(s)`,
          },
          timestamp: new Date().toISOString(),
        });

        Toast.success('Website Intelligence', `${domain} — Risk: ${result.risk.level}, SSL: ${result.ssl.grade}`);
        if (statusEl) statusEl.textContent = '';

      } catch (err) {
        if (outputEl) outputEl.innerHTML = `<div class="wi-placeholder"><h3>Analysis failed</h3><p>${err.message}</p></div>`;
        Toast.error('Scan failed', err.message);
        AppState.incrementError();
      } finally {
        if (btn)  btn.disabled = false;
        if (txt)  txt.textContent = 'Analyze Domain';
        if (spin) spin.classList.remove('show');
      }
    },
  };
})();
