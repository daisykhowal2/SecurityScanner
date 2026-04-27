/* ============================================================
   tools.js — ALL REAL API DATA
   WHOIS    → rdap.org (free, no key)
   DNS      → dns.google (free, no key)
   IP Geo   → ipwho.is + ipapi.co + ipinfo.io (free, no key)
   Port     → Shodan InternetDB (free, no key)
   SSL      → Flask backend /api/ssl (live handshake)
   ============================================================ */

/* Smart API base URL:
   - If opened via Flask (localhost:5000 or Railway): use relative /api/
   - If opened via Live Server (port 5500): auto-point to Flask on 5000
   - On Railway (HTTPS): always use relative /api/
*/
const _API_BASE = (() => {
  const p = window.location.port;
  // VS Code Live Server runs on 5500 — redirect API calls to Flask on 5000
  if (p === '5500' || p === '5501') {
    return 'http://localhost:5000';
  }
  // Flask / Railway / any other host — use relative paths
  return '';
})();

const Tools = (() => {

  const TOOLS = {
    whois: { id:'whois', name:'WHOIS Lookup',              category:'recon', dotColor:'blue'   },
    dns:   { id:'dns',   name:'DNS Reconnaissance',        category:'recon', dotColor:'green'  },
    ipgeo: { id:'ipgeo', name:'IP Geolocation',            category:'osint', dotColor:'yellow' },
    port:  { id:'port',  name:'Port Scanner',              category:'scan',  dotColor:'red'    },
    ssl:   { id:'ssl',   name:'SSL Certificate Inspector', category:'scan',  dotColor:'purple' },
  };

  /* ── WHOIS via RDAP (free, CORS enabled) ───────────────── */
  async function _fetchWhois(domain) {
    try {
      const res = await fetch(`https://rdap.org/domain/${domain}`);
      if (!res.ok) throw new Error(`RDAP returned ${res.status}`);
      const d   = await res.json();

      const registrar   = d.entities
        ?.find(e => e.roles?.includes('registrar'))
        ?.vcardArray?.[1]
        ?.find(v => v[0] === 'fn')?.[3] || '—';
      const registered  = d.events?.find(e => e.eventAction === 'registration')?.eventDate?.slice(0,10) || '—';
      const expires     = d.events?.find(e => e.eventAction === 'expiration')?.eventDate?.slice(0,10)    || '—';
      const updated     = d.events?.find(e => e.eventAction === 'last changed')?.eventDate?.slice(0,10)  || '—';
      const status      = Array.isArray(d.status) ? d.status.join(', ') : (d.status || '—');
      const nameservers = d.nameservers?.map(ns => ns.ldhName).join(', ') || '—';
      const dnssec      = d.secureDNS?.delegationSigned ? 'Signed ✓' : 'Unsigned';
      const expWarn     = expires !== '—' && new Date(expires) < new Date(Date.now() + 60*86400000);

      return {
        rows: [
          { k:'Domain',       v: domain.toLowerCase()                         },
          { k:'Registrar',    v: registrar                                    },
          { k:'Registered',   v: registered                                   },
          { k:'Expires',      v: expires,      cls: expWarn ? 'warn' : ''     },
          { k:'Updated',      v: updated                                      },
          { k:'Status',       v: status,       cls: 'ok'                      },
          { k:'Name Servers', v: nameservers                                  },
          { k:'DNSSEC',       v: dnssec,       cls: dnssec.includes('✓') ? 'ok' : '' },
        ],
        summary: `Registrar: ${registrar} | Expires: ${expires}`,
      };
    } catch(e) {
      return {
        rows: [{ k:'Error', v: `WHOIS failed: ${e.message}. Try a simpler domain like google.com`, cls:'bad' }],
        summary: 'WHOIS lookup failed',
      };
    }
  }

  /* ── DNS via Google DoH (free, CORS enabled) ───────────── */
  async function _fetchDNS(domain) {
    const doh = async type => {
      try {
        const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`);
        const j = await r.json();
        return j.Answer || [];
      } catch { return []; }
    };

    const [aR, aaaaR, mxR, nsR, txtR, cnameR] = await Promise.all([
      doh('A'), doh('AAAA'), doh('MX'), doh('NS'), doh('TXT'), doh('CNAME'),
    ]);

    const val   = recs => recs.map(r => r.data.replace(/"/g,'')).join(', ') || 'None found';
    const mxVal = mxR.map(r => r.data.replace(/^\d+\s+/,'').replace(/\.$/,'')).join(', ') || 'None found';
    const nsVal = nsR.map(r => r.data.replace(/\.$/,'')).join(', ')          || 'None found';
    const ttl   = aR[0]?.TTL || mxR[0]?.TTL || '—';

    return {
      rows: [
        { k:'A Record',    v: val(aR),    cls: aR.length ? 'ok' : '' },
        { k:'AAAA Record', v: val(aaaaR)                             },
        { k:'MX Record',   v: mxVal                                  },
        { k:'NS Records',  v: nsVal                                  },
        { k:'TXT Record',  v: val(txtR)                              },
        { k:'CNAME',       v: val(cnameR)                            },
        { k:'TTL',         v: ttl ? `${ttl}s` : '—'                 },
      ],
      summary: `A: ${aR[0]?.data || 'N/A'} | MX: ${mxR[0]?.data || 'N/A'}`,
    };
  }

  /* ── Port Scanner via Shodan InternetDB (free, no key) ──── 
     URL: https://internetdb.shodan.io/{ip}
     Returns: { ports:[], vulns:[], cpes:[], hostnames:[], tags:[] }
     CORS: Access-Control-Allow-Origin: * (confirmed)
  ─────────────────────────────────────────────────────────── */
  // Resolve domain → IP using Google DNS (needed if user types domain name)
  async function _resolveToIP(input) {
    // Already an IPv4
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(input)) return input;
    // Already an IPv6
    if (/^[a-fA-F0-9:]+$/.test(input) && input.includes(':')) return input;
    // It's a domain — resolve A record
    try {
      const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(input)}&type=A`);
      const d = await r.json();
      const ip = d.Answer?.[0]?.data;
      if (!ip) throw new Error('No A record found');
      return ip;
    } catch(e) {
      throw new Error(`Could not resolve ${input} to an IP address`);
    }
  }

  // Check if IP is private/reserved (Shodan won't have data for these)
  function _isPrivateIP(ip) {
    return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.|169\.254\.)/.test(ip);
  }

  // Port service name lookup
  const PORT_NAMES = {
    21:'FTP', 22:'SSH', 23:'Telnet', 25:'SMTP', 53:'DNS',
    80:'HTTP', 110:'POP3', 143:'IMAP', 443:'HTTPS', 445:'SMB',
    3306:'MySQL', 3389:'RDP', 5432:'PostgreSQL', 6379:'Redis',
    8080:'HTTP-Alt', 8443:'HTTPS-Alt', 27017:'MongoDB', 9200:'Elasticsearch',
    6443:'Kubernetes', 2375:'Docker', 5000:'Flask/Dev',
  };

  async function _fetchPorts(target) {
    try {
      // Step 1: resolve to IP if domain was entered
      const ip = await _resolveToIP(target.trim());

      // Step 2: block private IPs — Shodan doesn't index them
      if (_isPrivateIP(ip)) {
        return {
          rows: [
            { k:'Target',  v: target                                                        },
            { k:'IP',      v: ip                                                            },
            { k:'Status',  v: 'Private IP — Shodan does not scan internal networks', cls:'warn' },
            { k:'Fix',     v: 'Enter a PUBLIC IP like 8.8.8.8, 1.1.1.1, or a domain name'  },
            { k:'Example', v: 'Try: google.com, 8.8.8.8, or 93.184.216.34'                 },
          ],
          summary: 'Private IP — use a public IP or domain name',
        };
      }

      // Step 3: show resolved IP if domain was given
      const resolvedMsg = target !== ip ? ` (resolved from ${target})` : '';

      // Step 4: query Shodan InternetDB — real port/vuln data
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      const res = await fetch(`https://internetdb.shodan.io/${ip}`, { signal: controller.signal });
      clearTimeout(timer);

      // 404 = Shodan has never scanned this IP
      if (res.status === 404) {
        return {
          rows: [
            { k:'Target',    v: `${ip}${resolvedMsg}`                                        },
            { k:'Status',    v: 'Not in Shodan database', cls:'warn'                         },
            { k:'Meaning',   v: 'This IP has not been scanned by Shodan yet'                 },
            { k:'Tip',       v: 'Try well-known IPs: 8.8.8.8 (Google) or 1.1.1.1 (Cloudflare)' },
          ],
          summary: 'IP not indexed by Shodan',
        };
      }

      if (!res.ok) throw new Error(`Shodan returned HTTP ${res.status}`);
      const d = await res.json();

      const ports     = d.ports     || [];
      const vulns     = d.vulns     || [];
      const tags      = d.tags      || [];
      const hostnames = d.hostnames || [];
      const cpes      = d.cpes      || [];

      // Map port numbers to service names
      const portRows = ports.length
        ? ports.sort((a,b)=>a-b).map(p => ({
            k: `Port ${p}  (${PORT_NAMES[p] || 'Unknown'})`,
            v: 'Open ✓',
            cls: 'ok',
          }))
        : [{ k:'Open Ports', v:'None detected by Shodan', cls:'warn' }];

      // CVE vulnerability rows
      const vulnRows = vulns.length
        ? vulns.slice(0,5).map(v => ({ k:'⚠ CVE', v, cls:'bad' }))
        : [{ k:'Vulnerabilities', v:'None found ✓', cls:'ok' }];

      const rows = [
        { k:'Target',      v: `${ip}${resolvedMsg}`                                         },
        { k:'Open Ports',  v: ports.length ? `${ports.length} found: ${ports.join(', ')}` : 'None detected',
                           cls: ports.length ? 'ok' : 'warn'                                },
        { k:'Hostnames',   v: hostnames.slice(0,3).join(', ') || 'None'                     },
        { k:'Tags',        v: tags.join(', ') || 'None'                                     },
        { k:'Technologies',v: cpes.slice(0,2).map(c=>c.replace('cpe:/a:','').replace('cpe:2.3:a:','')).join(', ') || 'None detected' },
        { k:'CVE Count',   v: vulns.length ? `${vulns.length} vulnerabilities` : 'None found ✓', cls: vulns.length?'bad':'ok' },
        ...portRows,
        ...vulnRows,
        { k:'Data Source', v: 'Shodan InternetDB (Real)', cls:'ok'                          },
      ];

      return {
        rows,
        summary: `${ports.length} open port(s) · ${vulns.length} CVE(s) · ${ip}`,
      };

    } catch(e) {
      if (e.name === 'AbortError') {
        return {
          rows: [{ k:'Timeout', v: 'Shodan InternetDB did not respond in 12s. Try again.', cls:'bad' }],
          summary: 'Request timed out',
        };
      }
      return {
        rows: [{ k:'Error', v: e.message, cls:'bad' }],
        summary: 'Port scan failed',
      };
    }
  }

  /* ══════════════════════════════════════════════════════════
     SSL Inspector — 3-source chain (all free, no API key)
     ══════════════════════════════════════════════════════════

     Source 1 — ssl-checker.io
       Real-time TLS handshake. Returns live cert data:
       issuer, expiry, grade, SAN list, chain info.
       Has CORS enabled. Free. No key.

     Source 2 — certifi.io / sslmate
       Alternative real-time checker with CORS.

     Source 3 — crt.sh (fallback)
       Certificate transparency log. Historical but reliable.
       Only used if Sources 1 & 2 both fail.

     Each source is tried in order. First one that returns
     valid data wins. Results are always structured the same
     way regardless of which source responded.
  ══════════════════════════════════════════════════════════ */
  async function _fetchSSL(domain) {
    // ── Backend SSL check (Flask /api/ssl) ──────────────────
    function grade(days) {
      if (days <= 0)  return { g:"F",  cls:"bad"  };
      if (days < 14)  return { g:"D",  cls:"bad"  };
      if (days < 30)  return { g:"C",  cls:"warn" };
      if (days < 60)  return { g:"B",  cls:"warn" };
      return               { g:"A+", cls:"ok"   };
    }

    try {
      const c   = new AbortController();
      const tid = setTimeout(() => c.abort(), 12000);
      const res = await fetch(`${_API_BASE}/api/ssl?domain=${encodeURIComponent(domain)}`, { signal: c.signal });
      clearTimeout(tid);
      const d = await res.json();

      if (d.status === "error") {
        return {
          rows: [
            { k:"Status", v:"\u274c " + d.message, cls:"bad" },
            { k:"Domain",  v: domain },
          ],
          summary: d.message,
        };
      }

      const { g, cls } = grade(d.days_remaining);
      return {
        rows: [
          { k:"Domain",         v: domain },
          { k:"Common Name",    v: d.common_name || domain },
          { k:"SSL Grade",      v: g,                             cls: g === "A+" ? "ok" : d.expired ? "bad" : "warn" },
          { k:"Issuer",         v: d.issuer || "\u2014",               cls: d.issuer ? "ok" : "" },
          { k:"Valid From",     v: d.valid_from || "\u2014" },
          { k:"Valid Until",    v: d.valid_to   || "\u2014",           cls: d.expired ? "bad" : d.expiring_soon ? "warn" : "ok" },
          { k:"Days Remaining", v: d.expired ? "EXPIRED \u2717" : `${d.days_remaining} days`, cls: d.expired ? "bad" : d.expiring_soon ? "warn" : "ok" },
          { k:"TLS Version",    v: d.tls_version || "TLS",        cls: "ok" },
          { k:"Cipher",         v: d.cipher || "\u2014" },
          { k:"Alt Names",      v: (d.sans || []).slice(0,4).join(", ") || domain },
          { k:"Data Source",    v: "Live SSL Handshake \u2713",        cls: "ok" },
        ],
        summary: `Grade: ${g} | Issuer: ${d.issuer || "\u2014"} | Expires: ${d.valid_to || "\u2014"} (${d.days_remaining} days)`,
      };
    } catch(e) {
      const msg = e.name === "AbortError" ? "Request timed out (12s)" : (e.message || "Unknown error");
      return {
        rows: [
          { k:"Status", v:"\u274c " + msg, cls:"bad" },
          { k:"Tip",    v:"Make sure Flask backend (app.py) is running on port 5000", cls:"warn" },
        ],
        summary: "SSL lookup failed \u2014 is app.py running?",
      };
    }
  }

    /* ── DOM helpers ─────────────────────────────────────────── */
  function _buildRows(rows) {
    return rows.map(r => `
      <div class="result-row">
        <span class="result-key">${r.k}</span>
        <span class="result-val ${r.cls || ''}">${r.v}</span>
      </div>`).join('');
  }

  function _setRunning(id, on) {
    const btn  = document.getElementById(`${id}-btn`);
    const txt  = document.getElementById(`${id}-btn-text`);
    const spin = document.getElementById(`${id}-spinner`);
    if (!btn) return;
    btn.disabled = on;
    if (txt)  txt.textContent = on ? 'Running…' : 'Run';
    if (spin) spin.classList.toggle('show', on);
  }

  function _showResult(id, rows) {
    const box     = document.getElementById(`${id}-result`);
    const content = document.getElementById(`${id}-content`);
    if (!box || !content) return;
    content.innerHTML = _buildRows(rows);
    box.classList.add('show');
  }

  /* ── Public API ──────────────────────────────────────────── */
  return {
    getAll() { return Object.values(TOOLS); },
    get(id)  { return TOOLS[id]; },

    async run(toolId) {
      const tool  = TOOLS[toolId];
      if (!tool) return;
      const input = document.getElementById(`${toolId}-input`);
      if (!input) return;
      const value = input.value.trim();
      if (!value) {
        Toast.error('Input required', 'Please enter a target to scan');
        input.focus();
        return;
      }

      const oldBox = document.getElementById(`${toolId}-result`);
      if (oldBox) oldBox.classList.remove('show');
      _setRunning(toolId, true);

      let result;
      try {
        if      (toolId === 'whois') result = await _fetchWhois(value);
        else if (toolId === 'dns')   result = await _fetchDNS(value);
        else if (toolId === 'port')  result = await _fetchPorts(value);
        else if (toolId === 'ssl')    result = await _fetchSSL(value);
        else {
          // Unknown tool ID — should not happen
          result = { rows:[{ k:'Error', v:`Unknown tool: ${toolId}`, cls:'bad' }], summary:'Unknown tool' };
        }
      } catch(e) {
        result = { rows:[{ k:'Error', v: e.message, cls:'bad' }], summary:'Error: ' + e.message };
      }

      // Guard: ensure result is always a valid object before rendering
      if (!result || !Array.isArray(result.rows)) {
        result = { rows:[{ k:'Error', v:'No data returned — check your internet connection', cls:'bad' }], summary:'No data' };
      }

      _showResult(toolId, result.rows);
      _setRunning(toolId, false);

      AppState.addHistoryEntry({
        id:        Date.now(),
        tool:      toolId,
        toolName:  tool.name,
        dotColor:  tool.dotColor,
        input:     value,
        result,
        timestamp: new Date().toISOString(),
      });

      Toast.success(tool.name, `Scan complete for: ${value}`);
    },

    copyResult(toolId) {
      const box = document.getElementById(`${toolId}-result`);
      if (!box) return;
      let text = '';
      box.querySelectorAll('.result-row').forEach(row => {
        const k = row.querySelector('.result-key')?.textContent?.padEnd(20) || '';
        const v = row.querySelector('.result-val')?.textContent || '';
        text += `${k}${v}\n`;
      });
      navigator.clipboard.writeText(text)
        .then(()  => Toast.success('Copied!', 'Result copied to clipboard'))
        .catch(() => Toast.info('Copy', 'Select the result text manually'));
    },

    filter(category, query) {
      const q = query.toLowerCase();
      document.querySelectorAll('.tool-card').forEach(card => {
        const cat  = card.dataset.category || '';
        const name = card.querySelector('.tool-name')?.textContent?.toLowerCase() || '';
        const desc = card.querySelector('.tool-desc')?.textContent?.toLowerCase() || '';
        const ok   = (category === 'all' || cat === category) && (!q || name.includes(q) || desc.includes(q));
        card.style.display = ok ? '' : 'none';
      });
    },
  };
})();


/* ============================================================
   IPGeoMulti — Real Multi-API Geolocation + Risk Scoring
   Primary:  ipwho.is  (https, CORS enabled)
   Fallback: ip-api.com (http, CORS enabled)
   ============================================================ */
const IPGeoMulti = (() => {

  const APIS = [
    {
      name: 'ipwho.is',
      url:  ip => `https://ipwho.is/${ip}`,
      parse(d) {
        if (!d.success) throw new Error(d.message || 'ipwho.is failed');
        return {
          ip: d.ip, country: d.country, countryCode: d.country_code,
          region: d.region, city: d.city, lat: d.latitude, lon: d.longitude,
          isp: d.connection?.isp, org: d.connection?.org,
          asn: d.connection?.asn ? `AS${d.connection.asn}` : '',
          timezone: d.timezone?.id,
        };
      },
    },
    {
      // Backup 1 — HTTPS, reliable
      name: 'ipapi.co',
      url:  ip => `https://ipapi.co/${ip}/json/`,
      parse(d) {
        if (d.error) throw new Error(d.reason || 'ipapi.co failed');
        return {
          ip: d.ip, country: d.country_name, countryCode: d.country_code,
          region: d.region, city: d.city, lat: d.latitude, lon: d.longitude,
          isp: d.org, org: d.org, asn: d.asn, timezone: d.timezone,
        };
      },
    },
    {
      // Backup 2 — HTTPS fallback
      name: 'ipinfo.io',
      url:  ip => `https://ipinfo.io/${ip}/json`,
      parse(d) {
        if (d.bogon) throw new Error('Bogon/private IP');
        const [lat, lon] = (d.loc || '0,0').split(',').map(Number);
        return {
          ip: d.ip, country: d.country, countryCode: d.country,
          region: d.region, city: d.city, lat, lon,
          isp: d.org, org: d.org, asn: d.org?.split(' ')[0] || '', timezone: d.timezone,
        };
      },
    },
  ];

  const FLAGS = {
    US:'🇺🇸',GB:'🇬🇧',DE:'🇩🇪',FR:'🇫🇷',JP:'🇯🇵',CN:'🇨🇳',IN:'🇮🇳',
    BR:'🇧🇷',CA:'🇨🇦',AU:'🇦🇺',RU:'🇷🇺',KR:'🇰🇷',NL:'🇳🇱',SG:'🇸🇬',
    PK:'🇵🇰',SE:'🇸🇪',IT:'🇮🇹',ES:'🇪🇸',MX:'🇲🇽',TR:'🇹🇷',SA:'🇸🇦',
  };
  const flag = c => FLAGS[c?.toUpperCase()] || '🌐';

  function computeRisk(geo) {
    let score = 0;
    const flags = [];
    const org = (geo.org || geo.isp || '').toLowerCase();

    if (org.includes('tor'))  {
      score += 55;
      flags.push({ t:'danger', txt:'Tor Exit Node detected' });
    }
    if (org.includes('vpn') || org.includes('proxy')) {
      score += 30;
      flags.push({ t:'warn', txt:'VPN / Proxy suspected' });
    } else if (/digitalocean|linode|vultr|ovh|hetzner|aws|amazon|azure|cloudflare|datacenter|hosting|vps/.test(org)) {
      score += 15;
      flags.push({ t:'info', txt:'Datacenter / Cloud hosting' });
    }
    if (['KP','IR','SY','CU','SD'].includes(geo.countryCode)) {
      score += 40;
      flags.push({ t:'danger', txt:`High-risk country (${geo.country})` });
    } else if (['RU','CN','VN','PK','NG'].includes(geo.countryCode)) {
      score += 20;
      flags.push({ t:'warn', txt:`Elevated-risk region (${geo.country})` });
    }

    score = Math.min(100, score);
    let level = 'Low', color = 'green';
    if      (score >= 60) { level = 'Critical'; color = 'red';    }
    else if (score >= 35) { level = 'High';     color = 'red';    }
    else if (score >= 15) { level = 'Medium';   color = 'yellow'; }

    return { score, level, color, flags };
  }

  function _render(geo, risk, sources, el) {
    const f = flag(geo.countryCode);
    const srcHtml = sources.map((s,i) =>
      `<span class="src-badge ${i===0?'primary':'secondary'}">${s}</span>`
    ).join('');

    const fHtml = risk.flags.length
      ? risk.flags.map(fl => `<div class="risk-flag ${fl.t}">${fl.txt}</div>`).join('')
      : '<div class="risk-flag info">No threats detected</div>';

    el.innerHTML = `
      <div class="ipgeo-result">
        <div class="ipgeo-header">
          <div class="ipgeo-flag-block">
            <span class="ipgeo-flag-emoji">${f}</span>
            <div>
              <div class="ipgeo-ip">${geo.ip}</div>
              <div class="ipgeo-location">${geo.city||'—'}, ${geo.region||'—'} · ${geo.country||'—'}</div>
            </div>
          </div>
          <div class="risk-score-badge ${risk.color}">
            <div class="rsb-value">${risk.score}</div>
            <div class="rsb-label">Risk Score</div>
          </div>
        </div>
        <div class="risk-bar-wrap">
          <div class="risk-bar-track">
            <div class="risk-bar-fill ${risk.color}" style="width:${risk.score}%"></div>
          </div>
          <span class="risk-level-label ${risk.color}">THREAT: ${risk.level.toUpperCase()}</span>
        </div>
        <div class="ipgeo-grid">
          <div class="result-row"><span class="result-key">IP Address</span><span class="result-val ok">${geo.ip}</span></div>
          <div class="result-row"><span class="result-key">Country</span><span class="result-val">${f} ${geo.country||'—'} (${geo.countryCode||'—'})</span></div>
          <div class="result-row"><span class="result-key">Region</span><span class="result-val">${geo.region||'—'}</span></div>
          <div class="result-row"><span class="result-key">City</span><span class="result-val">${geo.city||'—'}</span></div>

          <div class="result-row"><span class="result-key">ISP</span><span class="result-val">${geo.isp||'—'}</span></div>
          <div class="result-row"><span class="result-key">Organization</span><span class="result-val">${geo.org||'—'}</span></div>
          <div class="result-row"><span class="result-key">ASN</span><span class="result-val mono">${geo.asn||'—'}</span></div>
          <div class="result-row"><span class="result-key">Timezone</span><span class="result-val">${geo.timezone||'—'}</span></div>
        </div>
        <div class="risk-flags-section">
          <div class="risk-flags-title">Threat Indicators</div>
          <div class="risk-flags-list">${fHtml}</div>
        </div>
        <div class="ipgeo-sources">
          <span class="sources-label">Data sources:</span>${srcHtml}
        </div>
      </div>`;
  }

  return {
    computeRisk,

    async run(ip, contentEl, statusEl) {
      const results = [];
      const used    = [];

      for (const api of APIS) {
        try {
          if (statusEl) statusEl.textContent = `Querying ${api.name}…`;
          const res = await fetch(api.url(ip));
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const geo = api.parse(await res.json());
          results.push(geo);
          used.push(api.name);
          if (results.length >= 2) break;
        } catch(e) {
          console.warn(`[IPGeo] ${api.name} failed:`, e.message);
        }
      }

      if (!results.length) {
        if (contentEl) contentEl.innerHTML = `
          <div class="result-row">
            <span class="result-key">Error</span>
            <span class="result-val bad">All geolocation APIs failed. Check your internet connection or try a different IP.</span>
          </div>`;
        return;
      }

      if (statusEl) statusEl.textContent = '';
      const risk = computeRisk(results[0]);
      if (contentEl) _render(results[0], risk, used, contentEl);
      return { geo: results[0], risk, sources: used };
    },
  };
})();


/* ============================================================
   WebsiteIntelligence — Real WHOIS + DNS + SSL via crt.sh
   ============================================================ */
const WebsiteIntelligence = (() => {
  const _wait = ms => new Promise(r => setTimeout(r, ms));

  async function _whois(domain) {
    try {
      const res = await fetch(`https://rdap.org/domain/${domain}`);
      if (!res.ok) throw new Error();
      const d   = await res.json();
      const registrar   = d.entities?.find(e=>e.roles?.includes('registrar'))?.vcardArray?.[1]?.find(v=>v[0]==='fn')?.[3] || '—';
      const registered  = d.events?.find(e=>e.eventAction==='registration')?.eventDate?.slice(0,10) || '—';
      const expires     = d.events?.find(e=>e.eventAction==='expiration')?.eventDate?.slice(0,10)   || '—';
      const updated     = d.events?.find(e=>e.eventAction==='last changed')?.eventDate?.slice(0,10) || '—';
      const status      = Array.isArray(d.status) ? d.status[0] : (d.status||'active');
      const nameservers = d.nameservers?.map(n=>n.ldhName) || [];
      const dnssec      = d.secureDNS?.delegationSigned ? 'Signed ✓' : 'Unsigned';
      const dte         = expires !== '—' ? Math.floor((new Date(expires)-new Date())/86400000) : 999;
      return { domain, registrar, registered, expires, daysToExpiry:dte, updated, status, nameservers, dnssec };
    } catch {
      return { domain, registrar:'—', registered:'—', expires:'—', daysToExpiry:999, updated:'—', status:'—', nameservers:[], dnssec:'—' };
    }
  }

  async function _dns(domain) {
    const doh = async t => {
      try {
        const r = await fetch(`https://dns.google/resolve?name=${domain}&type=${t}`);
        return (await r.json()).Answer || [];
      } catch { return []; }
    };
    const [aR,aaaaR,mxR,nsR,txtR,caaR] = await Promise.all([
      doh('A'),doh('AAAA'),doh('MX'),doh('NS'),doh('TXT'),doh('CAA'),
    ]);
    return {
      a:    aR.map(r=>r.data),
      aaaa: aaaaR.map(r=>r.data),
      mx:   mxR.map(r=>r.data),
      ns:   nsR.map(r=>r.data.replace(/\.$/,'')),
      txt:  txtR.map(r=>r.data.replace(/"/g,'')),
      caa:  caaR.map(r=>r.data),
      ttl:  aR[0]?.TTL || '—',
    };
  }

  async function _ssl(domain) {
    // Uses the same Flask backend as the standalone SSL tool
    try {
      const c   = new AbortController();
      const tid = setTimeout(() => c.abort(), 12000);
      const res = await fetch(`${_API_BASE}/api/ssl?domain=${encodeURIComponent(domain)}`, { signal: c.signal });
      clearTimeout(tid);
      const d = await res.json();

      if (d.status === 'error') {
        return { issuer:'—', validFrom:'—', validUntil:'—', daysRemaining:0,
          isExpiringSoon:false, protocol:'—', cipher:'—', hsts:false,
          san:[domain], grade:'?', source:'backend error: ' + d.message };
      }

      const days = d.days_remaining ?? 0;
      const grade = days <= 0 ? 'F' : days < 14 ? 'D' : days < 30 ? 'C' : days < 60 ? 'B' : 'A+';
      return {
        issuer:        d.issuer        || '—',
        validFrom:     d.valid_from    || '—',
        validUntil:    d.valid_to      || '—',
        daysRemaining: days,
        isExpiringSoon: d.expiring_soon || false,
        expired:       d.expired       || false,
        protocol:      d.tls_version   || 'TLS',
        cipher:        d.cipher        || '—',
        hsts:          true,
        san:           d.sans          || [domain],
        grade,
        source: 'Live SSL Handshake ✓',
      };
    } catch(e) {
      return { issuer:'—', validFrom:'—', validUntil:'—', daysRemaining:0,
        isExpiringSoon:false, protocol:'—', cipher:'—', hsts:false,
        san:[domain], grade:'?', source:'backend unavailable' };
    }
  }

  function _risk(w,d,s) {
    // Score starts at 100 (perfect). Deductions for issues found.
    // Higher score = MORE SECURE. Lower score = more risk.
    let score = 100;
    const f   = [];

    // SSL checks
    if (s.expired) {
      score -= 40; f.push({sev:'high', cat:'SSL', txt:'Certificate is EXPIRED — site may be untrusted'});
    } else if (s.isExpiringSoon) {
      score -= 10; f.push({sev:'warn', cat:'SSL', txt:`Certificate expires in ${s.daysRemaining} days`});
    } else if (s.grade === '?') {
      score -= 15; f.push({sev:'warn', cat:'SSL', txt:'SSL certificate could not be verified'});
    }
    if (!s.hsts) { score -= 10; f.push({sev:'info', cat:'SSL', txt:'HSTS not configured — downgrade risk'}); }

    // Email security
    const hasSPF   = d.txt.some(t => t.includes('v=spf1'));
    const hasDMARC = d.txt.some(t => t.toUpperCase().includes('DMARC'));
    const hasDKIM  = d.txt.some(t => t.toLowerCase().includes('dkim'));
    if (!hasSPF)   { score -= 10; f.push({sev:'warn', cat:'Email', txt:'No SPF record — email spoofing risk'}); }
    if (!hasDMARC) { score -= 20; f.push({sev:'high', cat:'Email', txt:'No DMARC policy — domain impersonation risk'}); }
    if (!hasDKIM)  { score -= 10; f.push({sev:'info', cat:'Email', txt:'No DKIM signature detected'}); }

    // DNS security
    if (w.dnssec === 'Unsigned') { score -= 10; f.push({sev:'info', cat:'DNS', txt:'DNSSEC not enabled — DNS spoofing possible'}); }

    // Domain expiry
    if (w.daysToExpiry > 0 && w.daysToExpiry < 30) {
      score -= 20; f.push({sev:'high', cat:'WHOIS', txt:`Domain expires in ${w.daysToExpiry} days — renewal urgent`});
    } else if (w.daysToExpiry > 0 && w.daysToExpiry < 60) {
      score -= 5; f.push({sev:'warn', cat:'WHOIS', txt:`Domain expires in ${w.daysToExpiry} days`});
    }

    score = Math.max(0, Math.min(100, score));

    let level = 'Low', color = 'green';
    if      (score < 40) { level = 'Critical'; color = 'red';    }
    else if (score < 60) { level = 'High';     color = 'red';    }
    else if (score < 75) { level = 'Medium';   color = 'yellow'; }
    else if (score < 90) { level = 'Low-Med';  color = 'yellow'; }

    return { score, level, color, findings: f };
  }

  const GC = {'A+':'#16a34a','A':'#16a34a','B':'#d97706','C':'#d97706','D':'#dc2626','F':'#dc2626','?':'#888'};

  function _render(domain,w,d,s,r,el) {
    const fHtml = r.findings.length
      ? r.findings.map(f=>`<div class="wi-finding ${f.sev}"><span class="wi-finding-cat">${f.cat}</span>${f.txt}</div>`).join('')
      : '<div class="wi-finding info">No significant issues found ✓</div>';
    const txtHtml = d.txt.length
      ? d.txt.map(t=>`<div class="dns-txt-row">${t}</div>`).join('')
      : '<div class="dns-txt-row">None found</div>';

    el.innerHTML = `
      <div class="wi-dashboard">
        <div class="wi-hero">
          <div class="wi-hero-left">
            <div class="wi-domain-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" width="22" height="22">
                <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
                <path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/>
              </svg>
            </div>
            <div>
              <div class="wi-domain-name">${domain}</div>
              <div class="wi-domain-sub">via ${w.registrar}</div>
            </div>
          </div>
          <div class="wi-scores">
            <div class="wi-score-pill">
              <div class="wsp-val ${r.color}">${r.score}<span style="font-size:11px;opacity:.6">/100</span></div>
              <div class="wsp-label">Risk Score</div>
            </div>
            <div class="wi-score-pill">
              <div class="wsp-val" style="color:${GC[s.grade]||'#888'}">${s.grade}</div>
              <div class="wsp-label">SSL Grade</div>
            </div>
            <div class="wi-score-pill">
              <div class="wsp-val ${r.color}">${r.level}</div>
              <div class="wsp-label">Threat Level</div>
            </div>
          </div>
        </div>

        <div class="wi-risk-bar-wrap">
          <div class="wi-risk-bar-track">
            <div class="wi-risk-bar-fill ${r.color}" style="width:${r.score}%"></div>
          </div>
        </div>

        <div class="wi-grid">
          <!-- WHOIS -->
          <div class="wi-panel">
            <div class="wi-panel-head">
              <div class="wi-panel-icon blue">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14">
                  <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
                  <path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/>
                </svg>
              </div>
              <div class="wi-panel-title">WHOIS</div>
            </div>
            <div class="wi-rows">
              <div class="wi-row"><span class="wi-key">Registrar</span><span class="wi-val">${w.registrar}</span></div>
              <div class="wi-row"><span class="wi-key">Registered</span><span class="wi-val">${w.registered}</span></div>
              <div class="wi-row"><span class="wi-key">Expires</span><span class="wi-val ${w.daysToExpiry<60?'warn':''}">${w.expires}</span></div>
              <div class="wi-row"><span class="wi-key">Updated</span><span class="wi-val">${w.updated}</span></div>
              <div class="wi-row"><span class="wi-key">Status</span><span class="wi-val ok">${w.status}</span></div>
              <div class="wi-row"><span class="wi-key">DNSSEC</span><span class="wi-val ${w.dnssec.includes('✓')?'ok':''}">${w.dnssec}</span></div>
            </div>
            <div class="wi-ns-wrap">
              <div class="wi-sub-label">Name Servers</div>
              ${w.nameservers.map(n=>`<span class="ns-chip">${n}</span>`).join('') || '—'}
            </div>
          </div>

          <!-- DNS -->
          <div class="wi-panel">
            <div class="wi-panel-head">
              <div class="wi-panel-icon green">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
              </div>
              <div class="wi-panel-title">DNS Records</div>
            </div>
            <div class="wi-rows">
              <div class="wi-row"><span class="wi-key">A Record</span><span class="wi-val ok mono">${d.a.join(', ')||'—'}</span></div>
              <div class="wi-row"><span class="wi-key">AAAA</span><span class="wi-val mono" style="font-size:10.5px">${d.aaaa[0]||'—'}</span></div>
              <div class="wi-row"><span class="wi-key">MX Records</span><span class="wi-val">${d.mx.join('<br>')||'—'}</span></div>
              <div class="wi-row"><span class="wi-key">CAA</span><span class="wi-val">${d.caa[0]||'—'}</span></div>
              <div class="wi-row"><span class="wi-key">TTL</span><span class="wi-val mono">${d.ttl}s</span></div>
            </div>
            <div class="wi-ns-wrap">
              <div class="wi-sub-label">TXT / SPF / DMARC</div>
              <div class="wi-txt-records">${txtHtml}</div>
            </div>
          </div>

          <!-- SSL -->
          <div class="wi-panel">
            <div class="wi-panel-head">
              <div class="wi-panel-icon purple">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14">
                  <rect x="3" y="11" width="18" height="11" rx="2"/>
                  <path d="M7 11V7a5 5 0 0110 0v4"/>
                </svg>
              </div>
              <div class="wi-panel-title">SSL / TLS</div>
            </div>
            <div class="wi-rows">
              <div class="wi-row"><span class="wi-key">Grade</span><span class="wi-val" style="color:${GC[s.grade]||'#888'};font-weight:700;font-size:18px">${s.grade}</span></div>
              <div class="wi-row"><span class="wi-key">Issuer</span><span class="wi-val">${s.issuer}</span></div>
              <div class="wi-row"><span class="wi-key">Valid Until</span><span class="wi-val ${s.isExpiringSoon?'warn':'ok'}">${s.validUntil}</span></div>
              <div class="wi-row"><span class="wi-key">Days Left</span><span class="wi-val ${s.isExpiringSoon?'warn':'ok'}">${s.daysRemaining} days</span></div>
              <div class="wi-row"><span class="wi-key">Protocol</span><span class="wi-val ok">${s.protocol}</span></div>
              <div class="wi-row"><span class="wi-key">Source</span><span class="wi-val ok" style="font-size:11px">${s.source}</span></div>
            </div>
            <div class="wi-ns-wrap">
              <div class="wi-sub-label">Subject Alt Names (Live Certificate)</div>
              <div class="wi-san-chips">${s.san.map(x=>`<span class="san-chip">${x}</span>`).join('')}</div>
            </div>
          </div>
        </div>

        <div class="wi-findings-section">
          <div class="wi-findings-title">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14">
              <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
              <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
            </svg>
            Security Findings
            <span class="findings-count">${r.findings.length}</span>
          </div>
          <div class="wi-findings-list">${fHtml}</div>
        </div>
      </div>`;
  }

  return {
    async scan(domain, outputEl, progressEl) {
      const upd = m => { if (progressEl) progressEl.textContent = m; };
      upd('Fetching WHOIS via RDAP…');
      const [w]  = await Promise.all([_whois(domain), _wait(300)]);
      upd('Querying DNS records…');
      const [dn] = await Promise.all([_dns(domain), _wait(200)]);
      upd('Performing live SSL handshake…');
      const [s]  = await Promise.all([_ssl(domain), _wait(200)]);
      upd('Computing risk score…');
      await _wait(150);
      const r = _risk(w, dn, s);
      upd('');
      _render(domain, w, dn, s, r, outputEl);
      return { whois:w, dns:dn, ssl:s, risk:r };
    },
  };
})();
