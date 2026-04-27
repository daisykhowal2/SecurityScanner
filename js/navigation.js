/* ============================================================
   navigation.js — Sidebar Navigation & Section Routing
   Security Scanner
   ============================================================ */

const Navigation = (() => {

  // Map section ID → [topbar title, breadcrumb label]
  const SECTION_META = {
    dashboard:     ['Dashboard',            'Overview'         ],
    tools:         ['Security Tools',       'Tools'            ],
    'website-intel':['Website Intelligence', 'Domain Analysis'  ],
    history:       ['Tool History',          'History'          ],
    reports:       ['Reports',               'Reports'          ],
    settings:      ['Settings',              'Account'          ],
    admin:         ['Admin Panel',           'Users'            ],
  };

  function _updateTopbar(sectionId) {
    const meta = SECTION_META[sectionId] || [sectionId, sectionId];
    const titleEl = document.getElementById('topbar-title');
    const crumbEl = document.getElementById('topbar-breadcrumb');
    if (titleEl) titleEl.textContent = meta[0];
    if (crumbEl) crumbEl.textContent = meta[1];
  }

  function _updateBadges() {
    const historyBadge = document.getElementById('history-badge');
    if (historyBadge) historyBadge.textContent = AppState.getHistory().length;
  }

  // ── Public API ─────────────────────────────────────────────
  return {

    /**
     * Navigate to a section by ID.
     * @param {string} id - Section ID (without "section-" prefix)
     */
    go(id) {
      // Hide all sections
      document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
      document.dispatchEvent(new CustomEvent('section:changed', { detail: id }));

      // Deactivate all nav items
      document.querySelectorAll('.nav-item[data-section]').forEach(n => n.classList.remove('active'));

      // Show target section
      const section = document.getElementById('section-' + id);
      if (section) section.classList.add('active');

      // Activate nav item
      const navItem = document.querySelector(`.nav-item[data-section="${id}"]`);
      if (navItem) navItem.classList.add('active');

      // Update topbar
      _updateTopbar(id);

      // Trigger section-specific refresh hooks
      if (id === 'history') History.render();
      if (id === 'admin')   AdminPanel.load();
    },

    /**
     * Bind all nav item click events.
     * Called once during app init.
     */
    bindEvents() {
      document.querySelectorAll('.nav-item[data-section]').forEach(item => {
        item.addEventListener('click', () => {
          this.go(item.dataset.section);
        });
      });

      // Keep badges in sync with state changes
      AppState.on('history:updated', _updateBadges);
    },

  };

})();
