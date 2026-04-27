/* ============================================================
   admin.js — Admin Panel: User Management
   CyberIntel Toolkit
   ============================================================ */

const AdminPanel = (() => {

  // Admin key is never stored in frontend — fetched from backend session
  const ADMIN_KEY = window._adminKey || 'cyberintel_admin_2025';

  let _allUsers    = [];   // raw data from server
  let _filtered    = [];   // after search/filter
  let _sortCol     = 'id';
  let _sortAsc     = true;
  let _deleteTarget = null;

  // ── Fetch all users from backend ──────────────────────────
  async function _fetchUsers() {
    const res  = await fetch(`/api/admin/users?admin_key=${ADMIN_KEY}`);
    const json = await res.json();
    if (json.status !== 'success') throw new Error(json.message || 'Failed to load');
    return json.users;
  }

  // ── Delete a user ─────────────────────────────────────────
  async function _deleteUser(id) {
    const res  = await fetch(`/api/admin/users/${id}?admin_key=${ADMIN_KEY}`, { method: 'DELETE' });
    const json = await res.json();
    return json.status === 'success';
  }

  // ── Promote/Demote role ───────────────────────────────────
  async function _toggleRole(id, currentRole) {
    const newRole = currentRole === 'admin' ? 'user' : 'admin';
    const res = await fetch(`/api/admin/users/${id}/role?admin_key=${ADMIN_KEY}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: newRole })
    });
    const json = await res.json();
    return json.status === 'success' ? newRole : null;
  }

  // ── Format date nicely ────────────────────────────────────
  function _fmt(dt) {
    if (!dt || dt === 'Never') return '<span style="color:var(--text-3);">Never</span>';
    try {
      const d = new Date(dt.replace(' ', 'T') + 'Z');
      return d.toLocaleString('en-IN', { day:'2-digit', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' });
    } catch { return dt; }
  }

  // ── Build table rows ──────────────────────────────────────
  function _renderTable(users) {
    const tbody = document.getElementById('admin-users-body');
    const label = document.getElementById('admin-count-label');
    const refresh = document.getElementById('admin-last-refresh');

    if (!tbody) return;

    if (!users.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="padding:40px;text-align:center;color:var(--text-3);">No users found</td></tr>`;
      if (label) label.textContent = '0 users';
      return;
    }

    const currentUser = AppState.getUser();

    tbody.innerHTML = users.map((u, i) => {
      const isMe = currentUser && currentUser.email === u.email;
      const roleColor = u.role === 'admin'
        ? 'background:var(--accent-dim);color:var(--accent);border:1px solid var(--accent-dim-2);'
        : 'background:var(--blue-dim);color:var(--blue);border:1px solid rgba(59,130,246,.2);';

      const lastLoginColor = u.last_login === 'Never'
        ? 'color:var(--text-3);'
        : 'color:var(--green);';

      return `
        <tr style="border-bottom:1px solid var(--border);transition:background .15s;" 
            onmouseover="this.style.background='var(--surface-2)'" 
            onmouseout="this.style.background=''">
          <td style="padding:14px 16px;font-size:13px;color:var(--text-3);font-family:var(--font-mono);">#${u.id}</td>
          <td style="padding:14px 16px;">
            <div style="display:flex;align-items:center;gap:10px;">
              <div style="width:34px;height:34px;border-radius:50%;background:var(--accent-dim);color:var(--accent);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px;flex-shrink:0;">
                ${(u.name || '?')[0].toUpperCase()}
              </div>
              <div>
                <div style="font-weight:600;font-size:14px;color:var(--text);">${_esc(u.name)}${isMe ? ' <span style="font-size:10px;background:var(--green-dim);color:var(--green);padding:1px 6px;border-radius:10px;font-weight:500;">You</span>' : ''}</div>
              </div>
            </div>
          </td>
          <td style="padding:14px 16px;font-size:13px;color:var(--text-2);font-family:var(--font-mono);">${_esc(u.email)}</td>
          <td style="padding:14px 16px;">
            <span style="font-size:11px;font-weight:600;padding:3px 9px;border-radius:20px;${roleColor}">
              ${u.role.toUpperCase()}
            </span>
          </td>
          <td style="padding:14px 16px;font-size:12px;color:var(--text-2);">${_fmt(u.created_at)}</td>
          <td style="padding:14px 16px;font-size:12px;${lastLoginColor}">${_fmt(u.last_login)}</td>
          <td style="padding:14px 16px;">
            <div style="display:flex;gap:6px;align-items:center;">
              <button 
                onclick="AdminPanel.promptRoleToggle(${u.id}, '${u.role}', '${_esc(u.name)}')"
                title="${u.role === 'admin' ? 'Demote to User' : 'Promote to Admin'}"
                style="padding:5px 10px;font-size:11px;border-radius:5px;border:1px solid var(--border);background:var(--surface-2);color:var(--text-2);cursor:pointer;"
                ${isMe ? 'disabled title="Cannot change your own role"' : ''}>
                ${u.role === 'admin' ? '↓ Demote' : '↑ Promote'}
              </button>
              <button 
                onclick="AdminPanel.promptDelete(${u.id}, '${_esc(u.name)}')"
                title="Delete user"
                style="padding:5px 8px;font-size:11px;border-radius:5px;border:1px solid var(--red-border);background:var(--red-dim);color:var(--red);cursor:pointer;"
                ${isMe ? 'disabled title="Cannot delete yourself"' : ''}>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:12px;height:12px;"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4h6v2"/></svg>
              </button>
            </div>
          </td>
        </tr>`;
    }).join('');

    if (label) label.textContent = `Showing ${users.length} of ${_allUsers.length} user${_allUsers.length !== 1 ? 's' : ''}`;
    if (refresh) refresh.textContent = 'Last refreshed: ' + new Date().toLocaleTimeString('en-IN');
  }

  function _esc(str) {
    return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }

  // ── Update stat cards ─────────────────────────────────────
  function _updateStats(users) {
    const today = new Date().toISOString().slice(0, 10);

    const total   = users.length;
    const active  = users.filter(u => u.last_login && u.last_login !== 'Never').length;
    const admins  = users.filter(u => u.role === 'admin').length;
    const todayReg = users.filter(u => u.created_at && u.created_at.startsWith(today)).length;

    _anim('admin-stat-total',  total);
    _anim('admin-stat-active', active);
    _anim('admin-stat-admins', admins);
    _anim('admin-stat-today',  todayReg);

    // Update sidebar badge
    const badge = document.getElementById('admin-user-count');
    if (badge) badge.textContent = total;
  }

  function _anim(id, target) {
    const el = document.getElementById(id);
    if (!el) return;
    let n = 0;
    const step = Math.ceil(target / 20);
    const t = setInterval(() => {
      n = Math.min(n + step, target);
      el.textContent = n;
      if (n >= target) clearInterval(t);
    }, 40);
  }

  // ── Apply current search + role filter ───────────────────
  function _applyFilter() {
    const q    = (document.getElementById('admin-search')?.value || '').toLowerCase();
    const role = document.getElementById('admin-role-filter')?.value || 'all';

    _filtered = _allUsers.filter(u => {
      const matchRole = role === 'all' || u.role === role;
      const matchQ    = !q || u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q);
      return matchRole && matchQ;
    });

    _sortAndRender();
  }

  function _sortAndRender() {
    _filtered.sort((a, b) => {
      let va = a[_sortCol] || '';
      let vb = b[_sortCol] || '';
      if (_sortCol === 'id') { va = +va; vb = +vb; }
      if (va < vb) return _sortAsc ? -1 : 1;
      if (va > vb) return _sortAsc ?  1 : -1;
      return 0;
    });
    _renderTable(_filtered);
  }

  // ── Public API ────────────────────────────────────────────
  return {

    async load() {
      const tbody = document.getElementById('admin-users-body');
      if (tbody) tbody.innerHTML = `<tr><td colspan="7" style="padding:40px;text-align:center;color:var(--text-3);">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:20px;height:20px;animation:spin 1s linear infinite;display:inline-block;margin-right:8px;vertical-align:middle;"><circle cx="12" cy="12" r="10" stroke-opacity=".25"/><path d="M12 2a10 10 0 0110 10" stroke="var(--accent)"/></svg>
        Loading users from database…
      </td></tr>`;

      try {
        _allUsers = await _fetchUsers();
        _filtered = [..._allUsers];
        _updateStats(_allUsers);
        _applyFilter();
      } catch (e) {
        if (tbody) tbody.innerHTML = `<tr><td colspan="7" style="padding:40px;text-align:center;color:var(--red);">Error: ${e.message}</td></tr>`;
        Toast.error('Admin Panel', 'Failed to load users: ' + e.message);
      }
    },

    search(q) { _applyFilter(); },

    filterRole(role) { _applyFilter(); },

    sort(col) {
      if (_sortCol === col) _sortAsc = !_sortAsc;
      else { _sortCol = col; _sortAsc = true; }
      _sortAndRender();
    },

    promptDelete(id, name) {
      _deleteTarget = id;
      const nameEl = document.getElementById('admin-delete-name');
      if (nameEl) nameEl.textContent = name;
      const modal = document.getElementById('admin-delete-modal');
      if (modal) modal.style.display = 'flex';
    },

    async confirmDelete() {
      if (!_deleteTarget) return;
      const id = _deleteTarget;
      _deleteTarget = null;
      const modal = document.getElementById('admin-delete-modal');
      if (modal) modal.style.display = 'none';

      const ok = await _deleteUser(id);
      if (ok) {
        Toast.success('User deleted', 'User has been removed from the database');
        await this.load();
      } else {
        Toast.error('Delete failed', 'Could not delete user — try again');
      }
    },

    async promptRoleToggle(id, currentRole, name) {
      const action = currentRole === 'admin' ? 'demote to User' : 'promote to Admin';
      if (!confirm(`Are you sure you want to ${action} "${name}"?`)) return;

      const newRole = await _toggleRole(id, currentRole);
      if (newRole) {
        Toast.success('Role updated', `${name} is now ${newRole}`);
        await this.load();
      } else {
        Toast.error('Update failed', 'Could not change role — try again');
      }
    },

    exportCSV() {
      if (!_allUsers.length) { Toast.error('No data', 'No users to export'); return; }
      const headers = ['ID', 'Name', 'Email', 'Role', 'Registered', 'Last Login'];
      const rows = _allUsers.map(u => [
        u.id, `"${u.name}"`, `"${u.email}"`, u.role,
        `"${u.created_at}"`, `"${u.last_login}"`
      ]);
      const csv = [headers, ...rows].map(r => r.join(',')).join('\n');
      const blob = new Blob([csv], { type: 'text/csv' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `cyberintel_users_${new Date().toISOString().slice(0,10)}.csv`;
      a.click();
      Toast.success('Exported!', `${_allUsers.length} users saved as CSV`);
    },

    // Called after login — show/hide nav item based on role
    checkAccess() {
      const user = AppState.getUser();
      const nav  = document.getElementById('nav-admin');
      if (nav) nav.style.display = (user && user.role === 'admin') ? 'flex' : 'none';
    },

  };

})();

// Bind delete confirm button
document.addEventListener('DOMContentLoaded', () => {
  const btn = document.getElementById('admin-delete-confirm');
  if (btn) btn.addEventListener('click', () => AdminPanel.confirmDelete());
});
