(() => {
  'use strict';

  const state = {
    meta: null,
    overview: null,
    hosts: [],
    defaultKnownHostsPath: '',
    defaultKeyPath: '',
    defaultPubKey: '',
    hostStatuses: {},
    oauth: null,
    activeTab: 'hosts',
  };

  const $ = (id) => document.getElementById(id);

  function getCookie(name) {
    const parts = document.cookie.split(';');
    for (const part of parts) {
      const [k, ...rest] = part.trim().split('=');
      if (k === name) return decodeURIComponent(rest.join('='));
    }
    return '';
  }

  async function api(path, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (method !== 'GET' && method !== 'HEAD') {
      const csrf = getCookie('ssh_mcp_web_csrf');
      if (csrf) headers['X-CSRF-Token'] = csrf;
    }
    const resp = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text || resp.statusText };
    }
    if (!resp.ok) {
      if (resp.status === 401 && path !== '/api/auth/login') {
        showLogin();
      }
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function toast(msg, kind = 'ok') {
    const box = $('toast-container');
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  function fmtBytes(n) {
    if (!n || n <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    let val = n;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i++;
    }
    return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[i]}`;
  }

  function fmtDuration(sec) {
    if (sec < 60) return `${sec}s`;
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function fmtTime(iso) {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (x) => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const customSelects = new Map();

  function closeAllSelects(except = null) {
    for (const cs of customSelects.values()) {
      if (cs !== except) cs.close();
    }
  }

  function upgradeSelect(selectEl) {
    if (!selectEl || customSelects.has(selectEl)) return;
    const wrapper = document.createElement('div');
    wrapper.className = 'cselect';
    selectEl.parentNode.insertBefore(wrapper, selectEl);
    wrapper.appendChild(selectEl);
    selectEl.classList.add('cselect-native');
    selectEl.tabIndex = -1;

    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.className = 'cselect-trigger';
    trigger.setAttribute('aria-haspopup', 'listbox');
    trigger.setAttribute('aria-expanded', 'false');
    if (selectEl.getAttribute('aria-label')) {
      trigger.setAttribute('aria-label', selectEl.getAttribute('aria-label'));
    }
    trigger.innerHTML = `<span class="cselect-label"></span><svg class="cselect-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4.2 6.2L8 10l3.8-3.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

    const menu = document.createElement('div');
    menu.className = 'cselect-menu';
    menu.setAttribute('role', 'listbox');

    wrapper.appendChild(trigger);
    wrapper.appendChild(menu);

    let activeIdx = -1;

    const apiObj = {
      open() {
        closeAllSelects(apiObj);
        wrapper.classList.add('open');
        trigger.setAttribute('aria-expanded', 'true');
        const opts = [...menu.querySelectorAll('.cselect-opt')];
        activeIdx = Math.max(0, opts.findIndex((o) => o.classList.contains('selected')));
        highlight(opts);
      },
      close() {
        wrapper.classList.remove('open');
        trigger.setAttribute('aria-expanded', 'false');
        activeIdx = -1;
      },
      isOpen() {
        return wrapper.classList.contains('open');
      },
      sync() {
        const opts = [...selectEl.options];
        const selected = opts.find((o) => o.value === selectEl.value) || opts[0];
        trigger.querySelector('.cselect-label').textContent = selected ? selected.textContent : '';
        menu.innerHTML = opts.map((o) => `
          <button type="button" class="cselect-opt ${o.value === selectEl.value ? 'selected' : ''}" role="option" aria-selected="${o.value === selectEl.value}" data-val="${esc(o.value)}">
            <span>${esc(o.textContent)}</span>
            <svg class="cselect-check" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3.2 8.4L6.4 11.6L12.8 4.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </button>
        `).join('');
        menu.querySelectorAll('.cselect-opt').forEach((btn) => {
          btn.addEventListener('click', () => {
            const val = btn.dataset.val;
            if (selectEl.value !== val) {
              selectEl.value = val;
              selectEl.dispatchEvent(new Event('change', { bubbles: true }));
            }
            apiObj.sync();
            apiObj.close();
            trigger.focus();
          });
        });
      },
    };

    function highlight(opts) {
      opts.forEach((o, i) => o.classList.toggle('active-opt', i === activeIdx));
      if (opts[activeIdx]) opts[activeIdx].scrollIntoView({ block: 'nearest' });
    }

    trigger.addEventListener('click', (e) => {
      e.stopPropagation();
      if (apiObj.isOpen()) apiObj.close();
      else apiObj.open();
    });

    trigger.addEventListener('keydown', (e) => {
      const opts = [...menu.querySelectorAll('.cselect-opt')];
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if (!apiObj.isOpen()) {
          apiObj.open();
          return;
        }
        activeIdx = e.key === 'ArrowDown'
          ? (activeIdx + 1) % opts.length
          : (activeIdx - 1 + opts.length) % opts.length;
        highlight(opts);
      } else if (e.key === 'Enter' || e.key === ' ') {
        if (apiObj.isOpen() && opts[activeIdx]) {
          e.preventDefault();
          opts[activeIdx].click();
        }
      } else if (e.key === 'Escape' && apiObj.isOpen()) {
        e.preventDefault();
        apiObj.close();
      }
    });

    customSelects.set(selectEl, apiObj);
    apiObj.sync();
  }

  function syncCustomSelect(selectEl) {
    const cs = customSelects.get(selectEl);
    if (cs) cs.sync();
  }

  let confirmResolver = null;
  function confirmAction(title, message, okLabel = '确认') {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      $('confirm-title').textContent = title;
      $('confirm-message').textContent = message;
      $('confirm-ok').textContent = okLabel;
      const bd = $('confirm-backdrop');
      bd.classList.remove('hidden');
      requestAnimationFrame(() => bd.classList.add('open'));
      $('confirm-cancel').focus();
    });
  }

  function closeConfirm(result) {
    const bd = $('confirm-backdrop');
    bd.classList.remove('open');
    setTimeout(() => bd.classList.add('hidden'), 150);
    if (confirmResolver) {
      const r = confirmResolver;
      confirmResolver = null;
      r(result);
    }
  }

  function initTheme() {
    const saved = window.localStorage.getItem('ssh_mcp_theme');
    if (saved === 'dark') {
      document.documentElement.setAttribute('data-theme', 'dark');
    }
    syncThemeLabel();
  }

  function syncThemeLabel() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    $('btn-theme').textContent = isDark ? '浅色' : '深色';
  }

  function toggleTheme() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    if (isDark) {
      document.documentElement.removeAttribute('data-theme');
      window.localStorage.setItem('ssh_mcp_theme', 'light');
    } else {
      document.documentElement.setAttribute('data-theme', 'dark');
      window.localStorage.setItem('ssh_mcp_theme', 'dark');
    }
    syncThemeLabel();
  }

  function showLogin() {
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-password').focus();
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.nav-item').forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.pane-section').forEach((p) => {
      p.classList.toggle('hidden', p.id !== `tab-${tab}`);
    });
    if (tab === 'oauth') loadOAuth();
    if (tab === 'audit') loadAudit();
  }

  async function loadAll() {
    await Promise.all([loadOverview(), loadHosts()]);
    if (state.activeTab === 'oauth') await loadOAuth();
    if (state.activeTab === 'audit') await loadAudit();
  }

  async function loadOverview() {
    const ov = await api('/api/overview');
    state.overview = ov;

    $('app-version').textContent = ov.version || 'dev';
    $('nav-hosts-count').textContent = String(ov.hosts_count);
    $('meta-uptime').textContent = fmtDuration(ov.uptime_seconds || 0);
    $('meta-audit').textContent = ov.audit_file_enabled ? '已落盘' : 'stderr';

    const mc = ov.mode_counts || {};
    $('hosts-summary').textContent = `共 ${ov.hosts_count} 台主机（full ${mc.full || 0}、allowlist ${mc.allowlist || 0}、readonly ${mc.readonly || 0}）。`;

    if (ov.oauth && ov.oauth.enabled) {
      $('nav-oauth-count').textContent = String(ov.oauth.clients_count || 0);
      $('meta-oauth').textContent = ov.oauth.disable_dcr ? '已锁定' : 'DCR 开启';
    } else {
      $('nav-oauth-count').textContent = '0';
      $('meta-oauth').textContent = '未开启';
    }

    const pubKeys = ov.public_keys || [];
    state.defaultPubKey = pubKeys.length > 0 ? pubKeys[0].public_key : '';
    $('btn-copy-default-pk').classList.toggle('hidden', !state.defaultPubKey);

    const pkSec = $('pubkey-section');
    const pkList = $('pubkey-list');
    if (pubKeys.length > 0) {
      pkSec.classList.remove('hidden');
      pkList.innerHTML = pubKeys.map((pk, idx) => `
        <div class="pubkey-row">
          <div class="pubkey-info">
            <div class="pubkey-meta">${esc(pk.pub_key_path)} · ${esc(pk.key_type)} · ${esc(pk.fingerprint)}</div>
            <div class="pubkey-val" title="${esc(pk.public_key)}">${esc(pk.public_key)}</div>
          </div>
          <button class="btn secondary small" type="button" data-copy-pk="${idx}">复制</button>
        </div>
      `).join('');
      pkList.querySelectorAll('[data-copy-pk]').forEach((btn) => {
        btn.addEventListener('click', () => copyText(pubKeys[Number(btn.dataset.copyPk)].public_key, '公钥已复制'));
      });
    } else {
      pkSec.classList.add('hidden');
    }

    const defs = ov.defaults || {};
    const kvs = [
      ['版本', ov.version || 'dev'],
      ['启动时间', fmtTime(ov.started_at)],
      ['配置文件', ov.config_path || '-'],
      ['全局 known_hosts', defs.known_hosts_path || '-'],
      ['审计日志', ov.audit_log_path || 'stderr'],
      ['连接超时', defs.connect_timeout || '-'],
      ['空闲超时', defs.idle_timeout || '-'],
      ['默认命令超时', defs.exec_timeout || '-'],
      ['最大命令超时', defs.max_exec_timeout || '-'],
      ['输出截断上限', fmtBytes(defs.max_output_bytes)],
      ['文件读写上限', fmtBytes(defs.max_file_bytes)],
    ];
    $('system-kv').innerHTML = kvs.map(([k, v]) => `
      <div class="kv-cell"><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>
    `).join('');
  }

  async function copyText(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(successMsg);
      return true;
    } catch {
      toast('复制失败，请手动复制', 'err');
      return false;
    }
  }

  async function loadHosts() {
    const res = await api('/api/hosts');
    state.hosts = res.hosts || [];
    state.defaultKnownHostsPath = res.default_known_hosts_path || '';
    state.defaultKeyPath = res.default_key_path || '';
    renderHosts();
    syncAuditHostFilter();
  }

  function syncAuditHostFilter() {
    const sel = $('audit-filter-host');
    const current = sel.value;
    sel.innerHTML = '<option value="">全部主机</option>' +
      state.hosts.map((h) => `<option value="${esc(h.name)}">${esc(h.name)}</option>`).join('');
    sel.value = current;
    syncCustomSelect(sel);
  }

  function meterClass(pct) {
    if (pct >= 85) return 'danger';
    if (pct >= 70) return 'warn';
    return '';
  }

  function dotClass(name) {
    const st = state.hostStatuses[name];
    if (!st) return '';
    if (st.loading) return 'loading';
    if (st.error) return 'err';
    return 'ok';
  }

  function renderTelemetryCell(name) {
    const st = state.hostStatuses[name];
    if (!st) {
      return '<span class="telemetry-muted">未探测</span>';
    }
    if (st.loading) {
      return '<span class="telemetry-muted">探测中…</span>';
    }
    if (st.error) {
      return `<span class="err-text cell-mono">${esc(st.error)}</span>`;
    }
    const mem = st.memory || {};
    const memPct = Number(mem.used_percent || 0);
    const rootDisk = (st.disks || []).find((d) => d.mount_point === '/') || (st.disks || [])[0];
    const diskPct = rootDisk ? Number(rootDisk.used_percent || 0) : 0;
    const load = st.load || {};
    return `
      <div class="telemetry">
        <div class="telemetry-line">
          <span>${esc(st.hostname || '-')}</span>
          <span class="telemetry-muted">${st.duration_ms}ms</span>
          <span class="telemetry-muted">load ${load.load1 ?? '-'}</span>
        </div>
        <div class="meters-inline">
          <span class="meter-pair" title="内存 ${fmtBytes(mem.used_bytes)} / ${fmtBytes(mem.total_bytes)}">
            MEM
            <progress class="micro-bar ${meterClass(memPct)}" value="${Math.min(100, memPct)}" max="100"></progress>
            ${memPct.toFixed(0)}%
          </span>
          ${rootDisk ? `
            <span class="meter-pair" title="磁盘 ${esc(rootDisk.mount_point)} ${fmtBytes(rootDisk.used_bytes)} / ${fmtBytes(rootDisk.total_bytes)}">
              DISK
              <progress class="micro-bar ${meterClass(diskPct)}" value="${Math.min(100, diskPct)}" max="100"></progress>
              ${diskPct}%
            </span>
          ` : ''}
        </div>
      </div>
    `;
  }

  function renderHosts() {
    const tbody = $('hosts-tbody');
    if (state.hosts.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-box">暂无纳管主机。</td></tr>';
      return;
    }
    tbody.innerHTML = state.hosts.map((h) => {
      const paths = (h.allowed_paths || []).join(', ') || '无 SFTP 路径';
      const tags = (h.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join('');
      return `
        <tr>
          <td>
            <div class="host-id">
              <span class="status-dot ${dotClass(h.name)}"></span>
              <div>
                <div class="host-alias">${esc(h.name)}</div>
                ${h.description ? `<div class="host-desc">${esc(h.description)}</div>` : ''}
              </div>
            </div>
          </td>
          <td class="cell-mono">${esc(h.user)}@${esc(h.host)}:${h.port}</td>
          <td>
            <div class="tag-inline">
              <span class="tag ${esc(h.mode)}">${esc(h.mode)}</span>
              <span class="tag" title="SFTP 允许路径">${esc(paths)}</span>
              ${tags}
            </div>
          </td>
          <td>${renderTelemetryCell(h.name)}</td>
          <td class="col-right">
            <div class="row-actions">
              <button class="btn ghost small" type="button" data-probe="${esc(h.name)}">探测</button>
              <button class="btn ghost small" type="button" data-edit="${esc(h.name)}">编辑</button>
              <button class="btn danger-ghost small" type="button" data-del="${esc(h.name)}">删除</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('[data-probe]').forEach((btn) => {
      btn.addEventListener('click', () => probeHost(btn.dataset.probe));
    });
    tbody.querySelectorAll('[data-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const host = state.hosts.find((x) => x.name === btn.dataset.edit);
        if (host) openHostDrawer(host);
      });
    });
    tbody.querySelectorAll('[data-del]').forEach((btn) => {
      btn.addEventListener('click', () => deleteHost(btn.dataset.del));
    });
  }

  async function probeHost(name) {
    state.hostStatuses[name] = { loading: true };
    renderHosts();
    try {
      const st = await api(`/api/hosts/${encodeURIComponent(name)}/status`, { method: 'POST' });
      state.hostStatuses[name] = st;
    } catch (err) {
      state.hostStatuses[name] = { error: err.message };
    }
    renderHosts();
  }

  async function probeAllHosts() {
    const btn = $('btn-probe-all');
    btn.disabled = true;
    try {
      await Promise.all(state.hosts.map((h) => probeHost(h.name)));
    } finally {
      btn.disabled = false;
    }
  }

  function openHostDrawer(host = null) {
    $('host-form-error').classList.add('hidden');
    $('keyscan-result').textContent = '';

    const isEdit = Boolean(host);
    $('host-modal-title').textContent = isEdit ? `编辑主机 · ${host.name}` : '添加主机';
    $('hf-original-name').value = isEdit ? host.name : '';
    $('hf-name').value = isEdit ? host.name : '';
    $('hf-mode').value = isEdit ? host.mode : 'readonly';
    syncCustomSelect($('hf-mode'));
    $('hf-host').value = isEdit ? host.host : '';
    $('hf-port').value = isEdit ? host.port : 22;
    $('hf-user').value = isEdit ? host.user : 'root';
    $('hf-key-path').value = isEdit ? (host.key_path || '') : state.defaultKeyPath;
    $('hf-known-hosts').value = isEdit ? (host.known_hosts_path || '') : state.defaultKnownHostsPath;
    $('hf-description').value = isEdit ? (host.description || '') : '';
    $('hf-tags').value = isEdit ? (host.tags || []).join(', ') : '';
    $('hf-allowed-paths').value = isEdit ? (host.allowed_paths || []).join('\n') : '/';
    $('hf-allowlist').value = isEdit ? (host.allowlist || []).join('\n') : '';
    $('hf-denylist').value = isEdit ? (host.denylist || []).join('\n') : '';
    $('hf-use-agent').checked = isEdit ? Boolean(host.use_agent) : false;
    $('hf-insecure-hostkey').checked = isEdit ? Boolean(host.insecure_ignore_host_key) : false;

    updateAllowlistVisibility();
    const bd = $('host-drawer-backdrop');
    bd.classList.remove('hidden');
    requestAnimationFrame(() => bd.classList.add('open'));
    $('hf-name').focus();
  }

  function closeHostDrawer() {
    const bd = $('host-drawer-backdrop');
    bd.classList.remove('open');
    setTimeout(() => bd.classList.add('hidden'), 180);
  }

  function updateAllowlistVisibility() {
    $('hf-allowlist-wrap').classList.toggle('hidden', $('hf-mode').value !== 'allowlist');
  }

  function splitLines(v) {
    return v.split('\n').map((s) => s.trim()).filter(Boolean);
  }

  async function saveHost(e) {
    e.preventDefault();
    const errBox = $('host-form-error');
    errBox.classList.add('hidden');

    const name = $('hf-name').value.trim();
    const body = {
      original_name: $('hf-original-name').value.trim(),
      host: $('hf-host').value.trim(),
      port: Number($('hf-port').value) || 22,
      user: $('hf-user').value.trim(),
      key_path: $('hf-key-path').value.trim(),
      known_hosts_path: $('hf-known-hosts').value.trim(),
      description: $('hf-description').value.trim(),
      tags: $('hf-tags').value.split(',').map((s) => s.trim()).filter(Boolean),
      mode: $('hf-mode').value,
      allowed_paths: splitLines($('hf-allowed-paths').value),
      allowlist: splitLines($('hf-allowlist').value),
      denylist: splitLines($('hf-denylist').value),
      use_agent: $('hf-use-agent').checked,
      insecure_ignore_hostkey: $('hf-insecure-hostkey').checked,
    };

    const btn = $('btn-save-host');
    btn.disabled = true;
    try {
      await api(`/api/hosts/${encodeURIComponent(name)}`, { method: 'PUT', body });
      closeHostDrawer();
      toast(`已保存 ${name} 并热重载`);
      await loadAll();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  }

  async function deleteHost(name) {
    const ok = await confirmAction(`删除主机「${name}」`, '删除后将立即写回 hosts.yaml 并热重载生效。', '删除');
    if (!ok) return;
    try {
      await api(`/api/hosts/${encodeURIComponent(name)}`, { method: 'DELETE' });
      delete state.hostStatuses[name];
      toast(`已删除 ${name}`);
      await loadAll();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  async function runKeyScan() {
    const host = $('hf-host').value.trim();
    const port = Number($('hf-port').value) || 22;
    const kh = $('hf-known-hosts').value.trim();
    if (!host) {
      toast('请先填写主机地址', 'err');
      return;
    }
    const btn = $('btn-keyscan');
    const out = $('keyscan-result');
    btn.disabled = true;
    out.textContent = '正在连接目标 SSH 获取主机指纹…';
    try {
      const res = await api('/api/hosts/keyscan', {
        method: 'POST',
        body: { host, port, save_to_known_hosts: true, known_hosts_path: kh },
      });
      out.textContent = `已写入 ${res.saved_to} · ${res.scan.key_type} ${res.scan.fingerprint}`;
      toast('SSH 主机指纹已录入');
    } catch (err) {
      out.textContent = `扫描失败：${err.message}`;
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  async function loadOAuth() {
    const snap = await api('/api/oauth');
    state.oauth = snap;
    if (!snap.enabled) {
      $('oauth-disabled-msg').classList.remove('hidden');
      $('oauth-content').classList.add('hidden');
      $('btn-toggle-dcr').classList.add('hidden');
      $('oauth-meta-desc').textContent = '内置 OAuth 2.1 未启用。';
      return;
    }
    $('oauth-disabled-msg').classList.add('hidden');
    $('oauth-content').classList.remove('hidden');
    $('oauth-meta-desc').textContent = `公网基址 ${snap.public_url || '动态推导'} · 状态文件 ${snap.state_file || '仅内存'}。`;

    const dcrBtn = $('btn-toggle-dcr');
    dcrBtn.classList.remove('hidden');
    dcrBtn.textContent = snap.disable_dcr ? '临时开启 DCR' : '锁定 DCR';

    const clients = snap.clients || [];
    $('oauth-clients-body').innerHTML = clients.length === 0
      ? '<tr><td colspan="7" class="empty-box">暂无已注册客户端。</td></tr>'
      : clients.map((c) => `
        <tr>
          <td>
            <div class="host-alias">${esc(c.client_name || '-')}</div>
            <div class="host-desc cell-mono">${esc(c.client_id)}</div>
          </td>
          <td>
            <div class="tag-inline">
              <span class="tag">${c.static ? 'Static' : 'DCR'}</span>
              <span class="tag ${c.authorized ? 'ok' : ''}">${c.authorized ? '已授权' : '未授权'}</span>
            </div>
          </td>
          <td class="cell-mono">${esc(c.token_endpoint_auth_method)}</td>
          <td class="cell-mono cell-wrap">${esc((c.redirect_uris || []).join(', '))}</td>
          <td class="col-num cell-mono">${c.active_families}</td>
          <td class="cell-mono nowrap">${fmtTime(c.last_used_at || c.created_at)}</td>
          <td class="col-right">
            <button class="btn danger-ghost small" type="button" data-revoke-client="${esc(c.client_id)}">${c.static ? '吊销会话' : '吊销'}</button>
          </td>
        </tr>
      `).join('');

    $('oauth-clients-body').querySelectorAll('[data-revoke-client]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const cid = btn.dataset.revokeClient;
        const ok = await confirmAction('吊销客户端会话', `确定吊销客户端 ${cid} 的全部会话？`, '吊销');
        if (!ok) return;
        try {
          await api(`/api/oauth/clients/${encodeURIComponent(cid)}`, { method: 'DELETE' });
          toast('客户端会话已吊销');
          await Promise.all([loadOAuth(), loadOverview()]);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });

    const families = snap.families || [];
    $('oauth-families-body').innerHTML = families.length === 0
      ? '<tr><td colspan="6" class="empty-box">暂无活跃 Refresh Token 会话。</td></tr>'
      : families.map((f) => `
        <tr>
          <td class="cell-mono">${esc(f.family_id.slice(0, 16))}…</td>
          <td class="cell-mono">${esc(f.client_id)}</td>
          <td class="col-num cell-mono">#${f.generation}</td>
          <td><span class="tag ${f.revoked ? 'err' : 'ok'}">${f.revoked ? '已吊销' : '活跃'}</span></td>
          <td class="cell-mono nowrap">${fmtTime(f.expires_at)}</td>
          <td class="col-right">${f.revoked ? '-' : `<button class="btn danger-ghost small" type="button" data-revoke-family="${esc(f.family_id)}">吊销</button>`}</td>
        </tr>
      `).join('');

    $('oauth-families-body').querySelectorAll('[data-revoke-family]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const fid = btn.dataset.revokeFamily;
        try {
          await api(`/api/oauth/families/${encodeURIComponent(fid)}`, { method: 'DELETE' });
          toast('Refresh Token 会话已吊销');
          await Promise.all([loadOAuth(), loadOverview()]);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });
  }

  async function toggleDCR() {
    if (!state.oauth) return;
    const nextDisabled = !state.oauth.disable_dcr;
    try {
      await api('/api/oauth/dcr', { method: 'POST', body: { disable_dcr: nextDisabled } });
      toast(nextDisabled ? '已锁定 DCR（公开注册关闭）' : '已临时开启 DCR');
      await Promise.all([loadOAuth(), loadOverview()]);
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  async function loadAudit() {
    const params = new URLSearchParams();
    const q = $('audit-filter-q').value.trim();
    const host = $('audit-filter-host').value;
    const tool = $('audit-filter-tool').value;
    const allowed = $('audit-filter-allowed').value;
    if (q) params.set('q', q);
    if (host) params.set('host', host);
    if (tool) params.set('tool', tool);
    if (allowed) params.set('allowed', allowed);
    params.set('limit', '150');

    const res = await api(`/api/audit?${params.toString()}`);
    if (!res.enabled) {
      $('audit-disabled-msg').classList.remove('hidden');
      $('audit-content').classList.add('hidden');
      $('audit-path-desc').textContent = '未配置文件落盘。';
      return;
    }
    $('audit-disabled-msg').classList.add('hidden');
    $('audit-content').classList.remove('hidden');
    $('audit-path-desc').textContent = `日志源：${res.path}`;

    const entries = res.entries || [];
    $('audit-body').innerHTML = entries.length === 0
      ? '<tr><td colspan="7" class="empty-box">没有匹配的审计记录。</td></tr>'
      : entries.map((ev) => {
        const details = [];
        if (ev.command) details.push(`<code>${esc(ev.command)}</code>`);
        if (ev.path) details.push(`<code>${esc(ev.path)}</code>`);
        if (ev.exit_code !== undefined && ev.exit_code !== null) details.push(`<span class="tag">exit ${ev.exit_code}</span>`);
        if (ev.error) details.push(`<span class="err-text">${esc(ev.error)}</span>`);
        const shortClient = ev.client_id && ev.client_id.length > 18
          ? `${ev.client_id.slice(0, 14)}…`
          : (ev.client_id || '');
        const fullSrc = [ev.client_id, ev.remote_addr].filter(Boolean).join(' · ') || '-';
        const dispSrc = [shortClient, ev.remote_addr].filter(Boolean).join(' · ') || '-';
        return `
          <tr>
            <td class="cell-mono nowrap">${fmtTime(ev.time)}</td>
            <td><span class="tag ${ev.allowed ? 'ok' : 'err'}">${ev.allowed ? '允许' : '拒绝'}</span></td>
            <td class="cell-mono nowrap">${esc(ev.tool)}</td>
            <td class="cell-mono nowrap">${esc(ev.host || '-')}</td>
            <td class="cell-wrap">${details.join(' ') || '-'}</td>
            <td class="col-num cell-mono nowrap">${ev.duration_ms}ms</td>
            <td class="cell-mono nowrap" title="${esc(fullSrc)}">${esc(dispSrc)}</td>
          </tr>
        `;
      }).join('');
  }

  function bindEvents() {
    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = $('login-error');
      errBox.classList.add('hidden');
      const btn = $('login-submit');
      btn.disabled = true;
      try {
        await api('/api/auth/login', {
          method: 'POST',
          body: { password: $('login-password').value },
        });
        $('login-password').value = '';
        showApp();
        await loadAll();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    $('btn-theme').addEventListener('click', toggleTheme);

    $('btn-logout').addEventListener('click', async () => {
      try {
        await api('/api/auth/logout', { method: 'POST' });
      } catch {}
      showLogin();
    });

    $('btn-copy-default-pk').addEventListener('click', async () => {
      if (!state.defaultPubKey) return;
      const btn = $('btn-copy-default-pk');
      const ok = await copyText(state.defaultPubKey, '默认 SSH 公钥已复制');
      if (!ok) return;
      btn.querySelector('.ico-copy').classList.add('hidden');
      btn.querySelector('.ico-check').classList.remove('hidden');
      btn.querySelector('.btn-label').textContent = '已复制';
      setTimeout(() => {
        btn.querySelector('.ico-copy').classList.remove('hidden');
        btn.querySelector('.ico-check').classList.add('hidden');
        btn.querySelector('.btn-label').textContent = '复制公钥';
      }, 1600);
    });

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    $('btn-add-host').addEventListener('click', () => openHostDrawer(null));
    $('btn-probe-all').addEventListener('click', probeAllHosts);
    $('btn-close-modal').addEventListener('click', closeHostDrawer);
    $('btn-cancel-modal').addEventListener('click', closeHostDrawer);
    $('host-drawer-backdrop').addEventListener('click', (e) => {
      if (e.target === $('host-drawer-backdrop')) closeHostDrawer();
    });
    document.addEventListener('click', () => closeAllSelects());
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeAllSelects();
        if (!$('confirm-backdrop').classList.contains('hidden')) {
          closeConfirm(false);
          return;
        }
        if (!$('host-drawer-backdrop').classList.contains('hidden')) {
          closeHostDrawer();
        }
      }
    });

    $('confirm-cancel').addEventListener('click', () => closeConfirm(false));
    $('confirm-ok').addEventListener('click', () => closeConfirm(true));
    $('confirm-backdrop').addEventListener('click', (e) => {
      if (e.target === $('confirm-backdrop')) closeConfirm(false);
    });

    ['hf-mode', 'audit-filter-host', 'audit-filter-tool', 'audit-filter-allowed'].forEach((id) => {
      upgradeSelect($(id));
    });
    ['audit-filter-host', 'audit-filter-tool', 'audit-filter-allowed'].forEach((id) => {
      $(id).addEventListener('change', loadAudit);
    });

    $('host-form').addEventListener('submit', saveHost);
    $('hf-mode').addEventListener('change', updateAllowlistVisibility);
    $('btn-keyscan').addEventListener('click', runKeyScan);

    $('btn-toggle-dcr').addEventListener('click', toggleDCR);
    $('btn-refresh-oauth').addEventListener('click', loadOAuth);
    $('btn-refresh-audit').addEventListener('click', loadAudit);
    $('btn-apply-audit').addEventListener('click', loadAudit);
    $('audit-filter-q').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') loadAudit();
    });
  }

  async function init() {
    initTheme();
    bindEvents();
    try {
      const me = await api('/api/auth/me');
      state.meta = me;
      $('login-version').textContent = me.version || 'dev';
      if (me.authenticated) {
        showApp();
        await loadAll();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  init();
})();
