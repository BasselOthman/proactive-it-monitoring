import { api, ApiError } from './api.js';
import { iconSvg } from './icons.js';
import { escapeHtml, fmtDateTime, renderBadge } from './utils.js';
import { renderOverview } from './views/overview.js';
import { renderDevices } from './views/devices.js';
import { renderIncidents } from './views/incidents.js';
import { renderRemediation } from './views/remediation.js';

const AUTO_SYNC_INTERVAL_MS = 30000;

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: 'overview' },
  { id: 'devices', label: 'Devices', icon: 'devices' },
  { id: 'incidents', label: 'Incidents', icon: 'incidents', badgeKey: 'openIncidents' },
  { id: 'fixes', label: 'Fixes', icon: 'remediation' },
];

const state = {
  user: null,
  authRequired: true,
  sessionExpiresAt: null,
  route: 'overview',
  deviceId: null,
  overview: null,
  autoSync: true,
  lastSyncAt: 0,
  deviceDetailHours: 24,
  deviceFilters: {
    search: '',
    department: '',
    device_type: '',
    status: '',
    connectivity: '',
    activeIncidentsOnly: false,
    sort_by: 'computer_name',
    sort_dir: 'asc',
    page: 1,
    page_size: 25,
  },
  incidentFilters: {
    search: '',
    status: 'active',
    severity: '',
    department: '',
    groupByDevice: true,
    page: 1,
    page_size: 20,
  },
  selectedIncidentIds: new Set(),
  incidentSelectMode: false,
  remediationFilters: {
    policyClassification: '',
    search: '',
    status: '',
    success: '',
    hours: '',
    page: 1,
    page_size: 25,
  },
};

const loginRoot = document.getElementById('login-root');
const appRoot = document.getElementById('app-root');
const sidebar = document.getElementById('sidebar');
const sidebarBackdrop = document.getElementById('sidebar-backdrop');
const sidebarNav = document.getElementById('sidebar-nav');
const sidebarFooter = document.getElementById('sidebar-footer');
const userMenuWrap = document.getElementById('user-menu-wrap');
const mainContent = document.getElementById('main-content');
const pageTitleEl = document.getElementById('page-title');
const breadcrumbsEl = document.getElementById('breadcrumbs');
const staleBanner = document.getElementById('stale-banner');
const staleBannerDetail = document.getElementById('stale-banner-detail');
const lastSyncTimeEl = document.getElementById('last-sync-time');
const manualRefreshBtn = document.getElementById('manual-refresh-btn');
const manualRefreshIcon = document.getElementById('manual-refresh-icon');
const modalRoot = document.getElementById('modal-root');
const toastRoot = document.getElementById('toast-root');

function showToast(message, variant = 'info') {
  const el = document.createElement('div');
  el.className = `toast ${variant === 'error' ? 'toast--error' : (variant === 'success' ? 'toast--success' : '')}`;
  el.textContent = message;
  toastRoot.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

function setBreadcrumbs(items, title) {
  if (title) pageTitleEl.textContent = title;
  if (!items || items.length === 0) {
    breadcrumbsEl.classList.add('hidden');
    breadcrumbsEl.innerHTML = '';
    return;
  }
  breadcrumbsEl.classList.remove('hidden');
  breadcrumbsEl.innerHTML = items.map((item, idx) => {
    const sep = idx > 0 ? '<span aria-hidden="true">/</span>' : '';
    if (item.action) {
      return `${sep}<button type="button" class="breadcrumb-link" data-bc-idx="${idx}">${escapeHtml(item.label)}</button>`;
    }
    return `${sep}<span>${escapeHtml(item.label)}</span>`;
  }).join('');
  breadcrumbsEl.querySelectorAll('[data-bc-idx]').forEach((btn) => {
    const entry = items[Number(btn.dataset.bcIdx)];
    if (entry && entry.action) btn.addEventListener('click', entry.action);
  });
}

function updateLastSyncTime() {
  state.lastSyncAt = Date.now();
  if (!lastSyncTimeEl) return;
  lastSyncTimeEl.textContent = new Date(state.lastSyncAt).toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function updateChromeStatus(overview) {
  if (!overview) return;
  state.overview = overview;
  updateLastSyncTime();

  const openCount = Number(overview.incidents?.open || 0);
  const badge = sidebarNav.querySelector('[data-badge="openIncidents"]');
  if (badge) {
    badge.textContent = String(openCount);
    badge.classList.toggle('nav-count--alert', openCount > 0);
  }

  const eng = overview.engine || {};
  if (eng.is_stale || eng.status === 'failing') {
    staleBanner.classList.remove('hidden');
    const lastTs = eng.last_successful_run?.finished_at ? fmtDateTime(eng.last_successful_run.finished_at) : 'never';
    staleBannerDetail.textContent = eng.status === 'failing'
      ? `Latest engine cycle failed. Last successful run: ${lastTs}. Historical records remain accessible.`
      : `Last successful monitoring execution was ${eng.minutes_since_last_success ?? 'N/A'} min ago (${lastTs}). Metrics shown may be outdated.`;
  } else {
    staleBanner.classList.add('hidden');
  }
}

function renderSidebarNav() {
  sidebarNav.innerHTML = NAV_ITEMS.map((item) => {
    const active = state.route === item.id;
    const badgeHtml = item.badgeKey
      ? `<span class="nav-count" data-badge="${item.badgeKey}">0</span>`
      : '';
    return `
      <button type="button" class="nav-item ${active ? 'active' : ''}" data-nav="${item.id}">
        <span class="nav-icon">${iconSvg(item.icon, 16)}</span>
        <span class="nav-label">${escapeHtml(item.label)}</span>
        ${badgeHtml}
      </button>
    `;
  }).join('');

  sidebarNav.querySelectorAll('[data-nav]').forEach((btn) => {
    btn.addEventListener('click', () => {
      closeMobileSidebar();
      navigate(btn.dataset.nav);
    });
  });

  if (state.overview) updateChromeStatus(state.overview);
}

function openMobileSidebar() {
  sidebar.classList.add('open');
  sidebarBackdrop.classList.remove('hidden');
}

function closeMobileSidebar() {
  sidebar.classList.remove('open');
  sidebarBackdrop.classList.add('hidden');
}

async function openIncidentModal(incident, onUpdated = null) {
  modalRoot.classList.remove('hidden');

  const renderModal = () => {
    const canAck = incident.status === 'open';
    const canResolve = incident.status === 'open' || incident.status === 'acknowledged';

    modalRoot.innerHTML = `
      <div class="modal-panel">
        <div class="modal-header">
          <div>
            <h2 id="modal-title" class="modal-title">Incident #${incident.id} — ${escapeHtml(incident.incident_type)}</h2>
            <div class="card-subtitle">${escapeHtml(incident.computer_name)} · ${escapeHtml(incident.department || 'N/A')}</div>
          </div>
          <button type="button" id="modal-close-btn" class="icon-btn" aria-label="Close modal">${iconSvg('close', 16)}</button>
        </div>

        <div style="display:flex;gap:8px;flex-wrap:wrap">
          ${renderBadge(incident.severity)}
          ${renderBadge(incident.status)}
          <span class="badge badge--muted mono">${incident.occurrence_count || 1} occurrences</span>
        </div>

        <div class="kv-list">
          <div class="kv-item" style="grid-column:1 / -1">
            <div class="kv-label">Description</div>
            <div class="kv-val">${escapeHtml(incident.summary)}</div>
          </div>
          <div class="kv-item"><div class="kv-label">First detected</div><div class="kv-val mono">${escapeHtml(fmtDateTime(incident.first_detected_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Last detected</div><div class="kv-val mono">${escapeHtml(fmtDateTime(incident.last_detected_at))}</div></div>
          ${incident.acknowledged_at ? `<div class="kv-item"><div class="kv-label">Acknowledged</div><div class="kv-val mono">${escapeHtml(fmtDateTime(incident.acknowledged_at))} (${escapeHtml(incident.acknowledged_by || 'N/A')})</div></div>` : ''}
          ${incident.resolved_at ? `<div class="kv-item"><div class="kv-label">Resolved</div><div class="kv-val mono">${escapeHtml(fmtDateTime(incident.resolved_at))} (${escapeHtml(incident.resolved_by || 'N/A')})</div></div>` : ''}
          ${incident.resolution_notes ? `<div class="kv-item" style="grid-column:1 / -1"><div class="kv-label">Notes</div><div class="kv-val">${escapeHtml(incident.resolution_notes)}</div></div>` : ''}
        </div>

        <div id="modal-device-metrics"><div class="card-subtitle">Loading latest device metrics...</div></div>

        ${(canAck || canResolve) ? `
          <div class="field">
            <label class="field-label" for="inc-action-notes">Operator notes (optional)</label>
            <textarea id="inc-action-notes" class="textarea" placeholder="Add investigation or resolution notes"></textarea>
          </div>
        ` : ''}

        <div class="toolbar">
          <button type="button" id="modal-open-device" class="btn btn-secondary btn-sm">Open device details</button>
          <div class="filter-group">
            ${canAck ? '<button type="button" id="modal-ack-btn" class="btn btn-secondary">Acknowledge</button>' : ''}
            ${canResolve ? '<button type="button" id="modal-resolve-btn" class="btn btn-primary">Mark resolved</button>' : ''}
          </div>
        </div>
      </div>
    `;

    modalRoot.querySelector('#modal-close-btn').addEventListener('click', closeModal);
    modalRoot.querySelector('#modal-open-device').addEventListener('click', () => {
      closeModal();
      navigate(`devices/${incident.device_id}`);
    });

    const afterMutation = async () => {
      await refreshChromeOverview();
      if (typeof onUpdated === 'function') {
        await onUpdated();
      } else {
        await renderCurrentRoute(true);
      }
    };

    const ackBtn = modalRoot.querySelector('#modal-ack-btn');
    if (ackBtn) {
      ackBtn.addEventListener('click', async () => {
        const notes = modalRoot.querySelector('#inc-action-notes')?.value || null;
        ackBtn.disabled = true;
        try {
          await api.acknowledgeIncident(incident.id, notes);
          showToast(`Incident #${incident.id} acknowledged`, 'success');
          closeModal();
          await afterMutation();
        } catch (err) {
          showToast(err.message, 'error');
          ackBtn.disabled = false;
        }
      });
    }

    const resBtn = modalRoot.querySelector('#modal-resolve-btn');
    if (resBtn) {
      resBtn.addEventListener('click', async () => {
        const notes = modalRoot.querySelector('#inc-action-notes')?.value || null;
        resBtn.disabled = true;
        try {
          await api.resolveIncident(incident.id, notes);
          showToast(`Incident #${incident.id} resolved`, 'success');
          closeModal();
          await afterMutation();
        } catch (err) {
          showToast(err.message, 'error');
          resBtn.disabled = false;
        }
      });
    }
  };

  renderModal();
  try {
    const devData = await api.getDeviceDetail(incident.device_id, 1);
    const m = devData.latest_metric;
    const block = m
      ? `<div class="kv-list">
          <div class="kv-item"><div class="kv-label">Latest CPU / RAM / Disk</div><div class="kv-val mono">${m.cpu_pct ?? 'N/A'}% / ${m.ram_used_pct ?? 'N/A'}% / ${m.c_disk_used_pct ?? 'N/A'}%</div></div>
          <div class="kv-item"><div class="kv-label">Latest sample</div><div class="kv-val mono">${escapeHtml(fmtDateTime(m.sampled_at))}</div></div>
        </div>`
      : '<div class="card-subtitle">No recent metric samples for this device</div>';
    const host = modalRoot.querySelector('#modal-device-metrics');
    if (host) host.innerHTML = block;
  } catch {
    const host = modalRoot.querySelector('#modal-device-metrics');
    if (host) host.innerHTML = '';
  }
}

function closeModal() {
  modalRoot.classList.add('hidden');
  modalRoot.innerHTML = '';
}

async function refreshChromeOverview() {
  try {
    const ov = await api.getOverview();
    updateChromeStatus(ov);
  } catch {}
}

function parseHash() {
  const raw = (window.location.hash || '#overview').replace(/^#/, '');
  const parts = raw.split('/').filter(Boolean);
  const rawRoute = parts[0] === 'remediation' ? 'fixes' : parts[0];
  const route = NAV_ITEMS.some((n) => n.id === rawRoute) ? rawRoute : 'overview';
  const deviceId = route === 'devices' && parts[1] ? Number(parts[1]) : null;
  return { route, deviceId };
}

function navigate(hashTarget) {
  window.location.hash = `#${hashTarget}`;
}

let routeSyncInFlight = false;

async function renderCurrentRoute(silent = false) {
  if (silent && routeSyncInFlight) return;
  routeSyncInFlight = true;
  try {
    const { route, deviceId } = parseHash();
    const routeChanged = (state.route !== route || state.deviceId !== deviceId);
    state.route = route;
    state.deviceId = deviceId;

    if (routeChanged) {
      mainContent.dataset.mounted = '';
      mainContent.dataset.view = '';
      delete mainContent.dataset.overviewLoaded;
      if (route !== 'incidents') {
        state.selectedIncidentIds.clear();
        state.lastSelectedIncidentId = null;
        state.incidentSelectMode = false;
      }
    }

    if (!silent || routeChanged) {
      renderSidebarNav();
      setBreadcrumbs(null, NAV_ITEMS.find((n) => n.id === route)?.label || 'Overview');
    }

    const ctx = {
      state,
      navigate,
      setBreadcrumbs,
      openIncidentModal,
      showToast,
      refreshChromeOverview,
      onOverviewLoaded: updateChromeStatus,
    };

    if (route === 'overview') {
      await renderOverview(mainContent, ctx, silent);
    } else if (route === 'devices') {
      await renderDevices(mainContent, ctx, deviceId, silent);
    } else if (route === 'incidents') {
      await renderIncidents(mainContent, ctx, silent);
    } else if (route === 'fixes') {
      await renderRemediation(mainContent, ctx, silent);
    }

    if (route !== 'overview') {
      await refreshChromeOverview();
    }
    updateLastSyncTime();
  } finally {
    routeSyncInFlight = false;
  }
}

let isManualRefreshing = false;

async function handleManualRefresh() {
  if (isManualRefreshing || !state.user) return;
  isManualRefreshing = true;
  if (manualRefreshBtn) manualRefreshBtn.disabled = true;
  if (manualRefreshIcon) manualRefreshIcon.classList.add('is-spinning');
  try {
    await renderCurrentRoute(true);
  } catch (err) {
    showToast(err?.message || 'Failed to refresh portal data', 'error');
  } finally {
    isManualRefreshing = false;
    if (manualRefreshBtn) manualRefreshBtn.disabled = false;
    if (manualRefreshIcon) manualRefreshIcon.classList.remove('is-spinning');
  }
}

let autoSyncTimerId = null;

function startAutoSyncLoop() {
  if (autoSyncTimerId !== null) clearInterval(autoSyncTimerId);
  autoSyncTimerId = setInterval(() => {
    if (!state.user || !state.autoSync || document.hidden) return;
    renderCurrentRoute(true);
  }, AUTO_SYNC_INTERVAL_MS);
}

function stopAutoSyncLoop() {
  if (autoSyncTimerId !== null) {
    clearInterval(autoSyncTimerId);
    autoSyncTimerId = null;
  }
}

function showLogin(errorMessage = null) {
  stopAutoSyncLoop();
  state.user = null;
  api.setCsrfToken(null);
  appRoot.classList.add('hidden');
  loginRoot.classList.remove('hidden');

  loginRoot.innerHTML = `
    <div class="login-card">
      <div class="login-brand">
        <img src="/static/assets/logo.svg" alt="Proactive IT" class="login-logo">
        <div>
          <h1 class="login-heading">Infrastructure Monitoring</h1>
          <p class="login-sub">Sign in with an authorized domain IT account</p>
        </div>
      </div>

      ${errorMessage ? `<div class="alert-error" role="alert">${escapeHtml(errorMessage)}</div>` : ''}

      <form id="login-form" class="stack" style="gap:12px">
        <div class="field">
          <label class="field-label" for="login-username">Domain username</label>
          <input id="login-username" name="username" class="input" type="text" autocomplete="username" placeholder="CORP\\username" required autofocus>
        </div>
        <div class="field">
          <label class="field-label" for="login-password">Password</label>
          <input id="login-password" name="password" class="input" type="password" autocomplete="current-password" required>
        </div>
        <button type="submit" id="login-submit-btn" class="btn btn-primary" style="width:100%;margin-top:4px">Sign in</button>
      </form>
    </div>
  `;

  const form = document.getElementById('login-form');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('login-submit-btn');
    const username = document.getElementById('login-username').value;
    const password = document.getElementById('login-password').value;
    btn.disabled = true;
    btn.textContent = 'Signing in...';
    try {
      const data = await api.login(username, password);
      enterAuthenticatedApp(data);
    } catch (err) {
      showLogin(err instanceof ApiError ? err.message : 'Unable to reach authentication service.');
    }
  });
}

function enterAuthenticatedApp(authPayload) {
  state.user = authPayload.user;
  state.authRequired = authPayload.auth_required !== false;
  state.sessionExpiresAt = authPayload.expires_at || null;
  api.setCsrfToken(authPayload.csrf_token);

  if (state.authRequired) {
    sidebarFooter.classList.remove('hidden');
    userMenuWrap.classList.remove('hidden');
    document.getElementById('sidebar-user-name').textContent = authPayload.user.username;
    document.getElementById('sidebar-user-domain').textContent = `${authPayload.user.domain}.local`;
    document.getElementById('topbar-username').textContent = authPayload.user.username;
    document.getElementById('dropdown-user-full').textContent = `${authPayload.user.domain}\\${authPayload.user.username}`;
    document.getElementById('dropdown-user-groups').textContent = (authPayload.user.groups || []).join(', ') || 'Authorized user';
  } else {
    sidebarFooter.classList.add('hidden');
    userMenuWrap.classList.add('hidden');
  }

  loginRoot.classList.add('hidden');
  appRoot.classList.remove('hidden');
  renderCurrentRoute();
  startAutoSyncLoop();
}

async function handleLogout() {
  stopAutoSyncLoop();
  try {
    await api.logout();
  } catch {}
  showLogin();
}

function wireChromeEvents() {
  document.getElementById('mobile-menu-btn').innerHTML = iconSvg('menu', 16);
  document.getElementById('sidebar-logout-btn').innerHTML = iconSvg('logout', 16);
  document.getElementById('user-menu-icon').innerHTML = iconSvg('user', 14);
  document.getElementById('stale-banner-icon').innerHTML = iconSvg('incidents', 16);
  if (manualRefreshIcon) manualRefreshIcon.innerHTML = iconSvg('refresh', 14);
  if (manualRefreshBtn) manualRefreshBtn.addEventListener('click', handleManualRefresh);

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.user && state.autoSync) {
      if (Date.now() - state.lastSyncAt >= 15000) {
        renderCurrentRoute(true);
      }
    }
  });

  document.getElementById('mobile-menu-btn').addEventListener('click', openMobileSidebar);
  sidebarBackdrop.addEventListener('click', closeMobileSidebar);
  document.getElementById('sidebar-logout-btn').addEventListener('click', handleLogout);

  const userBtn = document.getElementById('user-menu-btn');
  const dropdown = document.getElementById('user-menu-dropdown');
  userBtn.addEventListener('click', () => {
    const open = dropdown.classList.toggle('hidden');
    userBtn.setAttribute('aria-expanded', String(!open));
  });

  document.addEventListener('click', (e) => {
    if (!userBtn.contains(e.target) && !dropdown.contains(e.target)) {
      dropdown.classList.add('hidden');
      userBtn.setAttribute('aria-expanded', 'false');
    }
  });

  dropdown.querySelector('[data-action="logout"]').addEventListener('click', () => {
    dropdown.classList.add('hidden');
    handleLogout();
  });

  modalRoot.addEventListener('click', (e) => {
    if (e.target === modalRoot) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !modalRoot.classList.contains('hidden')) {
      closeModal();
    }
  });

  window.addEventListener('hashchange', () => {
    if (state.user) renderCurrentRoute(false);
  });
}

async function bootstrap() {
  wireChromeEvents();
  api.onUnauthorized = () => {
    if (state.user && state.authRequired) showLogin('Your session expired. Sign in again.');
  };
  try {
    const me = await api.getMe();
    enterAuthenticatedApp(me);
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      showLogin();
    } else {
      enterAuthenticatedApp({
        auth_required: false,
        user: { username: 'lan-operator', domain: 'JM', groups: [] },
        csrf_token: null,
        expires_at: null,
      });
    }
  }
}

bootstrap();
