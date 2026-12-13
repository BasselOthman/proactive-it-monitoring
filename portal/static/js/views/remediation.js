import { api } from '../api.js';
import { escapeHtml, fmtDateTime, fmtMs, fmtRelativeAge, renderBadge, statusLabel } from '../utils.js';

function bindActivatable(el, handler) {
  el.addEventListener('click', handler);
  el.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      handler();
    }
  });
}

function syncExecFilterControls(container, f) {
  const searchEl = container.querySelector('#rem-search');
  const statusEl = container.querySelector('#rem-status');
  const resultEl = container.querySelector('#rem-result');
  const hoursEl = container.querySelector('#rem-hours');
  if (searchEl) searchEl.value = f.search || '';
  if (statusEl) statusEl.value = f.status || '';
  if (resultEl) resultEl.value = f.success || '';
  if (hoursEl) hoursEl.value = f.hours || '';
}

export async function renderRemediation(container, ctx, silent = false) {
  const f = ctx.state.remediationFilters;

  if (!container.dataset.mounted || container.dataset.view !== 'fixes') {
    container.dataset.mounted = '1';
    container.dataset.view = 'fixes';
    container.innerHTML = `
      <div id="rem-policy-summary-host"></div>
      <div id="rem-summary-host"></div>
      <div class="card" id="rem-policy-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Autonomous Fix Policy Registry (One-Time Authorization)</h2>
            <div class="card-subtitle" id="rem-policy-subtitle">Authorizing a policy applies to future monitoring cycles; servers remain permanently excluded in code.</div>
          </div>
          <div class="filter-group">
            <span class="badge badge--info hidden" id="rem-policy-filter-badge"></span>
            <button type="button" id="rem-policy-filter-clear" class="btn btn-secondary btn-sm hidden">Show all policies</button>
            <span class="badge badge--muted" id="rem-admin-auth-badge">Checking admin session...</span>
            <button type="button" id="rem-admin-auth-btn" class="btn btn-secondary btn-sm hidden">Policy Admin Sign-In</button>
            <span class="badge badge--muted" id="rem-global-switch-badge">Checking global switch...</span>
          </div>
        </div>
        <div id="rem-policy-host">${silent ? '' : '<div class="skeleton-card"></div>'}</div>
      </div>
      <div class="card" id="rem-exec-toolbar">
        <div class="toolbar">
          <div class="filter-group">
            <input type="search" id="rem-search" class="input" placeholder="Search host, ID, action, reason" value="${escapeHtml(f.search)}" style="width:240px">
            <select id="rem-status" class="select">
              <option value="" ${f.status === '' ? 'selected' : ''}>All statuses</option>
              <option value="automatic" ${f.status === 'automatic' ? 'selected' : ''}>Automatic executions</option>
              <option value="succeeded" ${f.status === 'succeeded' ? 'selected' : ''}>Succeeded</option>
              <option value="failed_all" ${f.status === 'failed_all' ? 'selected' : ''}>All failed (incl. verification)</option>
              <option value="failed" ${f.status === 'failed' ? 'selected' : ''}>Failed</option>
              <option value="verification_failed" ${f.status === 'verification_failed' ? 'selected' : ''}>Verification failed</option>
              <option value="skipped_or_blocked" ${f.status === 'skipped_or_blocked' ? 'selected' : ''}>Skipped / Blocked</option>
              <option value="blocked" ${f.status === 'blocked' ? 'selected' : ''}>Blocked</option>
              <option value="skipped" ${f.status === 'skipped' ? 'selected' : ''}>Skipped</option>
              <option value="dry_run" ${f.status === 'dry_run' ? 'selected' : ''}>Dry-run</option>
              <option value="running" ${f.status === 'running' ? 'selected' : ''}>Running</option>
            </select>
            <select id="rem-result" class="select">
              <option value="">All outcomes</option>
              <option value="true" ${f.success === 'true' ? 'selected' : ''}>Verified OK</option>
              <option value="false" ${f.success === 'false' ? 'selected' : ''}>Not resolved</option>
            </select>
            <select id="rem-hours" class="select">
              <option value="" ${f.hours === '' ? 'selected' : ''}>All time</option>
              <option value="24" ${f.hours === '24' ? 'selected' : ''}>Last 24 hours</option>
              <option value="168" ${f.hours === '168' ? 'selected' : ''}>Last 7 days</option>
              <option value="720" ${f.hours === '720' ? 'selected' : ''}>Last 30 days</option>
            </select>
          </div>
          <div class="filter-group">
            <span class="badge badge--muted">Fix history: read-only audit · No per-incident approvals</span>
            <button type="button" id="rem-clear" class="btn btn-secondary btn-sm">Clear filters</button>
          </div>
        </div>
      </div>
      <div id="rem-table-host">${silent ? '' : '<div class="skeleton-card"></div>'}</div>
    `;

    let timer = null;
    container.querySelector('#rem-search').addEventListener('input', (e) => {
      clearTimeout(timer);
      timer = setTimeout(() => { f.search = e.target.value; f.page = 1; loadRemediations(container, ctx); }, 250);
    });
    container.querySelector('#rem-status').addEventListener('change', (e) => { f.status = e.target.value; f.page = 1; loadRemediations(container, ctx); });
    container.querySelector('#rem-result').addEventListener('change', (e) => { f.success = e.target.value; f.page = 1; loadRemediations(container, ctx); });
    container.querySelector('#rem-hours').addEventListener('change', (e) => { f.hours = e.target.value; f.page = 1; loadRemediations(container, ctx); });
    container.querySelector('#rem-clear').addEventListener('click', () => {
      f.search = '';
      f.status = '';
      f.success = '';
      f.hours = '';
      f.page = 1;
      syncExecFilterControls(container, f);
      loadRemediations(container, ctx);
    });
  }

  await Promise.all([
    loadPolicies(container, ctx),
    loadRemediations(container, ctx),
  ]);
}

function renderPolicySummary(container, ctx, policyData, onFilterChanged) {
  const host = container.querySelector('#rem-policy-summary-host');
  if (!host) return;
  const f = ctx.state.remediationFilters;
  const activeCls = f.policyClassification || '';
  const s = policyData?.summary || {};
  const cards = [
    { key: 'APPROVED_AUTONOMOUS', dot: 'healthy', label: 'Approved autonomous', count: s.approved_autonomous ?? 0, meta: `${s.enabled ?? 0} enabled policies` },
    { key: 'DISABLED_PENDING_REVIEW', dot: 'warning', label: 'Disabled (pending review)', count: s.disabled_pending_review ?? 0, meta: 'Awaiting one-time approval' },
    { key: 'DIAGNOSTIC_ONLY', dot: 'info', label: 'Diagnostic only', count: s.diagnostic_only ?? 0, meta: 'Read-only telemetry' },
    { key: 'PROHIBITED', dot: 'critical', label: 'Prohibited', count: s.prohibited ?? 0, meta: 'Permanently blocked in code' },
  ];

  host.innerHTML = `
    <section class="stats-grid" aria-label="Policy classification summary">
      ${cards.map((c) => {
        const active = activeCls === c.key;
        return `
          <div class="stat-card stat-card--clickable ${active ? 'stat-card--active' : ''}" data-policy-cls="${c.key}" tabindex="0" role="button" aria-pressed="${active}" title="Filter policy registry by ${escapeHtml(c.label)}">
            <div class="stat-label"><span class="status-dot status-dot--${c.dot}"></span>${escapeHtml(c.label)}</div>
            <div class="stat-value">${c.count}</div>
            <div class="stat-meta">${escapeHtml(c.meta)}</div>
          </div>
        `;
      }).join('')}
    </section>
  `;

  host.querySelectorAll('[data-policy-cls]').forEach((card) => {
    bindActivatable(card, () => {
      const next = card.dataset.policyCls;
      f.policyClassification = (f.policyClassification === next) ? '' : next;
      onFilterChanged();
      container.querySelector('#rem-policy-card')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  });
}

function renderSummaryCards(container, ctx, summary) {
  const summaryHost = container.querySelector('#rem-summary-host');
  if (!summaryHost) return;
  const f = ctx.state.remediationFilters;
  const s = summary || {};
  const latest = s.latest_activity_at;
  const topItems = s.top_remediations || [];
  const topId = (topItems[0] && topItems[0].remediation_id) ? String(topItems[0].remediation_id) : '';
  const topList = topItems.map((t) => `${t.remediation_id} (${t.total_count})`).join(', ') || 'None';

  const isExecActive = (key) => {
    if (key === 'top') return Boolean(topId && f.search === topId && !f.status && !f.success);
    return f.status === key;
  };

  summaryHost.innerHTML = `
    <section class="stats-grid" aria-label="Fix execution summary">
      <div class="stat-card stat-card--clickable ${isExecActive('automatic') ? 'stat-card--active' : ''}" data-exec-filter="automatic" tabindex="0" role="button" aria-pressed="${isExecActive('automatic')}" title="Show automatic fix executions">
        <div class="stat-label">Automatic executions</div>
        <div class="stat-value">${s.automatic_executions ?? s.total_attempts ?? 0}</div>
        <div class="stat-meta">${s.total_attempts ?? 0} total logs · ${s.dry_run ?? 0} dry-run</div>
      </div>
      <div class="stat-card stat-card--clickable ${isExecActive('succeeded') ? 'stat-card--active' : ''}" data-exec-filter="succeeded" tabindex="0" role="button" aria-pressed="${isExecActive('succeeded')}" title="Show succeeded fixes">
        <div class="stat-label"><span class="status-dot status-dot--healthy"></span>Succeeded</div>
        <div class="stat-value">${s.succeeded ?? 0}</div>
        <div class="stat-meta">Independently verified</div>
      </div>
      <div class="stat-card stat-card--clickable ${isExecActive('failed_all') ? 'stat-card--active' : ''}" data-exec-filter="failed_all" tabindex="0" role="button" aria-pressed="${isExecActive('failed_all')}" title="Show failed fixes">
        <div class="stat-label"><span class="status-dot status-dot--critical"></span>Failed</div>
        <div class="stat-value">${s.failed ?? 0}</div>
        <div class="stat-meta">${s.verification_failed ?? 0} verification failed</div>
      </div>
      <div class="stat-card stat-card--clickable ${isExecActive('skipped_or_blocked') ? 'stat-card--active' : ''}" data-exec-filter="skipped_or_blocked" tabindex="0" role="button" aria-pressed="${isExecActive('skipped_or_blocked')}" title="Show skipped and blocked fixes">
        <div class="stat-label"><span class="status-dot status-dot--warning"></span>Skipped / Blocked</div>
        <div class="stat-value">${s.skipped_or_blocked ?? 0}</div>
        <div class="stat-meta">${s.skipped ?? 0} skipped · ${s.blocked ?? 0} blocked</div>
      </div>
      <div class="stat-card stat-card--clickable ${isExecActive('top') ? 'stat-card--active' : ''}" data-exec-filter="top" tabindex="0" role="button" aria-pressed="${isExecActive('top')}" title="${escapeHtml(topId ? `Filter logs for top fix (${topId})` : 'Show latest fix executions')}">
        <div class="stat-label">Latest execution &amp; top</div>
        <div class="stat-value" style="font-size:1.1rem">${escapeHtml(latest ? fmtRelativeAge(latest) : 'None')}</div>
        <div class="stat-meta mono" title="${escapeHtml(topList)}">Top: ${escapeHtml(topList)}</div>
      </div>
    </section>
  `;

  summaryHost.querySelectorAll('[data-exec-filter]').forEach((card) => {
    bindActivatable(card, async () => {
      const key = card.dataset.execFilter;
      if (key === 'top') {
        if (topId && f.search === topId && !f.status && !f.success && !f.hours) {
          f.search = '';
        } else {
          f.search = topId;
          f.status = '';
          f.success = '';
          f.hours = '';
        }
      } else if (f.status === key && !f.search && !f.success && !f.hours) {
        f.status = '';
      } else {
        f.status = key;
        f.search = '';
        f.success = '';
        f.hours = '';
      }
      f.page = 1;
      syncExecFilterControls(container, f);
      await loadRemediations(container, ctx);
      container.querySelector('#rem-exec-toolbar')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  });
}

function openPolicyAdminLoginModal(policyAdminGroups, onSignedIn) {
  const modalRoot = document.getElementById('modal-root');
  if (!modalRoot) return;
  modalRoot.classList.remove('hidden');
  const groupsText = (policyAdminGroups && policyAdminGroups.length > 0) ? policyAdminGroups.join(', ') : 'Domain Admins';
  modalRoot.innerHTML = `
    <div class="modal-panel" style="max-width:440px">
      <div class="modal-header">
        <div>
          <h2 class="modal-title">Policy Administrator Sign-In</h2>
          <div class="card-subtitle">Authorized groups: ${escapeHtml(groupsText)}</div>
        </div>
        <button type="button" id="pol-login-close" class="icon-btn" aria-label="Close">×</button>
      </div>
      <div id="pol-login-err" class="alert-error hidden" role="alert"></div>
      <form id="pol-login-form" class="stack" style="gap:12px">
        <div class="field">
          <label class="field-label" for="pol-login-user">Domain username</label>
          <input id="pol-login-user" class="input" type="text" autocomplete="username" placeholder="CORP\\username" required autofocus>
        </div>
        <div class="field">
          <label class="field-label" for="pol-login-pass">Password</label>
          <input id="pol-login-pass" class="input" type="password" autocomplete="current-password" required>
        </div>
        <div class="toolbar">
          <span class="card-subtitle">Required only for policy changes</span>
          <button type="submit" id="pol-login-submit" class="btn btn-primary">Verify &amp; sign in</button>
        </div>
      </form>
    </div>
  `;
  const close = () => { modalRoot.classList.add('hidden'); modalRoot.innerHTML = ''; };
  modalRoot.querySelector('#pol-login-close').addEventListener('click', close);
  modalRoot.querySelector('#pol-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = modalRoot.querySelector('#pol-login-submit');
    const errEl = modalRoot.querySelector('#pol-login-err');
    const u = modalRoot.querySelector('#pol-login-user').value;
    const p = modalRoot.querySelector('#pol-login-pass').value;
    btn.disabled = true;
    errEl.classList.add('hidden');
    try {
      const authRes = await api.login(u, p);
      api.setCsrfToken(authRes.csrf_token);
      if (!authRes.is_policy_admin) {
        errEl.textContent = `Signed in as ${authRes.user?.username || u}, but account is not in authorized PolicyAdminGroups (${groupsText}).`;
        errEl.classList.remove('hidden');
        btn.disabled = false;
        return;
      }
      close();
      await onSignedIn();
    } catch (err) {
      errEl.textContent = err?.message || 'Administrator sign-in failed.';
      errEl.classList.remove('hidden');
      btn.disabled = false;
    }
  });
}

async function loadPolicies(container, ctx) {
  const host = container.querySelector('#rem-policy-host');
  const badge = container.querySelector('#rem-global-switch-badge');
  const adminBadge = container.querySelector('#rem-admin-auth-badge');
  const adminBtn = container.querySelector('#rem-admin-auth-btn');
  const sub = container.querySelector('#rem-policy-subtitle');
  const filterBadge = container.querySelector('#rem-policy-filter-badge');
  const filterClearBtn = container.querySelector('#rem-policy-filter-clear');
  if (!host) return;

  try {
    const data = await api.getRemediationPolicies();
    const canAdminPolicies = Boolean(data.policy_admin_authenticated);
    if (adminBadge) {
      if (canAdminPolicies && data.admin_authenticated) {
        adminBadge.className = 'badge badge--healthy';
        adminBadge.textContent = `Policy Admin: ${data.admin_username || 'verified'}`;
      } else if (canAdminPolicies) {
        adminBadge.className = 'badge badge--healthy';
        adminBadge.textContent = 'Open LAN policy access enabled';
      } else if (data.admin_authenticated) {
        adminBadge.className = 'badge badge--warning';
        adminBadge.textContent = `Signed in (${data.admin_username}) · Read-only`;
      } else {
        adminBadge.className = 'badge badge--muted';
        adminBadge.textContent = 'Admin sign-in required for changes';
      }
    }
    if (adminBtn) {
      if (data.admin_authenticated) {
        adminBtn.classList.remove('hidden');
        adminBtn.textContent = 'End Admin Session';
        adminBtn.onclick = async () => {
          try { await api.logout(); } catch {}
          api.setCsrfToken(null);
          await loadPolicies(container, ctx);
        };
      } else if (!canAdminPolicies) {
        adminBtn.classList.remove('hidden');
        adminBtn.textContent = 'Policy Admin Sign-In';
        adminBtn.onclick = () => openPolicyAdminLoginModal(data.policy_admin_groups, () => loadPolicies(container, ctx));
      } else {
        adminBtn.classList.add('hidden');
      }
    }

    if (badge) {
      badge.className = `badge ${data.global_remediation_enabled ? 'badge--healthy' : 'badge--warning'}`;
      badge.textContent = data.global_remediation_enabled
        ? 'DB master switch: ENABLED'
        : 'DB master switch: DISABLED';
    }
    if (sub) {
      if (!data.policy_db_ready) {
        sub.textContent = 'Policy DB migration 006 pending — showing repository policy catalog in read-only mode.';
      } else if (!canAdminPolicies) {
        sub.textContent = 'Read-only view preserved. Policy Administrator AD sign-in is required to authorize or modify policies.';
      } else {
        sub.textContent = 'Authorizing a policy applies to future monitoring cycles; servers remain permanently excluded in code.';
      }
    }

    const renderPolicyContent = () => {
      const f = ctx.state.remediationFilters;
      const activeCls = f.policyClassification || '';
      renderPolicySummary(container, ctx, data, renderPolicyContent);

      if (filterBadge && filterClearBtn) {
        if (activeCls) {
          filterBadge.classList.remove('hidden');
          filterBadge.textContent = `Filtered: ${statusLabel(activeCls)}`;
          filterClearBtn.classList.remove('hidden');
          filterClearBtn.onclick = () => {
            f.policyClassification = '';
            renderPolicyContent();
          };
        } else {
          filterBadge.classList.add('hidden');
          filterClearBtn.classList.add('hidden');
        }
      }

      const allPolicies = data.policies || [];
      const policies = activeCls
        ? allPolicies.filter((p) => p.safety_classification === activeCls)
        : allPolicies;
      const audit = data.audit_history || [];

      if (policies.length === 0) {
        host.innerHTML = `<div class="empty-state">No fix policies match ${escapeHtml(activeCls ? statusLabel(activeCls) : 'the current filter')}</div>`;
        return;
      }

      host.innerHTML = `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Policy ID</th>
                <th>Name &amp; Description</th>
                <th>Classification</th>
                <th>Scope</th>
                <th>Cooldown / Max</th>
                <th>Status</th>
                <th>Admin Authorization</th>
              </tr>
            </thead>
            <tbody>
              ${policies.map((p) => {
                const scopeText = (p.eligible_device_types || []).join(', ') || p.target_scope;
                const isMutable = Boolean(p.can_authorize) && p.safety_classification !== 'PROHIBITED' && p.safety_classification !== 'DIAGNOSTIC_ONLY';
                const lockTitle = !data.policy_db_ready
                  ? 'Apply SQL migration 006 first'
                  : (!canAdminPolicies ? 'Sign in as a Policy Administrator to modify policies' : '');
                const actionHtml = !isMutable
                  ? `<span class="card-subtitle">${p.safety_classification === 'PROHIBITED' ? 'Locked (prohibited)' : 'Locked (diagnostic)'}</span>`
                  : `<button type="button" class="btn btn-sm ${p.is_enabled ? 'btn-secondary' : 'btn-primary'}" data-policy-toggle="${escapeHtml(p.policy_id)}" data-next-enabled="${!p.is_enabled}" ${(data.policy_db_ready && canAdminPolicies) ? '' : `disabled title="${escapeHtml(lockTitle)}"`}>${p.is_enabled ? 'Disable' : 'Authorize &amp; enable'}</button>`;
                return `
                  <tr>
                    <td class="mono">${escapeHtml(p.policy_id)} <span class="card-subtitle">v${escapeHtml(p.policy_version)}</span></td>
                    <td>
                      <div class="cell-primary">${escapeHtml(p.name)}</div>
                      <div class="card-subtitle">${escapeHtml(p.description)}</div>
                    </td>
                    <td>${renderBadge(p.safety_classification)}</td>
                    <td class="mono">${escapeHtml(scopeText)}</td>
                    <td class="mono">${p.cooldown_minutes}m / ${p.max_attempts_per_incident}x</td>
                    <td>${p.is_enabled ? renderBadge('enabled', 'Enabled') : renderBadge('muted', 'Disabled')}</td>
                    <td>${actionHtml}</td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
        ${audit.length > 0 ? `
          <details class="tech-details" style="margin-top:10px">
            <summary>Policy authorization audit log (${audit.length} recent changes)</summary>
            <div class="table-wrap" style="margin-top:8px">
              <table class="data-table">
                <thead><tr><th>Timestamp</th><th>Policy</th><th>Action</th><th>By</th><th>Notes</th></tr></thead>
                <tbody>
                  ${audit.map((a) => `<tr><td class="mono">${escapeHtml(fmtDateTime(a.changed_at))}</td><td class="mono">${escapeHtml(a.policy_id)}</td><td>${escapeHtml(a.action)}</td><td>${escapeHtml(a.changed_by)}</td><td>${escapeHtml(a.notes || '')}</td></tr>`).join('')}
                </tbody>
              </table>
            </div>
          </details>
        ` : ''}
      `;

      host.querySelectorAll('[data-policy-toggle]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const pid = btn.dataset.policyToggle;
          const nextEnabled = btn.dataset.nextEnabled === 'true';
          btn.disabled = true;
          try {
            await api.toggleRemediationPolicy(pid, nextEnabled, `Updated via Portal UI`);
            await loadPolicies(container, ctx);
          } catch (err) {
            btn.disabled = false;
            alert(`Policy update failed: ${err.message}`);
          }
        });
      });
    };

    renderPolicyContent();
  } catch (err) {
    if (err.status === 404) {
      host.innerHTML = '<div class="card-subtitle">Policy management API awaiting approved restart of <code>Proactive-ITMonitor-Portal</code> to load updated backend routes.</div>';
    } else {
      host.innerHTML = `<div class="error-state">Failed to load fix policies: ${escapeHtml(err.message)}</div>`;
    }
  }
}

async function loadRemediations(container, ctx) {
  const f = ctx.state.remediationFilters;
  const host = container.querySelector('#rem-table-host');
  if (!host) return;

  try {
    let res = await api.getRemediations({
      search: f.search,
      status: f.status,
      success: f.success,
      hours: f.hours,
      page: f.page,
      page_size: f.page_size,
    });

    let items = res.items || [];
    let totalPages = Math.max(1, Math.ceil((res.total || 0) / f.page_size));
    if (res.total > 0 && items.length === 0 && f.page > totalPages) {
      f.page = totalPages;
      res = await api.getRemediations({
        search: f.search,
        status: f.status,
        success: f.success,
        hours: f.hours,
        page: f.page,
        page_size: f.page_size,
      });
      items = res.items || [];
      totalPages = Math.max(1, Math.ceil((res.total || 0) / f.page_size));
    }

    renderSummaryCards(container, ctx, res.summary);

    if (items.length === 0) {
      host.innerHTML = '<div class="empty-state">No fix actions recorded</div>';
      return;
    }

    host.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="num">ID</th>
              <th>Device</th>
              <th>Incident</th>
              <th>Policy / Action</th>
              <th>Target</th>
              <th>Status</th>
              <th>Verification</th>
              <th class="num">Duration</th>
              <th>Timestamp</th>
              <th>Outcome / Skip reason</th>
            </tr>
          </thead>
          <tbody>
            ${items.map((r) => {
              const rowStatus = r.status || (r.success ? 'succeeded' : 'failed');
              const verifiedText = r.verification_result || (r.success ? 'Verified resolved' : 'Not verified');
              const detailText = r.failure_reason || r.execution_result || r.result_message || 'N/A';
              const actionTitle = r.remediation_id ? `${r.remediation_id} (${r.action_name})` : r.action_name;
              const deviceCell = r.device_id
                ? `<button type="button" class="inline-link" data-device-id="${r.device_id}">${escapeHtml(r.computer_name)}</button>`
                : `<span class="mono">${escapeHtml(r.computer_name || 'MONITORING-ENGINE')}</span>`;
              return `
                <tr>
                  <td class="num mono">#${r.id}</td>
                  <td>${deviceCell}</td>
                  <td class="mono">${r.incident_id ? `#${r.incident_id}` : 'N/A'}</td>
                  <td title="${escapeHtml(r.description || '')}"><span class="mono">${escapeHtml(actionTitle)}</span></td>
                  <td class="mono">${escapeHtml(r.target_name || 'N/A')}</td>
                  <td>${renderBadge(rowStatus)}${r.is_dry_run ? ' <span class="badge badge--muted">DryRun</span>' : ''}</td>
                  <td>${escapeHtml(verifiedText)}</td>
                  <td class="num mono">${escapeHtml(fmtMs(r.duration_ms))}</td>
                  <td class="mono">${escapeHtml(fmtDateTime(r.executed_at))}</td>
                  <td>${escapeHtml(detailText)}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <span>Showing ${items.length} of ${res.total} actions · Page ${res.page} of ${totalPages}</span>
        <div class="filter-group">
          <button type="button" class="btn btn-secondary btn-sm" id="rem-prev" ${f.page <= 1 ? 'disabled' : ''}>Previous</button>
          <button type="button" class="btn btn-secondary btn-sm" id="rem-next" ${f.page >= totalPages ? 'disabled' : ''}>Next</button>
        </div>
      </div>
    `;

    host.querySelectorAll('[data-device-id]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.navigate(`devices/${btn.dataset.deviceId}`));
    });
    const prev = host.querySelector('#rem-prev');
    const next = host.querySelector('#rem-next');
    if (prev) prev.addEventListener('click', () => { if (f.page > 1) { f.page--; loadRemediations(container, ctx); } });
    if (next) next.addEventListener('click', () => { if (f.page < totalPages) { f.page++; loadRemediations(container, ctx); } });
  } catch (err) {
    host.innerHTML = `<div class="error-state">Failed to load fix logs: ${escapeHtml(err.message)}</div>`;
  }
}
