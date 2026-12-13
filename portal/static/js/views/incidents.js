import { api } from '../api.js';
import { iconSvg } from '../icons.js';
import { escapeHtml, fmtDateTime, fmtRelativeAge, renderBadge } from '../utils.js';

function getSelectedSet(ctx) {
  if (!ctx.state.selectedIncidentIds) {
    ctx.state.selectedIncidentIds = new Set();
  }
  return ctx.state.selectedIncidentIds;
}

function clearSelection(ctx) {
  getSelectedSet(ctx).clear();
  ctx.state.lastSelectedIncidentId = null;
}

function exitSelectMode(ctx) {
  ctx.state.incidentSelectMode = false;
  clearSelection(ctx);
}

function syncSelectOptions(selectEl, values, placeholder, currentValue) {
  if (!selectEl) return;
  const list = Array.isArray(values) ? values : [];
  const signature = JSON.stringify(list);
  if (selectEl.dataset.optionsSig === signature) {
    if (selectEl.value !== (currentValue || '')) {
      selectEl.value = currentValue || '';
    }
    return;
  }
  selectEl.dataset.optionsSig = signature;
  selectEl.innerHTML = '';
  const defOpt = document.createElement('option');
  defOpt.value = '';
  defOpt.textContent = placeholder;
  selectEl.appendChild(defOpt);
  list.forEach((v) => {
    const opt = document.createElement('option');
    opt.value = v;
    opt.textContent = v;
    if (currentValue === v) opt.selected = true;
    selectEl.appendChild(opt);
  });
}

async function refreshIncidentFilterOptions(container, f) {
  try {
    const meta = await api.getDeviceFilters();
    syncSelectOptions(container.querySelector('#inc-dept'), meta.departments, 'All departments', f.department);
  } catch {
    // Filter options fall back cleanly if metadata request fails
  }
}

function openBulkDeleteModal(selectedIncidents, ctx, onDeleted) {
  const modalRoot = document.getElementById('modal-root');
  if (!modalRoot || !selectedIncidents.length) return;

  const count = selectedIncidents.length;
  const noun = count === 1 ? 'incident' : 'incidents';
  const activeCount = selectedIncidents.filter((i) => i.status === 'open' || i.status === 'acknowledged').length;
  const previewItems = selectedIncidents.slice(0, 8);
  const remaining = count - previewItems.length;

  modalRoot.classList.remove('hidden');
  modalRoot.innerHTML = `
    <div class="modal-panel" style="max-width:540px">
      <div class="modal-header">
        <div>
          <h2 id="modal-title" class="modal-title">Delete ${count} ${noun}?</h2>
          <div class="card-subtitle">This permanently removes the selected ${noun} from monitoring history.</div>
        </div>
        <button type="button" id="bulk-del-close" class="icon-btn" aria-label="Close modal">${iconSvg('close', 16)}</button>
      </div>

      <div class="delete-preview-list" aria-label="Selected incidents preview">
        ${previewItems.map((i) => `
          <div class="delete-preview-row">
            <span class="delete-preview-row-main">
              <span class="mono">#${i.id}</span> · <strong>${escapeHtml(i.computer_name)}</strong> · <span class="mono">${escapeHtml(i.incident_type)}</span>
            </span>
            <span class="filter-group" style="flex-shrink:0">
              ${renderBadge(i.severity)}
              ${renderBadge(i.status)}
            </span>
          </div>
        `).join('')}
        ${remaining > 0 ? `<div class="card-subtitle">...and ${remaining} more selected ${remaining === 1 ? 'incident' : 'incidents'}</div>` : ''}
      </div>

      ${activeCount > 0 ? `
        <div class="card-subtitle">
          Note: ${activeCount} selected ${activeCount === 1 ? 'incident is' : 'incidents are'} currently active. If the underlying issue persists, a new incident may be opened on the next monitoring cycle.
        </div>
      ` : ''}

      <div id="bulk-del-err" class="alert-error hidden" role="alert"></div>

      <div class="toolbar">
        <span class="card-subtitle">Linked remediation audit logs are preserved.</span>
        <div class="filter-group">
          <button type="button" id="bulk-del-cancel" class="btn btn-secondary">Cancel</button>
          <button type="button" id="bulk-del-confirm" class="btn btn-danger">
            ${iconSvg('trash', 14)}
            <span>Delete ${count} ${noun}</span>
          </button>
        </div>
      </div>
    </div>
  `;

  const close = () => {
    modalRoot.classList.add('hidden');
    modalRoot.innerHTML = '';
  };

  modalRoot.querySelector('#bulk-del-close').addEventListener('click', close);
  modalRoot.querySelector('#bulk-del-cancel').addEventListener('click', close);

  const confirmBtn = modalRoot.querySelector('#bulk-del-confirm');
  const cancelBtn = modalRoot.querySelector('#bulk-del-cancel');
  const errEl = modalRoot.querySelector('#bulk-del-err');

  confirmBtn.addEventListener('click', async () => {
    const ids = selectedIncidents.map((i) => Number(i.id));
    confirmBtn.disabled = true;
    cancelBtn.disabled = true;
    confirmBtn.textContent = 'Deleting...';
    errEl.classList.add('hidden');
    try {
      const res = await api.deleteIncidents(ids);
      const deletedCount = Number(res?.deleted_count ?? ids.length);
      exitSelectMode(ctx);
      close();
      ctx.showToast?.(`Deleted ${deletedCount} ${deletedCount === 1 ? 'incident' : 'incidents'}`, 'success');
      await Promise.all([
        ctx.refreshChromeOverview?.(),
        onDeleted(),
      ]);
    } catch (err) {
      errEl.textContent = err?.message || 'Failed to delete selected incidents.';
      errEl.classList.remove('hidden');
      confirmBtn.disabled = false;
      cancelBtn.disabled = false;
      confirmBtn.innerHTML = `${iconSvg('trash', 14)}<span>Delete ${count} ${noun}</span>`;
    }
  });
}

function syncSelectionUi(container, ctx, items, groups = null, onModeChange = null) {
  const host = container.querySelector('#inc-table-host');
  const bulkHost = container.querySelector('#inc-bulk-host');
  const selected = getSelectedSet(ctx);
  const selectMode = Boolean(ctx.state.incidentSelectMode);

  if (selectMode && host) {
    const selectAllCb = host.querySelector('#inc-select-all');
    if (selectAllCb) {
      const selectedCount = items.filter((i) => selected.has(Number(i.id))).length;
      selectAllCb.checked = items.length > 0 && selectedCount === items.length;
      selectAllCb.indeterminate = selectedCount > 0 && selectedCount < items.length;
    }

    host.querySelectorAll('tr[data-incident-id]').forEach((row) => {
      const id = Number(row.dataset.incidentId);
      const isSelected = selected.has(id);
      row.classList.toggle('is-selected', isSelected);
      const cb = row.querySelector('[data-select-incident]');
      if (cb) cb.checked = isSelected;
    });

    if (Array.isArray(groups)) {
      groups.forEach((g) => {
        const cb = host.querySelector(`[data-select-group="${g.device_id}"]`);
        if (!cb) return;
        const groupSelected = g.items.filter((i) => selected.has(Number(i.id))).length;
        cb.checked = g.items.length > 0 && groupSelected === g.items.length;
        cb.indeterminate = groupSelected > 0 && groupSelected < g.items.length;
      });
    }
  }

  if (!bulkHost) return;
  if (items.length === 0) {
    bulkHost.classList.add('hidden');
    bulkHost.innerHTML = '';
    return;
  }

  bulkHost.classList.remove('hidden');
  if (!selectMode) {
    bulkHost.innerHTML = `
      <div class="filter-group">
        <button type="button" id="inc-enter-delete-btn" class="btn btn-danger btn-sm">
          ${iconSvg('trash', 14)}
          <span>Delete</span>
        </button>
      </div>
    `;
    bulkHost.querySelector('#inc-enter-delete-btn')?.addEventListener('click', () => {
      ctx.state.incidentSelectMode = true;
      clearSelection(ctx);
      if (typeof onModeChange === 'function') onModeChange();
    });
    return;
  }

  const selectedItems = items.filter((i) => selected.has(Number(i.id)));
  const selectedCount = selectedItems.length;
  const allSelected = items.length > 0 && selectedCount === items.length;

  bulkHost.innerHTML = `
    <div class="bulk-action-bar" role="region" aria-label="Bulk incident actions">
      <button type="button" id="inc-bulk-delete-btn" class="btn btn-danger btn-sm" ${selectedCount === 0 ? 'disabled' : ''}>
        ${iconSvg('trash', 14)}
        <span>Delete selected (${selectedCount})</span>
      </button>
      <button type="button" id="inc-select-all-btn" class="btn btn-secondary btn-sm">
        ${allSelected ? 'Deselect all' : `Select all (${items.length})`}
      </button>
      <button type="button" id="inc-cancel-delete-btn" class="btn btn-secondary btn-sm">Cancel</button>
      <span class="card-subtitle mono">${selectedCount} of ${items.length} selected</span>
    </div>
  `;

  bulkHost.querySelector('#inc-select-all-btn')?.addEventListener('click', () => {
    if (allSelected) {
      clearSelection(ctx);
    } else {
      items.forEach((i) => selected.add(Number(i.id)));
    }
    syncSelectionUi(container, ctx, items, groups, onModeChange);
  });
  bulkHost.querySelector('#inc-cancel-delete-btn')?.addEventListener('click', () => {
    exitSelectMode(ctx);
    if (typeof onModeChange === 'function') onModeChange();
  });
  bulkHost.querySelector('#inc-bulk-delete-btn')?.addEventListener('click', () => {
    if (selectedItems.length === 0) return;
    openBulkDeleteModal(selectedItems, ctx, () => loadIncidentRows(container, ctx));
  });
}

function bindCheckboxCell(cell, checkbox, onToggle) {
  if (!cell || !checkbox) return;
  cell.addEventListener('click', (e) => {
    e.stopPropagation();
    if (e.target !== checkbox) {
      checkbox.checked = !checkbox.checked;
      onToggle(e, checkbox.checked);
    }
  });
  checkbox.addEventListener('click', (e) => {
    e.stopPropagation();
    onToggle(e, checkbox.checked);
  });
}

function toggleIncidentSelection(ctx, id, checked, shiftKey, visibleIds) {
  const selected = getSelectedSet(ctx);
  const lastId = ctx.state.lastSelectedIncidentId;
  if (shiftKey && lastId !== null && visibleIds.includes(lastId) && visibleIds.includes(id)) {
    const startIdx = visibleIds.indexOf(lastId);
    const endIdx = visibleIds.indexOf(id);
    const lo = Math.min(startIdx, endIdx);
    const hi = Math.max(startIdx, endIdx);
    for (let idx = lo; idx <= hi; idx++) {
      if (checked) selected.add(visibleIds[idx]);
      else selected.delete(visibleIds[idx]);
    }
  } else if (checked) {
    selected.add(id);
  } else {
    selected.delete(id);
  }
  ctx.state.lastSelectedIncidentId = id;
}

function bindIncidentSelectionHandlers(container, ctx, items, visibleIds, groups = null, onModeChange = null) {
  syncSelectionUi(container, ctx, items, groups, onModeChange);
  if (!ctx.state.incidentSelectMode) return;

  const host = container.querySelector('#inc-table-host');
  if (!host) return;
  const selected = getSelectedSet(ctx);

  const selectAllCb = host.querySelector('#inc-select-all');
  const selectAllCell = selectAllCb?.closest('th');
  bindCheckboxCell(selectAllCell, selectAllCb, (_e, checked) => {
    if (checked) {
      items.forEach((i) => selected.add(Number(i.id)));
    } else {
      clearSelection(ctx);
    }
    syncSelectionUi(container, ctx, items, groups, onModeChange);
  });

  if (Array.isArray(groups)) {
    groups.forEach((g) => {
      const cb = host.querySelector(`[data-select-group="${g.device_id}"]`);
      const cell = cb?.closest('td');
      bindCheckboxCell(cell, cb, (_e, checked) => {
        g.items.forEach((item) => {
          const id = Number(item.id);
          if (checked) selected.add(id);
          else selected.delete(id);
        });
        syncSelectionUi(container, ctx, items, groups, onModeChange);
      });
    });
  }

  host.querySelectorAll('tr[data-incident-id]').forEach((row) => {
    const id = Number(row.dataset.incidentId);
    const cb = row.querySelector('[data-select-incident]');
    const cell = cb?.closest('td');
    bindCheckboxCell(cell, cb, (e, checked) => {
      toggleIncidentSelection(ctx, id, checked, e.shiftKey, visibleIds);
      syncSelectionUi(container, ctx, items, groups, onModeChange);
    });
  });
}

export async function renderIncidents(container, ctx, silent = false) {
  const f = ctx.state.incidentFilters;

  if (!container.dataset.mounted || container.dataset.view !== 'incidents') {
    container.dataset.mounted = '1';
    container.dataset.view = 'incidents';
    container.innerHTML = `
      <div class="card">
        <div class="toolbar">
          <div class="filter-group">
            <div class="segmented" role="group" aria-label="Incident status filter">
              ${[
                { v: 'active', label: 'Active' },
                { v: 'open', label: 'Open' },
                { v: 'acknowledged', label: 'Ack' },
                { v: 'resolved', label: 'Resolved' },
                { v: 'all', label: 'All' },
              ].map((s) => `
                <button type="button" class="segmented-btn ${f.status === s.v ? 'active' : ''}" data-inc-status="${s.v}">${s.label}</button>
              `).join('')}
            </div>

            <input type="search" id="inc-search" class="input" placeholder="Search host, type, summary" value="${escapeHtml(f.search)}" style="width:200px">

            <select id="inc-severity" class="select">
              <option value="">All severities</option>
              <option value="critical" ${f.severity === 'critical' ? 'selected' : ''}>Critical</option>
              <option value="warning" ${f.severity === 'warning' ? 'selected' : ''}>Warning</option>
              <option value="info" ${f.severity === 'info' ? 'selected' : ''}>Info</option>
            </select>

            <select id="inc-dept" class="select">
              <option value="">All departments</option>
            </select>
          </div>

          <div class="filter-group">
            <span class="card-subtitle mono" id="inc-count-meta"></span>
            <div class="segmented" role="group" aria-label="Incident view mode">
              <button type="button" class="segmented-btn ${f.groupByDevice ? 'active' : ''}" data-inc-group="1">By device</button>
              <button type="button" class="segmented-btn ${!f.groupByDevice ? 'active' : ''}" data-inc-group="0">List</button>
            </div>
            <button type="button" id="inc-clear" class="btn btn-secondary btn-sm">Clear</button>
          </div>
        </div>
      </div>
      <div id="inc-bulk-host" class="hidden"></div>
      <div id="inc-table-host">${silent ? '' : '<div class="skeleton-card"></div>'}</div>
    `;

    container.querySelectorAll('[data-inc-status]').forEach((btn) => {
      btn.addEventListener('click', () => {
        f.status = btn.dataset.incStatus;
        f.page = 1;
        clearSelection(ctx);
        container.querySelectorAll('[data-inc-status]').forEach((b) => b.classList.toggle('active', b.dataset.incStatus === f.status));
        loadIncidentRows(container, ctx);
      });
    });

    container.querySelectorAll('[data-inc-group]').forEach((btn) => {
      btn.addEventListener('click', () => {
        f.groupByDevice = btn.dataset.incGroup === '1';
        f.page = 1;
        clearSelection(ctx);
        container.querySelectorAll('[data-inc-group]').forEach((b) => b.classList.toggle('active', (b.dataset.incGroup === '1') === f.groupByDevice));
        loadIncidentRows(container, ctx);
      });
    });

    let timer = null;
    container.querySelector('#inc-search').addEventListener('input', (e) => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        f.search = e.target.value;
        f.page = 1;
        clearSelection(ctx);
        loadIncidentRows(container, ctx);
      }, 250);
    });
    container.querySelector('#inc-severity').addEventListener('change', (e) => {
      f.severity = e.target.value;
      f.page = 1;
      clearSelection(ctx);
      loadIncidentRows(container, ctx);
    });
    container.querySelector('#inc-dept').addEventListener('change', (e) => {
      f.department = e.target.value;
      f.page = 1;
      clearSelection(ctx);
      loadIncidentRows(container, ctx);
    });
    container.querySelector('#inc-clear').addEventListener('click', () => {
      f.search = ''; f.status = 'active'; f.severity = ''; f.department = ''; f.page = 1; f.groupByDevice = true;
      exitSelectMode(ctx);
      container.dataset.mounted = '';
      renderIncidents(container, ctx);
    });
  }

  await Promise.all([
    refreshIncidentFilterOptions(container, f),
    loadIncidentRows(container, ctx),
  ]);
}

const SEV_RANK = { critical: 0, warning: 1, info: 2 };

function renderIncidentTableFromResponse(container, ctx, res, totalPages) {
  const f = ctx.state.incidentFilters;
  const host = container.querySelector('#inc-table-host');
  const bulkHost = container.querySelector('#inc-bulk-host');
  const countMeta = container.querySelector('#inc-count-meta');
  if (!host) return;

  const items = res.items || [];
  const selectMode = Boolean(ctx.state.incidentSelectMode);
  const visibleIdSet = new Set(items.map((x) => Number(x.id)));
  const selected = getSelectedSet(ctx);
  for (const id of Array.from(selected)) {
    if (!visibleIdSet.has(id)) selected.delete(id);
  }

  if (countMeta) {
    countMeta.textContent = `${res.total ?? 0} total`;
  }

  if (items.length === 0) {
    if (bulkHost) {
      bulkHost.classList.add('hidden');
      bulkHost.innerHTML = '';
    }
    host.innerHTML = `<div class="empty-state">No ${f.status === 'active' ? 'active ' : ''}incidents match the selected filters</div>`;
    return;
  }

  const rerenderCurrent = () => renderIncidentTableFromResponse(container, ctx, res, totalPages);

  if (f.groupByDevice) {
    const grouped = new Map();
    for (const item of items) {
      if (!grouped.has(item.device_id)) {
        grouped.set(item.device_id, {
          device_id: item.device_id,
          computer_name: item.computer_name,
          department: item.department,
          topSeverity: item.severity,
          items: [],
        });
      }
      const g = grouped.get(item.device_id);
      g.items.push(item);
      if ((SEV_RANK[item.severity] ?? 9) < (SEV_RANK[g.topSeverity] ?? 9)) {
        g.topSeverity = item.severity;
      }
    }

    const groups = Array.from(grouped.values()).sort(
      (a, b) => (SEV_RANK[a.topSeverity] ?? 9) - (SEV_RANK[b.topSeverity] ?? 9) || b.items.length - a.items.length
    );
    if (!ctx.state.expandedIncidentGroups) ctx.state.expandedIncidentGroups = new Set();
    if (!ctx.state.collapsedIncidentGroups) ctx.state.collapsedIncidentGroups = new Set();
    const defaultExpanded = groups.length <= 5;

    const isGroupExpanded = (deviceId) => {
      if (ctx.state.expandedIncidentGroups.has(deviceId)) return true;
      if (ctx.state.collapsedIncidentGroups.has(deviceId)) return false;
      return defaultExpanded;
    };

    const visibleOrderIds = [];
    groups.forEach((g) => {
      if (isGroupExpanded(g.device_id)) {
        g.items.forEach((item) => visibleOrderIds.push(Number(item.id)));
      }
    });

    host.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              ${selectMode ? `
                <th class="col-check">
                  <input type="checkbox" id="inc-select-all" class="table-checkbox" aria-label="Select all incidents">
                </th>
              ` : ''}
              <th>Device</th>
              <th>Department</th>
              <th>Highest severity</th>
              <th class="num">Incidents</th>
              <th>Issues</th>
              <th>Latest detection</th>
            </tr>
          </thead>
          <tbody>
            ${groups.map((g) => {
              const latest = g.items[0];
              const types = g.items.map((x) => `${x.incident_type} (${x.status})`).join(', ');
              const expanded = isGroupExpanded(g.device_id);
              return `
                <tr class="clickable group-row" data-toggle-device="${g.device_id}" aria-expanded="${expanded}">
                  ${selectMode ? `
                    <td class="col-check">
                      <input type="checkbox" class="table-checkbox" data-select-group="${g.device_id}" aria-label="Select all incidents for ${escapeHtml(g.computer_name)}">
                    </td>
                  ` : ''}
                  <td>
                    <div class="group-toggle">
                      <span class="group-chevron">${iconSvg(expanded ? 'chevronDown' : 'chevronRight', 14)}</span>
                      <button type="button" class="inline-link" data-open-device="${g.device_id}">${escapeHtml(g.computer_name)}</button>
                    </div>
                  </td>
                  <td>${escapeHtml(g.department || 'N/A')}</td>
                  <td>${renderBadge(g.topSeverity)}</td>
                  <td class="num mono">${g.items.length}</td>
                  <td class="cell-truncate mono" title="${escapeHtml(types)}">${escapeHtml(types)}</td>
                  <td class="mono" title="${escapeHtml(fmtDateTime(latest.last_detected_at))}">${escapeHtml(fmtRelativeAge(latest.last_detected_at))}</td>
                </tr>
                ${expanded ? g.items.map((i) => `
                  <tr class="clickable incident-child-row ${selectMode && selected.has(Number(i.id)) ? 'is-selected' : ''}" data-incident-id="${i.id}">
                    ${selectMode ? `
                      <td class="col-check">
                        <input type="checkbox" class="table-checkbox" data-select-incident="${i.id}" ${selected.has(Number(i.id)) ? 'checked' : ''} aria-label="Select incident #${i.id}">
                      </td>
                    ` : ''}
                    <td class="mono incident-id-cell">#${i.id}</td>
                    <td>${renderBadge(i.status)}</td>
                    <td>${renderBadge(i.severity)}</td>
                    <td class="mono">${escapeHtml(i.incident_type)}</td>
                    <td class="cell-truncate" title="${escapeHtml(i.summary)}">${escapeHtml(i.summary)}</td>
                    <td class="mono" title="${escapeHtml(fmtDateTime(i.last_detected_at))}">${escapeHtml(fmtRelativeAge(i.last_detected_at))}</td>
                  </tr>
                `).join('') : ''}
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <span>${groups.length} affected devices · ${items.length} incidents shown (total matching: ${res.total})</span>
      </div>
    `;

    host.querySelectorAll('[data-open-device]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        ctx.navigate(`devices/${btn.dataset.openDevice}`);
      });
    });

    host.querySelectorAll('[data-toggle-device]').forEach((row) => {
      row.addEventListener('click', () => {
        const id = Number(row.dataset.toggleDevice);
        const expanded = isGroupExpanded(id);
        if (expanded) {
          ctx.state.expandedIncidentGroups.delete(id);
          ctx.state.collapsedIncidentGroups.add(id);
        } else {
          ctx.state.collapsedIncidentGroups.delete(id);
          ctx.state.expandedIncidentGroups.add(id);
        }
        rerenderCurrent();
      });
    });

    host.querySelectorAll('[data-incident-id]').forEach((row) => {
      row.addEventListener('click', (e) => {
        const id = Number(row.dataset.incidentId);
        if (ctx.state.incidentSelectMode) {
          const nextChecked = !selected.has(id);
          toggleIncidentSelection(ctx, id, nextChecked, e.shiftKey, visibleOrderIds);
          syncSelectionUi(container, ctx, items, groups, rerenderCurrent);
          return;
        }
        const inc = items.find((x) => Number(x.id) === id);
        if (inc) ctx.openIncidentModal(inc, () => loadIncidentRows(container, ctx));
      });
    });

    bindIncidentSelectionHandlers(container, ctx, items, visibleOrderIds, groups, rerenderCurrent);
    return;
  }

  const visibleOrderIds = items.map((i) => Number(i.id));
  host.innerHTML = `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            ${selectMode ? `
              <th class="col-check">
                <input type="checkbox" id="inc-select-all" class="table-checkbox" aria-label="Select all incidents">
              </th>
            ` : ''}
            <th class="num">ID</th>
            <th>Device</th>
            <th>Type</th>
            <th>Severity</th>
            <th>Description</th>
            <th>Last detected</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${items.map((i) => `
            <tr class="clickable ${selectMode && selected.has(Number(i.id)) ? 'is-selected' : ''}" data-incident-id="${i.id}">
              ${selectMode ? `
                <td class="col-check">
                  <input type="checkbox" class="table-checkbox" data-select-incident="${i.id}" ${selected.has(Number(i.id)) ? 'checked' : ''} aria-label="Select incident #${i.id}">
                </td>
              ` : ''}
              <td class="num mono">#${i.id}</td>
              <td><span class="cell-primary">${escapeHtml(i.computer_name)}</span></td>
              <td class="mono">${escapeHtml(i.incident_type)}</td>
              <td>${renderBadge(i.severity)}</td>
              <td class="cell-truncate" title="${escapeHtml(i.summary)}">${escapeHtml(i.summary)}</td>
              <td class="mono" title="${escapeHtml(fmtDateTime(i.last_detected_at))}">${escapeHtml(fmtRelativeAge(i.last_detected_at))}</td>
              <td>${renderBadge(i.status)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
    <div class="pagination">
      <span>Showing ${items.length} of ${res.total} incidents · Page ${res.page} of ${totalPages}</span>
      <div class="filter-group">
        <button type="button" class="btn btn-secondary btn-sm" id="inc-prev" ${f.page <= 1 ? 'disabled' : ''}>Previous</button>
        <button type="button" class="btn btn-secondary btn-sm" id="inc-next" ${f.page >= totalPages ? 'disabled' : ''}>Next</button>
      </div>
    </div>
  `;

  host.querySelectorAll('tbody tr[data-incident-id]').forEach((row) => {
    row.addEventListener('click', (e) => {
      const id = Number(row.dataset.incidentId);
      if (ctx.state.incidentSelectMode) {
        const nextChecked = !selected.has(id);
        toggleIncidentSelection(ctx, id, nextChecked, e.shiftKey, visibleOrderIds);
        syncSelectionUi(container, ctx, items, null, rerenderCurrent);
        return;
      }
      const inc = items.find((x) => Number(x.id) === id);
      if (inc) ctx.openIncidentModal(inc, () => loadIncidentRows(container, ctx));
    });
  });

  bindIncidentSelectionHandlers(container, ctx, items, visibleOrderIds, null, rerenderCurrent);

  const prev = host.querySelector('#inc-prev');
  const next = host.querySelector('#inc-next');
  if (prev) prev.addEventListener('click', () => { if (f.page > 1) { f.page--; clearSelection(ctx); loadIncidentRows(container, ctx); } });
  if (next) next.addEventListener('click', () => { if (f.page < totalPages) { f.page++; clearSelection(ctx); loadIncidentRows(container, ctx); } });
}

async function loadIncidentRows(container, ctx) {
  const f = ctx.state.incidentFilters;
  const host = container.querySelector('#inc-table-host');
  const bulkHost = container.querySelector('#inc-bulk-host');
  if (!host) return;

  try {
    const reqSize = f.groupByDevice ? 100 : f.page_size;
    let res = await api.getIncidents({
      status: f.status,
      severity: f.severity,
      department: f.department,
      search: f.search,
      page: f.page,
      page_size: reqSize,
    });

    let items = res.items || [];
    let totalPages = Math.max(1, Math.ceil((res.total || 0) / reqSize));
    if (res.total > 0 && items.length === 0 && f.page > totalPages) {
      f.page = totalPages;
      res = await api.getIncidents({
        status: f.status,
        severity: f.severity,
        department: f.department,
        search: f.search,
        page: f.page,
        page_size: reqSize,
      });
      items = res.items || [];
      totalPages = Math.max(1, Math.ceil((res.total || 0) / reqSize));
    }

    renderIncidentTableFromResponse(container, ctx, res, totalPages);
  } catch (err) {
    if (bulkHost) {
      bulkHost.classList.add('hidden');
      bulkHost.innerHTML = '';
    }
    host.innerHTML = `<div class="error-state">Failed to load incidents: ${escapeHtml(err.message)}</div>`;
  }
}
