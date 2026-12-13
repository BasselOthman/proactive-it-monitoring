import { api } from '../api.js';
import { renderLineChart } from '../charts.js';
import { iconSvg } from '../icons.js';
import { escapeHtml, fmtDateTime, fmtMs, fmtPct, fmtRelativeAge, renderBadge, statusLabel } from '../utils.js';

function syncSelectOptions(selectEl, values, placeholder, currentValue, labelFn = null) {
  if (!selectEl) return;
  const baseList = Array.isArray(values) ? values : [];
  const list = (currentValue && !baseList.includes(currentValue))
    ? [...baseList, currentValue]
    : baseList;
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
    opt.textContent = labelFn ? labelFn(v) : v;
    if (currentValue === v) opt.selected = true;
    selectEl.appendChild(opt);
  });
}

export async function renderDevices(container, ctx, deviceId = null, silent = false) {
  if (deviceId) {
    return renderDeviceDetail(container, ctx, deviceId, silent);
  }
  return renderDeviceInventory(container, ctx, silent);
}

async function refreshDeviceFilterOptions(container, f) {
  try {
    const meta = await api.getDeviceFilters();
    syncSelectOptions(container.querySelector('#dev-dept'), meta.departments, 'All departments', f.department);
    syncSelectOptions(container.querySelector('#dev-type'), meta.device_types, 'All types', f.device_type);
    syncSelectOptions(container.querySelector('#dev-status'), meta.statuses, 'All health states', f.status, (v) => (v === 'winrm_issue' ? 'WinRM issue' : statusLabel(v)));
  } catch {
    // Filter options fall back cleanly if metadata request fails
  }
}

async function renderDeviceInventory(container, ctx, silent = false) {
  const f = ctx.state.deviceFilters;

  if (!container.dataset.mounted || container.dataset.view !== 'inventory') {
    container.dataset.mounted = '1';
    container.dataset.view = 'inventory';
    container.innerHTML = `
      <div class="card">
        <div class="toolbar">
          <div class="filter-group">
            <input type="search" id="dev-search" class="input" placeholder="Search host, FQDN, dept" value="${escapeHtml(f.search)}" style="width:210px">
            <select id="dev-dept" class="select"><option value="">All departments</option></select>
            <select id="dev-type" class="select"><option value="">All types</option></select>
            <select id="dev-status" class="select"><option value="">All health states</option></select>
            <select id="dev-conn" class="select">
              <option value="">All connectivity</option>
              <option value="winrm_ok" ${f.connectivity === 'winrm_ok' ? 'selected' : ''}>WinRM OK</option>
              <option value="winrm_fail" ${f.connectivity === 'winrm_fail' ? 'selected' : ''}>WinRM failed</option>
              <option value="ping_fail" ${f.connectivity === 'ping_fail' ? 'selected' : ''}>Ping failed</option>
            </select>
            <label class="checkbox-label">
              <input type="checkbox" id="dev-inc-only" ${f.activeIncidentsOnly ? 'checked' : ''}>
              Active incidents only
            </label>
          </div>
          <div class="filter-group">
            <span class="card-subtitle mono" id="dev-count-meta"></span>
            <button type="button" id="dev-clear" class="btn btn-secondary btn-sm">Clear filters</button>
          </div>
        </div>
      </div>
      <div id="dev-table-host">${silent ? '' : '<div class="skeleton-card"></div>'}</div>
    `;

    let searchTimer = null;
    container.querySelector('#dev-search').addEventListener('input', (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        f.search = e.target.value;
        f.page = 1;
        loadInventoryRows(container, ctx);
      }, 250);
    });
    container.querySelector('#dev-dept').addEventListener('change', (e) => { f.department = e.target.value; f.page = 1; loadInventoryRows(container, ctx); });
    container.querySelector('#dev-type').addEventListener('change', (e) => { f.device_type = e.target.value; f.page = 1; loadInventoryRows(container, ctx); });
    container.querySelector('#dev-status').addEventListener('change', (e) => { f.status = e.target.value; f.page = 1; loadInventoryRows(container, ctx); });
    container.querySelector('#dev-conn').addEventListener('change', (e) => { f.connectivity = e.target.value; f.page = 1; loadInventoryRows(container, ctx); });
    container.querySelector('#dev-inc-only').addEventListener('change', (e) => { f.activeIncidentsOnly = e.target.checked; f.page = 1; loadInventoryRows(container, ctx); });
    container.querySelector('#dev-clear').addEventListener('click', () => {
      f.search = ''; f.department = ''; f.device_type = ''; f.status = '';
      f.connectivity = ''; f.activeIncidentsOnly = false; f.page = 1;
      container.dataset.mounted = '';
      renderDeviceInventory(container, ctx);
    });
  }

  await Promise.all([
    refreshDeviceFilterOptions(container, f),
    loadInventoryRows(container, ctx),
  ]);
}

async function loadInventoryRows(container, ctx) {
  const f = ctx.state.deviceFilters;
  const host = container.querySelector('#dev-table-host');
  const countMeta = container.querySelector('#dev-count-meta');
  if (!host) return;

  try {
    let res = await api.getDevices({
      search: f.search,
      department: f.department,
      device_type: f.device_type,
      status: f.status,
      connectivity: f.connectivity,
      active_incidents_only: f.activeIncidentsOnly ? 'true' : '',
      sort_by: f.sort_by,
      sort_dir: f.sort_dir,
      page: f.page,
      page_size: f.page_size,
    });

    let items = res.items || [];
    let totalPages = Math.max(1, Math.ceil((res.total || 0) / f.page_size));
    if (res.total > 0 && items.length === 0 && f.page > totalPages) {
      f.page = totalPages;
      res = await api.getDevices({
        search: f.search,
        department: f.department,
        device_type: f.device_type,
        status: f.status,
        connectivity: f.connectivity,
        active_incidents_only: f.activeIncidentsOnly ? 'true' : '',
        sort_by: f.sort_by,
        sort_dir: f.sort_dir,
        page: f.page,
        page_size: f.page_size,
      });
      items = res.items || [];
      totalPages = Math.max(1, Math.ceil((res.total || 0) / f.page_size));
    }

    if (countMeta) {
      countMeta.textContent = `${res.total ?? 0} devices`;
    }

    const sortArrow = (col) => {
      if (f.sort_by !== col) return '';
      return f.sort_dir === 'asc' ? iconSvg('chevronUp', 12) : iconSvg('chevronDown', 12);
    };

    if (items.length === 0) {
      host.innerHTML = '<div class="empty-state">No devices match the selected filters</div>';
      return;
    }

    host.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th><button type="button" class="sort-btn" data-sort="computer_name">Device ${sortArrow('computer_name')}</button></th>
              <th>IP</th>
              <th><button type="button" class="sort-btn" data-sort="department">Department ${sortArrow('department')}</button></th>
              <th><button type="button" class="sort-btn" data-sort="device_type">Type ${sortArrow('device_type')}</button></th>
              <th><button type="button" class="sort-btn" data-sort="last_status">Health ${sortArrow('last_status')}</button></th>
              <th class="num"><button type="button" class="sort-btn" data-sort="cpu_pct">CPU ${sortArrow('cpu_pct')}</button></th>
              <th class="num"><button type="button" class="sort-btn" data-sort="ram_used_pct">RAM ${sortArrow('ram_used_pct')}</button></th>
              <th class="num"><button type="button" class="sort-btn" data-sort="c_disk_used_pct">Disk ${sortArrow('c_disk_used_pct')}</button></th>
              <th>Ping</th>
              <th>WinRM</th>
              <th><button type="button" class="sort-btn" data-sort="sampled_at">Last check ${sortArrow('sampled_at')}</button></th>
            </tr>
          </thead>
          <tbody>
            ${items.map((d) => `
              <tr class="clickable" data-device-id="${d.id}">
                <td>
                  <span class="cell-primary">${escapeHtml(d.computer_name)}</span>
                  ${Number(d.open_incident_count || 0) > 0 ? `<span class="nav-count nav-count--alert" style="margin-left:6px">${d.open_incident_count}</span>` : ''}
                </td>
                <td class="mono">${escapeHtml(d.ip_address || 'N/A')}</td>
                <td>${escapeHtml(d.department || 'N/A')}</td>
                <td class="mono">${escapeHtml(d.device_type)}</td>
                <td>${renderBadge(d.last_status)}</td>
                <td class="num mono">${escapeHtml(fmtPct(d.cpu_pct))}</td>
                <td class="num mono">${escapeHtml(fmtPct(d.ram_used_pct))}</td>
                <td class="num mono">${escapeHtml(fmtPct(d.c_disk_used_pct))}</td>
                <td>${d.ping_ok === true ? renderBadge('healthy', 'OK') : (d.ping_ok === false ? renderBadge('muted', 'Fail') : 'N/A')}</td>
                <td>${d.winrm_ok === true ? renderBadge('healthy', 'OK') : (d.winrm_ok === false ? renderBadge('critical', 'Fail') : 'N/A')}</td>
                <td class="mono" title="${escapeHtml(fmtDateTime(d.sampled_at || d.last_seen_at))}">${escapeHtml(fmtRelativeAge(d.sampled_at || d.last_seen_at))}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <span>Showing ${items.length} of ${res.total} devices · Page ${res.page} of ${totalPages}</span>
        <div class="filter-group">
          <button type="button" class="btn btn-secondary btn-sm" id="dev-prev" ${f.page <= 1 ? 'disabled' : ''}>Previous</button>
          <button type="button" class="btn btn-secondary btn-sm" id="dev-next" ${f.page >= totalPages ? 'disabled' : ''}>Next</button>
        </div>
      </div>
    `;

    host.querySelectorAll('[data-sort]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const col = btn.dataset.sort;
        if (f.sort_by === col) f.sort_dir = f.sort_dir === 'asc' ? 'desc' : 'asc';
        else { f.sort_by = col; f.sort_dir = 'asc'; }
        loadInventoryRows(container, ctx);
      });
    });

    host.querySelectorAll('tbody tr[data-device-id]').forEach((row) => {
      row.addEventListener('click', () => ctx.navigate(`devices/${row.dataset.deviceId}`));
    });

    const prev = host.querySelector('#dev-prev');
    const next = host.querySelector('#dev-next');
    if (prev) prev.addEventListener('click', () => { if (f.page > 1) { f.page--; loadInventoryRows(container, ctx); } });
    if (next) next.addEventListener('click', () => { if (f.page < totalPages) { f.page++; loadInventoryRows(container, ctx); } });
  } catch (err) {
    host.innerHTML = `<div class="error-state">Failed to load devices: ${escapeHtml(err.message)}</div>`;
  }
}

async function renderDeviceDetail(container, ctx, deviceId, silent = false) {
  container.dataset.view = 'detail';
  container.dataset.mounted = '';
  const hours = ctx.state.deviceDetailHours || 24;
  if (!silent && !container.querySelector('#dev-chart-cpu-ram')) {
    container.innerHTML = '<div class="skeleton-card" style="height:180px"></div>';
  }

  try {
    const data = await api.getDeviceDetail(deviceId, hours);
    const dev = data.device;
    const m = data.latest_metric || {};
    const cs = data.connectivity_summary || {};
    const hist = data.metrics_history || [];
    const availSeries = hist.map((p) => ({
      sampled_at: p.sampled_at,
      winrm_pct: p.winrm_ok ? 100 : 0,
      ping_pct: p.ping_ok ? 100 : 0,
    }));

    ctx.setBreadcrumbs([
      { label: 'Devices', action: () => ctx.navigate('devices') },
      { label: dev.computer_name },
    ], dev.computer_name);

    const statusExplanation = (() => {
      if (dev.last_status === 'healthy') return 'All monitored metrics and services are within configured thresholds';
      if (dev.last_status === 'offline') return 'Host did not respond to ICMP ping or WinRM TCP 5985 during the last check';
      if (dev.last_status === 'winrm_blocked' || dev.last_status === 'winrm_error') return 'Host is reachable or port 5985 responded, but WinRM CIM/PowerShell query failed';
      return `Current status is ${dev.last_status}${m.raw_error ? `: ${m.raw_error}` : ''}`;
    })();

    container.innerHTML = `
      <div class="toolbar">
        <div class="filter-group">
          ${renderBadge(dev.last_status)}
          <span class="card-subtitle">${escapeHtml(statusExplanation)}</span>
        </div>
        <div class="segmented" role="group" aria-label="Time range">
          ${[1, 24, 168, 720].map((h) => `
            <button type="button" class="segmented-btn ${hours === h ? 'active' : ''}" data-hours="${h}">
              ${h === 1 ? '1h' : (h === 24 ? '24h' : (h === 168 ? '7d' : '30d'))}
            </button>
          `).join('')}
        </div>
      </div>

      <section class="grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Device information</h2></div>
          <div class="kv-list">
            <div class="kv-item"><div class="kv-label">Hostname / FQDN</div><div class="kv-val mono">${escapeHtml(dev.fqdn || dev.computer_name)}</div></div>
            <div class="kv-item"><div class="kv-label">IP address</div><div class="kv-val mono">${escapeHtml(dev.ip_address || 'N/A')}</div></div>
            <div class="kv-item"><div class="kv-label">Department</div><div class="kv-val">${escapeHtml(dev.department || 'N/A')}</div></div>
            <div class="kv-item"><div class="kv-label">Device type</div><div class="kv-val mono">${escapeHtml(dev.device_type)}</div></div>
            <div class="kv-item"><div class="kv-label">Operating system</div><div class="kv-val">${escapeHtml(dev.os_name || 'N/A')}</div></div>
            <div class="kv-item"><div class="kv-label">First registered</div><div class="kv-val mono">${escapeHtml(fmtDateTime(dev.created_at))}</div></div>
            <div class="kv-item"><div class="kv-label">Last seen</div><div class="kv-val mono">${escapeHtml(fmtDateTime(dev.last_seen_at))}</div></div>
            <div class="kv-item"><div class="kv-label">Shift aware</div><div class="kv-val">${dev.shift_aware ? 'Yes (workstation hours)' : 'No (24/7)'}</div></div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Current metrics</h2>
            <span class="card-subtitle mono">${escapeHtml(fmtDateTime(m.sampled_at))}</span>
          </div>
          <div class="kv-list">
            <div class="kv-item"><div class="kv-label">CPU usage</div><div class="kv-val mono">${escapeHtml(fmtPct(m.cpu_pct))}</div></div>
            <div class="kv-item"><div class="kv-label">RAM usage</div><div class="kv-val mono">${escapeHtml(fmtPct(m.ram_used_pct))}</div></div>
            <div class="kv-item"><div class="kv-label">C: partition usage</div><div class="kv-val mono">${escapeHtml(fmtPct(m.c_disk_used_pct))}</div></div>
            <div class="kv-item"><div class="kv-label">Print Spooler</div><div class="kv-val mono">${escapeHtml(m.spooler_status || 'N/A')} (${m.spooler_job_count ?? 'N/A'} jobs)</div></div>
            <div class="kv-item"><div class="kv-label">Ping (${hours}h rate)</div><div class="kv-val mono">${m.ping_ok === true ? 'OK' : (m.ping_ok === false ? 'Fail' : 'N/A')} · ${escapeHtml(fmtPct(cs.ping_ok_pct))}</div></div>
            <div class="kv-item"><div class="kv-label">WinRM (${hours}h rate)</div><div class="kv-val mono">${m.winrm_ok === true ? 'OK' : (m.winrm_ok === false ? 'Fail' : 'N/A')} · ${escapeHtml(fmtPct(cs.winrm_ok_pct))}</div></div>
          </div>
        </div>
      </section>

      <section class="grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">CPU &amp; RAM history</h2><span class="card-subtitle mono">${hist.length} samples</span></div>
          <div id="dev-chart-cpu-ram"></div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Disk C: &amp; WinRM availability</h2></div>
          <div id="dev-chart-disk-avail"></div>
        </div>
      </section>

      <section class="grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Incident history</h2><span class="card-subtitle mono">${(data.incidents || []).length} records</span></div>
          ${(data.incidents || []).length === 0
            ? '<div class="empty-state">No incidents for this device</div>'
            : `<div class="table-wrap"><table class="data-table"><thead><tr><th>Type</th><th>Severity</th><th>Status</th><th>Last detected</th></tr></thead><tbody>
                ${data.incidents.map((i) => `<tr class="clickable" data-inc-id="${i.id}"><td class="mono">${escapeHtml(i.incident_type)}</td><td>${renderBadge(i.severity)}</td><td>${renderBadge(i.status)}</td><td class="mono">${escapeHtml(fmtDateTime(i.last_detected_at))}</td></tr>`).join('')}
              </tbody></table></div>`}
        </div>

        <div class="card">
          <div class="card-header"><h2 class="card-title">Fix history</h2><span class="card-subtitle mono">${(data.remediations || []).length} records</span></div>
          ${(data.remediations || []).length === 0
            ? '<div class="empty-state">No fix actions recorded for this device</div>'
            : `<div class="table-wrap"><table class="data-table"><thead><tr><th>Action</th><th>Target</th><th>Result</th><th class="num">Time</th></tr></thead><tbody>
                ${data.remediations.map((r) => `<tr><td class="mono">${escapeHtml(r.remediation_id ? `${r.remediation_id} (${r.action_name})` : r.action_name)}</td><td class="mono">${escapeHtml(r.target_name || 'N/A')}</td><td>${renderBadge(r.status || (r.success ? 'succeeded' : 'failed'))}</td><td class="num mono">${escapeHtml(fmtMs(r.duration_ms))}</td></tr>`).join('')}
              </tbody></table></div>`}
        </div>
      </section>

      <details class="tech-details">
        <summary>Technical details &amp; raw latest sample</summary>
        <pre class="code-block">${escapeHtml(JSON.stringify({ device: dev, latest_metric: m, connectivity_summary: cs }, null, 2))}</pre>
      </details>
    `;

    renderLineChart(container.querySelector('#dev-chart-cpu-ram'), {
      points: hist,
      timeKey: 'sampled_at',
      height: 220,
      series: [
        { key: 'cpu_pct', label: 'CPU %', color: '#C9A24D', width: 2 },
        { key: 'ram_used_pct', label: 'RAM %', color: '#60A5FA', width: 2 },
      ],
    });

    const mergedDiskAvail = hist.map((p, idx) => ({ ...p, winrm_pct: availSeries[idx].winrm_pct }));
    renderLineChart(container.querySelector('#dev-chart-disk-avail'), {
      points: mergedDiskAvail,
      timeKey: 'sampled_at',
      height: 220,
      series: [
        { key: 'c_disk_used_pct', label: 'C: Disk %', color: '#F59E0B', width: 2 },
        { key: 'winrm_pct', label: 'WinRM OK %', color: '#34D399', width: 1.5, dashed: true },
      ],
    });

    container.querySelectorAll('[data-hours]').forEach((btn) => {
      btn.addEventListener('click', () => {
        ctx.state.deviceDetailHours = Number(btn.dataset.hours);
        renderDeviceDetail(container, ctx, deviceId);
      });
    });

    container.querySelectorAll('[data-inc-id]').forEach((row) => {
      row.addEventListener('click', () => {
        const inc = (data.incidents || []).find((x) => String(x.id) === row.dataset.incId);
        if (inc) {
          ctx.openIncidentModal(
            { ...inc, computer_name: dev.computer_name, department: dev.department },
            () => renderDeviceDetail(container, ctx, deviceId, true),
          );
        }
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="error-state">Failed to load device details: ${escapeHtml(err.message)}</div>`;
  }
}
