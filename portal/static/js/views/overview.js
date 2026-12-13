import { api } from '../api.js';
import { renderLineChart } from '../charts.js';
import { escapeHtml, fmtPct, fmtRelativeAge, statusLabel, statusVariant } from '../utils.js';

export async function renderOverview(container, ctx, silent = false) {
  if (!silent && !container.dataset.overviewLoaded) {
    container.innerHTML = `
      <div class="stats-grid">${Array(6).fill('<div class="skeleton-card"></div>').join('')}</div>
      <div class="grid-asymmetric">
        <div class="card" style="min-height:280px"></div>
        <div class="card" style="min-height:280px"></div>
      </div>
    `;
  }

  try {
    const [overview, devicesRes, perf24] = await Promise.all([
      api.getOverview(),
      api.getDevices({ enabled_only: true, page_size: 200, sort_by: 'computer_name', sort_dir: 'asc' }),
      api.getPerformance({ hours: 24 }),
    ]);

    container.dataset.overviewLoaded = '1';
    ctx.onOverviewLoaded(overview);

    const d = overview.devices || {};
    const by = d.by_status || {};
    const inc = overview.incidents || {};

    const totalEnabled = Math.max(1, Number(d.enabled || 0));
    const segments = [
      { key: 'healthy', label: 'Healthy', count: Number(by.healthy || 0), color: 'var(--healthy)' },
      { key: 'warning', label: 'Warning', count: Number(by.warning || 0), color: 'var(--warning)' },
      { key: 'critical', label: 'Critical', count: Number(by.critical || 0), color: 'var(--critical)' },
      { key: 'offline', label: 'Offline', count: Number(by.offline || 0), color: '#52525B' },
      { key: 'winrm_issue', label: 'WinRM issue', count: Number(by.winrm_issue || 0), color: 'var(--info)' },
      { key: 'unknown', label: 'Unknown', count: Number(by.unknown || 0), color: '#3F3F46' },
    ];

    const distBarHtml = segments
      .filter((s) => s.count > 0)
      .map((s) => `<div class="dist-seg dist-seg--clickable" data-ov-devices="${escapeHtml(s.key)}" role="button" tabindex="0" style="width:${((s.count / totalEnabled) * 100).toFixed(2)}%;background:${s.color}" title="View ${escapeHtml(s.label)} devices (${s.count})"></div>`)
      .join('');

    const distLegendHtml = segments
      .filter((s) => s.count > 0 || ['healthy', 'warning', 'critical', 'offline'].includes(s.key))
      .map((s) => `
        <button type="button" class="dist-legend-item dist-legend-item--clickable" data-ov-devices="${escapeHtml(s.key)}" title="View ${escapeHtml(s.label)} devices">
          <span class="status-dot" style="background:${s.color}"></span>
          <span>${escapeHtml(s.label)}</span>
          <span class="mono" style="color:var(--text-primary)">${s.count}</span>
        </button>
      `).join('');

    const servers = (devicesRes.items || [])
      .filter((item) => item.device_type === 'server' || item.device_type === 'dc')
      .sort((a, b) => {
        const prio = { server: 0, dc: 1 };
        const pa = prio[a.device_type] ?? 2;
        const pb = prio[b.device_type] ?? 2;
        return pa !== pb ? pa - pb : a.computer_name.localeCompare(b.computer_name);
      });

    const serversHtml = servers.length === 0
      ? '<div class="empty-state">No servers registered</div>'
      : `
        <div class="server-table-wrap">
          <div class="server-grid-head">
            <span>Server</span>
            <span>CPU</span>
            <span>RAM</span>
            <span>Disk</span>
            <span>WinRM</span>
          </div>
          ${servers.map((s) => {
            const v = statusVariant(s.last_status);
            const sLabel = statusLabel(s.last_status);
            const age = fmtRelativeAge(s.sampled_at || s.last_seen_at);
            const winrmText = s.winrm_ok === true ? 'OK' : (s.winrm_ok === false ? 'Fail' : 'N/A');
            const winrmClass = s.winrm_ok === true ? 'server-metric-cell--ok' : (s.winrm_ok === false ? 'server-metric-cell--fail' : '');
            return `
              <div class="server-grid-row" data-device-id="${s.id}" tabindex="0" role="button">
                <div class="server-ident">
                  <span class="status-dot status-dot--${v}" title="${escapeHtml(sLabel)}"></span>
                  <div class="server-ident-text">
                    <div class="server-row-name" title="${escapeHtml(s.computer_name)}">${escapeHtml(s.computer_name)}</div>
                    <div class="server-row-sub mono">${escapeHtml(sLabel)} · ${escapeHtml(s.device_type.toUpperCase())} · ${escapeHtml(age)}</div>
                  </div>
                </div>
                <span class="server-metric-cell">${escapeHtml(fmtPct(s.cpu_pct))}</span>
                <span class="server-metric-cell">${escapeHtml(fmtPct(s.ram_used_pct))}</span>
                <span class="server-metric-cell">${escapeHtml(fmtPct(s.c_disk_used_pct))}</span>
                <span class="server-metric-cell ${winrmClass}">${escapeHtml(winrmText)}</span>
              </div>
            `;
          }).join('')}
        </div>
      `;

    container.innerHTML = `
      <section class="stats-grid" aria-label="Infrastructure summary">
        <div class="stat-card stat-card--clickable" data-ov-devices="" tabindex="0" role="button" title="View all monitored devices">
          <div class="stat-label">Monitored devices</div>
          <div class="stat-value">${d.total ?? 'N/A'}</div>
          <div class="stat-meta">${d.enabled ?? 0} enabled</div>
        </div>
        <div class="stat-card stat-card--clickable" data-ov-devices="healthy" tabindex="0" role="button" title="View healthy devices">
          <div class="stat-label"><span class="status-dot status-dot--healthy"></span>Healthy</div>
          <div class="stat-value">${by.healthy ?? 0}</div>
          <div class="stat-meta">Within thresholds</div>
        </div>
        <div class="stat-card stat-card--clickable" data-ov-devices="warning" tabindex="0" role="button" title="View devices with warning status">
          <div class="stat-label"><span class="status-dot status-dot--warning"></span>Warning</div>
          <div class="stat-value">${by.warning ?? 0}</div>
          <div class="stat-meta">${by.winrm_issue ?? 0} WinRM blocked</div>
        </div>
        <div class="stat-card stat-card--clickable" data-ov-devices="critical" tabindex="0" role="button" title="View critical devices">
          <div class="stat-label"><span class="status-dot status-dot--critical"></span>Critical</div>
          <div class="stat-value">${by.critical ?? 0}</div>
          <div class="stat-meta">${inc.critical_open ?? 0} critical incidents</div>
        </div>
        <div class="stat-card stat-card--clickable" data-ov-devices="offline" tabindex="0" role="button" title="View offline devices">
          <div class="stat-label"><span class="status-dot status-dot--muted"></span>Offline</div>
          <div class="stat-value">${by.offline ?? 0}</div>
          <div class="stat-meta">${by.offline_or_unreachable ?? 0} unreachable</div>
        </div>
        <div class="stat-card stat-card--clickable" data-ov-incidents="open" tabindex="0" role="button" title="View open incidents">
          <div class="stat-label"><span class="status-dot status-dot--info"></span>Open incidents</div>
          <div class="stat-value">${inc.open ?? 0}</div>
          <div class="stat-meta">${inc.acknowledged ?? 0} ack · ${inc.resolved_24h ?? 0} resolved (24h)</div>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">Infrastructure health distribution</h2>
          <span class="card-subtitle mono">${d.enabled ?? 0} active targets</span>
        </div>
        <div class="dist-bar">${distBarHtml || '<div class="dist-seg" style="width:100%;background:var(--bg-panel)"></div>'}</div>
        <div class="dist-legend">${distLegendHtml}</div>
      </section>

      <section class="grid-asymmetric">
        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Availability (24 hours)</h2>
            <span class="card-subtitle mono">${perf24.bucket_minutes || 15}m buckets</span>
          </div>
          <div id="overview-availability-chart"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Critical server health</h2>
            <span class="card-subtitle mono">${servers.length} servers</span>
          </div>
          ${serversHtml}
        </div>
      </section>
    `;

    renderLineChart(container.querySelector('#overview-availability-chart'), {
      points: perf24.series || [],
      timeKey: 'bucket',
      height: 250,
      unit: '%',
      series: [
        { key: 'winrm_availability_pct', label: 'WinRM reachable %', color: '#34D399', width: 2 },
        { key: 'ping_availability_pct', label: 'Ping reachable %', color: '#C9A24D', width: 1.5, dashed: true },
      ],
      emptyText: 'No 24-hour availability samples recorded yet',
    });

    const bindActivatable = (el, handler) => {
      el.addEventListener('click', handler);
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handler(); }
      });
    };

    container.querySelectorAll('[data-ov-devices]').forEach((el) => {
      bindActivatable(el, () => {
        Object.assign(ctx.state.deviceFilters, {
          search: '',
          department: '',
          device_type: '',
          status: el.dataset.ovDevices || '',
          connectivity: '',
          activeIncidentsOnly: false,
          page: 1,
        });
        ctx.navigate('devices');
      });
    });

    container.querySelectorAll('[data-ov-incidents]').forEach((el) => {
      bindActivatable(el, () => {
        Object.assign(ctx.state.incidentFilters, {
          search: '',
          status: el.dataset.ovIncidents || 'open',
          severity: '',
          department: '',
          page: 1,
        });
        ctx.navigate('incidents');
      });
    });

    container.querySelectorAll('[data-device-id]').forEach((el) => {
      bindActivatable(el, () => ctx.navigate(`devices/${el.dataset.deviceId}`));
    });
  } catch (err) {
    container.innerHTML = `<div class="error-state">Failed to load overview: ${escapeHtml(err.message)}</div>`;
  }
}
