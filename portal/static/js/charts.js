import { escapeHtml, fmtShortTime } from './utils.js';

/**
 * Renders a responsive SVG line chart with muted gridlines, mono labels,
 * and interactive hover crosshair + tooltip (zero external CDN dependencies).
 */
export function renderLineChart(container, {
  points = [],
  series = [],
  timeKey = 'bucket',
  height = 240,
  yMin = 0,
  yMax = 100,
  unit = '%',
  emptyText = 'No time-series records in selected window',
}) {
  if (!container) return;
  if (!points || points.length === 0) {
    container.innerHTML = `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
    return;
  }

  const width = 760;
  const padL = 44;
  const padR = 16;
  const padT = 14;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const minT = new Date(points[0][timeKey]).getTime();
  const maxT = new Date(points[points.length - 1][timeKey]).getTime();
  const spanT = Math.max(1, maxT - minT);

  const xFor = (iso) => {
    const t = new Date(iso).getTime();
    if (points.length === 1) return padL + plotW / 2;
    return padL + ((t - minT) / spanT) * plotW;
  };
  const yFor = (val) => {
    const clamped = Math.max(yMin, Math.min(yMax, Number(val)));
    return padT + plotH - ((clamped - yMin) / (yMax - yMin)) * plotH;
  };

  const gridTicks = [0, 25, 50, 75, 100].filter((t) => t >= yMin && t <= yMax);
  const gridSvg = gridTicks.map((t) => {
    const y = yFor(t);
    return `
      <line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="rgba(237,237,237,0.07)" stroke-width="1"/>
      <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#71717A" font-family="var(--font-mono)" font-size="11">${t}${escapeHtml(unit)}</text>
    `;
  }).join('');

  const xLabelCount = Math.min(5, points.length);
  const xLabels = [];
  for (let i = 0; i < xLabelCount; i++) {
    const idx = xLabelCount === 1 ? 0 : Math.round((i / (xLabelCount - 1)) * (points.length - 1));
    const pt = points[idx];
    const x = xFor(pt[timeKey]);
    xLabels.push(`<text x="${x}" y="${height - 6}" text-anchor="middle" fill="#71717A" font-family="var(--font-mono)" font-size="11">${escapeHtml(fmtShortTime(pt[timeKey]))}</text>`);
  }

  const linesSvg = series.map((s) => {
    const coords = [];
    for (const p of points) {
      const v = p[s.key];
      if (v !== null && v !== undefined && !Number.isNaN(Number(v))) {
        coords.push(`${xFor(p[timeKey]).toFixed(1)},${yFor(v).toFixed(1)}`);
      }
    }
    if (coords.length === 0) return '';
    if (coords.length === 1) {
      const [cx, cy] = coords[0].split(',');
      return `<circle cx="${cx}" cy="${cy}" r="3.5" fill="${s.color}"/>`;
    }
    const dash = s.dashed ? 'stroke-dasharray="4 3"' : '';
    return `<polyline fill="none" stroke="${s.color}" stroke-width="${s.width || 2}" ${dash} stroke-linejoin="round" stroke-linecap="round" points="${coords.join(' ')}"/>`;
  }).join('');

  const legendHtml = series.map((s) => `
    <span class="chart-legend-item">
      <span class="legend-swatch" style="background-color:${s.color}"></span>
      <span>${escapeHtml(s.label)}</span>
    </span>
  `).join('');

  container.innerHTML = `
    <div class="chart-box">
      <svg class="chart-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Time-series chart">
        ${gridSvg}
        ${xLabels.join('')}
        ${linesSvg}
        <line class="chart-hover-line hidden" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" stroke="#71717A" stroke-width="1" stroke-dasharray="3 3"/>
        <rect class="chart-hitbox" x="${padL}" y="${padT}" width="${plotW}" height="${plotH}" fill="transparent"/>
      </svg>
      <div class="chart-tooltip hidden"></div>
    </div>
    <div class="chart-legend">${legendHtml}</div>
  `;

  const svg = container.querySelector('.chart-svg');
  const hitbox = container.querySelector('.chart-hitbox');
  const hoverLine = container.querySelector('.chart-hover-line');
  const tooltip = container.querySelector('.chart-tooltip');

  hitbox.addEventListener('mousemove', (e) => {
    const rect = svg.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * width;
    let best = points[0];
    let bestDist = Infinity;
    for (const p of points) {
      const d = Math.abs(xFor(p[timeKey]) - relX);
      if (d < bestDist) {
        bestDist = d;
        best = p;
      }
    }
    const bx = xFor(best[timeKey]);
    hoverLine.setAttribute('x1', bx);
    hoverLine.setAttribute('x2', bx);
    hoverLine.classList.remove('hidden');

    const rows = series.map((s) => {
      const val = best[s.key];
      const txt = (val === null || val === undefined) ? 'N/A' : `${Number(val).toFixed(1)}${unit}`;
      return `<div style="display:flex;justify-content:space-between;gap:12px;">
        <span style="color:#A1A1AA">${escapeHtml(s.label)}</span>
        <span class="mono">${escapeHtml(txt)}</span>
      </div>`;
    }).join('');
    const dStr = new Date(best[timeKey]).toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
    tooltip.innerHTML = `<div class="mono" style="margin-bottom:4px;color:#EDEDED">${escapeHtml(dStr)}</div>${rows}`;
    tooltip.classList.remove('hidden');

    const pctLeft = (bx / width) * 100;
    tooltip.style.left = pctLeft > 65 ? `${pctLeft - 28}%` : `${pctLeft + 2}%`;
    tooltip.style.top = '8px';
  });

  hitbox.addEventListener('mouseleave', () => {
    hoverLine.classList.add('hidden');
    tooltip.classList.add('hidden');
  });
}
