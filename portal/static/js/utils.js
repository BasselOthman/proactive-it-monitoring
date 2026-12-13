export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function fmtPct(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return 'N/A';
  return `${Number(val).toFixed(1)}%`;
}

export function fmtMs(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return 'N/A';
  const n = Number(val);
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  return `${Math.round(n)} ms`;
}

export function fmtDateTime(iso) {
  if (!iso) return 'N/A';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'N/A';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function fmtShortTime(iso) {
  if (!iso) return 'N/A';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'N/A';
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
}

export function fmtRelativeAge(iso) {
  if (!iso) return 'N/A';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'N/A';
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export function statusVariant(status) {
  switch (String(status || '').toLowerCase()) {
    case 'healthy':
    case 'resolved':
    case 'success':
    case 'succeeded':
    case 'approved_autonomous':
    case 'enabled':
      return 'healthy';
    case 'warning':
    case 'acknowledged':
    case 'degraded':
    case 'partial':
    case 'winrm_blocked':
    case 'winrm_error':
    case 'stale':
    case 'skipped':
    case 'blocked':
    case 'disabled_pending_review':
      return 'warning';
    case 'critical':
    case 'offline':
    case 'open':
    case 'failed':
    case 'failing':
    case 'verification_failed':
    case 'prohibited':
      return 'critical';
    case 'info':
    case 'dry_run':
    case 'running':
    case 'diagnostic_only':
      return 'info';
    default:
      return 'muted';
  }
}

export function statusLabel(status) {
  const s = String(status || 'unknown');
  if (s === 'winrm_blocked') return 'WinRM blocked';
  if (s === 'winrm_error') return 'WinRM error';
  if (s === 'APPROVED_AUTONOMOUS') return 'Approved autonomous';
  if (s === 'DISABLED_PENDING_REVIEW') return 'Disabled (pending review)';
  if (s === 'DIAGNOSTIC_ONLY') return 'Diagnostic only';
  if (s === 'PROHIBITED') return 'Prohibited';
  return s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, ' ');
}

export function renderBadge(status, text = null) {
  const v = statusVariant(status);
  const label = text || statusLabel(status);
  return `<span class="badge badge--${v}"><span class="status-dot status-dot--${v}"></span>${escapeHtml(label)}</span>`;
}
