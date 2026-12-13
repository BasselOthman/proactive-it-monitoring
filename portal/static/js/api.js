// Centralized API client with CSRF handling, session expiration hook, and request deduplication.

export class ApiError extends Error {
  constructor(message, status = 500) {
    super(message);
    this.status = status;
  }
}

class PortalApiClient {
  constructor() {
    this.csrfToken = null;
    this.onUnauthorized = null;
    this._inflightGets = new Map();
  }

  setCsrfToken(token) {
    this.csrfToken = token || null;
  }

  async request(path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const isGet = method === 'GET';

    if (isGet && this._inflightGets.has(path)) {
      return this._inflightGets.get(path);
    }

    const headers = { ...(options.headers || {}) };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (method !== 'GET' && method !== 'HEAD' && this.csrfToken) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }

    const run = (async () => {
      const res = await fetch(path, {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });

      let payload = null;
      const ct = res.headers.get('content-type') || '';
      if (ct.includes('application/json')) {
        try {
          payload = await res.json();
        } catch {
          payload = null;
        }
      }

      if (!res.ok) {
        if (res.status === 401 && path !== '/api/auth/login' && typeof this.onUnauthorized === 'function') {
          this.onUnauthorized();
        }
        const detail = (payload && payload.detail) ? payload.detail : `Request failed (HTTP ${res.status})`;
        throw new ApiError(detail, res.status);
      }
      return payload;
    })();

    if (isGet) {
      this._inflightGets.set(path, run);
      try {
        return await run;
      } finally {
        this._inflightGets.delete(path);
      }
    }
    return run;
  }

  getMe() {
    return this.request('/api/auth/me');
  }

  login(username, password) {
    return this.request('/api/auth/login', { method: 'POST', body: { username, password } });
  }

  logout() {
    return this.request('/api/auth/logout', { method: 'POST' });
  }

  getOverview() {
    return this.request('/api/overview');
  }

  getDeviceFilters() {
    return this.request('/api/devices/filters');
  }

  getDevices(params = {}) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString();
    return this.request(suffix ? `/api/devices?${suffix}` : '/api/devices');
  }

  getDeviceDetail(deviceId, hours = 24) {
    return this.request(`/api/devices/${encodeURIComponent(deviceId)}?hours=${encodeURIComponent(hours)}`);
  }

  getIncidents(params = {}) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString();
    return this.request(suffix ? `/api/incidents?${suffix}` : '/api/incidents');
  }

  acknowledgeIncident(id, notes = null) {
    return this.request(`/api/incidents/${encodeURIComponent(id)}/acknowledge`, {
      method: 'POST',
      body: notes ? { notes } : {},
    });
  }

  resolveIncident(id, notes = null) {
    return this.request(`/api/incidents/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      body: notes ? { notes } : {},
    });
  }

  deleteIncidents(incidentIds) {
    return this.request('/api/incidents/bulk-delete', {
      method: 'POST',
      body: { incident_ids: Array.isArray(incidentIds) ? incidentIds : [] },
    });
  }

  getRemediations(params = {}) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString();
    return this.request(suffix ? `/api/remediations?${suffix}` : '/api/remediations');
  }

  getRemediationPolicies() {
    return this.request('/api/remediations/policies');
  }

  toggleRemediationPolicy(policyId, enabled, notes = null) {
    return this.request(`/api/remediations/policies/${encodeURIComponent(policyId)}/toggle`, {
      method: 'POST',
      body: { enabled: Boolean(enabled), notes },
    });
  }

  getPerformance(params = {}) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString();
    return this.request(suffix ? `/api/performance?${suffix}` : '/api/performance');
  }
}

export const api = new PortalApiClient();
