import type {
  AcquisitionsResponse,
  AlertItem,
  AllowlistGroup,
  BouncerItem,
  DecisionItem,
  GeoFirewallStatus,
  HubItem,
  HubListResponse,
  MachineItem,
  OverviewResponse,
  SimulationStatus,
} from './types'

const TOKEN_STORAGE_KEY = 'crowdsec_ui_token'

export function getSavedToken(): string {
  return localStorage.getItem(TOKEN_STORAGE_KEY) ?? ''
}

export function saveToken(token: string): void {
  if (token.trim()) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token.trim())
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY)
  }
}

export class ApiError extends Error {
  status: number
  data?: Record<string, unknown>

  constructor(message: string, status: number, data?: Record<string, unknown>) {
    super(message)
    this.status = status
    this.data = data
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  const token = getSavedToken()
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(path, { ...init, headers })
  const text = await res.text()
  let parsed: unknown = undefined
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = { error: text }
    }
  }

  if (!res.ok) {
    const obj = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>
    const msg = typeof obj.error === 'string' ? obj.error : `HTTP ${res.status}`
    throw new ApiError(msg, res.status, obj)
  }

  return parsed as T
}

export const api = {
  checkAuth: () => request<{ auth_required: boolean; authenticated: boolean }>('/api/auth/check'),
  getOverview: () => request<OverviewResponse>('/api/overview'),

  listDecisions: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== ''),
    ).toString()
    return request<DecisionItem[]>(`/api/decisions${qs ? `?${qs}` : ''}`)
  },

  addDecision: (payload: {
    scope?: string
    value: string
    duration: string
    type: string
    reason?: string
    bypass_allowlist?: boolean
  }) =>
    request<{ via: string; alert_ids: string[] }>('/api/decisions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteDecisionById: (id: number) =>
    request<{ deleted: string }>(`/api/decisions/${id}`, { method: 'DELETE' }),

  listAlerts: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== ''),
    ).toString()
    return request<AlertItem[]>(`/api/alerts${qs ? `?${qs}` : ''}`)
  },

  getAlert: (id: number) => request<AlertItem>(`/api/alerts/${id}`),

  deleteAlert: (id: number) =>
    request<{ deleted: number }>(`/api/alerts/${id}`, { method: 'DELETE' }),

  listBouncers: () => request<BouncerItem[]>('/api/bouncers'),

  createBouncer: (payload: { name: string; key?: string }) =>
    request<{ name: string; api_key: string; created_at: string }>('/api/bouncers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteBouncer: (name: string) =>
    request<{ deleted: string }>(`/api/bouncers/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),

  listMachines: () => request<MachineItem[]>('/api/machines'),

  createMachine: (payload: {
    machine_id: string
    password?: string
    ip_address?: string
    auto_validate?: boolean
  }) =>
    request<{ machine_id: string; password: string; is_validated: boolean }>('/api/machines', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  validateMachine: (machineId: string) =>
    request<{ validated: string }>(`/api/machines/${encodeURIComponent(machineId)}/validate`, {
      method: 'POST',
    }),

  deleteMachine: (machineId: string) =>
    request<{ deleted: string }>(`/api/machines/${encodeURIComponent(machineId)}`, {
      method: 'DELETE',
    }),

  listHubItems: (params: { type?: string; installed?: boolean; search?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.type && params.type !== 'all') q.set('type', params.type)
    if (params.installed) q.set('installed', 'true')
    if (params.search) q.set('search', params.search)
    const qs = q.toString()
    return request<HubListResponse>(`/api/hub/items${qs ? `?${qs}` : ''}`)
  },

  inspectHubItem: (type: string, name: string) =>
    request<{ item: HubItem & Record<string, unknown>; content: string; simulated: boolean }>(
      `/api/hub/item?type=${encodeURIComponent(type)}&name=${encodeURIComponent(name)}`,
    ),

  updateHubIndex: () => request<{ updated: boolean }>('/api/hub/update', { method: 'POST' }),

  upgradeHubAll: () => request<{ reload_needed: boolean }>('/api/hub/upgrade', { method: 'POST' }),

  installHubItem: (payload: { type: string; name: string; force?: boolean }) =>
    request<{ installed: string; reload_needed: boolean }>('/api/hub/install', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  removeHubItem: (payload: { type: string; name: string; force?: boolean; purge?: boolean }) =>
    request<{ removed: string; reload_needed: boolean }>('/api/hub/remove', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSimulation: () => request<SimulationStatus>('/api/simulation'),

  updateSimulation: (payload: { global?: boolean; scenario?: string; enabled?: boolean }) =>
    request<{ simulation: boolean; exclusions: string[]; reload_needed: boolean }>(
      '/api/simulation',
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
    ),

  listAllowlists: () => request<AllowlistGroup[]>('/api/allowlists'),

  createAllowlist: (payload: { name: string; description: string }) =>
    request<{ id: number; name: string }>('/api/allowlists', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteAllowlist: (name: string) =>
    request<{ deleted: string }>(`/api/allowlists/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),

  addAllowlistItems: (
    name: string,
    payload: { values: string[]; expiration?: string; comment?: string },
  ) =>
    request<{ added: number; decisions_expired: number }>(
      `/api/allowlists/${encodeURIComponent(name)}/items`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  removeAllowlistItems: (name: string, values: string[]) =>
    request<{ removed: number }>(`/api/allowlists/${encodeURIComponent(name)}/items`, {
      method: 'DELETE',
      body: JSON.stringify({ values }),
    }),

  checkAllowlist: (value: string) =>
    request<{ value: string; allowlisted: boolean; reason: string }>(
      `/api/allowlists/check?value=${encodeURIComponent(value)}`,
    ),

  getAcquisitions: () => request<AcquisitionsResponse>('/api/config/acquisitions'),

  getGeoFirewallStatus: () => request<GeoFirewallStatus>('/api/geo-firewall/status'),

  enableGeoFirewall: (payload: { wan_interface?: string; auto_add_client_ip?: boolean } = {}) =>
    request<GeoFirewallStatus>('/api/geo-firewall/enable', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  disableGeoFirewall: () =>
    request<GeoFirewallStatus>('/api/geo-firewall/disable', { method: 'POST' }),

  updateGeoFirewallCIDRs: () =>
    request<{ updated_cidrs: number; status: GeoFirewallStatus }>('/api/geo-firewall/update', {
      method: 'POST',
    }),

  updateGeoFirewallConfig: (payload: {
    wan_interface?: string
    auto_update?: boolean
    update_interval_hours?: number
    primary_url?: string
    fallback_url?: string
  }) =>
    request<GeoFirewallStatus>('/api/geo-firewall/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addGeoFirewallAllowlist: (values: string[]) =>
    request<{ added: number; status: GeoFirewallStatus }>('/api/geo-firewall/allowlist', {
      method: 'POST',
      body: JSON.stringify({ values }),
    }),

  removeGeoFirewallAllowlist: (values: string[]) =>
    request<{ removed: number; status: GeoFirewallStatus }>('/api/geo-firewall/allowlist', {
      method: 'DELETE',
      body: JSON.stringify({ values }),
    }),
}
