// 前端 API 封装

export interface Host {
  host_id: string
  hostname: string
  os: string
  arch: string
  version: string
  tags: string
  status: 'online' | 'offline'
  last_seen: number
  ip: string
}

export interface MetricPoint {
  ts: number
  cpu: number
  mem: number
  disk: number
  net_rx: number
  net_tx: number
}

export interface CommandResult {
  ok: boolean
  code: number
  message: string
  data: any
}

async function req<T = any>(path: string, opts?: RequestInit): Promise<T> {
  const resp = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  })
  return resp.json()
}

export const api = {
  overview: () => req<any>('/api/overview'),
  hosts: () => req<Host[]>('/api/hosts'),
  metrics: (id: string, since?: number, limit?: number) =>
    req<MetricPoint[]>(`/api/hosts/${encodeURIComponent(id)}/metrics?since=${since || ''}&limit=${limit || ''}`),
  command: (id: string, action: string, params: Record<string, string> = {}) =>
    req<CommandResult>(`/api/hosts/${encodeURIComponent(id)}/command`, {
      method: 'POST',
      body: JSON.stringify({ action, params }),
    }),
  audit: (limit = 100) => req<any[]>(`/api/audit?limit=${limit}`),
  rules: () => req<any[]>('/api/alerts/rules'),
  addRule: (rule: any) =>
    req('/api/alerts/rules', { method: 'POST', body: JSON.stringify(rule) }),
  deleteRule: (id: number) => req(`/api/alerts/rules/${id}`, { method: 'DELETE' }),
  toggleRule: (id: number, enabled: boolean) =>
    req(`/api/alerts/rules/${id}/toggle`, { method: 'POST', body: JSON.stringify({ enabled }) }),
  alertRecords: (limit = 100) => req<any[]>(`/api/alerts/records?limit=${limit}`),

  // —— 站点管理 ——
  sites: (hostId: string) => req<any[]>(`/api/sites?host_id=${encodeURIComponent(hostId)}`),
  addSite: (site: any) => req('/api/sites', { method: 'POST', body: JSON.stringify(site) }),
  updateSite: (id: string, site: any) => req(`/api/sites/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(site) }),
  deleteSite: (id: string) => req(`/api/sites/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  siteChecks: (id: string, limit = 120) => req<any[]>(`/api/sites/${encodeURIComponent(id)}/checks?limit=${limit}`),
  probeSite: (id: string) => req<any>(`/api/sites/${encodeURIComponent(id)}/probe`, { method: 'POST' }),
  siteDeployments: (id: string, limit = 50) => req<any[]>(`/api/sites/${encodeURIComponent(id)}/deployments?limit=${limit}`),
  discover: (hostId: string) => req<any>(`/api/sites/discover?host_id=${encodeURIComponent(hostId)}`, { method: 'POST' }),
  discovered: (hostId: string) => req<any[]>(`/api/sites/discovered?host_id=${encodeURIComponent(hostId)}`),
  adopt: (discId: number, hostId: string, patch: any) =>
    req(`/api/sites/discovered/${discId}/adopt?host_id=${encodeURIComponent(hostId)}`, { method: 'POST', body: JSON.stringify(patch) }),
  ignoreDiscovered: (discId: number) => req(`/api/sites/discovered/${discId}`, { method: 'DELETE' }),
  siteAction: (id: string, op: string) => req<any>(`/api/sites/${encodeURIComponent(id)}/action`, { method: 'POST', body: JSON.stringify({ op }) }),
  siteConfig: (id: string) => req<any>(`/api/sites/${encodeURIComponent(id)}/config`),
  saveSiteConfig: (id: string, content: string) =>
    req<any>(`/api/sites/${encodeURIComponent(id)}/config`, { method: 'POST', body: JSON.stringify({ content }) }),
  uploadFile: (id: string, relPath: string, contentB64: string, reload: boolean) =>
    req<any>(`/api/sites/${encodeURIComponent(id)}/upload`, { method: 'POST', body: JSON.stringify({ rel_path: relPath, content_b64: contentB64, reload }) }),
  rollback: (id: string, targetPath: string) =>
    req<any>(`/api/sites/${encodeURIComponent(id)}/rollback`, { method: 'POST', body: JSON.stringify({ target_path: targetPath }) }),

  // —— 鉴权 ——
  login: (password: string) => req<any>('/api/login', { method: 'POST', body: JSON.stringify({ password }) }),
  logout: () => req<any>('/api/logout', { method: 'POST' }),
  session: () => req<any>('/api/session'),
}
