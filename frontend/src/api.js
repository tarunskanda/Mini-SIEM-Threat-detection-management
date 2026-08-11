// api.js — Centralised API client
// All requests go through Vite's proxy (/api → http://localhost:8000)

const BASE = '/api'

// Dev API key — matches the default in .env / config.py
// In production this would come from a login flow (JWT token)
const API_KEY = 'mini-siem-dev-key-change-me'

async function req(method, path, body = null) {
  const opts = {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': API_KEY,
    },
  }
  if (body) opts.body = JSON.stringify(body)
  const res = await fetch(`${BASE}${path}`, opts)
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || `HTTP ${res.status}`)
  }
  return res.status === 204 ? null : res.json()
}

// ── Dashboard ─────────────────────────────────────────────────────────────────
export const getDashboardStats = () => req('GET', '/dashboard/stats')

// ── Events ───────────────────────────────────────────────────────────────────
export const getEvents = (params = {}) => {
  const qs = new URLSearchParams(params).toString()
  return req('GET', `/events${qs ? '?' + qs : ''}`)
}

export const ingestLogs = (logs) => req('POST', '/logs/raw', { logs })

// ── Alerts ───────────────────────────────────────────────────────────────────
export const getAlerts = (params = {}) => {
  const qs = new URLSearchParams(params).toString()
  return req('GET', `/alerts${qs ? '?' + qs : ''}`)
}

export const getAlert = (id) => req('GET', `/alerts/${id}`)

export const updateAlertStatus = (id, status, notes = '') =>
  req('PATCH', `/alerts/${id}/status`, { status, notes })

export const blockAlertIP = (id) => req('POST', `/alerts/${id}/block`)

export const getAlertCounts = () => req('GET', '/alerts/stats/counts')

// ── Blocked IPs ───────────────────────────────────────────────────────────────
export const getBlockedIPs = (include_unblocked = false) =>
  req('GET', `/blocked-ips?include_unblocked=${include_unblocked}`)

export const blockIP = (ip_address, reason) =>
  req('POST', '/blocked-ips', { ip_address, reason })

export const unblockIP = (ip_address) =>
  req('DELETE', `/blocked-ips/${ip_address}`)

export const checkIP = (ip_address) =>
  req('GET', `/blocked-ips/check/${ip_address}`)
