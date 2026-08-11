// pages/Events.jsx — Event Log Page
import { useState, useEffect } from 'react'
import { getEvents } from '../api'

const EVENT_COLORS = {
  LOGIN_FAILED:     '#ef4444',
  LOGIN_SUCCESS:    '#22c55e',
  PORT_SCAN:        '#f97316',
  PRIVILEGE_CHANGE: '#a855f7',
  SUSPICIOUS_PROCESS: '#f59e0b',
  FILE_ACCESS:      '#00d4ff',
  LOGOUT:           '#94a3b8',
}

function formatTs(ts) {
  try { return new Date(ts + 'Z').toLocaleString() } catch { return ts }
}

export default function Events({ toast }) {
  const [events, setEvents]   = useState([])
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({
    event_type: '', source_ip: '', username: '', limit: 200
  })

  const load = () => {
    const params = { limit: filters.limit }
    if (filters.event_type) params.event_type = filters.event_type
    if (filters.source_ip)  params.source_ip  = filters.source_ip
    if (filters.username)   params.username   = filters.username
    getEvents(params).then(setEvents).finally(() => setLoading(false))
  }

  useEffect(() => { load() }, []) // eslint-disable-line

  // Sort newest first
  const sorted = [...events].sort((a, b) =>
    new Date(b.received_at) - new Date(a.received_at)
  )

  return (
    <div className="page">
      <div className="card">
        <div className="card-header">
          <span className="card-title">Event Log</span>
          <div className="filters">
            <select
              id="event-type-filter"
              value={filters.event_type}
              onChange={e => setFilters(f => ({ ...f, event_type: e.target.value }))}
            >
              <option value="">All Types</option>
              {Object.keys(EVENT_COLORS).map(t => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <input
              id="event-ip-filter"
              className="input"
              placeholder="Filter by IP…"
              value={filters.source_ip}
              onChange={e => setFilters(f => ({ ...f, source_ip: e.target.value }))}
              style={{ width: 150 }}
            />
            <input
              id="event-user-filter"
              className="input"
              placeholder="Filter by user…"
              value={filters.username}
              onChange={e => setFilters(f => ({ ...f, username: e.target.value }))}
              style={{ width: 130 }}
            />
            <button id="btn-apply-event-filters" className="btn btn-primary btn-sm" onClick={load}>
              Apply
            </button>
            <button id="btn-refresh-events" className="btn btn-ghost btn-sm" onClick={load}>
              ↻
            </button>
          </div>
        </div>

        {loading ? (
          <div className="loading"><div className="spinner" />Loading events…</div>
        ) : sorted.length === 0 ? (
          <div className="empty">
            <div className="empty-icon">📋</div>
            <div>No events found. Try ingesting some logs first.</div>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Source IP</th>
                  <th>Username</th>
                  <th>Process</th>
                  <th>Dest IP</th>
                  <th>Port</th>
                  <th>Received At</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map(ev => {
                  const isBlocked = ev.details && ev.details.includes('"blocked_ip": true')
                  return (
                    <tr key={ev.id}>
                      <td className="mono text-muted">#{ev.id}</td>
                      <td>
                        <span style={{
                          color: EVENT_COLORS[ev.event_type] || 'var(--text-secondary)',
                          fontWeight: 600,
                          fontSize: 11,
                        }}>
                          {ev.event_type}
                        </span>
                      </td>
                      <td className="mono">{ev.source_ip || '—'}</td>
                      <td>{ev.username || '—'}</td>
                      <td className="mono" style={{ fontSize: 11 }}>{ev.process_name || '—'}</td>
                      <td className="mono">{ev.destination_ip || '—'}</td>
                      <td className="mono">{ev.port || '—'}</td>
                      <td className="text-muted" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                        {formatTs(ev.received_at)}
                      </td>
                      <td>
                        {isBlocked && (
                          <span className="badge badge-blocked">BLOCKED</span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
