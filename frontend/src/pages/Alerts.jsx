// pages/Alerts.jsx — Alert Management Page
import { useState, useEffect, useCallback } from 'react'
import { getAlerts, updateAlertStatus, blockAlertIP } from '../api'

function timeAgo(ts) {
  const d = (Date.now() - new Date(ts + 'Z').getTime()) / 1000
  if (d < 60)  return `${Math.round(d)}s ago`
  if (d < 3600) return `${Math.round(d/60)}m ago`
  if (d < 86400) return `${Math.round(d/3600)}h ago`
  return new Date(ts).toLocaleDateString()
}

// ── Alert Detail Modal ────────────────────────────────────────────────────────
function AlertModal({ alert, onClose, onUpdate, toast }) {
  const [status, setStatus]   = useState(alert.status)
  const [notes, setNotes]     = useState(alert.notes || '')
  const [saving, setSaving]   = useState(false)
  const [blocking, setBlocking] = useState(false)

  const handleStatusUpdate = async () => {
    setSaving(true)
    try {
      await updateAlertStatus(alert.id, status, notes)
      toast(`Alert #${alert.id} updated to ${status}`, 'success')
      onUpdate()
      onClose()
    } catch (e) {
      toast(e.message, 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleBlock = async () => {
    setBlocking(true)
    try {
      const r = await blockAlertIP(alert.id)
      toast(r.message, r.already_blocked ? 'info' : 'success')
      onUpdate()
      onClose()
    } catch (e) {
      toast(e.message, 'error')
    } finally {
      setBlocking(false)
    }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={e => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title">
            Alert #{alert.id} — {alert.alert_type}
          </div>
          <button className="close-btn" onClick={onClose}>✕</button>
        </div>

        <div className="modal-body">
          {/* Details */}
          <div className="detail-grid mb-16" style={{ marginBottom: 20 }}>
            <div className="detail-label">Severity</div>
            <div><span className={`badge badge-${alert.severity.toLowerCase()}`}>{alert.severity}</span></div>

            <div className="detail-label">Status</div>
            <div><span className={`badge badge-${alert.status.toLowerCase()}`}>{alert.status}</span></div>

            <div className="detail-label">Source IP</div>
            <div className="detail-value mono">{alert.source_ip || '—'}</div>

            <div className="detail-label">Username</div>
            <div className="detail-value">{alert.username || '—'}</div>

            <div className="detail-label">Detected</div>
            <div className="detail-value">{timeAgo(alert.timestamp)}</div>

            {alert.resolved_at && <>
              <div className="detail-label">Resolved</div>
              <div className="detail-value">{timeAgo(alert.resolved_at)}</div>
            </>}
          </div>

          {/* Description */}
          <div className="form-group">
            <div className="form-label">Description</div>
            <div style={{
              background: 'var(--bg-700)', borderRadius: 'var(--radius)',
              padding: '10px 12px', fontSize: 13, color: 'var(--text-secondary)',
              border: '1px solid var(--border)',
            }}>
              {alert.description}
            </div>
          </div>

          {/* Evidence */}
          {alert.evidence && (
            <div className="form-group">
              <div className="form-label">Evidence</div>
              <div style={{
                background: 'var(--bg-900)', borderRadius: 'var(--radius)',
                padding: '10px 12px', fontSize: 12, color: 'var(--text-secondary)',
                border: '1px solid var(--border)', fontFamily: 'JetBrains Mono, monospace',
                whiteSpace: 'pre-wrap', maxHeight: 120, overflowY: 'auto',
              }}>
                {alert.evidence}
              </div>
            </div>
          )}

          {/* Status update */}
          <div className="form-group">
            <label className="form-label" htmlFor="modal-status-select">Update Status</label>
            <select
              id="modal-status-select"
              value={status}
              onChange={e => setStatus(e.target.value)}
            >
              <option value="OPEN">OPEN</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="modal-notes">Analyst Notes</label>
            <textarea
              id="modal-notes"
              rows={3}
              placeholder="Add investigation notes…"
              value={notes}
              onChange={e => setNotes(e.target.value)}
            />
          </div>
        </div>

        <div className="modal-footer">
          {alert.source_ip && (
            <button
              id={`btn-block-${alert.id}`}
              className="btn btn-danger"
              onClick={handleBlock}
              disabled={blocking}
            >
              {blocking ? '…' : '🚫 Block IP'}
            </button>
          )}
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button
            id={`btn-save-alert-${alert.id}`}
            className="btn btn-primary"
            onClick={handleStatusUpdate}
            disabled={saving}
          >
            {saving ? 'Saving…' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  )
}

// ── Alerts Page ───────────────────────────────────────────────────────────────
export default function Alerts({ toast }) {
  const [alerts, setAlerts]     = useState([])
  const [loading, setLoading]   = useState(true)
  const [selected, setSelected] = useState(null)
  const [filters, setFilters]   = useState({ severity: '', status: '', limit: 100 })

  const load = useCallback(() => {
    const params = {}
    if (filters.severity) params.severity = filters.severity
    if (filters.status)   params.status   = filters.status
    params.limit = filters.limit
    getAlerts(params).then(setAlerts).finally(() => setLoading(false))
  }, [filters])

  useEffect(() => { load() }, [load])

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
  const sorted = [...alerts].sort((a, b) =>
    (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)
  )

  return (
    <div className="page">
      {/* Filters */}
      <div className="card mb-24" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <span className="card-title">Security Alerts</span>
          <div className="filters">
            <select
              id="alert-severity-filter"
              value={filters.severity}
              onChange={e => setFilters(f => ({ ...f, severity: e.target.value }))}
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <select
              id="alert-status-filter"
              value={filters.status}
              onChange={e => setFilters(f => ({ ...f, status: e.target.value }))}
            >
              <option value="">All Statuses</option>
              <option value="OPEN">OPEN</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
            <button id="btn-refresh-alerts" className="btn btn-ghost btn-sm" onClick={load}>
              ↻ Refresh
            </button>
          </div>
        </div>

        {loading ? (
          <div className="loading"><div className="spinner" />Loading alerts…</div>
        ) : sorted.length === 0 ? (
          <div className="empty">
            <div className="empty-icon">✅</div>
            <div>No alerts match your filters.</div>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Severity</th>
                  <th>Alert Type</th>
                  <th>Source IP</th>
                  <th>User</th>
                  <th>Status</th>
                  <th>Detected</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map(a => (
                  <tr key={a.id} style={{ cursor: 'pointer' }} onClick={() => setSelected(a)}>
                    <td className="mono text-muted">#{a.id}</td>
                    <td><span className={`badge badge-${a.severity.toLowerCase()}`}>{a.severity}</span></td>
                    <td style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{a.alert_type}</td>
                    <td className="mono">{a.source_ip || '—'}</td>
                    <td>{a.username || '—'}</td>
                    <td><span className={`badge badge-${a.status.toLowerCase()}`}>{a.status}</span></td>
                    <td className="text-muted">{timeAgo(a.timestamp)}</td>
                    <td onClick={e => e.stopPropagation()}>
                      <button
                        id={`btn-view-alert-${a.id}`}
                        className="btn btn-ghost btn-sm"
                        onClick={() => setSelected(a)}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Modal */}
      {selected && (
        <AlertModal
          alert={selected}
          onClose={() => setSelected(null)}
          onUpdate={load}
          toast={toast}
        />
      )}
    </div>
  )
}
