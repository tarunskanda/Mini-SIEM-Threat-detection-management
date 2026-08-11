// pages/BlockedIPs.jsx — Blocked IP Management Page
import { useState, useEffect } from 'react'
import { getBlockedIPs, blockIP, unblockIP } from '../api'

function formatDate(ts) {
  if (!ts) return '—'
  return new Date(ts).toLocaleString()
}

export default function BlockedIPs({ toast }) {
  const [records, setRecords]   = useState([])
  const [loading, setLoading]   = useState(true)
  const [showAll, setShowAll]   = useState(false)
  const [showForm, setShowForm] = useState(false)
  const [ip, setIp]             = useState('')
  const [reason, setReason]     = useState('')
  const [saving, setSaving]     = useState(false)

  const load = () =>
    getBlockedIPs(showAll).then(setRecords).finally(() => setLoading(false))

  useEffect(() => { load() }, [showAll]) // eslint-disable-line

  const handleBlock = async () => {
    if (!ip.trim()) return toast('Enter an IP address', 'error')
    setSaving(true)
    try {
      await blockIP(ip.trim(), reason.trim() || 'Manual block')
      toast(`${ip} blocked successfully`, 'success')
      setIp(''); setReason(''); setShowForm(false)
      load()
    } catch (e) {
      toast(e.message, 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleUnblock = async (ipAddr) => {
    if (!window.confirm(`Unblock ${ipAddr}?`)) return
    try {
      await unblockIP(ipAddr)
      toast(`${ipAddr} unblocked`, 'success')
      load()
    } catch (e) {
      toast(e.message, 'error')
    }
  }

  const active   = records.filter(r => r.status === 'ACTIVE')
  const history  = records.filter(r => r.status !== 'ACTIVE')

  return (
    <div className="page">
      {/* Stats row */}
      <div className="stat-grid" style={{ gridTemplateColumns: 'repeat(3, 1fr)', marginBottom: 16 }}>
        <div className="stat-card purple">
          <div className="stat-label">Active Blocks</div>
          <div className="stat-value">{active.length}</div>
        </div>
        <div className="stat-card cyan">
          <div className="stat-label">Historical Blocks</div>
          <div className="stat-value">{history.length}</div>
        </div>
        <div className="stat-card green">
          <div className="stat-label">Total Records</div>
          <div className="stat-value">{records.length}</div>
        </div>
      </div>

      {/* Header + actions */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">Blocked IP Management</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-secondary)', cursor: 'pointer' }}>
              <input
                type="checkbox"
                id="show-unblocked-toggle"
                checked={showAll}
                onChange={e => setShowAll(e.target.checked)}
              />
              Show history
            </label>
            <button
              id="btn-add-block"
              className="btn btn-primary btn-sm"
              onClick={() => setShowForm(v => !v)}
            >
              + Block IP
            </button>
          </div>
        </div>

        {/* Add block form */}
        {showForm && (
          <div style={{
            background: 'var(--bg-700)',
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius)',
            padding: '16px',
            marginBottom: '16px',
          }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr auto', gap: 8, alignItems: 'end' }}>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="block-ip-input">IP Address</label>
                <input
                  id="block-ip-input"
                  className="input"
                  placeholder="e.g. 192.168.1.100"
                  value={ip}
                  onChange={e => setIp(e.target.value)}
                />
              </div>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="block-reason-input">Reason</label>
                <input
                  id="block-reason-input"
                  className="input"
                  placeholder="Threat intelligence, suspicious activity…"
                  value={reason}
                  onChange={e => setReason(e.target.value)}
                />
              </div>
              <button
                id="btn-confirm-block"
                className="btn btn-danger"
                onClick={handleBlock}
                disabled={saving}
              >
                {saving ? '…' : '🚫 Block'}
              </button>
            </div>
          </div>
        )}

        {/* Table */}
        {loading ? (
          <div className="loading"><div className="spinner" />Loading…</div>
        ) : records.length === 0 ? (
          <div className="empty">
            <div className="empty-icon">✅</div>
            <div>No blocked IPs. System is clean.</div>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Status</th>
                  <th>Reason</th>
                  <th>Blocked By</th>
                  <th>Blocked At</th>
                  <th>Unblocked At</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {records.map(r => (
                  <tr key={r.id}>
                    <td className="mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                      {r.ip_address}
                    </td>
                    <td>
                      <span className={`badge ${r.status === 'ACTIVE' ? 'badge-blocked' : 'badge-resolved'}`}>
                        {r.status}
                      </span>
                    </td>
                    <td style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {r.reason || '—'}
                    </td>
                    <td>{r.blocked_by || 'system'}</td>
                    <td className="text-muted" style={{ fontSize: 11 }}>{formatDate(r.blocked_at)}</td>
                    <td className="text-muted" style={{ fontSize: 11 }}>{formatDate(r.unblocked_at)}</td>
                    <td>
                      {r.status === 'ACTIVE' && (
                        <button
                          id={`btn-unblock-${r.ip_address}`}
                          className="btn btn-ghost btn-sm"
                          onClick={() => handleUnblock(r.ip_address)}
                        >
                          Unblock
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Interview notes box */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-header">
          <span className="card-title">Architecture Note</span>
        </div>
        <p style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.7 }}>
          In this demo, "blocking" stores the IP in the SQLite <code style={{ fontFamily: 'JetBrains Mono, monospace', background: 'var(--bg-700)', padding: '1px 4px', borderRadius: 3 }}>blocked_ips</code> table
          and flags incoming events from that IP with a{' '}
          <code style={{ fontFamily: 'JetBrains Mono, monospace', background: 'var(--bg-700)', padding: '1px 4px', borderRadius: 3 }}>TRAFFIC BLOCKED</code> banner.
          In production, you would integrate with{' '}
          <strong style={{ color: 'var(--cyan)' }}>iptables</strong>,{' '}
          <strong style={{ color: 'var(--cyan)' }}>AWS WAF</strong>, or a firewall API to actually drop packets from this IP.
          The database record serves as the source of truth for all protection decisions.
        </p>
      </div>
    </div>
  )
}
