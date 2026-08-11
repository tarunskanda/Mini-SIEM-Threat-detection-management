// pages/Dashboard.jsx — Main SIEM overview page
import { useState, useEffect } from 'react'
import { getDashboardStats } from '../api'

// ── Helpers ───────────────────────────────────────────────────────────────────
const SEV_COLOR = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#f59e0b', LOW: '#22c55e' }
const SEV_CARD  = { CRITICAL: 'red', HIGH: 'orange', MEDIUM: 'yellow', LOW: 'green' }

function timeAgo(ts) {
  const d = (Date.now() - new Date(ts + 'Z').getTime()) / 1000
  if (d < 60)  return `${Math.round(d)}s ago`
  if (d < 3600) return `${Math.round(d/60)}m ago`
  return `${Math.round(d/3600)}h ago`
}

// ── Stat Card ─────────────────────────────────────────────────────────────────
function StatCard({ label, value, sub, color = 'cyan' }) {
  return (
    <div className={`stat-card ${color}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value ?? '—'}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  )
}

// ── Mini Timeline Bar Chart ───────────────────────────────────────────────────
function TimelineChart({ data }) {
  if (!data || data.length === 0)
    return <div className="text-muted" style={{ fontSize: 12 }}>No data yet</div>

  const max = Math.max(...data.map(d => d.event_count), 1)
  return (
    <div className="timeline-chart">
      {data.map((b, i) => (
        <div
          key={i}
          className="timeline-bar"
          title={`${b.hour}  •  ${b.event_count} events`}
          style={{ height: `${(b.event_count / max) * 100}%` }}
        />
      ))}
    </div>
  )
}

// ── Donut-like Severity Distribution (CSS) ────────────────────────────────────
function SeverityDonut({ stats }) {
  const total = stats.total_alerts || 1
  const segments = [
    { label: 'Critical', count: stats.critical_alerts, color: '#ef4444' },
    { label: 'High',     count: stats.high_alerts,     color: '#f97316' },
    { label: 'Medium',   count: stats.medium_alerts,   color: '#f59e0b' },
    { label: 'Low',      count: stats.low_alerts,       color: '#22c55e' },
  ]
  // Build conic gradient
  let cumulPct = 0
  const parts = segments.map(s => {
    const pct = (s.count / total) * 100
    const part = `${s.color} ${cumulPct}% ${cumulPct + pct}%`
    cumulPct += pct
    return part
  })
  const gradient = `conic-gradient(${parts.join(', ')})`

  return (
    <div className="donut-wrap">
      <div style={{
        width: 100, height: 100, borderRadius: '50%',
        background: gradient,
        flexShrink: 0,
        boxShadow: '0 0 20px rgba(0,0,0,0.5)',
      }}>
        <div style={{
          width: 64, height: 64, borderRadius: '50%',
          background: 'var(--bg-card)',
          margin: '18px',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          flexDirection: 'column',
        }}>
          <div style={{ fontSize: 18, fontWeight: 700, fontFamily: 'JetBrains Mono, monospace' }}>
            {stats.total_alerts}
          </div>
          <div style={{ fontSize: 9, color: 'var(--text-muted)' }}>TOTAL</div>
        </div>
      </div>
      <div className="donut-legend">
        {segments.map(s => (
          <div key={s.label} className="legend-item">
            <div className="legend-dot" style={{ background: s.color }} />
            <span>{s.label}</span>
            <span style={{ marginLeft: 'auto', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600 }}>
              {s.count}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── Alert Feed Item ───────────────────────────────────────────────────────────
function AlertFeedItem({ alert }) {
  const sev = (alert.severity || '').toLowerCase()
  return (
    <div className={`alert-item ${sev}`}>
      <div className="alert-item-body">
        <div className="alert-item-type">{alert.alert_type}</div>
        <div className="alert-item-meta">
          {alert.source_ip && <span className="mono">{alert.source_ip}</span>}
          {alert.username && <span> · {alert.username}</span>}
        </div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 }}>
        <span className={`badge badge-${sev}`}>{alert.severity}</span>
        <span className="alert-item-time">{timeAgo(alert.timestamp)}</span>
      </div>
    </div>
  )
}

// ── Top IPs Table ─────────────────────────────────────────────────────────────
function TopIPsTable({ ips }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>IP Address</th>
            <th>Alerts</th>
            <th>Threat Level</th>
          </tr>
        </thead>
        <tbody>
          {ips.map((ip, i) => (
            <tr key={ip.ip_address}>
              <td className="text-muted">{i + 1}</td>
              <td className="mono">{ip.ip_address}</td>
              <td className="mono" style={{ color: 'var(--red)' }}>{ip.alert_count}</td>
              <td>
                <span className={`badge badge-${
                  ip.alert_count >= 5 ? 'critical' :
                  ip.alert_count >= 3 ? 'high' :
                  ip.alert_count >= 2 ? 'medium' : 'low'
                }`}>
                  {ip.alert_count >= 5 ? 'CRITICAL' :
                   ip.alert_count >= 3 ? 'HIGH' :
                   ip.alert_count >= 2 ? 'MEDIUM' : 'LOW'}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ── Main Dashboard ────────────────────────────────────────────────────────────
export default function Dashboard({ onNavigate }) {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [lastRefresh, setLastRefresh] = useState(null)

  const load = () => {
    getDashboardStats()
      .then(d => { setStats(d); setLastRefresh(new Date()) })
      .catch(console.error)
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 30000)
    return () => clearInterval(id)
  }, [])

  if (loading)
    return (
      <div className="loading">
        <div className="spinner" />
        Loading dashboard…
      </div>
    )

  if (!stats) return <div className="empty">Failed to load dashboard data.</div>

  return (
    <div className="page">
      {/* ── Stat Row ─────────────────────────────────────────────────────── */}
      <div className="stat-grid">
        <StatCard label="Total Events"   value={stats.total_events}     sub="All time"     color="cyan"   />
        <StatCard label="Events (24h)"   value={stats.events_last_24h}  sub="Last 24 hours" color="cyan"  />
        <StatCard label="Critical Alerts" value={stats.critical_alerts} sub="Immediate action" color="red"  />
        <StatCard label="High Alerts"    value={stats.high_alerts}       sub="Urgent"       color="orange" />
        <StatCard label="Open Alerts"    value={stats.open_alerts}       sub="Unresolved"   color="yellow" />
        <StatCard label="Blocked IPs"    value={stats.blocked_ips_count} sub="Active blocks" color="purple" />
      </div>

      {/* ── Row 2: Donut + Recent Alerts ─────────────────────────────────── */}
      <div className="grid-2 mb-24">
        {/* Severity Distribution */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Alert Severity Distribution</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('alerts')}>
              View All →
            </button>
          </div>
          <SeverityDonut stats={stats} />

          <div style={{ marginTop: 20 }}>
            <div className="card-title" style={{ marginBottom: 10 }}>Alert Status</div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <div className="badge badge-open">Open: {stats.open_alerts}</div>
              <div className="badge badge-investigating">Investigating: {stats.investigating_alerts}</div>
              <div className="badge badge-resolved">Resolved: {stats.resolved_alerts}</div>
            </div>
          </div>
        </div>

        {/* Recent Alerts Feed */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Recent Alerts</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('alerts')}>
              All Alerts →
            </button>
          </div>
          <div className="alert-feed">
            {stats.recent_alerts.length === 0
              ? <div className="empty"><div className="empty-icon">✅</div>No alerts yet</div>
              : stats.recent_alerts.map(a => <AlertFeedItem key={a.id} alert={a} />)
            }
          </div>
        </div>
      </div>

      {/* ── Row 3: Timeline + Top IPs ─────────────────────────────────────── */}
      <div className="grid-2 mb-24">
        {/* Event Timeline */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Event Activity (Last 24h)</span>
            <span className="text-muted" style={{ fontSize: 11 }}>
              {stats.events_last_24h} events
            </span>
          </div>
          <TimelineChart data={stats.timeline} />
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 8 }}>
            Each bar = 1 hour of ingested events
          </div>
        </div>

        {/* Top Suspicious IPs */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Top Suspicious IPs</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('blocked')}>
              Manage Blocks →
            </button>
          </div>
          {stats.top_suspicious_ips.length === 0
            ? <div className="empty">No suspicious IPs detected yet</div>
            : <TopIPsTable ips={stats.top_suspicious_ips} />
          }
        </div>
      </div>

      {/* ── Row 4: Alert Types + Events By Type ──────────────────────────── */}
      <div className="grid-2">
        {/* Alert types */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Alert Types</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {stats.alerts_by_type.map(t => {
              const pct = ((t.count / stats.total_alerts) * 100).toFixed(0)
              return (
                <div key={t.alert_type}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span style={{ color: 'var(--text-primary)' }}>{t.alert_type}</span>
                    <span className="mono" style={{ color: 'var(--cyan)' }}>{t.count}</span>
                  </div>
                  <div style={{ height: 4, background: 'var(--bg-700)', borderRadius: 2 }}>
                    <div style={{
                      width: `${pct}%`, height: '100%',
                      background: 'linear-gradient(90deg, var(--cyan), var(--teal))',
                      borderRadius: 2, transition: 'width 0.5s ease',
                    }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        {/* Events by type */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Event Types</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {stats.events_by_type.slice(0, 6).map(t => {
              const pct = ((t.count / stats.total_events) * 100).toFixed(0)
              return (
                <div key={t.event_type}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span style={{ color: 'var(--text-primary)' }}>{t.event_type}</span>
                    <span className="mono" style={{ color: 'var(--teal)' }}>{t.count}</span>
                  </div>
                  <div style={{ height: 4, background: 'var(--bg-700)', borderRadius: 2 }}>
                    <div style={{
                      width: `${pct}%`, height: '100%',
                      background: 'linear-gradient(90deg, var(--teal), var(--cyan-dim))',
                      borderRadius: 2, transition: 'width 0.5s ease',
                    }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Last refresh */}
      {lastRefresh && (
        <div style={{ textAlign: 'right', fontSize: 11, color: 'var(--text-muted)', marginTop: 16 }}>
          Last refreshed: {lastRefresh.toLocaleTimeString()}  · Auto-refresh every 30s
        </div>
      )}
    </div>
  )
}
