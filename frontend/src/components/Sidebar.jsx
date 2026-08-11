// components/Sidebar.jsx
import { useState, useEffect } from 'react'
import { getAlertCounts } from '../api'

const NAV = [
  { key: 'dashboard',   icon: '🛡️',  label: 'Dashboard',     section: 'MONITORING' },
  { key: 'alerts',      icon: '🚨',  label: 'Alerts',        section: null },
  { key: 'events',      icon: '📋',  label: 'Event Log',     section: null },
  { key: 'blocked',     icon: '🚫',  label: 'Blocked IPs',   section: 'PROTECTION' },
  { key: 'ingest',      icon: '📥',  label: 'Ingest Logs',   section: 'TOOLS' },
]

export default function Sidebar({ page, onNavigate }) {
  const [counts, setCounts] = useState(null)

  useEffect(() => {
    const load = () =>
      getAlertCounts().then(setCounts).catch(() => {})
    load()
    const id = setInterval(load, 30000)
    return () => clearInterval(id)
  }, [])

  const openCount = counts?.open ?? 0

  let lastSection = null

  return (
    <aside className="sidebar">
      {/* Brand */}
      <div className="sidebar-brand">
        <div className="brand-logo">
          <div className="brand-icon">🛡️</div>
          <div className="brand-text">
            <h1>MINI-SIEM</h1>
            <span>Security Monitor v1.0</span>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="sidebar-nav">
        {NAV.map(item => {
          const showSection = item.section && item.section !== lastSection
          if (item.section) lastSection = item.section

          return (
            <div key={item.key}>
              {showSection && (
                <div className="nav-section-label">{item.section}</div>
              )}
              <button
                id={`nav-${item.key}`}
                className={`nav-item ${page === item.key ? 'active' : ''}`}
                onClick={() => onNavigate(item.key)}
              >
                <span className="nav-icon">{item.icon}</span>
                <span>{item.label}</span>
                {item.key === 'alerts' && openCount > 0 && (
                  <span className={`nav-badge ${openCount > 5 ? '' : 'warn'}`}>
                    {openCount}
                  </span>
                )}
              </button>
            </div>
          )
        })}
      </nav>

      {/* Footer */}
      <div className="sidebar-footer">
        <div style={{ marginBottom: 4 }}>FastAPI + SQLite backend</div>
        <div>© 2026 Mini-SIEM Portfolio</div>
      </div>
    </aside>
  )
}
