// App.jsx — Root application shell
import { useState, useEffect } from 'react'
import Sidebar from './components/Sidebar'
import Dashboard from './pages/Dashboard'
import Alerts from './pages/Alerts'
import Events from './pages/Events'
import BlockedIPs from './pages/BlockedIPs'
import IngestLogs from './pages/IngestLogs'
import { useToast } from './hooks/useToast.jsx'

const PAGE_TITLES = {
  dashboard: { title: 'Security Dashboard',   sub: 'Real-time security monitoring overview' },
  alerts:    { title: 'Alert Management',     sub: 'Review, investigate, and resolve security alerts' },
  events:    { title: 'Event Log',            sub: 'Raw security event stream from all sources' },
  blocked:   { title: 'Blocked IPs',          sub: 'IP threat protection and block list management' },
  ingest:    { title: 'Log Ingestion',        sub: 'Submit raw logs and run attack simulations' },
}

export default function App() {
  const [page, setPage]     = useState('dashboard')
  const [online, setOnline] = useState(false)
  const { toast, ToastContainer } = useToast()

  // Server health check
  useEffect(() => {
    const check = () =>
      fetch('/api/health')
        .then(r => setOnline(r.ok))
        .catch(() => setOnline(false))
    check()
    const id = setInterval(check, 15000)
    return () => clearInterval(id)
  }, [])

  const { title, sub } = PAGE_TITLES[page] || PAGE_TITLES.dashboard

  const pageProps = { toast }

  return (
    <div className="app-shell">
      <Sidebar page={page} onNavigate={setPage} />

      <div className="main-content">
        {/* Header */}
        <header className="page-header">
          <div className="page-title">
            <h2>{title}</h2>
            <span>{sub}</span>
          </div>
          <div className="header-actions">
            <div className="live-indicator">
              <div className={`live-dot ${online ? '' : 'offline'}`} />
              {online ? 'Backend Connected' : 'Backend Offline'}
            </div>
          </div>
        </header>

        {/* Page Content */}
        {page === 'dashboard' && <Dashboard {...pageProps} onNavigate={setPage} />}
        {page === 'alerts'    && <Alerts    {...pageProps} />}
        {page === 'events'    && <Events    {...pageProps} />}
        {page === 'blocked'   && <BlockedIPs {...pageProps} />}
        {page === 'ingest'    && <IngestLogs {...pageProps} />}
      </div>

      <ToastContainer />
    </div>
  )
}
