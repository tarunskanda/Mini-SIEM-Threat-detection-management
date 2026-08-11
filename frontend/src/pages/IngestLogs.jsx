// pages/IngestLogs.jsx — Log Ingestion Tool (for testing/demo)
import { useState } from 'react'
import { ingestLogs } from '../api'

const SAMPLES = {
  'Brute Force Attack': Array.from({ length: 7 }, (_, i) =>
    `${new Date().toISOString().slice(0,10)} 10:${String(i).padStart(2,'0')}:00 LOGIN_FAILED user=admin ip=10.13.37.1`
  ).join('\n'),

  'Account Compromise': [
    `${new Date().toISOString().slice(0,10)} 10:05:00 LOGIN_FAILED user=ceo ip=198.51.100.5`,
    `${new Date().toISOString().slice(0,10)} 10:05:10 LOGIN_FAILED user=ceo ip=198.51.100.5`,
    `${new Date().toISOString().slice(0,10)} 10:05:20 LOGIN_FAILED user=ceo ip=198.51.100.5`,
    `${new Date().toISOString().slice(0,10)} 10:05:30 LOGIN_FAILED user=ceo ip=198.51.100.5`,
    `${new Date().toISOString().slice(0,10)} 10:05:40 LOGIN_FAILED user=ceo ip=198.51.100.5`,
    `${new Date().toISOString().slice(0,10)} 10:05:50 LOGIN_SUCCESS user=ceo ip=198.51.100.5`,
  ].join('\n'),

  'Port Scan': [22, 80, 443, 3306, 5432, 8080, 8443, 21, 23, 25, 587, 993].map((p, i) =>
    `${new Date().toISOString().slice(0,10)} 11:${String(i).padStart(2,'0')}:00 PORT_SCAN ip=172.20.0.9 dest_ip=192.168.0.1 port=${p}`
  ).join('\n'),

  'Privilege Escalation': [
    `${new Date().toISOString().slice(0,10)} 12:00:00 PRIVILEGE_CHANGE user=bob ip=10.0.0.88 new_role=admin`,
  ].join('\n'),

  'Suspicious Process': [
    `${new Date().toISOString().slice(0,10)} 13:00:00 SUSPICIOUS_PROCESS process=mimikatz.exe ip=10.0.0.99 user=dev1`,
    `${new Date().toISOString().slice(0,10)} 13:01:00 SUSPICIOUS_PROCESS process=psexec.exe ip=10.0.0.99 user=dev1`,
  ].join('\n'),
}

export default function IngestLogs({ toast }) {
  const [logs, setLogs]     = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)

  const handleIngest = async () => {
    if (!logs.trim()) return toast('Enter some log lines first', 'error')
    setLoading(true)
    setResult(null)
    try {
      const r = await ingestLogs(logs)
      setResult(r)
      toast(`Ingested ${r.parsed_ok} events, ${r.alerts_triggered ?? 0} alerts triggered`, 'success')
    } catch (e) {
      toast(e.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="page">
      <div className="grid-2" style={{ marginBottom: 16 }}>
        {/* Input */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Ingest Raw Logs</span>
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="log-input">
              Log Lines (format: YYYY-MM-DD HH:MM:SS EVENT_TYPE key=value …)
            </label>
            <textarea
              id="log-input"
              rows={12}
              placeholder={`2026-08-11 10:00:00 LOGIN_FAILED user=admin ip=192.168.1.1\n2026-08-11 10:00:01 PORT_SCAN ip=10.0.0.2 dest_ip=10.0.0.1 port=22`}
              value={logs}
              onChange={e => setLogs(e.target.value)}
              style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}
            />
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            <button
              id="btn-ingest-logs"
              className="btn btn-primary"
              onClick={handleIngest}
              disabled={loading}
            >
              {loading ? 'Ingesting…' : '📥 Ingest Logs'}
            </button>
            <button className="btn btn-ghost" onClick={() => { setLogs(''); setResult(null) }}>
              Clear
            </button>
          </div>

          {result && (
            <div style={{
              marginTop: 16,
              background: 'var(--bg-700)',
              border: '1px solid var(--border)',
              borderRadius: 'var(--radius)',
              padding: 12,
              fontSize: 12,
              fontFamily: 'JetBrains Mono, monospace',
            }}>
              <div style={{ color: 'var(--green)', marginBottom: 4 }}>✓ Ingest Result</div>
              <div>Parsed:  <span style={{ color: 'var(--cyan)' }}>{result.parsed_ok}</span> / {result.total_lines}</div>
              <div>Stored:  <span style={{ color: 'var(--cyan)' }}>{result.stored}</span></div>
              <div>Failed:  <span style={{ color: result.failed > 0 ? 'var(--red)' : 'var(--text-muted)' }}>{result.failed}</span></div>
              {result.event_ids?.length > 0 && (
                <div style={{ marginTop: 6, color: 'var(--text-muted)' }}>
                  Event IDs: [{result.event_ids.join(', ')}]
                </div>
              )}
              {result.failed > 0 && result.errors?.length > 0 && (
                <div style={{ marginTop: 6 }}>
                  {result.errors.map((e, i) => (
                    <div key={i} style={{ color: 'var(--red)' }}>⚠ {e}</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Attack Scenarios */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Attack Simulator</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 16 }}>
            Click a scenario to load pre-built attack logs into the editor, then press Ingest.
          </p>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {Object.entries(SAMPLES).map(([name, logData]) => (
              <button
                key={name}
                id={`scenario-${name.replace(/\s+/g, '-').toLowerCase()}`}
                className="btn btn-ghost"
                style={{ justifyContent: 'flex-start', textAlign: 'left' }}
                onClick={() => setLogs(logData)}
              >
                <span style={{ marginRight: 8 }}>▶</span>
                {name}
              </button>
            ))}
          </div>

          <div style={{
            marginTop: 20,
            padding: '12px 14px',
            background: 'rgba(0,212,255,0.05)',
            border: '1px solid rgba(0,212,255,0.15)',
            borderRadius: 'var(--radius)',
            fontSize: 12,
            color: 'var(--text-secondary)',
            lineHeight: 1.7,
          }}>
            <strong style={{ color: 'var(--cyan)' }}>Log Format Reference:</strong>
            <div className="mono" style={{ marginTop: 8, fontSize: 11 }}>
              YYYY-MM-DD HH:MM:SS EVENT_TYPE key=value key=value<br />
              <br />
              Supported event types:<br />
              LOGIN_FAILED / LOGIN_SUCCESS<br />
              PORT_SCAN / PRIVILEGE_CHANGE<br />
              SUSPICIOUS_PROCESS / FILE_ACCESS<br />
              LOGOUT
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
