import { useEffect, useState } from 'react'
import { api, getAccessToken } from '../lib/api'
import { supabase } from '../lib/supabaseClient'

const RISK_STYLES = {
  critical: 'bg-risk-critical/15 text-risk-critical border-risk-critical/30',
  high: 'bg-risk-high/15 text-risk-high border-risk-high/30',
  medium: 'bg-risk-medium/15 text-risk-medium border-risk-medium/30',
  low: 'bg-risk-low/15 text-risk-low border-risk-low/30',
}

function RiskBadge({ level }) {
  if (!level) return <span className="text-muted text-xs">—</span>
  return (
    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${RISK_STYLES[level] || ''}`}>
      {level.toUpperCase()}
    </span>
  )
}

export default function Dashboard() {
  const [tenant, setTenant] = useState(null)
  const [entries, setEntries] = useState([])
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function load() {
      try {
        const token = await getAccessToken()
        console.log('TOKEN VALUE:', token)
        const [tenantRes, registerRes] = await Promise.all([
        api.getMyTenant(token),
        api.listRiskRegister(token),
      ])
        setTenant(tenantRes.data)
        setEntries(registerRes.data)
      } catch (e) {
        setError(e.message)
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [])

  return (
    <div className="min-h-screen">
      <header className="border-b border-line px-6 py-4 flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold">RiskOrchestrator</h1>
          <p className="text-xs text-muted">{tenant?.name || 'Loading tenant...'}</p>
        </div>
        <div className="flex items-center gap-4">
          <div className="inline-flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-signal live-pulse" />
            <span className="text-xs font-mono text-muted">MONITORING LIVE</span>
          </div>
          <button
            onClick={() => supabase.auth.signOut()}
            className="text-xs text-muted hover:text-ink2"
          >
            Sign out
          </button>
        </div>
      </header>

      <main className="p-6">
        <h2 className="text-sm font-medium text-muted mb-3">Risk Register</h2>

        {loading && <p className="text-sm text-muted">Loading...</p>}
        {error && <p className="text-sm text-risk-critical">{error}</p>}

        {!loading && !error && (
          <div className="bg-surface border border-line rounded-lg overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-muted text-xs uppercase tracking-wide">
                  <th className="text-left px-4 py-3">CVE</th>
                  <th className="text-left px-4 py-3">CVSS</th>
                  <th className="text-left px-4 py-3">Risk Level</th>
                  <th className="text-left px-4 py-3">Status</th>
                  <th className="text-left px-4 py-3">Last Updated</th>
                </tr>
              </thead>
              <tbody>
                {entries.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted">
                      No findings yet — the ingestion worker populates this on its next scheduled run.
                    </td>
                  </tr>
                )}
                {entries.map((entry) => (
                  <tr key={entry.id} className="border-b border-line last:border-0">
                    <td className="px-4 py-3 font-mono text-xs">{entry.cve_id || '—'}</td>
                    <td className="px-4 py-3 font-mono text-xs">{entry.cvss_score ?? '—'}</td>
                    <td className="px-4 py-3"><RiskBadge level={entry.risk_level} /></td>
                    <td className="px-4 py-3 text-muted">{entry.status}</td>
                    <td className="px-4 py-3 text-muted text-xs">
                      {entry.last_updated ? new Date(entry.last_updated).toLocaleString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  )
}
