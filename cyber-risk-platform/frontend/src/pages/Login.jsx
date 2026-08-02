import { useState } from 'react'
import { supabase } from '../lib/supabaseClient'

// Ambient background flavor — faint CVE-style codes, evoking the live feed
// this product is built on, without being a distracting decoration.
const AMBIENT_CODES = [
  'CVE-2024-3400', 'CVE-2023-22515', 'CVE-2024-21887', 'CVE-2023-46805',
  'CVE-2024-27198', 'CVE-2023-4966', 'CVE-2024-6387', 'CVE-2023-20198',
]

export default function Login() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(false)

  async function handlePasswordLogin(e) {
    e.preventDefault()
    setLoading(true)
    setError(null)
    const { error } = await supabase.auth.signInWithPassword({ email, password })
    if (error) setError(error.message)
    setLoading(false)
  }

  async function handleGoogleLogin() {
    await supabase.auth.signInWithOAuth({ provider: 'google' })
  }

  return (
    <div className="relative min-h-screen overflow-hidden flex items-center justify-center px-4">
      <div className="pointer-events-none absolute inset-0 select-none">
        {AMBIENT_CODES.map((code, i) => (
          <span
            key={code}
            className="absolute font-mono text-xs text-signal/[0.08]"
            style={{
              top: `${(i * 47 + 8) % 100}%`,
              left: `${(i * 31 + 5) % 100}%`,
            }}
          >
            {code}
          </span>
        ))}
      </div>

      <div className="relative w-full max-w-sm">
        <div className="mb-8 text-center">
          <div className="inline-flex items-center gap-2 mb-2">
            <span className="h-2 w-2 rounded-full bg-signal live-pulse" />
            <span className="text-xs font-mono text-muted tracking-wide">MONITORING LIVE</span>
          </div>
          <h1 className="text-2xl font-semibold">RiskOrchestrator</h1>
          <p className="text-sm text-muted mt-1">Sign in to your risk register</p>
        </div>

        <div className="bg-surface border border-line rounded-lg p-6">
          <form onSubmit={handlePasswordLogin} className="space-y-4">
            <div>
              <label className="block text-xs text-muted mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-ink border border-line rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-signal"
              />
            </div>
            <div>
              <label className="block text-xs text-muted mb-1">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-ink border border-line rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-signal"
              />
            </div>
            {error && <p className="text-xs text-risk-critical">{error}</p>}
            <button
              type="submit"
              disabled={loading}
              className="w-full bg-signal text-ink font-medium rounded-md py-2 text-sm hover:opacity-90 disabled:opacity-50"
            >
              {loading ? 'Signing in...' : 'Sign in'}
            </button>
          </form>

          <div className="flex items-center gap-3 my-4">
            <div className="h-px flex-1 bg-line" />
            <span className="text-xs text-muted">or</span>
            <div className="h-px flex-1 bg-line" />
          </div>

          <button
            onClick={handleGoogleLogin}
            className="w-full border border-line rounded-md py-2 text-sm hover:bg-line/40"
          >
            Continue with Google
          </button>
        </div>

        <p className="text-center text-xs text-muted mt-6">
          Single sign-on for your identity provider is available on the Enterprise plan.
        </p>
      </div>
    </div>
  )
}
