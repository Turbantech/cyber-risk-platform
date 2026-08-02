import { supabase } from './supabaseClient'

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL

// Fetch the session once and reuse it. Calling supabase.auth.getSession()
// multiple times in the same tick (e.g. inside Promise.all) can race with the
// client's own session hydration and intermittently return no token — this
// avoids that by resolving the token a single time per page load/refresh.
export async function getAccessToken() {
  const { data: { session } } = await supabase.auth.getSession()
  return session?.access_token
}

async function authedFetch(path, token, options = {}) {
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  })

  const body = await res.json()
  if (!res.ok) {
    throw new Error(body?.error?.message || `Request failed: ${res.status}`)
  }
  return body
}

export const api = {
  getMyTenant: (token) => authedFetch('/api/v1/tenants/me', token),
  listRiskRegister: (token, params = '') => authedFetch(`/api/v1/risk-register${params}`, token),
  getRiskRegisterEntry: (token, id) => authedFetch(`/api/v1/risk-register/${id}`, token),
  updateRiskRegisterEntry: (token, id, body) =>
    authedFetch(`/api/v1/risk-register/${id}`, token, { method: 'PATCH', body: JSON.stringify(body) }),
}