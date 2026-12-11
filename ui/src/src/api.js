const SECRET_KEY = 'clash_ui_secret'

export function getSecret() {
  return localStorage.getItem(SECRET_KEY) || ''
}

export function setSecret(secret) {
  if (secret) {
    localStorage.setItem(SECRET_KEY, secret)
  } else {
    localStorage.removeItem(SECRET_KEY)
  }
}

export function apiHeaders(extra = {}) {
  const secret = getSecret()
  const headers = { ...extra }
  if (secret) {
    headers['Authorization'] = `Bearer ${secret}`
  }
  return headers
}

export async function apiFetch(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: apiHeaders(options.headers || {}),
  })
  if (res.status === 401) {
    const err = new Error('Unauthorized')
    err.status = 401
    throw err
  }
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const data = await res.json()
      if (data?.message) msg = data.message
    } catch {}
    const err = new Error(msg)
    err.status = res.status
    throw err
  }
  if (res.status === 204) return null
  return res.json()
}

export function buildWsUrl(path, params = {}) {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const url = new URL(path, `${proto}//${window.location.host}`)
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') {
      url.searchParams.set(k, String(v))
    }
  })
  const secret = getSecret()
  if (secret) {
    url.searchParams.set('token', secret)
  }
  return url.toString()
}

export function formatBytes(bytes = 0) {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const val = bytes / Math.pow(1024, i)
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`
}

export function formatSpeed(bytesPerSec = 0) {
  return `${formatBytes(bytesPerSec)}/s`
}
