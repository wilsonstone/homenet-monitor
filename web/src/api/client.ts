export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {})
  if (!headers.has('Content-Type') && init.body && typeof init.body === 'string') {
    headers.set('Content-Type', 'application/json')
  }
  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: 'include',
  })
  const ct = resp.headers.get('content-type') || ''
  if (!resp.ok) {
    let msg = `请求失败 (${resp.status})`
    if (ct.includes('application/json')) {
      const data = await resp.json().catch(() => null)
      if (data?.error) msg = data.error
    }
    if (resp.status === 401 && !path.startsWith('/api/v1/auth/') && window.location.pathname !== '/login') {
      window.location.assign('/login')
    }
    throw new ApiError(resp.status, msg)
  }
  if (ct.includes('application/json')) {
    return (await resp.json()) as T
  }
  return (await resp.text()) as unknown as T
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'POST', body: body !== undefined ? JSON.stringify(body) : undefined }),
  put: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PUT', body: body !== undefined ? JSON.stringify(body) : undefined }),
  del: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  postRaw: <T>(path: string, rawBody: string, contentType = 'text/csv; charset=utf-8') =>
    request<T>(path, { method: 'POST', body: rawBody, headers: { 'Content-Type': contentType } }),
}

export function formatTime(tsMs: number | undefined | null): string {
  if (!tsMs) return '-'
  const d = new Date(tsMs)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function formatShortTime(tsMs: number): string {
  const d = new Date(tsMs)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function formatDuration(sec: number): string {
  if (!sec || sec <= 0) return '0 秒'
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = sec % 60
  if (h > 0) return `${h}时${m}分${s}秒`
  if (m > 0) return `${m}分${s}秒`
  return `${s}秒`
}

export function fmtMs(val: number | null | undefined, digits = 1): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '—'
  return `${val.toFixed(digits)} ms`
}

export function fmtPct(val: number | null | undefined, digits = 2): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '—'
  return `${val.toFixed(digits)}%`
}
