export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) { super(message); this.status = status }
}

let background = false
/** Run a request that refreshes a screen by itself. The server does not count it as the person being active (idle timeout). */
export function asBackground(fn: () => void) { background = true; try { fn() } finally { background = false } }

/** Calls spg-api. The X-Requested-With header is the CSRF defence: other sites cannot add it to cross-site requests. */
export async function api<T = any>(path: string, opts: { method?: string; body?: any } = {}): Promise<T> {
  const r = await fetch(path, {
    method: opts.method ?? (opts.body !== undefined ? 'POST' : 'GET'),
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'spg-web', ...(background ? { 'X-Background': '1' } : {}) },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    credentials: 'same-origin',
  })
  const text = await r.text()
  let data: any = {}
  try { data = text ? JSON.parse(text) : {} } catch { data = { detail: text } }
  if (r.status === 401 && !path.startsWith('/api/auth/login') && path !== '/api/auth/me') window.dispatchEvent(new Event('spg-unauth'))  // session ended (for example idle timeout)
  if (!r.ok) {
    const d = data.detail
    throw new ApiError(typeof d === 'string' ? d : Array.isArray(d) ? d.map((x: any) => x.msg).join('; ') : 'Something went wrong.', r.status)
  }
  return data as T
}

export const money = (cents: number) => 'S$' + (cents / 100).toLocaleString('en-SG', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
export const when = (iso: string) => new Date(iso + (iso.endsWith('Z') ? '' : 'Z')).toLocaleString('en-SG', { dateStyle: 'medium', timeStyle: 'short' })
