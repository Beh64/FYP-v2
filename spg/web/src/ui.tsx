import { createContext, ReactNode, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { api, asBackground } from './api'

export const Pill = ({ s, text }: { s: string; text?: string }) => <span className={'pill ' + s}>{text ?? s.replace('_', ' ')}</span>
export const Err = ({ e }: { e: string }) => (e ? <div className="err" role="alert">{e}</div> : null)

export function useLoad<T>(path: string | null, deps: any[] = []) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const reload = useCallback(() => {
    if (!path) return Promise.resolve()
    return api<T>(path).then(d => { setData(d); setError('') }).catch(e => setError(e.message))
  }, [path, ...deps])
  useEffect(() => { reload() }, [reload])
  return { data, error, reload, setData }
}

export function usePoll(fn: () => void, ms: number, on = true) {
  const ref = useRef(fn)
  ref.current = fn
  useEffect(() => { if (!on) return; const id = setInterval(() => asBackground(ref.current), ms); return () => clearInterval(id) }, [ms, on])
}

export function Countdown({ seconds }: { seconds: number }) {
  const [left, setLeft] = useState(seconds)
  useEffect(() => { setLeft(seconds); const id = setInterval(() => setLeft(l => Math.max(0, l - 1)), 1000); return () => clearInterval(id) }, [seconds])
  return <b>{Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}</b>
}

// Sensitive actions ask for a fresh authenticator code through this dialog.
type Ask = (title: string) => Promise<string | null>
const MfaCtx = createContext<Ask>(async () => null)
export const useMfa = () => useContext(MfaCtx)

export function MfaProvider({ children }: { children: ReactNode }) {
  const [req, setReq] = useState<{ title: string; resolve: (c: string | null) => void } | null>(null)
  const [code, setCode] = useState('')
  const ask: Ask = title => new Promise(resolve => { setCode(''); setReq({ title, resolve }) })
  const done = (v: string | null) => { req?.resolve(v); setReq(null) }
  return (
    <MfaCtx.Provider value={ask}>
      {children}
      {req && (
        <div className="modal-bg" role="dialog" aria-modal="true">
          <form className="modal" onSubmit={e => { e.preventDefault(); done(code) }}>
            <h3>Confirm with your authenticator</h3>
            <p className="small">{req.title}</p>
            <input autoFocus inputMode="numeric" maxLength={6} placeholder="6-digit code" value={code} onChange={e => setCode(e.target.value.replace(/\D/g, ''))} aria-label="Authenticator code" />
            <div className="gap mt"><button className="primary" disabled={code.length !== 6}>Confirm</button><button type="button" onClick={() => done(null)}>Cancel</button></div>
          </form>
        </div>
      )}
    </MfaCtx.Provider>
  )
}

export function CodeBoxes({ value, onChange, length = 6 }: { value: string; onChange: (v: string) => void; length?: number }) {
  const refs = useRef<(HTMLInputElement | null)[]>([])
  const set = (i: number, ch: string) => {
    const digits = value.padEnd(length, ' ').split('')
    digits[i] = ch || ' '
    onChange(digits.join('').replace(/ +$/, '').replace(/ /g, ''))
    if (ch && refs.current[i + 1]) refs.current[i + 1]!.focus()
  }
  return (
    <div className="codes">
      {Array.from({ length }).map((_, i) => (
        <input key={i} ref={el => (refs.current[i] = el)} inputMode="numeric" maxLength={1} aria-label={`Digit ${i + 1}`} value={value[i] ?? ''}
          onChange={e => set(i, e.target.value.replace(/\D/g, '').slice(-1))}
          onPaste={e => { e.preventDefault(); onChange(e.clipboardData.getData('text').replace(/\D/g, '').slice(0, length)) }}
          onKeyDown={e => { if (e.key === 'Backspace' && !value[i] && refs.current[i - 1]) refs.current[i - 1]!.focus() }} />
      ))}
    </div>
  )
}

// Drawn as SVG so they look the same on every device (font glyphs for check marks are missing on some systems)
export const Ok = () => <svg width="14" height="14" viewBox="0 0 14 14" aria-label="yes" role="img" style={{ verticalAlign: '-2px' }}><path d="M2 7.5l3.2 3.2L12 3.5" fill="none" stroke="#166534" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" /></svg>
export const No = () => <svg width="14" height="14" viewBox="0 0 14 14" aria-label="no" role="img" style={{ verticalAlign: '-2px' }}><path d="M3 3l8 8M11 3l-8 8" fill="none" stroke="#9b1c1c" strokeWidth="2.2" strokeLinecap="round" /></svg>
