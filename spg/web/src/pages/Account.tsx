import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, when } from '../api'
import { useAuth } from '../App'
import { Err, Ok, useLoad, useMfa } from '../ui'
import { Shell } from './Layout'

export function Security() {
  const ask = useMfa()
  const { data, reload } = useLoad<any>('/api/auth/security')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')
  const regen = async () => {
    setError(''); const code = await ask('Make 8 new recovery codes. The old ones stop working.'); if (!code) return
    try { setCodes((await api('/api/auth/recovery-codes', { body: { code } })).recovery_codes); reload() } catch (x: any) { setError(x.message) }
  }
  return (<>
    <h2>Security</h2>
    <div className="card"><h3>Authenticator app</h3>
      <p><Ok /> On · {data?.recovery_left ?? 0} recovery codes left</p>
      <button onClick={regen}>Make new recovery codes</button>
      <Err e={error} />
      {codes && <div className="warn mt">Save these now. They are not shown again.<div className="mono" style={{ columns: 2, fontSize: 15, marginTop: 8 }}>{codes.map(c => <div key={c}>{c}</div>)}</div></div>}
    </div>
    <ResetMfa />
    <div className="card"><h3>Passkeys</h3><p className="small">Optional extension, not part of this build. The authenticator app is the second step for every account.</p></div>
  </>)
}

function ResetMfa() {
  const [q] = useSearchParams()
  const [step, setStep] = useState<0 | 1 | 2>(q.get('reset') ? 1 : 0)
  const [proof, setProof] = useState('')
  const [info, setInfo] = useState<any>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')
  const start = async () => { setError(''); try { setInfo(await api('/api/auth/mfa/reset', { body: /-/.test(proof) ? { recovery_code: proof } : { code: proof } })); setStep(2) } catch (x: any) { setError(x.message) } }
  const done = async () => { setError(''); try { setCodes((await api('/api/auth/mfa/reset/confirm', { body: { code } })).recovery_codes); setStep(0) } catch (x: any) { setError(x.message) } }
  return (
    <div className="card"><h3>Replace my authenticator</h3>
      {q.get('reset') && step > 0 && <div className="warn">You signed in with a recovery code. Set up a new authenticator now.</div>}
      {step === 0 && !codes && <button onClick={() => setStep(1)}>Set up a new authenticator</button>}
      {step === 1 && <><label htmlFor="pr">Current code or a recovery code to confirm it is you</label><input id="pr" value={proof} onChange={e => setProof(e.target.value)} /><button className="primary mt" onClick={start}>Continue</button></>}
      {step === 2 && info && <><div style={{ width: 170 }} dangerouslySetInnerHTML={{ __html: info.qr_svg }} /><div className="mono">{info.secret}</div>
        <label htmlFor="nc">Code from the new app</label><input id="nc" value={code} onChange={e => setCode(e.target.value)} maxLength={6} /><button className="primary mt" onClick={done}>Confirm</button></>}
      {codes && <div className="warn">New authenticator is on. New recovery codes (shown once):<div className="mono" style={{ columns: 2, fontSize: 15, marginTop: 8 }}>{codes.map(c => <div key={c}>{c}</div>)}</div></div>}
      <Err e={error} />
    </div>
  )
}

export function Sessions() {
  const { data, error, reload } = useLoad<any[]>('/api/auth/sessions')
  const others = data?.filter(s => !s.current).length ?? 0
  return (<><h2>Sessions & devices</h2><Err e={error} />
    {others > 0 && <div className="gap" style={{ marginBottom: 12 }}><button onClick={async () => { await api('/api/auth/sessions', { method: 'DELETE' }); reload() }}>Sign out all other devices ({others})</button>
      <span className="small">A session also ends after 15 minutes without activity.</span></div>}
    <div className="card"><table><thead><tr><th>Device</th><th>IP address</th><th>Signed in</th><th>Last seen</th><th></th></tr></thead>
      <tbody>{data?.map(s => <tr key={s.id}><td className="small" style={{ maxWidth: 300 }}>{s.user_agent || 'unknown'}</td><td>{s.ip}</td><td>{when(s.created)}</td><td>{when(s.last_seen)}</td>
        <td>{s.current ? <span className="pill ok">this device</span> : <button onClick={async () => { await api(`/api/auth/sessions/${s.id}`, { method: 'DELETE' }); reload() }}>Sign out</button>}</td></tr>)}</tbody></table></div></>)
}

export default function Account() {
  const { user } = useAuth()
  return (
    <Shell items={[['/account', 'Security & sessions']]}>
      <div className="small">{user?.name} · {user?.email} · {user?.role.toLowerCase()}</div>
      <Security /><Sessions />
    </Shell>
  )
}
