import { FormEvent, useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { homeFor, useAuth } from '../App'
import { CodeBoxes, Err } from '../ui'

export function Login() {
  const nav = useNavigate()
  const { refresh, setUser } = useAuth()
  const [step, setStep] = useState<1 | 2>(1)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const one = async (e: FormEvent) => {
    e.preventDefault(); setError(''); setBusy(true)
    try {
      const r = await api('/api/auth/login', { body: { email, password } })
      if (r.next === 'enrol') nav('/enrol', { state: r }); else setStep(2)
    } catch (x: any) { setError(x.message) } finally { setBusy(false) }
  }
  const two = async (e: FormEvent) => {
    e.preventDefault(); setError(''); setBusy(true)
    try {
      const r = await api('/api/auth/login/mfa', { body: useRecovery ? { recovery_code: recovery } : { code } })
      setUser(r.user)
      nav(r.must_reset_mfa ? '/account?reset=1' : homeFor(r.user.role))
    } catch (x: any) { setError(x.message); setCode('') } finally { setBusy(false) }
  }
  return (
    <div className="narrow">
      <h2>Sign in to SPG</h2>
      <div className="row">
        <form className={'card' + (step === 1 ? '' : ' inactive')} onSubmit={one}>
          <h3>Step 1: email and password</h3>
          <label htmlFor="em">Email</label><input id="em" type="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} required disabled={step === 2} />
          <label htmlFor="pw">Password</label><input id="pw" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required disabled={step === 2} />
          <div className="gap mt"><button className="primary" disabled={busy || step === 2}>Continue</button><Link to="/forgot" className="small">Forgot password?</Link></div>
        </form>
        <form className={'card' + (step === 2 ? '' : ' inactive')} onSubmit={two}>
          <h3>Step 2: authenticator code</h3>
          {useRecovery ? (<>
            <p className="small">Enter one of your recovery codes. Each works once.</p>
            <input aria-label="Recovery code" placeholder="xxxx-xxxx-xxxx" value={recovery} onChange={e => setRecovery(e.target.value)} disabled={step === 1} />
          </>) : (<>
            <p className="small">Enter the 6-digit code from your authenticator app.</p>
            <CodeBoxes value={code} onChange={setCode} />
          </>)}
          <div className="gap mt"><button className="primary" disabled={busy || step === 1 || (useRecovery ? !recovery : code.length !== 6)}>Verify</button>
            <button type="button" className="link" disabled={step === 1} onClick={() => setUseRecovery(!useRecovery)}>{useRecovery ? 'Use authenticator code' : 'Use a recovery code'}</button></div>
        </form>
      </div>
      <Err e={error} />
      <p className="small">New here? <Link to="/register">Create an account</Link>. Passkeys are an optional extension and are not part of this build.</p>
    </div>
  )
}

export function Register() {
  const nav = useNavigate()
  const [q] = useSearchParams()
  const [f, setF] = useState({ role: 'CUSTOMER', name: '', email: q.get('email') ?? '', password: '', business_name: '', uen: '' })
  const [accept, setAccept] = useState(false)
  const [error, setError] = useState('')
  const set = (k: string, v: string) => setF({ ...f, [k]: v })
  const go = async (e: FormEvent) => {
    e.preventDefault(); setError('')
    try { const r = await api('/api/auth/register', { body: { ...f, accept_privacy: accept } }); nav('/enrol', { state: r }) } catch (x: any) { setError(x.message) }
  }
  return (
    <div className="narrow">
      <h2>Create an account</h2>
      <form className="card" onSubmit={go}>
        <div className="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={f.role === 'CUSTOMER'} className={f.role === 'CUSTOMER' ? 'on' : ''} onClick={() => set('role', 'CUSTOMER')}>I am a customer</button>
          <button type="button" role="tab" aria-selected={f.role === 'MERCHANT'} className={f.role === 'MERCHANT' ? 'on' : ''} onClick={() => set('role', 'MERCHANT')}>I am a merchant</button>
        </div>
        <label htmlFor="n">Your name</label><input id="n" value={f.name} onChange={e => set('name', e.target.value)} required />
        <label htmlFor="e">Email</label><input id="e" type="email" value={f.email} onChange={e => set('email', e.target.value)} required />
        <label htmlFor="p">Password (at least 12 characters)</label><input id="p" type="password" autoComplete="new-password" value={f.password} onChange={e => set('password', e.target.value)} required />
        {f.role === 'MERCHANT' && (<>
          <label htmlFor="b">Business name</label><input id="b" value={f.business_name} onChange={e => set('business_name', e.target.value)} required />
          <label htmlFor="u">UEN (for example 201912345K)</label><input id="u" value={f.uen} onChange={e => set('uen', e.target.value)} required />
          <div className="info">An administrator checks your business (KYB) before live keys are issued. Sandbox keys work straight away.</div>
        </>)}
        <div className="inline mt"><input id="priv" type="checkbox" checked={accept} onChange={e => setAccept(e.target.checked)} />
          <label htmlFor="priv">I have read the <Link to="/privacy" target="_blank">privacy notice</Link></label></div>
        <Err e={error} />
        <button className="primary mt" disabled={!accept}>Continue to authenticator setup</button>
      </form>
    </div>
  )
}

export function Enrol() {
  const nav = useNavigate()
  const { setUser } = useAuth()
  const [info, setInfo] = useState<any>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => { api('/api/auth/enrol').then(setInfo).catch(() => nav('/login')) }, [])
  const confirm = async (e: FormEvent) => {
    e.preventDefault(); setError('')
    try { const r = await api('/api/auth/enrol/confirm', { body: { code } }); setUser(r.user); setCodes(r.recovery_codes) } catch (x: any) { setError(x.message); setCode('') }
  }
  const { user } = useAuth()
  if (codes) return (
    <div className="narrow"><div className="card">
      <h2>Save your recovery codes</h2>
      <p>Each code works once if you lose your phone. They are shown only now.</p>
      <div className="mono" style={{ columns: 2, fontSize: 15, margin: '12px 0' }}>{codes.map(c => <div key={c}>{c}</div>)}</div>
      <button className="primary" onClick={() => nav(homeFor(user?.role ?? 'CUSTOMER'))}>I have saved them</button>
    </div></div>
  )
  return (
    <div className="narrow"><form className="card" onSubmit={confirm}>
      <h2>Set up your authenticator app</h2>
      <p>Every SPG account needs a second step. Scan this code with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy), then enter the 6-digit code.</p>
      {info && <div style={{ display: 'flex', gap: 24, flexWrap: 'wrap', alignItems: 'center' }}>
        <div style={{ width: 190, height: 190 }} dangerouslySetInnerHTML={{ __html: info.qr_svg }} />
        <div><div className="small">Or type this key in by hand</div><div className="mono" style={{ fontSize: 15 }}>{info.secret}</div></div>
      </div>}
      <CodeBoxes value={code} onChange={setCode} />
      <Err e={error} />
      <button className="primary" disabled={code.length !== 6}>Confirm and continue</button>
    </form></div>
  )
}

export function Forgot() {
  const [email, setEmail] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const go = async (e: FormEvent) => { e.preventDefault(); setError(''); try { setMsg((await api('/api/auth/password/forgot', { body: { email } })).message) } catch (x: any) { setError(x.message) } }
  return (
    <div className="narrow"><form className="card" onSubmit={go}>
      <h2>Reset your password</h2>
      <label htmlFor="e">Email</label><input id="e" type="email" value={email} onChange={e => setEmail(e.target.value)} required />
      <Err e={error} />{msg && <div className="okbox">{msg} In this demo, find the link in the <Link to="/dev/inbox">dev inbox</Link>.</div>}
      <button className="primary mt">Send reset link</button>
    </form></div>
  )
}

export function Reset() {
  const [q] = useSearchParams()
  const [pw, setPw] = useState('')
  const [done, setDone] = useState(false)
  const [error, setError] = useState('')
  const go = async (e: FormEvent) => { e.preventDefault(); setError(''); try { await api('/api/auth/password/reset', { body: { token: q.get('token'), password: pw } }); setDone(true) } catch (x: any) { setError(x.message) } }
  return (
    <div className="narrow"><form className="card" onSubmit={go}>
      <h2>Choose a new password</h2>
      {done ? <div className="okbox">Password changed. All other sessions were signed out. <Link to="/login">Sign in</Link></div> : (<>
        <label htmlFor="p">New password (at least 12 characters)</label><input id="p" type="password" autoComplete="new-password" value={pw} onChange={e => setPw(e.target.value)} required />
        <Err e={error} /><button className="primary mt">Change password</button></>)}
    </form></div>
  )
}
