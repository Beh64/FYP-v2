import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api, money } from '../api'
import { CodeBoxes, Countdown, Err, Pill, usePoll } from '../ui'
import { TEST_CARDS } from '../testCards'

const FINAL = ['SUCCEEDED', 'FAILED', 'BLOCKED', 'EXPIRED', 'REFUNDED']

export default function Checkout() {
  const { id } = useParams()
  const [q] = useSearchParams()
  const t = q.get('t') ?? ''
  const [co, setCo] = useState<any>(null)
  const [error, setError] = useState('')
  const base = `/api/checkout/${id}`

  const load = () => api(`${base}?t=${encodeURIComponent(t)}`).then(setCo).catch(e => setError(e.message))
  useEffect(() => { load() }, [])
  const active = co && ['PENDING_QR', 'PROCESSING', 'UNKNOWN', 'HELD'].includes(co.status)
  usePoll(load, 2500, !!active)

  if (error && !co) return <div className="checkout"><div className="card"><h2>This checkout link cannot be used</h2><Err e={error} /></div></div>
  if (!co) return <div className="checkout">Loading…</div>

  return (
    <div className="checkout">
      <div className="hdr" style={{ borderRadius: 8, marginBottom: 14 }}>
        <span className="logo">SPG</span><b>Secure Checkout</b>
        <div className="right" style={{ marginLeft: 'auto' }}>{co.cancel_url && !FINAL.includes(co.status) && <a href={co.cancel_url}>Cancel</a>}</div>
      </div>
      <div className="card between">
        <div><div className="small">Pay {co.merchant}{co.order_ref ? ` · order ${co.order_ref}` : ''}</div><div className="big-amount">{money(co.amount_cents)}</div></div>
        <Pill s="ok" text={`Secure checkout · ${co.currency}`} />
      </div>
      {co.status === 'CREATED' && <PayForm co={co} base={base} t={t} onUpdate={setCo} />}
      {co.status === 'PENDING_STEPUP' && <StepUp co={co} base={base} t={t} onUpdate={setCo} />}
      {co.status === 'PENDING_QR' && <QrPanel co={co} base={base} t={t} onUpdate={setCo} />}
      {co.status === 'PROCESSING' && <div className="card"><h3>Processing your payment…</h3><p className="small">Please do not close this page.</p></div>}
      {['SUCCEEDED', 'FAILED', 'BLOCKED', 'HELD', 'UNKNOWN', 'EXPIRED', 'REFUNDED'].includes(co.status) && <Outcome co={co} base={base} t={t} />}
    </div>
  )
}

function PayForm({ co, base, t, onUpdate }: any) {
  const [email, setEmail] = useState(co.email || '')
  const [tab, setTab] = useState<'CARD' | 'QR'>('CARD')
  const [saved, setSaved] = useState<string>(co.saved_cards[0]?.id ?? 'new')
  const [save, setSave] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const frame = useRef<HTMLIFrameElement>(null)
  const pending = useRef<{ ok: (v: any) => void; no: (m: string) => void } | null>(null)
  const vaultOrigin = new URL(co.vault_url).origin

  useEffect(() => {
    const on = (e: MessageEvent) => {
      if (e.origin !== vaultOrigin || !pending.current) return
      if (e.data?.type === 'spg-card-token') pending.current.ok(e.data)
      if (e.data?.type === 'spg-card-error') pending.current.no(e.data.message || 'Card not accepted')
    }
    window.addEventListener('message', on)
    return () => window.removeEventListener('message', on)
  }, [])

  const tokenise = () => new Promise<any>((ok, no) => {
    pending.current = { ok, no }
    frame.current?.contentWindow?.postMessage({ type: 'spg-tokenise' }, vaultOrigin)
    setTimeout(() => no('The card form did not answer. Check the card details.'), 15000)
  })

  const pay = async () => {
    setError(''); setBusy(true)
    try {
      let body: any = { t, email, method: tab }
      if (tab === 'CARD') {
        if (saved !== 'new' && co.saved_cards.length) body.saved_card_id = saved
        else body.card_token = (await tokenise()).token
        body.save_card = save
      }
      onUpdate(await api(`${base}/pay`, { body }))
    } catch (x: any) { setError(typeof x === 'string' ? x : x.message) } finally { setBusy(false) }
  }

  return (
    <div className="card">
      <label htmlFor="email">Email for your receipt and verification code</label>
      <input id="email" type="email" style={{ maxWidth: 340 }} value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" />
      <div className="tabs"><button className={tab === 'CARD' ? 'on' : ''} onClick={() => setTab('CARD')}>Card</button><button className={tab === 'QR' ? 'on' : ''} onClick={() => setTab('QR')}>Pay by QR</button></div>
      {tab === 'CARD' ? (<>
        {co.saved_cards.length > 0 && (<div className="mt">
          {co.saved_cards.map((c: any) => <div className="inline" key={c.id}><input type="radio" id={c.id} checked={saved === c.id} onChange={() => setSaved(c.id)} /><label htmlFor={c.id}>{c.label} (expires {c.exp})</label></div>)}
          <div className="inline"><input type="radio" id="newcard" checked={saved === 'new'} onChange={() => setSaved('new')} /><label htmlFor="newcard">Use a new card</label></div>
        </div>)}
        {(saved === 'new' || !co.saved_cards.length) && (<>
          <p className="small">The card box comes from spg-vault, a different origin. Your card number goes straight to the vault; this page and spg-api only receive a token.</p>
          <div className="frame"><iframe ref={frame} title="Card details" src={`${co.vault_url}/vault/fields?origin=${encodeURIComponent(location.origin)}`} /></div>
          {co.user?.role === 'CUSTOMER' && <div className="inline"><input id="sv" type="checkbox" checked={save} onChange={e => setSave(e.target.checked)} /><label htmlFor="sv">Save this card to my account</label></div>}
          <p className="small">Sandbox: only the published test cards below work. Use any future expiry (for example 12/30) and any 3-digit code (4 digits for American Express).</p>
          <details className="small"><summary>Show the test cards</summary>
            <table><thead><tr><th>Card number</th><th>Type</th><th>What happens</th></tr></thead>
              <tbody>{TEST_CARDS.map(([n, ty, res]) => <tr key={n}><td className="mono" style={{ whiteSpace: 'nowrap', wordBreak: 'normal' }}>{n}</td><td>{ty}</td><td>{res}</td></tr>)}</tbody></table>
          </details>
        </>)}
      </>) : (<p className="small">You will get a QR code. Scan it with your phone camera or open the simulated bank page. This is a simulated payment: no real money moves.</p>)}
      <Err e={error} />
      <p className="small mt">By paying you agree that SPG uses your details as described in the <Link to="/privacy" target="_blank">privacy notice</Link>.</p>
      <button className="primary big mt" onClick={pay} disabled={busy || !email}>{busy ? 'Working…' : tab === 'QR' ? 'Show QR code' : `Pay ${money(co.amount_cents)}`}</button>
    </div>
  )
}

function StepUp({ co, base, t, onUpdate }: any) {
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const s = co.stepup
  const go = async () => {
    setError(''); setNote('')
    try {
      const r = await api(`${base}/stepup`, { body: { t, code } }); onUpdate(r)
      if (r.status === 'PENDING_STEPUP') { setError('That code is not correct.'); setCode('') }
    } catch (x: any) { setError(x.message) }
  }
  const resend = async () => { try { onUpdate(await api(`${base}/stepup/resend`, { body: { t } })); setNote('A new code was sent.') } catch (x: any) { setError(x.message) } }
  return (
    <div className="card" style={{ textAlign: 'center', padding: 28 }}>
      <h2>Additional verification required</h2>
      <p className="small" style={{ maxWidth: 520, margin: '8px auto' }}>This payment needs an extra check to keep your account safe.{' '}
        {s.kind === 'EMAIL' ? <>We sent a 6-digit code to <b>{s.email}</b>.</> : <>Enter the next 6-digit code from your authenticator app.</>}</p>
      <CodeBoxes value={code} onChange={setCode} />
      <p className="small">Code valid for <Countdown seconds={s.expires_in} /> · {s.tries_left} {s.tries_left === 1 ? 'try' : 'tries'} left</p>
      <Err e={error} />{note && <div className="okbox">{note}</div>}
      <button className="primary" style={{ padding: '9px 36px' }} disabled={code.length !== 6} onClick={go}>Verify and pay</button>
      <p className="small mt">{s.kind === 'EMAIL' && <><button className="link" onClick={resend}>Resend code</button> · </>}<button className="link" onClick={async () => onUpdate(await api(`${base}/cancel`, { body: { t } }))}>Cancel payment</button></p>
      {co.stepup && <p className="small">Demo: the email is in the <Link to="/dev/inbox" target="_blank">dev inbox</Link>.</p>}
    </div>
  )
}

function QrPanel({ co, base, t, onUpdate }: any) {
  const q = co.qr
  const [error, setError] = useState('')
  if (!q) return (
    <div className="card"><h3>This QR code has expired</h3>
      <p className="small">A QR code works for 5 minutes. Your payment is still open: get a new code to continue.</p>
      <Err e={error} />
      <button className="primary" onClick={async () => { try { onUpdate(await api(`${base}/qr/refresh`, { body: { t } })) } catch (x: any) { setError(x.message) } }}>Get a new QR code</button>
    </div>
  )
  return (
    <div className="card">
      <h3>Scan to pay</h3>
      <p className="small">Scan with your phone camera or a banking app. This is a simulated payment: no real money moves.</p>
      <div className="qrbox">
        <div dangerouslySetInnerHTML={{ __html: q.svg }} aria-label="QR code" />
        <div style={{ flex: 1, minWidth: 240 }}>
          <div>QR code expires in <Countdown seconds={q.expires_in} /> &nbsp; <button onClick={async () => { try { onUpdate(await api(`${base}/qr/refresh`, { body: { t } })) } catch (x: any) { setError(x.message) } }}>Refresh code</button></div>
          <p className="small mt">The code holds a link with a one-time token:</p>
          <div className="mono" style={{ background: '#374151', color: '#fff', padding: '8px 10px', borderRadius: 4 }}>{q.url}</div>
          <p className="mt"><a className="btn" href={q.url} target="_blank" rel="noreferrer">Open the simulated bank page</a></p>
          <p className="small">Waiting for the bank to confirm…</p>
          <Err e={error} />
        </div>
      </div>
    </div>
  )
}

// Drawn as SVG so the icon looks the same on every device (font glyphs are missing on some systems)
function OutcomeIcon({ kind }: { kind: 'ok' | 'no' | 'wait' }) {
  const c = kind === 'ok' ? '#166534' : kind === 'no' ? '#9b1c1c' : '#b45309'
  return (
    <svg width="46" height="46" viewBox="0 0 46 46" role="img" aria-label={kind === 'ok' ? 'success' : kind === 'no' ? 'failed' : 'waiting'} style={{ flex: 'none' }}>
      <circle cx="23" cy="23" r="20" fill="none" stroke={c} strokeWidth="3" />
      {kind === 'ok' && <path d="M13 24l7 7 13-14" fill="none" stroke={c} strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />}
      {kind === 'no' && <path d="M15 15l16 16M31 15L15 31" fill="none" stroke={c} strokeWidth="4" strokeLinecap="round" />}
      {kind === 'wait' && <path d="M23 12v12l8 5" fill="none" stroke={c} strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />}
    </svg>
  )
}

function Outcome({ co, base, t }: any) {
  const nav = useNavigate()
  const ok = co.status === 'SUCCEEDED' || co.status === 'REFUNDED'
  const icon = <OutcomeIcon kind={ok ? 'ok' : co.status === 'HELD' || co.status === 'UNKNOWN' ? 'wait' : 'no'} />
  const back = co.return_url ? co.return_url : null
  return (<>
    <div className="card">
      <div className="gap" style={{ gap: 16 }}>{icon}<div><h2 style={{ margin: 0 }}>{co.title}</h2><div className="small">{co.merchant}{co.order_ref ? ` · order ${co.order_ref}` : ''}</div></div></div>
      {co.message && <p>{co.message}</p>}
      <table className="mt"><tbody>
        <tr><th style={{ width: 170 }}>Amount</th><td><b>{money(co.amount_cents)}</b></td></tr>
        {co.card && <tr><th>Card</th><td>{co.card}</td></tr>}
        {co.auth_code && <tr><th>Authorisation code</th><td>{co.auth_code}</td></tr>}
        <tr><th>Status</th><td><Pill s={co.status} /></td></tr>
      </tbody></table>
      {co.status === 'FAILED' && <p className="small">Go back to the shop to try again with another card.</p>}
    </div>
    {co.receipt && (
      <div className="card">
        <h3>Signed receipt</h3>
        <div className="small">Receipt {co.receipt.number} · signed with Ed25519 · key ID {co.receipt.key_id}</div>
        <div className="mono" style={{ background: '#374151', color: '#fff', padding: '8px 10px', borderRadius: 4, margin: '8px 0' }}>{co.receipt.signature.slice(0, 64)}… (signature)</div>
        <div className="gap">
          <a className="btn" href={`${base}/receipt.pdf?t=${encodeURIComponent(t)}`}>Download PDF</a>
          <button onClick={() => { sessionStorage.setItem('spg-verify', JSON.stringify(co.receipt)); nav('/verify') }}>Verify this receipt</button>
          <span className="small">A copy was emailed to the address you gave.</span>
        </div>
      </div>
    )}
    {ok && !co.user && co.email && (
      <div className="card"><h3>Save time next time?</h3>
        <p className="small">Create an SPG account with {co.email}. This payment will appear in your portal once you confirm the address. You do not have to.</p>
        <Link className="btn" to={`/register?email=${encodeURIComponent(co.email)}`} target="_blank">Create an account</Link></div>
    )}
    {back && <p><a className="btn primary" href={back}>Back to {co.merchant}</a></p>}
  </>)
}
