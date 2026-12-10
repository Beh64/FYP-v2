import { useState } from 'react'
import { Link, Route, Routes, useNavigate } from 'react-router-dom'
import { api, money, when } from '../api'
import { Err, No, Ok, Pill, useLoad } from '../ui'
import { useAuth } from '../App'
import { Shell } from './Layout'
import { Security, Sessions } from './Account'

const NAV: [string, string][] = [['/customer', 'Payments'], ['/customer/receipts', 'Receipts'], ['/customer/cards', 'Saved cards'], ['/customer/security', 'Security'], ['/customer/sessions', 'Sessions & devices']]

export default function Customer() {
  return (
    <Shell items={NAV}>
      <Routes>
        <Route index element={<Payments />} />
        <Route path="receipts" element={<Receipts />} />
        <Route path="cards" element={<Cards />} />
        <Route path="security" element={<Security />} />
        <Route path="sessions" element={<Sessions />} />
      </Routes>
    </Shell>
  )
}

function Payments() {
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const { data, error, reload } = useLoad<any[]>(`/api/customer/payments?q=${encodeURIComponent(q)}&status=${status}`)
  const sec = useLoad<any>('/api/customer/security')
  const [report, setReport] = useState<any>(null)
  const [note, setNote] = useState('')
  const [msg, setMsg] = useState('')
  const nav = useNavigate()
  const send = async () => { const r = await api(`/api/customer/payments/${report.id}/report`, { body: { note } }); setMsg(`Thanks. We told the merchant${r.saved_cards_removed ? ' and removed the saved card used for it' : ''}.`); setReport(null); setNote('') ; reload() }
  const { user } = useAuth()
  const [sent, setSent] = useState(false)
  return (<>
    <h2>My payments</h2>
    {user && user.email_verified === false && <div className="warn">Confirm your email address ({user.email}) to see payments you made as a guest with it. {sent ? 'We sent a new link.' : <button className="link" onClick={async () => { await api('/api/auth/verify-email/resend', { body: {} }); setSent(true) }}>Send the link again</button>}</div>}
    <div className="gap" style={{ marginBottom: 12 }}>
      <input style={{ flex: 1, minWidth: 220 }} placeholder="Search merchant or reference" value={q} onChange={e => setQ(e.target.value)} aria-label="Search" />
      <select style={{ width: 170 }} value={status} onChange={e => setStatus(e.target.value)} aria-label="Status filter"><option value="">All statuses</option>{['SUCCEEDED', 'HELD', 'FAILED', 'BLOCKED', 'REFUNDED', 'UNKNOWN'].map(s => <option key={s}>{s}</option>)}</select>
    </div>
    <Err e={error} />{msg && <div className="okbox">{msg}</div>}
    <div className="card"><table>
      <thead><tr><th>Date</th><th>Merchant</th><th>Amount</th><th>Card</th><th>Status</th><th>Receipt</th><th></th></tr></thead>
      <tbody>{data?.map(p => <tr key={p.id}><td>{when(p.date)}</td><td>{p.merchant}</td><td>{money(p.amount_cents)}</td><td>{p.card}</td><td><Pill s={p.status} /></td>
        <td>{p.receipt ? <><a href={`/api/customer/receipts/${p.receipt}/pdf`}>PDF</a> · <Ok /> signed</> : '—'}</td>
        <td><button className="link" onClick={() => setReport(p)}>Report</button></td></tr>)}
        {data?.length === 0 && <tr><td colSpan={7} className="small">No payments yet. Payments made with your email address show up here.</td></tr>}</tbody>
    </table></div>
    {report && <div className="card"><h3>Report payment {report.id}</h3><p className="small">We will alert the merchant and remove any saved card you used for this payment.</p>
      <input placeholder="What looks wrong? (optional)" value={note} onChange={e => setNote(e.target.value)} /><div className="gap mt"><button className="danger" onClick={send}>Send report</button><button onClick={() => setReport(null)}>Cancel</button></div></div>}
    <div className="row">
      <div className="card"><h3>Security status</h3>
        <p>{sec.data?.totp ? <><Ok /> Authenticator app on</> : <><No /> No authenticator</>} · {sec.data?.recovery_left ?? 0} recovery codes left<br /><span className="small">Passkey: {sec.data?.passkey}</span></p>
        <button onClick={() => nav('/customer/security')}>Manage security</button></div>
      <div className="card"><h3>Something wrong?</h3><p className="small">Report a payment you do not recognise with the Report link in the table.</p></div>
    </div>
  </>)
}

function Receipts() {
  const { data, error } = useLoad<any[]>('/api/customer/payments')
  return (<><h2>Receipts</h2><Err e={error} />
    <div className="card"><table><thead><tr><th>Receipt</th><th>Date</th><th>Merchant</th><th>Amount</th><th></th></tr></thead>
      <tbody>{data?.filter(p => p.receipt).map(p => <tr key={p.id}><td>{p.receipt}</td><td>{when(p.date)}</td><td>{p.merchant}</td><td>{money(p.amount_cents)}</td>
        <td><a href={`/api/customer/receipts/${p.receipt}/pdf`}>Download PDF</a> · <Link to="/verify" onClick={async () => sessionStorage.setItem('spg-verify', JSON.stringify(await api(`/api/customer/receipts/${p.receipt}`)))}>Verify</Link></td></tr>)}</tbody></table></div></>)
}

function Cards() {
  const { data, error, reload } = useLoad<any[]>('/api/customer/cards')
  return (<><h2>Saved cards</h2><Err e={error} />
    <div className="card">{data?.length ? <table><thead><tr><th>Card</th><th>Expires</th><th></th></tr></thead><tbody>{data.map(c => <tr key={c.id}><td>{c.brand} •••• {c.last4}</td><td>{c.exp}</td>
      <td><button onClick={async () => { await api(`/api/customer/cards/${c.id}`, { method: 'DELETE' }); reload() }}>Remove</button></td></tr>)}</tbody></table>
      : <p className="small">No saved cards. Tick “Save this card” at checkout while signed in. Only a vault token is kept: SPG never stores the card number.</p>}</div></>)
}
