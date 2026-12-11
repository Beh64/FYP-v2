import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { when } from '../api'
import { useAuth, homeFor } from '../App'
import { Err, useLoad, usePoll } from '../ui'

export function Home() {
  const { user } = useAuth()
  return (
    <div className="hero">
      <h1>SPG · Secure Payment Gateway</h1>
      <p>A university project: an online payment gateway for small merchants, with a hosted checkout, card tokenisation in a separate vault, fraud scoring with step-up checks, signed receipts and a tamper-evident audit log. Everything here is a sandbox: no real money moves.</p>
      <div className="row">
        <div className="card"><h3>Shoppers</h3><p className="small">Try a purchase in the demo store, then see the payment under My payments.</p><a className="btn primary" href="http://localhost:8003">Open the demo store</a></div>
        <div className="card"><h3>Merchants</h3><p className="small">Dashboard, API keys, webhooks and fraud rules.</p>{user ? <Link className="btn primary" to={homeFor(user.role)}>Go to my dashboard</Link> : <Link className="btn primary" to="/register">Create a merchant account</Link>}</div>
        <div className="card"><h3>Anyone</h3><p className="small">Check that a receipt really came from SPG.</p><Link className="btn" to="/verify">Verify a receipt</Link></div>
      </div>
      <div className="card"><h3>Demo accounts</h3><p className="small">The README lists the demo emails, the shared password and the authenticator keys for the analyst, administrator, merchant and customer. Outgoing email appears in the <Link to="/dev/inbox">dev inbox</Link>.</p></div>
    </div>
  )
}

export function DevInbox() {
  const { data, error, reload } = useLoad<any[]>('/api/dev/emails')
  usePoll(reload, 3000)
  return (
    <div className="narrow" style={{ maxWidth: 860 }}>
      <h2>Dev inbox</h2><p className="small">Stands in for Mailpit when SPG runs without Docker. In Docker Compose, open Mailpit on port 8025 instead.</p><Err e={error} />
      {data?.map(e => <div className="card" key={e.id}><div className="between"><b>{e.subject}</b><span className="small">{when(e.at)}</span></div><div className="small">To: {e.to}</div><pre style={{ whiteSpace: 'pre-wrap', margin: '8px 0 0', font: 'inherit' }}>{e.body}</pre></div>)}
      {data?.length === 0 && <div className="card small">No emails yet.</div>}
    </div>
  )
}

export function VerifyEmail() {
  const [q] = useSearchParams()
  const { refresh } = useAuth()
  const [state, setState] = useState<'wait' | 'ok' | string>('wait')
  useEffect(() => { api('/api/auth/verify-email', { body: { token: q.get('token') } }).then(() => { setState('ok'); refresh() }).catch(e => setState(e.message)) }, [])
  return (
    <div className="narrow"><div className="card"><h2>Confirm your email</h2>
      {state === 'wait' && <p>Checking the link…</p>}
      {state === 'ok' && <div className="okbox">Your email address is confirmed. Payments you made as a guest with this address now appear in your portal. <Link to="/">Continue</Link></div>}
      {state !== 'wait' && state !== 'ok' && <Err e={state} />}
    </div></div>
  )
}

export function Privacy() {
  return (
    <div className="narrow">
      <h2>Privacy notice</h2>
      <p className="small">Version 2026-12 (sandbox). SPG is a university project. Use only the published test cards and made-up details: nothing here is a real payment.</p>
      <div className="card"><h3>What SPG collects</h3>
        <ul>
          <li><b>Account:</b> name, email address, a password hash (Argon2id, never the password), an authenticator secret (stored encrypted) and recovery codes (stored hashed).</li>
          <li><b>Payments:</b> amount, merchant, order reference, status, the email address you give at checkout, the card brand, last four digits and country, and a card fingerprint (a keyed hash, used to spot the same card again). The card number and expiry are kept only in a separate vault, the number encrypted; the card number is never shown or logged.</li>
          <li><b>Security records:</b> your IP address, browser name and sign-in times (to list your sessions and spot fraud), and an audit log of important actions.</li>
        </ul></div>
      <div className="card"><h3>Why</h3>
        <p>To take and protect the payment, send receipts and verification codes, score each payment for fraud, and keep an accountable record. SPG does not sell data or use it for advertising.</p></div>
      <div className="card"><h3>Who sees it</h3>
        <p>The merchant you pay sees the payment and your email address but never the card number. Fraud analysts see held payments with the card masked. Administrators see accounts and the audit log. The simulated bank sees the card number only to answer the authorisation.</p></div>
      <div className="card"><h3>How long it is kept</h3>
        <p>Retention limits are not built yet (they are planned). Sandbox data stays until the system is reset.</p></div>
      <div className="card"><h3>Your rights</h3>
        <p>Under the PDPA you can ask to see or correct your data and to withdraw consent. Contact the project team at the address on the project website, https://fyp26s435.wordpress.com/.</p></div>
    </div>
  )
}
