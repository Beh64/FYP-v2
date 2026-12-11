import { useState } from 'react'
import { Route, Routes } from 'react-router-dom'
import { api, money, when } from '../api'
import { Err, No, Ok, Pill, useLoad, useMfa, usePoll } from '../ui'
import { Shell } from './Layout'

export function Analyst() {
  const [status, setStatus] = useState('OPEN')
  const [sort, setSort] = useState('score')
  const { data, error, reload } = useLoad<any[]>(`/api/backoffice/reviews?status=${status}&sort=${sort}`)
  const [sel, setSel] = useState<any>(null)
  const [reason, setReason] = useState('')
  const [err, setErr] = useState('')
  const [done, setDone] = useState('')
  usePoll(reload, 6000)
  const decide = async (approve: boolean) => {
    setErr('')
    try { const r = await api(`/api/backoffice/reviews/${sel.case_id}/decision`, { body: { approve, reason } }); setDone(`${sel.payment_id}: ${approve ? 'approved' : 'rejected'}. The payment is now ${r.status}.`); setSel(null); setReason(''); reload() } catch (x: any) { setErr(x.message) }
  }
  return (
    <div className="content" style={{ maxWidth: 1250, margin: '0 auto' }}>
      <div className="between"><h2>Fraud analyst review console</h2>
        <div className="gap"><select style={{ width: 130 }} value={status} onChange={e => setStatus(e.target.value)} aria-label="Case status"><option value="OPEN">Open</option><option value="APPROVED">Approved</option><option value="REJECTED">Rejected</option><option value="EXPIRED">Expired</option></select>
          <select style={{ width: 170 }} value={sort} onChange={e => setSort(e.target.value)} aria-label="Sort"><option value="score">Sort by score</option><option value="amount">Sort by amount</option></select></div></div>
      <Err e={error} />{done && <div className="okbox">{done}</div>}
      <div className="card"><h3>{status === 'OPEN' ? 'Held payments' : 'Decided cases'}</h3>
        <table><thead><tr><th>Payment</th><th>Merchant</th><th>Amount</th><th>Card</th><th>Score</th><th>Why it was flagged</th><th>Same card</th></tr></thead>
          <tbody>{data?.map(c => <tr key={c.case_id} className={'click' + (sel?.case_id === c.case_id ? ' sel' : '')} onClick={() => status === 'OPEN' && setSel(c)}>
            <td>{c.payment_id}</td><td>{c.merchant}</td><td>{money(c.amount_cents)}</td><td>{c.card}</td><td><b>{c.score}</b></td><td>{c.reasons.join('; ')}{c.decision_reason && <div className="small">Decision: {c.decision_reason}</div>}</td><td>{c.same_card}</td></tr>)}
            {data?.length === 0 && <tr><td colSpan={7} className="small">Nothing here.</td></tr>}</tbody></table></div>
      {sel && <div className="card"><h3>{sel.payment_id}: decision</h3>
        <p className="small">{sel.merchant} · {money(sel.amount_cents)} · {sel.card} · score {sel.score}</p>
        <label htmlFor="rs">Reason (required)</label><textarea id="rs" style={{ fontFamily: 'inherit', fontSize: 14 }} value={reason} onChange={e => setReason(e.target.value)} placeholder="Why are you approving or rejecting this payment?" />
        <Err e={err} />
        <div className="gap mt"><button className="primary" disabled={reason.trim().length < 5} onClick={() => decide(true)}>Approve (release)</button><button className="danger" disabled={reason.trim().length < 5} onClick={() => decide(false)}>Reject (block)</button><button onClick={() => setSel(null)}>Cancel</button></div>
        <p className="small">The decision is written to the audit log before the payment moves.</p></div>}
    </div>
  )
}

const ADMIN: [string, string][] = [['/admin', 'Merchants'], ['/admin/users', 'Users'], ['/admin/audit', 'Audit log'], ['/admin/keys', 'Keys'], ['/admin/rules', 'Fraud defaults'], ['/admin/health', 'System health']]

export function Admin() {
  return (
    <Shell items={ADMIN}>
      <Routes><Route index element={<Merchants />} /><Route path="users" element={<Users />} /><Route path="audit" element={<Audit />} />
        <Route path="keys" element={<Keys />} /><Route path="rules" element={<Defaults />} /><Route path="health" element={<Health />} /></Routes>
    </Shell>
  )
}

function Merchants() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any[]>('/api/backoffice/merchants')
  const [err, setErr] = useState('')
  const act = async (id: string, action: string) => { setErr(''); try { const c = await ask(`${action} this merchant.`); if (!c) return; await api(`/api/backoffice/merchants/${id}/action`, { body: { action, mfa_code: c } }); reload() } catch (x: any) { setErr(x.message) } }
  const chk = (c: any) => Object.entries(c).map(([k, v]) => <span key={k} style={{ marginRight: 12 }}>{v === true || v === 'clear' || v === 'matched' ? <Ok /> : <b>!</b>} {k.replace(/_/g, ' ')}</span>)
  return (<><h2>Merchant applications (KYB)</h2><Err e={err || error} />
    <div className="card"><table><thead><tr><th>Merchant</th><th>UEN</th><th>Submitted</th><th>Checks</th><th>Status</th><th></th></tr></thead>
      <tbody>{data?.map(m => <tr key={m.id}><td>{m.name}</td><td>{m.uen}</td><td>{m.submitted}</td><td className="small">{chk(m.checks)}</td><td><Pill s={m.status} /></td>
        <td className="gap">{m.status === 'PENDING' && <><button className="primary" onClick={() => act(m.id, 'approve')}>Approve</button><button onClick={() => act(m.id, 'reject')}>Reject</button></>}
          {m.status === 'ACTIVE' && <button onClick={() => act(m.id, 'suspend')}>Suspend</button>}{m.status === 'SUSPENDED' && <button onClick={() => act(m.id, 'reinstate')}>Reinstate</button>}</td></tr>)}</tbody></table>
      <p className="small">All admin actions need a fresh authenticator code and are written to the audit log.</p></div></>)
}

function Users() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any[]>('/api/backoffice/users')
  const [err, setErr] = useState('')
  const set = async (id: string, status: string) => { setErr(''); try { const c = await ask(`Set this user to ${status}.`); if (!c) return; await api(`/api/backoffice/users/${id}/status`, { body: { status, mfa_code: c } }); reload() } catch (x: any) { setErr(x.message) } }
  const resetMfa = async (id: string, name: string) => { setErr(''); try { const c = await ask(`Remove the authenticator of ${name}. They sign in with their password and set up a new one.`); if (!c) return; await api(`/api/backoffice/users/${id}/reset-mfa`, { body: { mfa_code: c } }); reload() } catch (x: any) { setErr(x.message) } }
  return (<><h2>Users</h2><Err e={err || error} /><div className="card"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>MFA</th><th>Status</th><th></th></tr></thead>
    <tbody>{data?.map(u => <tr key={u.id}><td>{u.name}</td><td>{u.email}</td><td>{u.role}</td><td>{u.mfa ? <Ok /> : <No />}</td><td><Pill s={u.status} /></td>
      <td className="gap">{u.status === 'ACTIVE' ? <button onClick={() => set(u.id, 'DISABLED')}>Disable</button> : <button onClick={() => set(u.id, 'ACTIVE')}>Enable</button>}
        {u.mfa && <button onClick={() => resetMfa(u.id, u.name)}>Reset MFA</button>}</td></tr>)}</tbody></table></div></>)
}

function Audit() {
  const [q, setQ] = useState('')
  const { data, error, reload } = useLoad<any[]>(`/api/backoffice/audit?q=${encodeURIComponent(q)}`)
  const [v, setV] = useState<any>(null)
  usePoll(reload, 8000)
  return (<><h2>Audit log</h2><Err e={error} />
    <div className="gap" style={{ marginBottom: 12 }}><input style={{ width: 280 }} placeholder="Search actor, action or target" value={q} onChange={e => setQ(e.target.value)} aria-label="Search audit log" />
      <button className="primary" onClick={async () => setV(await api('/api/backoffice/audit/verify', { body: {} }))}><Ok /> Verify chain</button></div>
    {v && <div className={v.ok ? 'okbox' : 'err'}>{v.ok ? `Chain verified: ${v.entries.toLocaleString()} entries, no gaps. Every row's hash covers the row before it.` : `Chain broken at entry ${v.broken_at}: ${v.reason}.`}</div>}
    <div className="card"><table style={{ fontSize: 12 }}><thead><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>Event</th><th>Target</th><th>prev_hash</th><th>hash</th></tr></thead>
      <tbody>{data?.map(e => <tr key={e.seq}><td>{e.seq}</td><td>{e.ts.replace('T', ' ')}</td><td>{e.actor}</td><td>{e.action}</td><td>{e.target}</td><td className="mono">{e.prev_hash.slice(0, 6)}…{e.prev_hash.slice(-2)}</td><td className="mono">{e.hash.slice(0, 6)}…{e.hash.slice(-2)}</td></tr>)}</tbody></table></div></>)
}

function Keys() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any[]>('/api/backoffice/keys')
  const [err, setErr] = useState('')
  const [ok, setOk] = useState('')
  const run = async (path: string, body: any, why: string) => { setErr(''); setOk(''); try { const c = await ask(why); if (!c) return; const r = await api(path, { body: { ...body, mfa_code: c } }); setOk(r.version ? `New key version ${r.version} is active.` : 'Done.'); reload() } catch (x: any) { setErr(x.message) } }
  const names: any = { RECEIPT_SIGNING: 'Receipt signing (Ed25519)', MASTER: 'Vault master key (KEK, wraps card data keys)' }
  const purposes = ['RECEIPT_SIGNING', 'MASTER']
  return (<><h2>Keys</h2><Err e={err || error} />{ok && <div className="okbox">{ok}</div>}
    {purposes.map(p => <div className="card" key={p}><div className="between"><h3>{names[p]}</h3><button onClick={() => run('/api/backoffice/keys/rotate', { purpose: p }, `Rotate: ${names[p]}`)}>Rotate</button></div>
      <table><thead><tr><th>Version</th><th>Status</th><th>Created</th><th>Revoked</th><th></th></tr></thead><tbody>{data?.filter(k => k.purpose === p).map(k => <tr key={k.version}><td>{k.version}</td><td><Pill s={k.status} /></td><td>{when(k.created_at)}</td><td>{k.revoked_at ? when(k.revoked_at) : ''}</td>
        <td>{k.status !== 'REVOKED' && <button onClick={() => run('/api/backoffice/keys/revoke', { purpose: p, version: k.version }, `Revoke ${names[p]} ${k.version}.`)}>Revoke</button>}</td></tr>)}</tbody></table></div>)}
    <p className="small">Rotation makes a new active version and keeps older ones for checking. Revoking an active key also makes a new one. Receipts signed by a revoked key are reported as not genuine. The key that signs calls between SPG's own services is a deployment secret (SERVICE_KEY), changed by setting a new value and restarting.</p></>)
}

function Defaults() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any>('/api/backoffice/default-rules')
  const [err, setErr] = useState('')
  const [edit, setEdit] = useState<any>({})
  const save = async (r: any) => { setErr(''); try { const c = await ask(`Change the default rule “${r.name}” for every merchant.`); if (!c) return; const e = edit[r.id] ?? {}; await api(`/api/backoffice/default-rules/${r.id}`, { body: { value: Number(e.value ?? r.value), points: Number(e.points ?? r.points), status: e.status ?? r.status, mfa_code: c } }); setEdit({}); reload() } catch (x: any) { setErr(x.message) } }
  const set = (id: string, k: string, v: any) => setEdit({ ...edit, [id]: { ...edit[id], [k]: v } })
  return (<><h2>Fraud defaults</h2><Err e={err || error} /><div className="card"><table><thead><tr><th>Rule</th><th>Condition</th><th>Value</th><th>Points</th><th>Status</th><th>Version</th><th></th></tr></thead>
    <tbody>{data?.rules.map((r: any) => <tr key={r.id}><td>{r.name}</td><td className="small">{data.fields[r.field]} {r.op}</td>
      <td><input style={{ width: 100 }} defaultValue={r.value} onChange={e => set(r.id, 'value', e.target.value)} aria-label={`${r.name} value`} /></td>
      <td><input style={{ width: 70 }} defaultValue={r.points} onChange={e => set(r.id, 'points', e.target.value)} aria-label={`${r.name} points`} /></td>
      <td><select style={{ width: 90 }} defaultValue={r.status} onChange={e => set(r.id, 'status', e.target.value)} aria-label={`${r.name} status`}><option>ACTIVE</option><option>OFF</option></select></td><td>v{r.version}</td>
      <td><button onClick={() => save(r)}>Save (MFA)</button></td></tr>)}</tbody></table></div></>)
}

function Health() {
  const { data, error, reload } = useLoad<any>('/api/backoffice/health')
  usePoll(reload, 4000)
  const k = (l: string, v: any) => <div className="kpi" key={l}><div className="k">{l}</div><div className="v">{v}</div></div>
  return (<><h2>System health</h2><Err e={error} />{data && <div className="kpis">{k('API p95 latency', data.api_p95_ms + ' ms')}{k('Fraud scoring p95', data.fraud_p95_ms + ' ms')}{k('Webhook backlog', data.webhook_backlog)}{k('Payments in UNKNOWN', data.unknown_payments)}{k('Failed logins (24 h)', data.failed_logins_24h)}{k('API uptime', data.uptime_minutes + ' min')}</div>}
    <p className="small">Latency figures cover the most recent requests handled by this API process.</p></>)
}
