import { useState } from 'react'
import { Route, Routes, useNavigate } from 'react-router-dom'
import { api, money, when } from '../api'
import { useAuth } from '../App'
import { Err, No, Ok, Pill, useLoad, useMfa, usePoll } from '../ui'
import { Shell } from './Layout'

const NAV: [string, string][] = [['/merchant', 'Overview'], ['/merchant/transactions', 'Transactions'], ['/merchant/fraud-rules', 'Fraud rules'], ['/merchant/api-keys', 'API keys'], ['/merchant/webhooks', 'Webhooks'], ['/merchant/team', 'Team']]

export default function Merchant() {
  const { user } = useAuth()
  return (
    <Shell items={NAV}>
      {user?.merchant?.status === 'PENDING' && <div className="info">Your business is waiting for approval. Sandbox keys work now; live keys need an approved account.</div>}
      <Routes>
        <Route index element={<Overview />} />
        <Route path="transactions" element={<Transactions />} />
        <Route path="fraud-rules" element={<Rules />} />
        <Route path="api-keys" element={<Keys />} />
        <Route path="webhooks" element={<Hooks />} />
        <Route path="team" element={<Team />} />
      </Routes>
    </Shell>
  )
}

function Detail({ id, onClose, onChange }: { id: string; onClose: () => void; onChange: () => void }) {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any>(`/api/merchant/transactions/${id}`)
  const [amt, setAmt] = useState('')
  const [err, setErr] = useState('')
  const refund = async () => {
    setErr('')
    let body: any = {}
    if (amt.trim()) {
      if (!/^\d+(\.\d{1,2})?$/.test(amt.trim())) { setErr('Enter the refund as a plain amount such as 5 or 5.50, without a currency sign.'); return }
      body = { amount_cents: Math.round(parseFloat(amt) * 100) }
    }
    const cents = body.amount_cents ?? data.amount_cents - data.refunded_cents
    try {
      if (data.refunded_cents + cents >= data.refund_mfa_cents) { const c = await ask(`Refund ${money(cents)}. Once refunds on a payment reach ${money(data.refund_mfa_cents)} in total, a fresh authenticator code is needed.`); if (!c) return; body.mfa_code = c }
      await api(`/api/merchant/transactions/${id}/refund`, { body }); setAmt(''); reload(); onChange()
    } catch (x: any) { setErr(x.message) }
  }
  if (!data) return <div className="card">{error || 'Loading…'}</div>
  return (
    <div className="card">
      <div className="between"><h3>{data.id} · {money(data.amount_cents)} <Pill s={data.status} /></h3><button onClick={onClose}>Close</button></div>
      <div className="small">{data.order_ref} · {data.card_label} · {data.email ?? 'no email'} · {when(data.time)}</div>
      <div className="row mt">
        <div><h3>Why this risk score {data.risk ?? '–'}</h3>{data.reasons.length ? <ul>{data.reasons.map((r: any) => <li key={r.rule_id}>{r.text}</li>)}</ul> : <p className="small">No rule fired.</p>}</div>
        <div><h3>History</h3><table><tbody>{data.events.map((e: any, i: number) => <tr key={i}><td className="small">{when(e.ts)}</td><td>{e.from ?? '·'} → <b>{e.to}</b></td><td className="small">{e.actor}</td></tr>)}</tbody></table></div>
      </div>
      {data.status === 'SUCCEEDED' && <div className="gap mt"><input style={{ width: 150 }} placeholder="Amount (blank = all)" value={amt} onChange={e => setAmt(e.target.value)} aria-label="Refund amount" /><button onClick={refund}>Refund</button><span className="small">Refunded so far: {money(data.refunded_cents)}</span></div>}
      <Err e={err} />
    </div>
  )
}

function Overview() {
  const nav = useNavigate()
  const { data, error, reload } = useLoad<any>('/api/merchant/overview')
  const [open, setOpen] = useState<string | null>(null)
  const [ledger, setLedger] = useState<any>(null)
  usePoll(reload, 5000)
  if (!data) return <Err e={error} />
  const k = data.kpis
  return (<>
    <div className="between"><h2>Overview · last {data.days} days</h2><Pill s={data.merchant.status} text={data.merchant.name} /></div>
    <div className="kpis">
      <div className="kpi"><div className="k">Volume</div><div className="v">{money(k.volume_cents)}</div></div>
      <div className="kpi"><div className="k">Payments</div><div className="v">{k.payments}</div></div>
      <div className="kpi"><div className="k">Held / Blocked</div><div className="v">{k.held} / {k.blocked}</div></div>
      <div className="kpi"><div className="k">Step-up rate</div><div className="v">{k.stepup_rate}%</div></div>
      <div className="kpi"><div className="k">Security score</div><div className="v">{k.security_score} / 100</div></div>
    </div>
    <div className="row">
      <div className="card" style={{ flex: 2, minWidth: 480 }}><h3>Recent transactions</h3>
        <table><thead><tr><th>Time</th><th>ID</th><th>Amount</th><th>Card</th><th>Risk</th><th>Status</th></tr></thead>
          <tbody>{data.recent.map((p: any) => <tr key={p.id} className="click" onClick={() => setOpen(p.id)}><td>{when(p.time)}</td><td>{p.id}</td><td>{money(p.amount_cents)}</td><td>{p.card_label}</td><td>{p.risk ?? '–'}</td><td><Pill s={p.status} /></td></tr>)}</tbody></table>
        <p className="small">Click a row to see the reasons behind its risk score.</p>
        <div className="gap mt"><button onClick={() => nav('/merchant/transactions')}>View all</button>
          <a className="btn" href="/api/merchant/transactions.csv">Export CSV (masked)</a>
          <button onClick={async () => setLedger(await api('/api/merchant/ledger/verify', { body: {} }))}><Ok /> Verify ledger</button></div>
        {ledger && <div className={ledger.ok ? 'okbox' : 'err'}>{ledger.ok ? `Chain verified: ${ledger.entries} entries, no gaps.` : `Broken at entry ${ledger.broken_at}: ${ledger.reason}`}</div>}
      </div>
      <div className="card"><h3>Security health</h3>{data.health.map((h: any, i: number) => <div key={i} style={{ margin: '6px 0' }}>{h.ok ? <Ok /> : <b>!</b>} {h.text}</div>)}</div>
    </div>
    {open && <Detail id={open} onClose={() => setOpen(null)} onChange={reload} />}
  </>)
}

function Transactions() {
  const [status, setStatus] = useState('')
  const [q, setQ] = useState('')
  const { data, error, reload } = useLoad<any[]>(`/api/merchant/transactions?status=${status}&q=${encodeURIComponent(q)}`)
  const [open, setOpen] = useState<string | null>(null)
  return (<>
    <h2>Transactions</h2>
    <div className="gap" style={{ marginBottom: 12 }}>
      <input style={{ flex: 1, minWidth: 200 }} placeholder="Search payment, order or email" value={q} onChange={e => setQ(e.target.value)} aria-label="Search" />
      <select style={{ width: 170 }} value={status} onChange={e => setStatus(e.target.value)} aria-label="Status"><option value="">All statuses</option>{['SUCCEEDED', 'HELD', 'BLOCKED', 'FAILED', 'UNKNOWN', 'PENDING_STEPUP', 'PENDING_QR', 'REFUNDED', 'EXPIRED'].map(s => <option key={s}>{s}</option>)}</select>
      <a className="btn" href="/api/merchant/transactions.csv">Export CSV (masked)</a>
    </div>
    <Err e={error} />
    <div className="card"><table><thead><tr><th>Time</th><th>ID</th><th>Order</th><th>Amount</th><th>Card</th><th>Risk</th><th>Status</th></tr></thead>
      <tbody>{data?.map(p => <tr key={p.id} className={'click' + (open === p.id ? ' sel' : '')} onClick={() => setOpen(p.id)}><td>{when(p.time)}</td><td>{p.id}</td><td>{p.order_ref}</td><td>{money(p.amount_cents)}</td><td>{p.card_label}</td><td>{p.risk ?? '–'}</td><td><Pill s={p.status} /></td></tr>)}</tbody></table></div>
    {open && <Detail id={open} onClose={() => setOpen(null)} onChange={reload} />}
  </>)
}

function Keys() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any[]>('/api/merchant/api-keys')
  const [name, setName] = useState('')
  const [mode, setMode] = useState('SANDBOX')
  const [secret, setSecret] = useState<any>(null)
  const [err, setErr] = useState('')
  const run = async (fn: (code?: string) => Promise<any>, needMfa: boolean, why: string) => {
    setErr('')
    try { let code: string | undefined; if (needMfa) { const c = await ask(why); if (!c) return; code = c } const r = await fn(code); if (r?.secret) setSecret(r); reload() } catch (x: any) { setErr(x.message) }
  }
  return (<>
    <h2>API keys</h2>
    <div className="card">
      <div className="gap"><input style={{ width: 220 }} placeholder="Key name" value={name} onChange={e => setName(e.target.value)} aria-label="Key name" />
        <select style={{ width: 140 }} value={mode} onChange={e => setMode(e.target.value)} aria-label="Mode"><option>SANDBOX</option><option>LIVE</option></select>
        <button className="primary" onClick={() => run(c => api('/api/merchant/api-keys', { body: { name, mode, mfa_code: c } }), mode === 'LIVE', 'Creating a live key.')}>+ Create key</button>
        <span className="small">Creating or revoking a live key asks for your authenticator code again.</span></div>
      <Err e={err || error} />
    </div>
    {secret && <div className="warn"><b>New key {secret.id}</b><div className="mono" style={{ fontSize: 14, margin: '6px 0' }}>{secret.secret}</div>{secret.note}</div>}
    <div className="card"><table><thead><tr><th>Name</th><th>Mode</th><th>Key ID</th><th>Created</th><th>Last used</th><th>Status</th><th></th></tr></thead>
      <tbody>{data?.map(k => <tr key={k.id}><td>{k.name}</td><td>{k.mode}</td><td className="mono">{k.id}</td><td>{when(k.created)}</td><td>{k.last_used ? when(k.last_used) : 'never'}</td><td><Pill s={k.status} /></td>
        <td>{k.status === 'ACTIVE' && <div className="gap"><button onClick={() => run(c => api(`/api/merchant/api-keys/${k.id}/rotate`, { body: { mfa_code: c } }), k.mode === 'LIVE', 'Rotating a live key.')}>Rotate</button>
          <button onClick={() => run(c => api(`/api/merchant/api-keys/${k.id}/revoke`, { body: { mfa_code: c } }), k.mode === 'LIVE', 'Revoking a live key.')}>Revoke</button></div>}</td></tr>)}</tbody></table></div>
    <div className="card"><h3>How requests are signed</h3>
      <p className="small">Send <b>SPG-Key</b> (the key ID), <b>SPG-Timestamp</b> (Unix seconds) and <b>SPG-Signature</b> = HMAC-SHA256(key, timestamp + "." + METHOD + "." + path-with-query + "." + body) as hex, where <b>key = SHA-256(secret)</b> as hex. SPG stores only that hash, never your secret. Requests older than 5 minutes are rejected, and an exact copy of a signed POST is refused. Add <b>Idempotency-Key</b> to make a retry safe.</p>
      <pre className="mono">POST /v1/payments {'{'}"amount_cents": 1290, "currency": "SGD", "order_ref": "ORD-1", "success_url": "…", "cancel_url": "…"{'}'}</pre></div>
  </>)
}

function Hooks() {
  const ask = useMfa()
  const eps = useLoad<any[]>('/api/merchant/webhooks')
  const log = useLoad<any[]>('/api/merchant/webhooks/deliveries')
  const [url, setUrl] = useState('')
  const [shown, setShown] = useState<any>(null)
  const [err, setErr] = useState('')
  usePoll(log.reload, 4000)
  const wrap = async (f: () => Promise<any>) => { setErr(''); try { await f() } catch (x: any) { setErr(x.message) } }
  return (<>
    <h2>Webhooks</h2>
    <div className="card"><div className="gap"><input style={{ flex: 1, minWidth: 260 }} placeholder="https://shop.example/spg/webhook" value={url} onChange={e => setUrl(e.target.value)} aria-label="Endpoint URL" />
      <button className="primary" onClick={() => wrap(async () => { const r = await api('/api/merchant/webhooks', { body: { url } }); setShown({ id: r.id, secret: r.secret }); setUrl(''); eps.reload() })}>Add endpoint</button></div><Err e={err} />
      <p className="small">Events are POSTed as JSON with <b>SPG-Signature: t=…,v1=…</b> where v1 = HMAC-SHA256(signing secret, t + "." + body). Failed deliveries are retried after 1 minute, 5 minutes, 30 minutes, 2 hours and 6 hours.</p></div>
    {shown && <div className="warn">Signing secret for {shown.id}: <span className="mono">{shown.secret}</span></div>}
    <div className="card"><table><thead><tr><th>URL</th><th>Signing secret</th><th></th></tr></thead>
      <tbody>{eps.data?.map(e => <tr key={e.id}><td>{e.url}</td><td><button className="link" onClick={() => wrap(async () => { const c = await ask('Reveal the webhook signing secret.'); if (c) setShown({ id: e.id, ...(await api(`/api/merchant/webhooks/${e.id}/reveal`, { body: { mfa_code: c } })) }) })}>Reveal with MFA</button></td>
        <td className="gap"><button onClick={() => wrap(async () => { await api(`/api/merchant/webhooks/${e.id}/test`, { body: {} }); log.reload() })}>Send test event</button><button onClick={() => wrap(async () => { await api(`/api/merchant/webhooks/${e.id}`, { method: 'DELETE' }); eps.reload() })}>Delete</button></td></tr>)}</tbody></table></div>
    <div className="card"><h3>Delivery log</h3><table><thead><tr><th>Time</th><th>Event</th><th>Status</th><th>Attempts</th><th>Last result</th><th>Next try</th></tr></thead>
      <tbody>{log.data?.map(d => <tr key={d.id}><td>{when(d.created)}</td><td>{d.event}</td><td><Pill s={d.status} /></td><td>{d.attempts}</td><td className="small">{d.last ?? '–'}</td><td className="small">{d.next_attempt ? when(d.next_attempt) : ''}</td></tr>)}</tbody></table></div>
  </>)
}

const OPS = ['>', '>=', '<', '<=', '==']
function Rules() {
  const ask = useMfa()
  const { data, error, reload } = useLoad<any>('/api/merchant/rules')
  const [f, setF] = useState<any>({ name: '', field: 'amount_cents', op: '>', value: 0, points: 20 })
  const [edit, setEdit] = useState<string | null>(null)
  const [bt, setBt] = useState<any>(null)
  const [err, setErr] = useState('')
  const wrap = async (fn: () => Promise<any>) => { setErr(''); try { await fn(); reload() } catch (x: any) { setErr(x.message) } }
  const save = () => wrap(async () => {
    const body = { ...f, value: Number(f.value), points: Number(f.points) }
    if (edit) await api(`/api/merchant/rules/${edit}`, { method: 'PATCH', body }); else await api('/api/merchant/rules', { body })
    setEdit(null); setF({ name: '', field: 'amount_cents', op: '>', value: 0, points: 20 })
  })
  const mine = data?.rules.filter((r: any) => !r.default) ?? []
  const defaults = data?.rules.filter((r: any) => r.default) ?? []
  const desc = (r: any) => `${data.fields[r.field]} ${r.op} ${r.field === 'amount_cents' ? money(r.value) : r.value}`
  return (<>
    <h2>Fraud rules</h2><Err e={err || error} />
    {data && <div className="card"><h3>Risk score bands</h3>
      <div className="bands">{[['0-39', 'ALLOW', 39], ['40-59', 'STEP-UP', 20], ['60-84', 'HOLD', 25], ['85-100', 'BLOCK', 16]].map(([r, n, w]: any, i) => <div key={n} style={{ flex: w, background: ['#eee', '#ddd', '#ccc', '#aaa'][i], borderLeft: i ? '1px solid #6b7280' : 0 }}>{r} {n}</div>)}</div>
      <p className="small">The score is the sum of the points of every rule that fires (maximum 100). SPG default rules apply to every merchant; your rules add to them.</p></div>}
    <div className="card"><h3>Your rules</h3>
      <table><thead><tr><th>Rule</th><th>Condition</th><th>Points</th><th>Status</th><th>Hits (7 d)</th><th>Version</th><th></th></tr></thead>
        <tbody>{mine.filter((r: any) => r.status !== 'OFF').map((r: any) => <tr key={r.id}><td>{r.name}</td><td>{desc(r)}</td><td>+{r.points}</td><td><Pill s={r.status} /></td><td>{r.hits}</td><td>v{r.version}</td>
          <td className="gap"><button onClick={() => { setEdit(r.id); setF({ name: r.name, field: r.field, op: r.op, value: r.value, points: r.points }) }}>Edit</button>
            {r.status !== 'ACTIVE' && <button className="primary" onClick={() => wrap(async () => { const c = await ask('Activate this rule. It will change live decisions.'); if (c) await api(`/api/merchant/rules/${r.id}/activate`, { body: { mfa_code: c } }) })}>Activate (MFA)</button>}
            <button onClick={() => wrap(() => api(`/api/merchant/rules/${r.id}`, { method: 'DELETE' }))}>Turn off</button></td></tr>)}
          {mine.filter((r: any) => r.status !== 'OFF').length === 0 && <tr><td colSpan={7} className="small">No custom rules yet.</td></tr>}</tbody></table>
      <h3 className="mt">{edit ? 'Edit rule' : 'Add a rule'}</h3>
      {data && <div className="gap">
        <input style={{ width: 180 }} placeholder="Rule name" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} aria-label="Rule name" />
        <select style={{ width: 280 }} value={f.field} onChange={e => setF({ ...f, field: e.target.value })} aria-label="Field">{Object.entries(data.fields).map(([k, v]: any) => <option key={k} value={k}>{v}</option>)}</select>
        <select style={{ width: 70 }} value={f.op} onChange={e => setF({ ...f, op: e.target.value })} aria-label="Comparison">{OPS.map(o => <option key={o}>{o}</option>)}</select>
        <input style={{ width: 110 }} type="number" value={f.value} onChange={e => setF({ ...f, value: e.target.value })} aria-label="Value" />
        <input style={{ width: 90 }} type="number" min={1} max={100} value={f.points} onChange={e => setF({ ...f, points: e.target.value })} aria-label="Points" />
        <button className="primary" onClick={save}>{edit ? 'Save as draft' : 'Add as draft'}</button>{edit && <button onClick={() => { setEdit(null) }}>Cancel</button>}</div>}
      <p className="small">New and edited rules start as drafts. Run a back test, then activate with your authenticator code. (Amount is in cents: 100000 = S$1,000.)</p>
    </div>
    <div className="row">
      <div className="card"><h3>Back test on the last 30 days</h3>
        {bt ? <p>Replayed <b>{bt.payments_replayed}</b> payments with your drafts switched on: <b>+{bt.more_held}</b> would be held, <b>+{bt.more_blocked}</b> blocked, <b>{bt.known_fraud_caught}</b> known fraud (rejected by an analyst) caught.</p> : <p className="small">See what drafts would have changed before you switch them on.</p>}
        <button onClick={() => wrap(async () => setBt(await api('/api/merchant/rules/backtest', { body: {} })))}>Run back test</button></div>
      <div className="card"><h3>SPG default rules</h3><table><tbody>{defaults.map((r: any) => <tr key={r.id}><td>{r.name}</td><td className="small">{desc(r)}</td><td>+{r.points}</td><td><Pill s={r.status} /></td></tr>)}</tbody></table></div>
    </div>
  </>)
}

function Team() {
  const { data, error } = useLoad<any[]>('/api/merchant/team')
  return (<><h2>Team</h2><Err e={error} /><div className="card"><table><thead><tr><th>Name</th><th>Email</th><th>Authenticator</th><th>Status</th></tr></thead>
    <tbody>{data?.map(u => <tr key={u.email}><td>{u.name}</td><td>{u.email}</td><td>{u.mfa ? <><Ok /> on</> : <><No /> off</>}</td><td><Pill s={u.status} /></td></tr>)}</tbody></table></div></>)
}
