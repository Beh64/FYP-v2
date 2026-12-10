import { useEffect, useState } from 'react'
import { api } from '../api'
import { Err, No, Ok } from '../ui'

export default function Verify() {
  const [receipt, setReceipt] = useState('')
  const [sig, setSig] = useState('')
  const [res, setRes] = useState<any>(null)
  const [keys, setKeys] = useState<any[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const s = sessionStorage.getItem('spg-verify')
    if (s) { const r = JSON.parse(s); setReceipt(r.body); setSig(r.signature); sessionStorage.removeItem('spg-verify') }
  }, [])
  const go = async () => { setError(''); setRes(null); try { setRes(await api('/api/public/verify', { body: { receipt, signature: sig } })) } catch (x: any) { setError(x.message) } }
  return (
    <div className="narrow">
      <h2>Verify a receipt</h2>
      <p className="small">Anyone can check a receipt: paste the receipt text and its signature. SPG checks the Ed25519 signature against its public key. No account needed.</p>
      <div className="card">
        <label htmlFor="r">Receipt</label><textarea id="r" value={receipt} onChange={e => setReceipt(e.target.value)} />
        <label htmlFor="s">Signature</label><input id="s" className="mono" value={sig} onChange={e => setSig(e.target.value)} />
        <div className="gap mt"><button className="primary" onClick={go} disabled={!receipt || !sig}>Verify</button>
          <button onClick={async () => setKeys(await api('/api/public/keys'))}>View public key</button></div>
      </div>
      <Err e={error} />
      {res && (res.genuine
        ? <div className="card" style={{ borderColor: '#166534' }}><b style={{ color: '#166534', fontSize: 17 }}><Ok /> Genuine.</b> {res.message}</div>
        : <div className="card" style={{ borderColor: '#9b1c1c' }}><b style={{ color: '#9b1c1c', fontSize: 17 }}><No /> Not genuine.</b> <span className="small">{res.message}</span></div>)}
      {keys && <div className="card"><h3>SPG receipt-signing keys</h3>{keys.map(k => <div key={k.key_id} className="mt"><b>{k.key_id}</b> <span className={'pill ' + k.status}>{k.status}</span><pre className="mono">{k.public_key}</pre></div>)}</div>}
    </div>
  )
}
