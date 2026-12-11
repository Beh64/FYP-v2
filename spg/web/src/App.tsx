import { createContext, ReactNode, useContext, useEffect, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api } from './api'
import { MfaProvider } from './ui'
import { Enrol, Forgot, Login, Register, Reset } from './pages/Auth'
import Checkout from './pages/Checkout'
import Customer from './pages/Customer'
import Merchant from './pages/Merchant'
import { Analyst, Admin } from './pages/Backoffice'
import Verify from './pages/Verify'
import Account from './pages/Account'
import { DevInbox, Home, Privacy, VerifyEmail } from './pages/Misc'

export type User = { id: string; email: string; name: string; role: string; email_verified?: boolean; merchant: { id: string; name: string; status: string } | null }
type AuthCtx = { user: User | null; loading: boolean; refresh: () => Promise<void>; setUser: (u: User | null) => void }
const Ctx = createContext<AuthCtx>({ user: null, loading: true, refresh: async () => {}, setUser: () => {} })
export const useAuth = () => useContext(Ctx)

export const homeFor = (role: string) => ({ CUSTOMER: '/customer', MERCHANT: '/merchant', ANALYST: '/backoffice/review', ADMIN: '/admin' } as any)[role] ?? '/'

export function Guard({ roles, children }: { roles: string[]; children: ReactNode }) {
  const { user, loading } = useAuth()
  if (loading) return <div className="narrow">Loading…</div>
  if (!user) return <Navigate to="/login" replace />
  if (!roles.includes(user.role)) return <Navigate to={homeFor(user.role)} replace />
  return <>{children}</>
}

function Header() {
  const { user, setUser } = useAuth()
  const nav = useNavigate()
  const out = async () => { await api('/api/auth/logout', { method: 'POST', body: {} }); setUser(null); nav('/login') }
  return (
    <div className="hdr">
      <Link to="/" className="logo">SPG</Link>
      <nav>
        <NavLink to="/verify" className={({ isActive }) => (isActive ? 'on' : '')}>Verify a receipt</NavLink>
        <a href="http://localhost:8003" target="_blank" rel="noreferrer">Demo store</a>
      </nav>
      <div className="right">
        {user ? (<>
          <Link to={homeFor(user.role)}>{user.role === 'MERCHANT' && user.merchant ? user.merchant.name : user.role.toLowerCase()}</Link>
          <Link to="/account">{user.name}</Link>
          <button onClick={out}>Sign out</button>
        </>) : (<><Link to="/login">Sign in</Link><Link to="/register">Create account</Link></>)}
      </div>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const refresh = async () => { try { setUser((await api('/api/auth/me')).user) } finally { setLoading(false) } }
  useEffect(() => { refresh() }, [])
  useEffect(() => { const f = () => setUser(u => (u ? null : u)); window.addEventListener('spg-unauth', f); return () => window.removeEventListener('spg-unauth', f) }, [])
  const bare = useLocation().pathname.startsWith('/checkout/')
  return (
    <Ctx.Provider value={{ user, loading, refresh, setUser }}>
      <MfaProvider>
        {!bare && <Header />}
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/enrol" element={<Enrol />} />
          <Route path="/forgot" element={<Forgot />} />
          <Route path="/reset" element={<Reset />} />
          <Route path="/checkout/:id" element={<Checkout />} />
          <Route path="/verify" element={<Verify />} />
          <Route path="/account" element={<Guard roles={['CUSTOMER', 'MERCHANT', 'ANALYST', 'ADMIN']}><Account /></Guard>} />
          <Route path="/customer/*" element={<Guard roles={['CUSTOMER']}><Customer /></Guard>} />
          <Route path="/merchant/*" element={<Guard roles={['MERCHANT']}><Merchant /></Guard>} />
          <Route path="/backoffice/review" element={<Guard roles={['ANALYST', 'ADMIN']}><Analyst /></Guard>} />
          <Route path="/admin/*" element={<Guard roles={['ADMIN']}><Admin /></Guard>} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/privacy" element={<Privacy />} />
          <Route path="/dev/inbox" element={<DevInbox />} />
          <Route path="*" element={<div className="narrow"><h2>Page not found</h2><Link to="/">Go home</Link></div>} />
        </Routes>
      </MfaProvider>
    </Ctx.Provider>
  )
}
