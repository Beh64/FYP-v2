import { ReactNode } from 'react'
import { NavLink } from 'react-router-dom'

export function Shell({ items, children }: { items: [string, string][]; children: ReactNode }) {
  return (
    <div className="shell">
      <div className="side">{items.map(([to, label]) => <NavLink key={to} to={to} end className={({ isActive }) => (isActive ? 'on' : '')}>{label}</NavLink>)}</div>
      <div className="content">{children}</div>
    </div>
  )
}
