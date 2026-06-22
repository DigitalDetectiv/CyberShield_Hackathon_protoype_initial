import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom'
import Dashboard from './pages/Dashboard.jsx'
import ReportView from './pages/ReportView.jsx'
import { Shield } from 'lucide-react'

function Nav() {
  const base = 'px-4 py-2 rounded text-sm font-medium transition-colors'
  const active = `${base} bg-blue-600 text-white`
  const inactive = `${base} text-slate-400 hover:text-white hover:bg-slate-700`

  return (
    <nav className="bg-slate-900 border-b border-slate-700 px-6 py-3 flex items-center gap-6">
      <div className="flex items-center gap-2 mr-6">
        <Shield className="text-blue-400" size={22} />
        <span className="font-bold text-white text-lg tracking-tight">CyberShield</span>
      </div>
      <NavLink to="/"       className={({ isActive }) => isActive ? active : inactive} end>
        Dashboard
      </NavLink>
      <NavLink to="/cases"  className={({ isActive }) => isActive ? active : inactive}>
        All Cases
      </NavLink>
    </nav>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <div className="min-h-screen flex flex-col">
        <Nav />
        <main className="flex-1 p-6">
          <Routes>
            <Route path="/"           element={<Dashboard />} />
            <Route path="/cases"      element={<Dashboard showAll />} />
            <Route path="/cases/:id"  element={<ReportView />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
