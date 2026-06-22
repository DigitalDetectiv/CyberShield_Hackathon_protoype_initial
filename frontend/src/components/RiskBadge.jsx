// src/components/RiskBadge.jsx
// Renders the large coloured risk score badge.

const COLORS = {
  CRITICAL: { ring: 'border-red-500',    bg: 'bg-red-900/40',    text: 'text-red-400',    label: 'bg-red-600'    },
  HIGH:     { ring: 'border-orange-500', bg: 'bg-orange-900/40', text: 'text-orange-400', label: 'bg-orange-600' },
  MEDIUM:   { ring: 'border-yellow-500', bg: 'bg-yellow-900/40', text: 'text-yellow-400', label: 'bg-yellow-600' },
  LOW:      { ring: 'border-green-500',  bg: 'bg-green-900/40',  text: 'text-green-400',  label: 'bg-green-600'  },
}

export default function RiskBadge({ score, severity, size = 'lg' }) {
  const c = COLORS[severity] || COLORS.LOW
  const isLg = size === 'lg'

  return (
    <div className={`inline-flex flex-col items-center gap-2 p-4 rounded-xl border-2 ${c.ring} ${c.bg}`}>
      <span className={`font-black ${isLg ? 'text-6xl' : 'text-3xl'} ${c.text}`}>
        {score}
      </span>
      <span className="text-slate-400 text-xs font-medium">/ 100</span>
      <span className={`px-3 py-1 rounded-full text-white text-xs font-bold uppercase tracking-wider ${c.label}`}>
        {severity}
      </span>
    </div>
  )
}
