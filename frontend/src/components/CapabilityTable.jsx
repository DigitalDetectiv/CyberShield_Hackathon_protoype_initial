// src/components/CapabilityTable.jsx
// Shows capability + MITRE ATT&CK mapping in a clean table.

const RISK_BADGE = {
  CRITICAL: 'bg-red-700 text-red-100',
  HIGH:     'bg-orange-700 text-orange-100',
  MEDIUM:   'bg-yellow-700 text-yellow-100',
  LOW:      'bg-green-800 text-green-100',
}

export default function CapabilityTable({ capabilities }) {
  if (!capabilities) return null

  const caps        = capabilities.capabilities        || []
  const byTactic    = capabilities.mitre_by_tactic     || {}
  const critCount   = capabilities.critical_capability_count || 0
  const highCount   = capabilities.high_capability_count     || 0

  return (
    <div className="space-y-6">

      {/* Summary row */}
      <div className="grid grid-cols-3 gap-4">
        <div className="bg-slate-900 rounded-lg p-4 text-center border border-slate-700">
          <div className="text-3xl font-black text-white">{caps.length}</div>
          <div className="text-slate-400 text-xs mt-1">Total Capabilities</div>
        </div>
        <div className="bg-red-900/30 rounded-lg p-4 text-center border border-red-800">
          <div className="text-3xl font-black text-red-400">{critCount}</div>
          <div className="text-slate-400 text-xs mt-1">Critical</div>
        </div>
        <div className="bg-orange-900/30 rounded-lg p-4 text-center border border-orange-800">
          <div className="text-3xl font-black text-orange-400">{highCount}</div>
          <div className="text-slate-400 text-xs mt-1">High</div>
        </div>
      </div>

      {/* Capabilities table */}
      <div className="overflow-x-auto rounded-lg border border-slate-700">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-slate-900 text-slate-400 text-xs uppercase tracking-wide">
              <th className="px-4 py-3 text-left">Capability</th>
              <th className="px-4 py-3 text-left">Risk Level</th>
              <th className="px-4 py-3 text-left">MITRE ID</th>
              <th className="px-4 py-3 text-left">Technique</th>
              <th className="px-4 py-3 text-left">Tactic</th>
            </tr>
          </thead>
          <tbody>
            {caps.map((cap, i) => {
              const m = cap.mitre || {}
              return (
                <tr key={i}
                    className={`border-t border-slate-700 ${i % 2 === 0 ? 'bg-slate-800' : 'bg-slate-850'}`}>
                  <td className="px-4 py-3 text-white font-medium">{cap.capability}</td>
                  <td className="px-4 py-3">
                    <span className={`text-xs font-bold px-2 py-1 rounded ${RISK_BADGE[cap.risk_level] || ''}`}>
                      {cap.risk_level}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {m.id
                      ? <a href={`https://attack.mitre.org/techniques/${m.id}`}
                           target="_blank" rel="noreferrer"
                           className="text-blue-400 hover:underline font-mono text-xs">
                          {m.id}
                        </a>
                      : <span className="text-slate-500">—</span>
                    }
                  </td>
                  <td className="px-4 py-3 text-slate-300 text-xs">{m.name || '—'}</td>
                  <td className="px-4 py-3">
                    <span className="text-xs px-2 py-1 rounded bg-slate-700 text-slate-300">
                      {m.tactic || '—'}
                    </span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {/* MITRE tactic groups */}
      {Object.keys(byTactic).length > 0 && (
        <div>
          <h3 className="text-slate-300 font-semibold text-sm uppercase tracking-wide mb-3">
            MITRE ATT&amp;CK Tactic Coverage
          </h3>
          <div className="flex flex-wrap gap-3">
            {Object.entries(byTactic).map(([tactic, techs]) => (
              <div key={tactic}
                   className="bg-slate-900 border border-slate-700 rounded-lg px-4 py-3 min-w-[160px]">
                <div className="text-blue-400 text-xs font-bold uppercase mb-2">{tactic}</div>
                {techs.map((t, i) => (
                  <div key={i} className="text-slate-400 text-xs">{t.id} — {t.name}</div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}

    </div>
  )
}
