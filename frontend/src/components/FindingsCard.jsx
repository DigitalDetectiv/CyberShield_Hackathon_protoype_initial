// src/components/FindingsCard.jsx
// The "short findings" panel — first thing investigator sees.
import RiskBadge from './RiskBadge.jsx'
import { AlertTriangle, CheckCircle, Info } from 'lucide-react'

const ICONS = {
  CRITICAL: <AlertTriangle className="text-red-400 flex-shrink-0" size={16} />,
  HIGH:     <AlertTriangle className="text-orange-400 flex-shrink-0" size={16} />,
  MEDIUM:   <Info          className="text-yellow-400 flex-shrink-0" size={16} />,
  LOW:      <CheckCircle   className="text-green-400 flex-shrink-0" size={16} />,
}

export default function FindingsCard({ risk, intent, capabilities, caseId }) {
  if (!risk) return null

  const { final_score, severity, threat_category, primary_objective,
          risk_factors = [], recommendations = [], component_scores = {} } = risk

  return (
    <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">

      {/* Header */}
      <div className="bg-slate-900 px-6 py-4 flex items-center justify-between border-b border-slate-700">
        <div>
          <h2 className="text-white font-bold text-lg">Short Findings</h2>
          <p className="text-slate-400 text-sm">Case: {caseId}</p>
        </div>
        <RiskBadge score={final_score} severity={severity} size="sm" />
      </div>

      <div className="p-6 space-y-6">

        {/* Threat + Objective */}
        <div className="grid grid-cols-2 gap-4">
          <div className="bg-slate-900 rounded-lg p-4">
            <p className="text-slate-400 text-xs uppercase tracking-wide mb-1">Threat Category</p>
            <p className="text-white font-bold text-lg">{threat_category || '—'}</p>
          </div>
          <div className="bg-slate-900 rounded-lg p-4">
            <p className="text-slate-400 text-xs uppercase tracking-wide mb-1">AI Confidence</p>
            <p className="text-white font-bold text-lg">{intent?.confidence ?? '—'}%</p>
          </div>
        </div>

        {/* Attacker Objective */}
        <div className="bg-slate-900 rounded-lg p-4">
          <p className="text-slate-400 text-xs uppercase tracking-wide mb-2">Attacker Objective</p>
          <p className="text-white text-sm leading-relaxed">{primary_objective || '—'}</p>
        </div>

        {/* Score breakdown */}
        <div>
          <p className="text-slate-400 text-xs uppercase tracking-wide mb-3">Score Breakdown</p>
          <div className="grid grid-cols-4 gap-2">
            {[
              ['Static',   component_scores.static,  'bg-blue-500'],
              ['Dynamic',  component_scores.dynamic, 'bg-purple-500'],
              ['ML',       component_scores.ml,      'bg-teal-500'],
              ['Intent',   component_scores.intent,  'bg-rose-500'],
            ].map(([label, val, color]) => (
              <div key={label} className="bg-slate-900 rounded-lg p-3 text-center">
                <div className={`text-xl font-bold text-white`}>{val ?? 0}</div>
                <div className="text-xs text-slate-400 mt-1">{label}</div>
                <div className={`h-1 ${color} rounded mt-2`}
                     style={{ width: `${val ?? 0}%`, maxWidth: '100%' }} />
              </div>
            ))}
          </div>
        </div>

        {/* Risk Factors */}
        {risk_factors.length > 0 && (
          <div>
            <p className="text-slate-400 text-xs uppercase tracking-wide mb-3">Key Risk Factors</p>
            <ul className="space-y-2">
              {risk_factors.map((f, i) => (
                <li key={i} className="flex items-start gap-2 text-sm text-slate-300">
                  {ICONS[severity]}
                  {f}
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Top 3 Recommendations */}
        {recommendations.length > 0 && (
          <div>
            <p className="text-slate-400 text-xs uppercase tracking-wide mb-3">
              Immediate Actions
            </p>
            <ol className="space-y-2">
              {recommendations.slice(0, 3).map((r, i) => (
                <li key={i} className="flex items-start gap-3 text-sm text-slate-300">
                  <span className="bg-blue-600 text-white text-xs rounded-full w-5 h-5
                                   flex items-center justify-center flex-shrink-0 mt-0.5 font-bold">
                    {i + 1}
                  </span>
                  {r}
                </li>
              ))}
            </ol>
          </div>
        )}

      </div>
    </div>
  )
}
