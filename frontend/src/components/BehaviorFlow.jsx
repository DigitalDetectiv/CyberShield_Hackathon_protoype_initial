// src/components/BehaviorFlow.jsx
// Renders attack chains as a step-by-step visual flow.
// No external graph library needed — pure CSS/flexbox.

const SEVERITY_COLOR = {
  10: 'bg-red-600 border-red-500',
  9:  'bg-red-700 border-red-600',
  8:  'bg-orange-600 border-orange-500',
  7:  'bg-orange-700 border-orange-600',
  6:  'bg-yellow-600 border-yellow-500',
  5:  'bg-yellow-700 border-yellow-600',
}

function StepNode({ label, isFirst, isLast, isSink }) {
  return (
    <div className="flex items-center gap-0">
      <div className={`
        px-3 py-2 rounded-lg text-xs font-medium max-w-[140px] text-center leading-tight
        ${isSink
          ? 'bg-red-900 border border-red-500 text-red-200'
          : isFirst
            ? 'bg-blue-900 border border-blue-500 text-blue-200'
            : 'bg-slate-700 border border-slate-500 text-slate-200'
        }
      `}>
        {label}
      </div>
      {!isLast && (
        <div className="text-slate-500 mx-1 text-lg font-bold select-none">→</div>
      )}
    </div>
  )
}

function AttackChain({ chain, index }) {
  const steps   = chain.annotated_steps || []
  const severity= chain.severity || 0
  const sinkLabel = chain.sink_label || ''
  const sevColor  = SEVERITY_COLOR[severity] || 'bg-slate-600 border-slate-500'

  return (
    <div className="bg-slate-900 rounded-lg p-4 border border-slate-700">
      <div className="flex items-center gap-3 mb-3">
        <span className={`text-xs font-bold px-2 py-1 rounded border ${sevColor} text-white`}>
          Severity {severity}/10
        </span>
        <span className="text-slate-300 text-sm font-semibold">{sinkLabel}</span>
        <span className="text-slate-500 text-xs ml-auto">{steps.length} hops</span>
      </div>

      <div className="flex flex-wrap items-center gap-1">
        {steps.map((step, i) => (
          <StepNode
            key={i}
            label={step.behavior_label || step.method}
            isFirst={i === 0}
            isLast={i === steps.length - 1}
            isSink={i === steps.length - 1}
          />
        ))}
      </div>
    </div>
  )
}

export default function BehaviorFlow({ behaviors }) {
  if (!behaviors) return null

  const chains   = behaviors.annotated_chains || []
  const patterns = behaviors.attack_patterns  || []
  const blist    = behaviors.behaviors        || []

  return (
    <div className="space-y-6">

      {/* Attack patterns matched */}
      {patterns.length > 0 && (
        <div>
          <h3 className="text-slate-300 font-semibold text-sm uppercase tracking-wide mb-3">
            Attack Patterns Matched
          </h3>
          <div className="space-y-2">
            {patterns.map((p, i) => (
              <div key={i} className="bg-slate-900 rounded-lg p-4 border border-red-800">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-red-400 font-bold text-sm">{p.name}</span>
                  <span className={`text-xs px-2 py-0.5 rounded font-bold
                    ${p.severity === 'CRITICAL' ? 'bg-red-700 text-red-100'
                    : p.severity === 'HIGH' ? 'bg-orange-700 text-orange-100'
                    : 'bg-yellow-700 text-yellow-100'}`}>
                    {p.severity}
                  </span>
                </div>
                <p className="text-slate-400 text-xs leading-relaxed">{p.description}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Attack chains */}
      {chains.length > 0 && (
        <div>
          <h3 className="text-slate-300 font-semibold text-sm uppercase tracking-wide mb-3">
            Reconstructed Attack Chains
          </h3>
          <div className="space-y-3">
            {chains.slice(0, 6).map((chain, i) => (
              <AttackChain key={i} chain={chain} index={i} />
            ))}
          </div>
        </div>
      )}

      {/* All behaviors list */}
      <div>
        <h3 className="text-slate-300 font-semibold text-sm uppercase tracking-wide mb-3">
          All Observed Behaviors
        </h3>
        <div className="flex flex-wrap gap-2">
          {blist.map((b, i) => (
            <span key={i} className={`
              text-xs px-3 py-1 rounded-full border font-medium
              ${b.weight >= 9 ? 'bg-red-900/50 border-red-700 text-red-300'
              : b.weight >= 7 ? 'bg-orange-900/50 border-orange-700 text-orange-300'
              : b.weight >= 5 ? 'bg-yellow-900/50 border-yellow-700 text-yellow-300'
              : 'bg-slate-700 border-slate-600 text-slate-300'}
            `}>
              {b.behavior}
            </span>
          ))}
        </div>
      </div>

    </div>
  )
}
