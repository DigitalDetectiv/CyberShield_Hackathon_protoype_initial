// src/pages/ReportView.jsx
// Full case detail page with all evidence sections as tabs.
import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useCase } from '../hooks/useApi.js'
import FindingsCard   from '../components/FindingsCard.jsx'
import BehaviorFlow   from '../components/BehaviorFlow.jsx'
import CapabilityTable from '../components/CapabilityTable.jsx'
import { ArrowLeft, Download, Loader, AlertCircle } from 'lucide-react'

const TABS = [
  { id: 'findings',     label: 'Short Findings'  },
  { id: 'static',      label: 'Static Analysis' },
  { id: 'behavior',    label: 'Behavior Flow'   },
  { id: 'capabilities',label: 'Capabilities'    },
  { id: 'dynamic',     label: 'Dynamic'         },
  { id: 'intent',      label: 'AI Intent'       },
  { id: 'risk',        label: 'Risk Breakdown'  },
]

function Section({ title, children }) {
  return (
    <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
      <div className="px-5 py-3 bg-slate-900 border-b border-slate-700">
        <h3 className="text-white font-semibold text-sm">{title}</h3>
      </div>
      <div className="p-5">{children}</div>
    </div>
  )
}

function KV({ label, value }) {
  return (
    <div className="flex gap-3 py-2 border-b border-slate-700 last:border-0">
      <span className="text-slate-400 text-sm w-40 flex-shrink-0">{label}</span>
      <span className="text-slate-200 text-sm font-mono break-all">{String(value ?? '—')}</span>
    </div>
  )
}

// ── Tab panels ────────────────────────────────────────────────

function StaticTab({ ev }) {
  const s = ev?.static || {}
  return (
    <div className="space-y-4">
      <Section title="Metadata">
        <KV label="Package"       value={s.package_name} />
        <KV label="Version"       value={`${s.version_name} (code ${s.version_code})`} />
        <KV label="Min SDK"       value={s.min_sdk} />
        <KV label="Target SDK"    value={s.target_sdk} />
        <KV label="Total Methods" value={s.total_methods?.toLocaleString()} />
        <KV label="Static Score"  value={`${s.static_score}/100`} />
        <KV label="Obfuscation"   value={s.obfuscation_suspected ? 'DETECTED' : 'Not detected'} />
      </Section>

      <Section title="Dangerous Permissions">
        <div className="space-y-1">
          {(s.permissions || []).filter(p => p.is_dangerous).map((p, i) => (
            <div key={i} className="flex justify-between items-center py-1.5
                                    border-b border-slate-700 last:border-0">
              <span className="text-slate-200 text-sm font-mono">{p.short_name}</span>
              <span className={`text-xs font-bold px-2 py-0.5 rounded
                ${p.risk_weight >= 9 ? 'bg-red-700 text-red-100'
                : p.risk_weight >= 7 ? 'bg-orange-700 text-orange-100'
                : 'bg-yellow-700 text-yellow-100'}`}>
                {p.risk_weight}/10
              </span>
            </div>
          ))}
        </div>
      </Section>

      <Section title="Sensitive API Calls">
        <div className="space-y-1">
          {(s.sensitive_api_hits || []).map((a, i) => (
            <div key={i} className="flex justify-between items-center py-1.5
                                    border-b border-slate-700 last:border-0">
              <div>
                <span className="text-slate-200 text-sm">{a.label}</span>
                <span className="text-slate-500 text-xs ml-2 font-mono">[{a.api}]</span>
              </div>
              <span className={`text-xs font-bold px-2 py-0.5 rounded
                ${a.severity >= 9 ? 'bg-red-700 text-red-100'
                : a.severity >= 7 ? 'bg-orange-700 text-orange-100'
                : 'bg-yellow-700 text-yellow-100'}`}>
                {a.severity}/10
              </span>
            </div>
          ))}
        </div>
      </Section>

      {(s.iocs?.url?.length > 0 || s.iocs?.ip_address?.length > 0) && (
        <Section title="IOCs — Hardcoded URLs / IPs">
          <div className="space-y-1">
            {[...(s.iocs?.url || []), ...(s.iocs?.ip_address || [])].map((ioc, i) => (
              <div key={i} className="font-mono text-xs text-green-300 py-1
                                      border-b border-slate-700 last:border-0">
                {ioc}
              </div>
            ))}
          </div>
        </Section>
      )}
    </div>
  )
}

function DynamicTab({ ev }) {
  const d = ev?.dynamic || {}
  return (
    <div className="space-y-4">
      <Section title="Summary">
        <KV label="Status"         value={d.status} />
        <KV label="Dynamic Score"  value={`${d.dynamic_score ?? 0}/100`} />
        <KV label="Network Calls"  value={d.network_calls?.length ?? 0} />
        <KV label="Suspicious"     value={d.network_calls?.filter(c=>c.suspicious).length ?? 0} />
        <KV label="SMS Operations" value={d.sms_operations?.length ?? 0} />
        <KV label="File Ops"       value={d.sensitive_file_ops?.length ?? 0} />
        <KV label="Clipboard"      value={String(d.clipboard_access ?? false)} />
      </Section>
      {d.status === 'skipped' && (
        <div className="bg-yellow-900/20 border border-yellow-700 rounded-lg p-4 text-yellow-300 text-sm">
          Dynamic analysis was skipped. Start MobSF with Docker and re-run with dynamic enabled.
        </div>
      )}
      {d.domains_contacted?.length > 0 && (
        <Section title="Domains Contacted">
          {d.domains_contacted.map((dom, i) => (
            <div key={i} className="font-mono text-xs text-orange-300 py-1
                                    border-b border-slate-700 last:border-0">
              {dom}
            </div>
          ))}
        </Section>
      )}
    </div>
  )
}

function IntentTab({ ev }) {
  const intent = ev?.intent || {}
  return (
    <div className="space-y-4">
      <Section title="AI Intent Inference">
        <KV label="Method"          value={intent.method} />
        <KV label="Threat Category" value={intent.threat_category} />
        <KV label="Confidence"      value={`${intent.confidence}%`} />
        <KV label="Banking Threat"  value={String(intent.is_banking_threat)} />
        <KV label="Victim Profile"  value={intent.victim_profile} />
      </Section>
      <Section title="Reasoning">
        <p className="text-slate-300 text-sm leading-relaxed">
          {intent.reasoning || '—'}
        </p>
      </Section>
      {intent.key_evidence?.length > 0 && (
        <Section title="Key Evidence Used">
          <ul className="space-y-1">
            {intent.key_evidence.map((e, i) => (
              <li key={i} className="text-slate-300 text-sm flex items-start gap-2">
                <span className="text-blue-400 flex-shrink-0">•</span>{e}
              </li>
            ))}
          </ul>
        </Section>
      )}
    </div>
  )
}

function RiskTab({ ev }) {
  const risk = ev?.risk || {}
  const comp = risk.component_scores || {}
  const recs = risk.recommendations  || []
  return (
    <div className="space-y-4">
      <Section title="Score Breakdown">
        {[['Static', comp.static, '25%'], ['Dynamic', comp.dynamic, '20%'],
          ['ML',     comp.ml,     '25%'], ['Intent',  comp.intent,  '30%']].map(([label, score, weight]) => (
          <div key={label} className="flex items-center gap-3 py-2
                                      border-b border-slate-700 last:border-0">
            <span className="text-slate-400 text-sm w-20">{label}</span>
            <div className="flex-1 bg-slate-700 rounded-full h-2">
              <div className="bg-blue-500 h-2 rounded-full" style={{width: `${score||0}%`}} />
            </div>
            <span className="text-white text-sm font-bold w-10 text-right">{score ?? 0}</span>
            <span className="text-slate-500 text-xs w-8">{weight}</span>
          </div>
        ))}
      </Section>
      <Section title="All Recommendations">
        <ol className="space-y-3">
          {recs.map((r, i) => (
            <li key={i} className="flex items-start gap-3 text-sm text-slate-300">
              <span className="bg-blue-600 text-white text-xs rounded-full w-5 h-5
                               flex items-center justify-center flex-shrink-0 mt-0.5 font-bold">
                {i+1}
              </span>
              {r}
            </li>
          ))}
        </ol>
      </Section>
    </div>
  )
}

// ── Main Page ─────────────────────────────────────────────────

export default function ReportView() {
  const { id }            = useParams()
  const nav               = useNavigate()
  const { data, loading, error } = useCase(id)
  const [tab, setTab]     = useState('findings')

  if (loading) return (
    <div className="flex items-center justify-center h-64 text-slate-400">
      <Loader size={28} className="animate-spin mr-3" />Loading case...
    </div>
  )

  if (error) return (
    <div className="flex items-center gap-3 text-red-400 bg-red-900/20 p-6 rounded-xl">
      <AlertCircle />{error}
    </div>
  )

  const ev      = data?.evidence || {}
  const summary = data?.summary  || {}
  const risk    = ev.risk        || summary

  return (
    <div className="max-w-6xl mx-auto space-y-4">

      {/* Top bar */}
      <div className="flex items-center justify-between">
        <button onClick={() => nav('/')}
                className="flex items-center gap-2 text-slate-400 hover:text-white text-sm">
          <ArrowLeft size={16} /> Back to Dashboard
        </button>
        <a href={`/api/cases/${id}/report`} target="_blank" rel="noreferrer"
           className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 text-white
                      text-sm px-4 py-2 rounded-lg transition-colors">
          <Download size={14} /> Download PDF Report
        </a>
      </div>

      {/* Case header */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 px-6 py-4">
        <div className="flex items-center gap-4 flex-wrap">
          <div className="flex-1">
            <h1 className="text-white font-bold text-xl">{ev.static?.package_name || id}</h1>
            <p className="text-slate-400 text-sm font-mono mt-1">{id}</p>
          </div>
          {risk?.final_score != null && (
            <div className="flex items-center gap-2">
              <span className="text-3xl font-black text-white">{risk.final_score}</span>
              <div>
                <div className="text-slate-400 text-xs">/100</div>
                <div className={`text-xs font-bold px-2 py-0.5 rounded
                  ${risk.severity === 'CRITICAL' ? 'bg-red-700 text-red-100'
                  : risk.severity === 'HIGH'   ? 'bg-orange-700 text-orange-100'
                  : risk.severity === 'MEDIUM' ? 'bg-yellow-700 text-yellow-100'
                  : 'bg-green-700 text-green-100'}`}>
                  {risk.severity}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-slate-900 p-1 rounded-xl border border-slate-700 flex-wrap">
        {TABS.map(t => (
          <button key={t.id}
                  onClick={() => setTab(t.id)}
                  className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors flex-1
                    ${tab === t.id
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-white hover:bg-slate-700'}`}>
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      <div>
        {tab === 'findings'      && <FindingsCard risk={risk} intent={ev.intent}
                                                  capabilities={ev.capabilities} caseId={id} />}
        {tab === 'static'        && <StaticTab ev={ev} />}
        {tab === 'behavior'      && <BehaviorFlow behaviors={ev.behaviors} />}
        {tab === 'capabilities'  && <CapabilityTable capabilities={ev.capabilities} />}
        {tab === 'dynamic'       && <DynamicTab ev={ev} />}
        {tab === 'intent'        && <IntentTab ev={ev} />}
        {tab === 'risk'          && <RiskTab ev={ev} />}
      </div>

    </div>
  )
}
