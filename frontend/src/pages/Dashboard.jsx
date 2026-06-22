// src/pages/Dashboard.jsx
import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useUpload, useCases } from '../hooks/useApi.js'
import UploadZone from '../components/UploadZone.jsx'
import RiskBadge from '../components/RiskBadge.jsx'
import { RefreshCw, FileSearch, Clock, CheckCircle, XCircle, Loader } from 'lucide-react'

const STATUS_ICON = {
  completed:  <CheckCircle  size={14} className="text-green-400" />,
  processing: <Loader       size={14} className="text-blue-400 animate-spin" />,
  error:      <XCircle      size={14} className="text-red-400" />,
  queued:     <Clock        size={14} className="text-yellow-400" />,
}

export default function Dashboard({ showAll = false }) {
  const nav = useNavigate()
  const { upload, uploading, caseId: activeCaseId, status, error } = useUpload()
  const { cases, loading: casesLoading, refresh }                  = useCases()

  // Poll while a job is running
  const [pollId, setPollId] = useState(null)
  useEffect(() => {
    if (!activeCaseId) return
    const id = setInterval(async () => {
      const res = await fetch(`/api/cases/${activeCaseId}`)
      const data = await res.json()
      if (data.status === 'completed' || data.status === 'error') {
        clearInterval(id)
        refresh()
        nav(`/cases/${activeCaseId}`)
      }
    }, 3000)
    setPollId(id)
    return () => clearInterval(id)
  }, [activeCaseId])

  const handleUpload = (file, skipDynamic) => {
    upload(file, skipDynamic)
  }

  return (
    <div className="max-w-5xl mx-auto space-y-8">

      {/* Upload Section */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 p-6">
        <h2 className="text-white font-bold text-xl mb-1">Analyze APK</h2>
        <p className="text-slate-400 text-sm mb-5">
          Upload a suspicious APK. A forensic copy is created automatically.
          The original file is never modified.
        </p>
        <UploadZone onUpload={handleUpload} uploading={uploading} />

        {/* Status indicator */}
        {status && status !== 'completed' && (
          <div className={`mt-4 p-4 rounded-lg border text-sm flex items-center gap-3
            ${status === 'error'
              ? 'bg-red-900/30 border-red-700 text-red-300'
              : 'bg-blue-900/30 border-blue-700 text-blue-300'
            }`}>
            {status !== 'error'
              ? <Loader size={16} className="animate-spin flex-shrink-0" />
              : <XCircle size={16} className="flex-shrink-0" />
            }
            {status === 'uploading'   && 'Uploading APK...'}
            {status === 'processing'  && `Analysis running — Case ID: ${activeCaseId}. Redirecting when done...`}
            {status === 'error'       && `Error: ${error}`}
          </div>
        )}
      </div>

      {/* Cases Table */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-700">
          <div>
            <h2 className="text-white font-bold text-lg">Analysis Cases</h2>
            <p className="text-slate-400 text-sm">{cases.length} total</p>
          </div>
          <button
            onClick={refresh}
            className="flex items-center gap-2 text-sm text-slate-400 hover:text-white
                       bg-slate-700 hover:bg-slate-600 px-3 py-2 rounded-lg transition-colors">
            <RefreshCw size={14} />
            Refresh
          </button>
        </div>

        {casesLoading ? (
          <div className="p-8 text-center text-slate-400">
            <Loader size={24} className="mx-auto mb-2 animate-spin" />
            Loading cases...
          </div>
        ) : cases.length === 0 ? (
          <div className="p-12 text-center text-slate-500">
            <FileSearch size={40} className="mx-auto mb-3 opacity-40" />
            <p>No cases yet. Upload an APK to get started.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-slate-400 text-xs uppercase tracking-wide bg-slate-900">
                  <th className="px-4 py-3 text-left">File</th>
                  <th className="px-4 py-3 text-left">Package</th>
                  <th className="px-4 py-3 text-left">Risk</th>
                  <th className="px-4 py-3 text-left">Severity</th>
                  <th className="px-4 py-3 text-left">Status</th>
                  <th className="px-4 py-3 text-left">Date</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c, i) => (
                  <tr key={c.case_id}
                      onClick={() => nav(`/cases/${c.case_id}`)}
                      className={`border-t border-slate-700 cursor-pointer
                        hover:bg-slate-700 transition-colors
                        ${i % 2 === 0 ? 'bg-slate-800' : 'bg-slate-850'}`}>
                    <td className="px-4 py-3">
                      <div className="text-white font-medium truncate max-w-[180px]">
                        {c.original_file}
                      </div>
                      <div className="text-slate-500 text-xs font-mono">{c.sha256}</div>
                    </td>
                    <td className="px-4 py-3 text-slate-300 text-xs font-mono">
                      {c.package || '—'}
                    </td>
                    <td className="px-4 py-3">
                      {c.risk_score != null
                        ? <span className="text-white font-bold">{c.risk_score}<span className="text-slate-500 text-xs">/100</span></span>
                        : <span className="text-slate-500">—</span>
                      }
                    </td>
                    <td className="px-4 py-3">
                      {c.severity
                        ? <RiskBadge score={c.risk_score} severity={c.severity} size="sm" />
                        : <span className="text-slate-500 text-xs">—</span>
                      }
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 text-xs">
                        {STATUS_ICON[c.job_status] || STATUS_ICON.queued}
                        <span className="text-slate-400 capitalize">{c.job_status}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-500 text-xs">
                      {new Date(c.ingested_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

    </div>
  )
}
