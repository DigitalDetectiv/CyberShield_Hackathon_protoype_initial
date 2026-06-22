// src/hooks/useApi.js
// All API calls live here. Components never call fetch/axios directly.
import { useState, useEffect, useCallback } from 'react'
import axios from 'axios'

const api = axios.create({ baseURL: '/api' })

// ── Upload + poll ─────────────────────────────────────────────
export function useUpload() {
  const [state, setState] = useState({
    uploading: false,
    caseId: null,
    status: null,   // queued | processing | completed | error
    result: null,
    error: null,
  })

  const upload = useCallback(async (file, skipDynamic = false) => {
    setState({ uploading: true, caseId: null, status: 'uploading', result: null, error: null })
    const form = new FormData()
    form.append('file', file)
    try {
      const res = await api.post(`/analyze?skip_dynamic=${skipDynamic}`, form)
      const { case_id } = res.data
      setState(s => ({ ...s, uploading: false, caseId: case_id, status: 'processing' }))
      return case_id
    } catch (e) {
      setState(s => ({ ...s, uploading: false, status: 'error', error: e.message }))
      return null
    }
  }, [])

  const poll = useCallback(async (caseId) => {
    try {
      const res = await api.get(`/cases/${caseId}`)
      const { status, summary, evidence, error } = res.data
      setState(s => ({ ...s, status, result: summary || null, error: error || null }))
      return status
    } catch {
      return 'error'
    }
  }, [])

  return { ...state, upload, poll }
}

// ── Fetch one case ────────────────────────────────────────────
export function useCase(caseId) {
  const [data, setData]       = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError]     = useState(null)

  useEffect(() => {
    if (!caseId) return
    setLoading(true)
    api.get(`/cases/${caseId}`)
      .then(r => { setData(r.data); setLoading(false) })
      .catch(e => { setError(e.message); setLoading(false) })
  }, [caseId])

  return { data, loading, error }
}

// ── Fetch all cases ───────────────────────────────────────────
export function useCases() {
  const [cases, setCases]     = useState([])
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(() => {
    setLoading(true)
    api.get('/cases')
      .then(r => { setCases(r.data.cases || []); setLoading(false) })
      .catch(() => setLoading(false))
  }, [])

  useEffect(() => { refresh() }, [refresh])
  return { cases, loading, refresh }
}
