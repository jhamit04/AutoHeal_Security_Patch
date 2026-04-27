import { useState, useEffect, useCallback } from 'react'
import { api, Job } from '../api/client'
import { useWebSocket } from '../hooks/useWebSocket'
import JobCard from '../components/JobCard'

const STATUS_FILTERS = ['ALL', 'PENDING', 'SCANNING', 'FIXING', 'VALIDATING', 'CREATING_PR', 'COMPLETED', 'FAILED', 'SKIPPED']

export default function JobsPage() {
  const [jobs, setJobs] = useState<Job[]>([])
  const [statusFilter, setStatusFilter] = useState('ALL')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    const data = await api.listJobs(statusFilter === 'ALL' ? undefined : statusFilter, 50)
    setJobs(data)
    setLoading(false)
  }, [statusFilter])

  useEffect(() => { load() }, [load])

  useWebSocket(useCallback((msg) => {
    if (msg.event === 'job_update' && msg.data) {
      setJobs(prev => {
        const idx = prev.findIndex(j => j.job_id === msg.data!.job_id)
        if (idx >= 0) { const n = [...prev]; n[idx] = msg.data!; return n }
        if (statusFilter === 'ALL') return [msg.data!, ...prev]
        return prev
      })
    }
  }, [statusFilter]))

  const byStatus = jobs.reduce((acc, j) => {
    acc[j.status] = (acc[j.status] || 0) + 1; return acc
  }, {} as Record<string, number>)

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Jobs</h1>
          <p className="page-subtitle">All vulnerability patching jobs — live updates via WebSocket</p>
        </div>
        <button className="btn btn-secondary" onClick={load}>↻ Refresh</button>
      </div>

      {/* Status filter pills */}
      <div className="flex gap-2" style={{ marginBottom: '20px', flexWrap: 'wrap' }}>
        {STATUS_FILTERS.map(s => (
          <button
            key={s}
            onClick={() => setStatusFilter(s)}
            className="btn btn-secondary"
            style={{
              padding: '5px 12px',
              fontSize: '11px',
              background: statusFilter === s ? 'rgba(124,58,237,0.2)' : undefined,
              borderColor: statusFilter === s ? 'var(--accent-primary)' : undefined,
              color: statusFilter === s ? 'var(--text-primary)' : undefined,
            }}
          >
            {s} {s !== 'ALL' && byStatus[s] ? `(${byStatus[s]})` : ''}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="flex items-center gap-2" style={{ padding: '40px', justifyContent: 'center' }}>
          <span className="spinner" /> <span className="text-muted">Loading jobs...</span>
        </div>
      ) : jobs.length === 0 ? (
        <div className="glass-card">
          <div className="empty-state">
            <div className="empty-state-icon">⚙</div>
            <div className="empty-state-title">No jobs found</div>
            <div className="empty-state-desc">Run a scan from the Dashboard to create jobs</div>
          </div>
        </div>
      ) : (
        <div>
          {jobs.map(job => (
            <JobCard key={job.job_id} job={job} />
          ))}
        </div>
      )}
    </div>
  )
}
