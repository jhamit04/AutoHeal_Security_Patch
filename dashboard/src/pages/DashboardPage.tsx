import { useState, useEffect, useCallback } from 'react'
import { api, Job, SystemStatus } from '../api/client'
import { useWebSocket } from '../hooks/useWebSocket'
import JobCard from '../components/JobCard'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts'

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e', INFO: '#60a5fa'
}

export default function DashboardPage() {
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [jobs, setJobs] = useState<Job[]>([])
  const [scanning, setScanning] = useState(false)
  const [scanConfig, setScanConfig] = useState({
    scanner: 'mock', severity_filter: 'LOW', auto_pr: true, llm_mode: 'single'
  })

  const loadData = useCallback(async () => {
    const [s, j] = await Promise.all([api.getStatus(), api.listJobs(undefined, 20)])
    setStatus(s)
    setJobs(j)
  }, [])

  useEffect(() => { loadData() }, [loadData])

  // Live updates
  useWebSocket(useCallback((msg) => {
    if (msg.event === 'job_update' && msg.data) {
      setJobs(prev => {
        const idx = prev.findIndex(j => j.job_id === msg.data!.job_id)
        if (idx >= 0) { const n = [...prev]; n[idx] = msg.data!; return n }
        return [msg.data!, ...prev].slice(0, 20)
      })
    }
  }, []))

  const handleScan = async () => {
    setScanning(true)
    try {
      await api.triggerScan(scanConfig)
      setTimeout(loadData, 1000)
    } catch (e: any) {
      alert('Scan failed: ' + e.message)
    } finally {
      setScanning(false)
    }
  }

  // Stats
  const byStatus = jobs.reduce((acc, j) => {
    acc[j.status] = (acc[j.status] || 0) + 1; return acc
  }, {} as Record<string, number>)

  const bySeverity = jobs.reduce((acc, j) => {
    if (j.vulnerability) {
      acc[j.vulnerability.severity] = (acc[j.vulnerability.severity] || 0) + 1
    }
    return acc
  }, {} as Record<string, number>)

  const pieData = Object.entries(bySeverity).map(([k, v]) => ({ name: k, value: v }))
  const activeJobs = jobs.filter(j => !['COMPLETED','FAILED','SKIPPED'].includes(j.status))

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-subtitle">
            Real-time security patching pipeline status
          </p>
        </div>
        <div className="flex gap-2">
          <select
            className="form-select"
            value={scanConfig.scanner}
            onChange={e => setScanConfig(p => ({ ...p, scanner: e.target.value }))}
          >
            <option value="mock">Mock Scanner</option>
            <option value="sonarqube">SonarQube</option>
            <option value="snyk">Snyk</option>
            <option value="blackduck">Blackduck</option>
            <option value="skan">Skan</option>
            <option value="multi">All Scanners</option>
          </select>
          <select
            className="form-select"
            value={scanConfig.llm_mode}
            onChange={e => setScanConfig(p => ({ ...p, llm_mode: e.target.value }))}
          >
            <option value="single">Single LLM</option>
            <option value="ensemble">Ensemble</option>
            <option value="cost_aware">Cost-Aware</option>
          </select>
          <button
            id="trigger-scan-btn"
            className="btn btn-primary"
            onClick={handleScan}
            disabled={scanning}
          >
            {scanning ? <><span className="spinner" style={{width:14,height:14}} /> Scanning...</> : '▶ Run Scan'}
          </button>
        </div>
      </div>

      {/* System status */}
      {status && (
        <div className="glass-card" style={{ padding: '16px 20px', marginBottom: '24px' }}>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="live-dot" />
              <span style={{ fontSize: '13px', fontWeight: 600 }}>System Online</span>
              <span className="badge badge-completed">{status.version}</span>
            </div>
            <div className="flex gap-3" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              <span>Scanner: <b style={{ color: 'var(--accent-cyan)' }}>{status.scanner}</b></span>
              <span>LLM: <b style={{ color: 'var(--accent-primary)' }}>{status.llm_status?.primary}</b></span>
              <span>Mode: <b style={{ color: 'var(--text-primary)' }}>{status.llm_status?.mode}</b></span>
              <span>GitHub: <b style={{ color: status.github_connected ? 'var(--accent-emerald)' : 'var(--sev-critical)' }}>
                {status.github_connected ? '✓ Connected' : '✗ Not configured'}
              </b></span>
            </div>
          </div>
        </div>
      )}

      {/* Stats grid */}
      <div className="stats-grid">
        {[
          { label: 'Total Jobs', value: jobs.length, delta: '' },
          { label: 'Completed', value: byStatus['COMPLETED'] || 0, delta: '✓ Patched' },
          { label: 'Active', value: activeJobs.length, delta: 'In progress' },
          { label: 'Failed', value: byStatus['FAILED'] || 0, delta: byStatus['FAILED'] ? '⚠ Review needed' : '' },
          { label: 'PRs Created', value: jobs.filter(j => j.pr_url).length, delta: '↑ GitHub' },
        ].map(s => (
          <div key={s.label} className="glass-card stat-card">
            <div className="stat-label">{s.label}</div>
            <div className="stat-value">{s.value}</div>
            {s.delta && <div className="stat-delta">{s.delta}</div>}
          </div>
        ))}
      </div>

      {/* Charts + active jobs */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '20px', marginBottom: '24px' }}>
        {/* Severity pie */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ fontWeight: 600, marginBottom: '16px', fontSize: '13px' }}>By Severity</div>
          {pieData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <PieChart>
                <Pie data={pieData} cx="50%" cy="50%" innerRadius={45} outerRadius={75} paddingAngle={3} dataKey="value">
                  {pieData.map((entry) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#888'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: 'rgba(13,13,32,0.95)', border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px', fontSize: '12px' }}
                  labelStyle={{ color: 'white' }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="empty-state" style={{ padding: '30px' }}>
              <div className="empty-state-icon" style={{ fontSize: '32px' }}>📊</div>
              <div className="empty-state-desc">Run a scan to see data</div>
            </div>
          )}
          {/* Legend */}
          {pieData.map(d => (
            <div key={d.name} className="flex items-center gap-2" style={{ fontSize: '11px', marginTop: '4px' }}>
              <div style={{ width: 8, height: 8, borderRadius: '50%', background: SEV_COLORS[d.name] }} />
              <span className="text-secondary">{d.name}</span>
              <span style={{ marginLeft: 'auto', fontWeight: 600 }}>{d.value}</span>
            </div>
          ))}
        </div>

        {/* Recent jobs */}
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ fontWeight: 600, marginBottom: '16px', fontSize: '13px' }}>Recent Jobs</div>
          {jobs.length === 0 ? (
            <div className="empty-state">
              <div className="empty-state-icon">🔍</div>
              <div className="empty-state-title">No jobs yet</div>
              <div className="empty-state-desc">Run a scan to start the AutoHeal pipeline</div>
            </div>
          ) : (
            <div style={{ maxHeight: '400px', overflowY: 'auto' }}>
              {jobs.slice(0, 5).map(job => (
                <JobCard key={job.job_id} job={job} compact />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* LLM status */}
      {status?.llm_status && (
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ fontWeight: 600, marginBottom: '12px', fontSize: '13px' }}>🤖 LLM Configuration</div>
          <div className="flex gap-4">
            {[
              { label: 'Primary', value: status.llm_status.primary },
              { label: 'Secondary', value: status.llm_status.secondary },
              { label: 'Triage', value: status.llm_status.triage },
              { label: 'Mode', value: status.llm_status.mode },
            ].map(item => (
              <div key={item.label} style={{ background: 'rgba(0,0,0,0.3)', borderRadius: '8px', padding: '12px 16px', flex: 1 }}>
                <div style={{ fontSize: '10px', color: 'var(--text-muted)', marginBottom: '4px', textTransform: 'uppercase' }}>{item.label}</div>
                <div style={{ fontWeight: 700, color: 'var(--accent-cyan)' }}>{item.value}</div>
              </div>
            ))}
          </div>
          <div className="flex gap-2" style={{ marginTop: '12px', flexWrap: 'wrap' }}>
            {status.llm_status.available_llms?.map(llm => (
              <span key={llm} className="badge badge-completed">✓ {llm}</span>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
