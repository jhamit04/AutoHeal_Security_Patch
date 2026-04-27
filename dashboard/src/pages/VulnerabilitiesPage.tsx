import { useState, useEffect } from 'react'
import { api, Job } from '../api/client'
import { SeverityBadge, StatusBadge } from '../components/StatusBadge'
import { Link } from 'react-router-dom'

export default function VulnerabilitiesPage() {
  const [jobs, setJobs] = useState<Job[]>([])
  const [sortBy, setSortBy] = useState<'severity' | 'type' | 'file'>('severity')
  const [filterSev, setFilterSev] = useState('ALL')

  useEffect(() => {
    api.listJobs(undefined, 100).then(setJobs)
  }, [])

  const sevOrder: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }

  const vulns = jobs
    .filter(j => j.vulnerability)
    .filter(j => filterSev === 'ALL' || j.vulnerability!.severity === filterSev)
    .sort((a, b) => {
      const va = a.vulnerability!, vb = b.vulnerability!
      if (sortBy === 'severity') return (sevOrder[vb.severity] || 0) - (sevOrder[va.severity] || 0)
      if (sortBy === 'type') return va.vuln_type.localeCompare(vb.vuln_type)
      return va.file_path.localeCompare(vb.file_path)
    })

  const counts = jobs.reduce((acc, j) => {
    if (j.vulnerability) acc[j.vulnerability.severity] = (acc[j.vulnerability.severity] || 0) + 1
    return acc
  }, {} as Record<string, number>)

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Vulnerabilities</h1>
          <p className="page-subtitle">{vulns.length} total issues detected</p>
        </div>
        <div className="flex gap-2">
          <select className="form-select" value={filterSev} onChange={e => setFilterSev(e.target.value)}>
            <option value="ALL">All Severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => (
              <option key={s} value={s}>{s} ({counts[s] || 0})</option>
            ))}
          </select>
          <select className="form-select" value={sortBy} onChange={e => setSortBy(e.target.value as any)}>
            <option value="severity">Sort: Severity</option>
            <option value="type">Sort: Type</option>
            <option value="file">Sort: File</option>
          </select>
        </div>
      </div>

      <div className="stats-grid" style={{ marginBottom: '24px' }}>
        {[
          { sev: 'CRITICAL', color: 'var(--sev-critical)' },
          { sev: 'HIGH', color: 'var(--sev-high)' },
          { sev: 'MEDIUM', color: 'var(--sev-medium)' },
          { sev: 'LOW', color: 'var(--sev-low)' },
        ].map(({ sev, color }) => (
          <div key={sev} className="glass-card stat-card"
            style={{ cursor: 'pointer', borderColor: filterSev === sev ? color : undefined }}
            onClick={() => setFilterSev(prev => prev === sev ? 'ALL' : sev)}>
            <div className="stat-label">{sev}</div>
            <div className="stat-value" style={{ color }}>{counts[sev] || 0}</div>
          </div>
        ))}
      </div>

      <div className="glass-card" style={{ overflow: 'hidden' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>Vulnerability</th>
              <th>Type</th>
              <th>Severity</th>
              <th>File</th>
              <th>CWE</th>
              <th>CVSS</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {vulns.length === 0 ? (
              <tr><td colSpan={8} style={{ textAlign: 'center', padding: '40px', color: 'var(--text-muted)' }}>No vulnerabilities — run a scan first</td></tr>
            ) : vulns.map(job => {
              const v = job.vulnerability!
              return (
                <tr key={job.job_id}>
                  <td>
                    <div style={{ fontWeight: 500, color: 'var(--text-primary)', maxWidth: '260px' }} className="truncate">{v.title}</div>
                    <div className="text-muted mono" style={{ fontSize: '10px' }}>{v.vuln_id}</div>
                  </td>
                  <td><span className="badge badge-info" style={{ fontSize: '10px' }}>{v.vuln_type.replace(/_/g, ' ')}</span></td>
                  <td><SeverityBadge severity={v.severity as any} /></td>
                  <td><span className="mono text-muted" style={{ fontSize: '11px' }}>{v.file_path.split('/').slice(-2).join('/')}:{v.line_start}</span></td>
                  <td>
                    {v.cwe_ids.length > 0
                      ? <a href={`https://cwe.mitre.org/data/definitions/${v.cwe_ids[0].replace('CWE-', '')}.html`} target="_blank" rel="noopener noreferrer" style={{ color: 'var(--accent-cyan)', fontSize: '11px', textDecoration: 'none' }}>{v.cwe_ids[0]}↗</a>
                      : '—'}
                  </td>
                  <td>
                    {v.cvss_score
                      ? <span style={{ fontWeight: 700, fontSize: '13px', color: v.cvss_score >= 9 ? 'var(--sev-critical)' : v.cvss_score >= 7 ? 'var(--sev-high)' : 'var(--sev-medium)' }}>{v.cvss_score.toFixed(1)}</span>
                      : '—'}
                  </td>
                  <td><StatusBadge status={job.status} /></td>
                  <td><Link to={`/patch?job=${job.job_id}`} className="btn btn-secondary" style={{ padding: '4px 10px', fontSize: '11px' }}>View Fix</Link></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
