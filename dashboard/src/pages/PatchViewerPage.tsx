import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, Job } from '../api/client'
import { SeverityBadge, StatusBadge, ScoreBadge } from '../components/StatusBadge'
import { useJobWebSocket } from '../hooks/useWebSocket'

function CodePanel({ title, code, lang = 'python' }: { title: string; code: string; lang?: string }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard.writeText(code)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }
  return (
    <div style={{ flex: 1, minWidth: 0 }}>
      <div className="flex items-center justify-between" style={{ marginBottom: '8px' }}>
        <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)' }}>{title}</span>
        <button className="btn btn-secondary" style={{ padding: '3px 8px', fontSize: '10px' }} onClick={copy}>
          {copied ? '✓ Copied' : 'Copy'}
        </button>
      </div>
      <pre className="code-block" style={{ maxHeight: '400px', overflowY: 'auto' }}>{code || '(empty)'}</pre>
    </div>
  )
}

export default function PatchViewerPage() {
  const [params] = useSearchParams()
  const jobId = params.get('job')
  const [job, setJob] = useState<Job | null>(null)
  const [jobs, setJobs] = useState<Job[]>([])
  const [tab, setTab] = useState<'diff' | 'reasoning' | 'validation'>('diff')

  useEffect(() => {
    api.listJobs(undefined, 50).then(data => {
      setJobs(data.filter(j => j.llm_response))
      if (jobId) {
        const found = data.find(j => j.job_id === jobId)
        if (found) setJob(found)
      } else if (data.length > 0) {
        setJob(data.find(j => j.llm_response) || null)
      }
    })
  }, [jobId])

  const { job: wsJob } = useJobWebSocket(job?.job_id || '')
  useEffect(() => { if (wsJob) setJob(wsJob) }, [wsJob])

  if (!job) {
    return (
      <div>
        <div className="page-header">
          <h1 className="page-title">Patch Viewer</h1>
        </div>
        {jobs.length === 0 ? (
          <div className="glass-card">
            <div className="empty-state">
              <div className="empty-state-icon">🩹</div>
              <div className="empty-state-title">No patches yet</div>
              <div className="empty-state-desc">Run a scan to generate AI-powered patches</div>
            </div>
          </div>
        ) : (
          <div>
            <p className="text-secondary" style={{ marginBottom: '16px' }}>Select a job to view its patch:</p>
            {jobs.map(j => (
              <div key={j.job_id} className="glass-card" style={{ padding: '14px 16px', marginBottom: '8px', cursor: 'pointer' }}
                onClick={() => setJob(j)}>
                <div className="flex items-center gap-2">
                  <StatusBadge status={j.status} />
                  {j.vulnerability && <SeverityBadge severity={j.vulnerability.severity as any} />}
                  <span style={{ fontSize: '13px', fontWeight: 500 }}>{j.vulnerability?.title}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    )
  }

  const v = job.vulnerability
  const llm = job.llm_response
  const val = job.validation_result

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Patch Viewer</h1>
          <p className="page-subtitle">{v?.title}</p>
        </div>
        <div className="flex gap-2">
          <StatusBadge status={job.status} />
          {v && <SeverityBadge severity={v.severity as any} />}
          {job.pr_url && (
            <a href={job.pr_url} target="_blank" rel="noopener noreferrer" className="btn btn-success" style={{ fontSize: '12px' }}>
              🔗 View PR
            </a>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1" style={{ marginBottom: '20px' }}>
        {[['diff', '⚡ Code Diff'], ['reasoning', '🧠 AI Reasoning'], ['validation', '✅ Validation']].map(([key, label]) => (
          <button key={key} onClick={() => setTab(key as any)}
            className="btn btn-secondary"
            style={{
              background: tab === key ? 'rgba(124,58,237,0.2)' : undefined,
              borderColor: tab === key ? 'var(--accent-primary)' : undefined
            }}>
            {label}
          </button>
        ))}
      </div>

      {/* Vuln metadata */}
      {v && (
        <div className="glass-card" style={{ padding: '16px 20px', marginBottom: '16px' }}>
          <div className="flex gap-4" style={{ flexWrap: 'wrap', fontSize: '12px' }}>
            <span><span className="text-muted">Type: </span><b style={{ color: 'var(--accent-cyan)' }}>{v.vuln_type}</b></span>
            <span><span className="text-muted">File: </span><span className="mono">{v.file_path}:{v.line_start}</span></span>
            {v.cwe_ids.map(cwe => <span key={cwe}><span className="text-muted">CWE: </span><b>{cwe}</b></span>)}
            {v.cvss_score && <span><span className="text-muted">CVSS: </span><b style={{ color: 'var(--sev-high)' }}>{v.cvss_score}</b></span>}
            {llm && <span><span className="text-muted">LLM: </span><b style={{ color: 'var(--accent-primary)' }}>{llm.model_name}</b></span>}
            {llm && <span><span className="text-muted">Latency: </span><b>{llm.latency_ms.toFixed(0)}ms</b></span>}
          </div>
        </div>
      )}

      {tab === 'diff' && (
        <div className="glass-card" style={{ padding: '20px' }}>
          {llm ? (
            <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap' }}>
              <CodePanel title="⚠ Vulnerable Code" code={v?.code_snippet || ''} />
              <CodePanel title="✅ AI-Generated Fix" code={llm.fixed_code} />
            </div>
          ) : (
            <div className="empty-state">
              <div className="spinner" />
              <div className="empty-state-desc">Waiting for LLM fix generation...</div>
            </div>
          )}
          {llm?.explanation && (
            <div style={{ marginTop: '20px', padding: '16px', background: 'rgba(0,0,0,0.3)', borderRadius: '8px' }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>💡 Explanation</div>
              <p style={{ fontSize: '13px', lineHeight: 1.7, color: 'var(--text-primary)' }}>{llm.explanation}</p>
            </div>
          )}
        </div>
      )}

      {tab === 'reasoning' && (
        <div className="glass-card" style={{ padding: '20px' }}>
          <div style={{ fontSize: '13px', fontWeight: 600, marginBottom: '16px' }}>🧠 LLM Reasoning Chain</div>
          {llm?.reasoning_trace ? (
            <pre className="code-block" style={{ maxHeight: '500px', overflowY: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
              {llm.reasoning_trace}
            </pre>
          ) : (
            <div className="text-muted" style={{ padding: '20px', textAlign: 'center' }}>
              No reasoning trace available. Use Claude Sonnet for CRITICAL vulnerabilities to enable extended thinking.
            </div>
          )}
          {llm && (
            <div className="flex gap-4" style={{ marginTop: '16px', fontSize: '12px', color: 'var(--text-secondary)' }}>
              <span>Model: <b style={{ color: 'var(--accent-primary)' }}>{llm.model_name}</b></span>
              <span>Prompt tokens: <b>{llm.prompt_tokens.toLocaleString()}</b></span>
              <span>Completion tokens: <b>{llm.completion_tokens.toLocaleString()}</b></span>
              <span>Latency: <b>{llm.latency_ms.toFixed(0)}ms</b></span>
            </div>
          )}
        </div>
      )}

      {tab === 'validation' && (
        <div className="glass-card" style={{ padding: '20px' }}>
          <div className="flex items-center gap-3" style={{ marginBottom: '20px' }}>
            <div style={{ fontSize: '13px', fontWeight: 600 }}>✅ Validation Results</div>
            {val && <ScoreBadge score={val.score} passed={val.passed} />}
          </div>
          {val ? (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: '12px', marginBottom: '20px' }}>
                {Object.entries(val.checks).map(([check, passed]) => (
                  <div key={check} style={{ background: 'rgba(0,0,0,0.3)', borderRadius: '8px', padding: '12px', borderLeft: `3px solid ${passed ? 'var(--accent-emerald)' : 'var(--sev-critical)'}` }}>
                    <div style={{ fontSize: '10px', color: 'var(--text-muted)', marginBottom: '4px', textTransform: 'uppercase' }}>{check.replace(/_/g, ' ')}</div>
                    <div style={{ color: passed ? 'var(--accent-emerald)' : 'var(--sev-critical)', fontWeight: 700 }}>{passed ? '✓ Pass' : '✗ Fail'}</div>
                  </div>
                ))}
              </div>
              {val.messages.length > 0 && (
                <div>
                  {val.messages.map((m, i) => (
                    <div key={i} className="alert alert-warning">{m}</div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="text-muted" style={{ textAlign: 'center', padding: '20px' }}>Validation not yet run</div>
          )}
        </div>
      )}
    </div>
  )
}
