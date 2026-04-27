import { Job } from '../api/client'
import { SeverityBadge, StatusBadge } from './StatusBadge'
import { Link } from 'react-router-dom'

const STEPS = ['SCANNING', 'FIXING', 'VALIDATING', 'CREATING_PR', 'COMPLETED']
const STEP_LABELS = ['Scan', 'Fix', 'Validate', 'Create PR', 'Done']
const STEP_ICONS = ['🔍', '🤖', '✅', '📤', '🎉']

function getStepIndex(status: string): number {
  const map: Record<string, number> = {
    PENDING: -1, SCANNING: 0, FIXING: 1, VALIDATING: 2,
    CREATING_PR: 3, COMPLETED: 4, FAILED: -2, SKIPPED: -2,
  }
  return map[status] ?? -1
}

interface JobCardProps {
  job: Job
  compact?: boolean
}

export default function JobCard({ job, compact = false }: JobCardProps) {
  const vuln = job.vulnerability
  const stepIdx = getStepIndex(job.status)
  const isFailed = job.status === 'FAILED'
  const isSkipped = job.status === 'SKIPPED'
  const isDone = job.status === 'COMPLETED'

  return (
    <div className="glass-card" style={{ padding: compact ? '14px 16px' : '20px', marginBottom: '12px' }}>
      {/* Header row */}
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <StatusBadge status={job.status} />
          {vuln && <SeverityBadge severity={vuln.severity as any} />}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-muted" style={{ fontSize: '11px', fontFamily: 'var(--font-mono)' }}>
            {job.job_id.slice(0, 8)}
          </span>
          <Link
            to={`/patch?job=${job.job_id}`}
            className="btn btn-secondary"
            style={{ padding: '4px 10px', fontSize: '11px' }}
          >
            View →
          </Link>
        </div>
      </div>

      {/* Vulnerability title */}
      {vuln && (
        <div style={{ marginBottom: '12px' }}>
          <div style={{ fontWeight: 600, fontSize: '13px', marginBottom: '2px' }}>
            {vuln.title}
          </div>
          <div className="text-muted" style={{ fontSize: '11px', fontFamily: 'var(--font-mono)' }}>
            {vuln.file_path}:{vuln.line_start}
          </div>
        </div>
      )}

      {/* Progress bar */}
      <div className="progress-bar" style={{ marginBottom: '12px' }}>
        <div
          className="progress-fill"
          style={{ width: `${job.progress_pct}%`, background: isFailed ? 'var(--sev-critical)' : undefined }}
        />
      </div>

      {!compact && (
        <>
          {/* Pipeline steps */}
          <div className="pipeline-steps">
            {STEPS.map((step, i) => {
              const done = isDone ? true : i < stepIdx
              const active = i === stepIdx && !isFailed && !isSkipped
              const failed = isFailed && i === stepIdx
              return (
                <>
                  {i > 0 && (
                    <div key={`conn-${i}`} className={`pipeline-connector${done || isDone ? ' done' : ''}`} />
                  )}
                  <div key={step} className="pipeline-step">
                    <div className={`pipeline-step-dot${active ? ' active' : done ? ' done' : failed ? ' failed' : ''}`}>
                      {STEP_ICONS[i]}
                    </div>
                    <div className="pipeline-step-label">{STEP_LABELS[i]}</div>
                  </div>
                </>
              )
            })}
          </div>

          {/* PR link */}
          {job.pr_url && (
            <div style={{ marginTop: '12px' }}>
              <a
                href={job.pr_url}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-success"
                style={{ fontSize: '12px', padding: '6px 12px' }}
              >
                🔗 View GitHub PR
              </a>
            </div>
          )}

          {/* Error */}
          {job.error && (
            <div className="alert alert-error" style={{ marginTop: '12px' }}>
              ⚠ {job.error}
            </div>
          )}

          {/* Log */}
          {job.log_messages && job.log_messages.length > 0 && (
            <div className="log-panel" style={{ marginTop: '12px' }}>
              {job.log_messages.map((msg, i) => (
                <div key={i} className="log-line">
                  <span className="log-msg">{msg}</span>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* Duration */}
      {job.duration_ms && (
        <div className="text-muted" style={{ fontSize: '10px', marginTop: '8px', textAlign: 'right' }}>
          ⏱ {(job.duration_ms / 1000).toFixed(1)}s
        </div>
      )}
    </div>
  )
}
