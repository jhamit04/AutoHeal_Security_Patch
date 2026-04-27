type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
type Status = 'PENDING' | 'SCANNING' | 'FIXING' | 'VALIDATING' | 'CREATING_PR' | 'COMPLETED' | 'FAILED' | 'SKIPPED'

interface SeverityBadgeProps { severity: Severity }
interface StatusBadgeProps { status: Status | string }

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const dots: Record<Severity, string> = {
    CRITICAL: '●', HIGH: '●', MEDIUM: '●', LOW: '●', INFO: '○'
  }
  return (
    <span className={`badge badge-${severity.toLowerCase()}`}>
      {dots[severity]} {severity}
    </span>
  )
}

export function StatusBadge({ status }: StatusBadgeProps) {
  const icons: Record<string, string> = {
    PENDING: '◌', SCANNING: '⟳', FIXING: '✦', VALIDATING: '◎',
    CREATING_PR: '↑', COMPLETED: '✓', FAILED: '✗', SKIPPED: '⊘'
  }
  return (
    <span className={`badge badge-${status.toLowerCase()}`}>
      {icons[status] || '?'} {status}
    </span>
  )
}

interface ScoreBadgeProps { score: number; passed: boolean }
export function ScoreBadge({ score, passed }: ScoreBadgeProps) {
  const cls = passed ? 'badge-completed' : score >= 0.5 ? 'badge-validating' : 'badge-failed'
  return (
    <span className={`badge ${cls}`}>
      {passed ? '✓' : '✗'} {Math.round(score * 100)}%
    </span>
  )
}
