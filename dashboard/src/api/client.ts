// AutoHeal API client
const BASE = '/api'

export interface Vulnerability {
  vuln_id: string
  title: string
  description: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
  vuln_type: string
  file_path: string
  line_start: number
  line_end: number
  code_snippet: string
  scanner_name: string
  rule_id: string
  cwe_ids: string[]
  cvss_score: number | null
  fix_effort: string
  detected_at: string
}

export interface LLMResponse {
  model_name: string
  provider: string
  fixed_code: string
  explanation: string
  reasoning_trace: string
  prompt_tokens: number
  completion_tokens: number
  latency_ms: number
  confidence: number
}

export interface ValidationResult {
  passed: boolean
  score: number
  checks: Record<string, boolean>
  messages: string[]
  bandit_issues_count: number
}

export interface Job {
  job_id: string
  status: string
  vulnerability: Vulnerability | null
  llm_response: LLMResponse | null
  validation_result: ValidationResult | null
  branch_name: string | null
  pr_url: string | null
  error: string | null
  created_at: string
  updated_at: string
  duration_ms: number | null
  progress_pct: number
  log_messages: string[]
}

export interface ScanRun {
  run_id: string
  scanner: string
  status: string
  total_vulns: number
  jobs: string[]
  started_at: string
  completed_at: string | null
}

export interface SystemStatus {
  status: string
  version: string
  scanner: string
  llm_status: {
    mode: string
    primary: string
    secondary: string
    triage: string
    available_llms: string[]
  }
  github_connected: boolean
  active_jobs: number
  total_jobs: number
  uptime_seconds: number
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }))
    throw new Error(err.error || res.statusText)
  }
  return res.json()
}

export const api = {
  // System
  getStatus: () => request<SystemStatus>('/status'),

  // Scan
  triggerScan: (opts: {
    scanner?: string
    severity_filter?: string
    max_issues?: number
    auto_pr?: boolean
    llm_mode?: string
    github_repo?: string
  }) => request('/scan/trigger', { method: 'POST', body: JSON.stringify(opts) }),

  listRuns: (limit = 20) => request<ScanRun[]>(`/runs?limit=${limit}`),
  getRun: (runId: string) => request<ScanRun>(`/runs/${runId}`),

  // Jobs
  listJobs: (status?: string, limit = 50) =>
    request<Job[]>(`/jobs?limit=${limit}${status ? `&status=${status}` : ''}`),
  getJob: (jobId: string) => request<Job>(`/jobs/${jobId}`),
  approveJob: (jobId: string, approve: boolean, comment?: string) =>
    request(`/jobs/${jobId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ approve, comment }),
    }),

  // Config
  getLLMConfig: () => request<SystemStatus['llm_status']>('/config/llm'),
  updateLLMConfig: (cfg: {
    primary?: string
    secondary?: string
    triage?: string
    mode?: string
  }) => request('/config/llm', { method: 'PATCH', body: JSON.stringify(cfg) }),

  getScannerConfig: () =>
    request<{ current: string; available: string[]; configured: Record<string, boolean> }>(
      '/config/scanners'
    ),
}
