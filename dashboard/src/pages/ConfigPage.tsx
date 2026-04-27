import { useState, useEffect } from 'react'
import { api } from '../api/client'

const LLM_OPTIONS = ['claude', 'openai', 'gemini']
const MODE_OPTIONS = [
  { value: 'single', label: 'Single', desc: 'Use primary LLM, auto-fallback to secondary' },
  { value: 'ensemble', label: 'Ensemble', desc: 'All LLMs generate fixes, best one wins' },
  { value: 'cost_aware', label: 'Cost-Aware', desc: 'Cheap LLM for LOW/MEDIUM, best for CRITICAL/HIGH' },
]

const SCANNER_DESCRIPTIONS: Record<string, string> = {
  mock: 'Built-in simulator with 10+ realistic vulnerability types. No credentials needed.',
  sonarqube: 'SonarQube / SonarCloud REST API. Requires SONARQUBE_TOKEN and PROJECT_KEY.',
  snyk: 'Snyk cloud scanner for dependency vulnerabilities. Requires SNYK_TOKEN.',
  blackduck: 'Synopsys Black Duck for open-source risk. Requires BLACKDUCK_URL and TOKEN.',
  skan: 'Open-source SAST (AppThreat/skan). Scans local source directory. Free.',
  multi: 'Runs ALL configured scanners and merges deduplicated results.',
}

export default function ConfigPage() {
  const [llmConfig, setLlmConfig] = useState({ primary: 'claude', secondary: 'openai', triage: 'gemini', mode: 'single', available_llms: [] as string[] })
  const [scannerConfig, setScannerConfig] = useState({ current: 'mock', available: [] as string[], configured: {} as Record<string, boolean> })
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [dirty, setDirty] = useState<Partial<typeof llmConfig>>({})

  useEffect(() => {
    Promise.all([api.getLLMConfig(), api.getScannerConfig()]).then(([llm, scanner]) => {
      setLlmConfig(llm as any)
      setScannerConfig(scanner)
    }).catch(() => {})
  }, [])

  const handleLLMChange = (field: string, value: string) => {
    setDirty(prev => ({ ...prev, [field]: value }))
    setLlmConfig(prev => ({ ...prev, [field]: value }))
  }

  const saveLLMConfig = async () => {
    setSaving(true)
    try {
      const updated = await api.updateLLMConfig(dirty)
      setLlmConfig(prev => ({ ...prev, ...updated }))
      setSaved(true)
      setDirty({})
      setTimeout(() => setSaved(false), 2000)
    } catch (e: any) {
      alert('Failed to save: ' + e.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Configuration</h1>
      </div>

      {/* LLM Strategy */}
      <div className="glass-card" style={{ padding: '24px', marginBottom: '20px' }}>
        <div style={{ fontWeight: 700, fontSize: '15px', marginBottom: '4px' }}>🤖 LLM Strategy</div>
        <p className="text-secondary" style={{ fontSize: '12px', marginBottom: '20px' }}>
          Hot-reloadable — changes apply immediately without restart.
          Set API keys in your <span className="mono">.env</span> file.
        </p>

        {/* Mode */}
        <div style={{ marginBottom: '20px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '10px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>Mode</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '10px' }}>
            {MODE_OPTIONS.map(m => (
              <div key={m.value}
                onClick={() => handleLLMChange('mode', m.value)}
                style={{
                  padding: '14px',
                  borderRadius: '10px',
                  border: `1px solid ${llmConfig.mode === m.value ? 'var(--accent-primary)' : 'var(--bg-glass-border)'}`,
                  background: llmConfig.mode === m.value ? 'rgba(124,58,237,0.1)' : 'var(--bg-glass)',
                  cursor: 'pointer',
                  transition: 'all 0.2s',
                }}>
                <div style={{ fontWeight: 600, marginBottom: '4px' }}>{m.label}</div>
                <div style={{ fontSize: '11px', color: 'var(--text-muted)', lineHeight: 1.4 }}>{m.desc}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Primary / Secondary / Triage */}
        {[
          { field: 'primary', label: 'Primary LLM', desc: 'Used for fix generation (best quality)' },
          { field: 'secondary', label: 'Secondary LLM', desc: 'Fallback if primary fails' },
          { field: 'triage', label: 'Triage LLM', desc: 'Fast & cheap — severity classification' },
        ].map(({ field, label, desc }) => (
          <div key={field} style={{ marginBottom: '16px' }}>
            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>{label}</div>
            <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginBottom: '8px' }}>{desc}</div>
            <div className="flex gap-2">
              {LLM_OPTIONS.map(llm => {
                const isAvailable = llmConfig.available_llms?.includes(llm)
                const selected = (llmConfig as any)[field] === llm
                return (
                  <button key={llm} onClick={() => handleLLMChange(field, llm)}
                    className="btn btn-secondary"
                    style={{
                      background: selected ? 'rgba(124,58,237,0.2)' : undefined,
                      borderColor: selected ? 'var(--accent-primary)' : undefined,
                      opacity: isAvailable ? 1 : 0.5,
                    }}>
                    {selected ? '✓ ' : ''}{llm.charAt(0).toUpperCase() + llm.slice(1)}
                    {!isAvailable && <span style={{ fontSize: '9px', marginLeft: '4px', color: 'var(--sev-critical)' }}>NO KEY</span>}
                  </button>
                )
              })}
            </div>
          </div>
        ))}

        {/* API Key status */}
        <div style={{ background: 'rgba(0,0,0,0.3)', borderRadius: '8px', padding: '14px', marginBottom: '16px' }}>
          <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '8px', textTransform: 'uppercase' }}>API Key Status</div>
          {[
            { llm: 'claude', label: 'Anthropic (Claude)', env: 'ANTHROPIC_API_KEY' },
            { llm: 'openai', label: 'OpenAI (GPT-4o)', env: 'OPENAI_API_KEY' },
            { llm: 'gemini', label: 'Google (Gemini)', env: 'GOOGLE_API_KEY' },
          ].map(({ llm, label, env }) => {
            const has = llmConfig.available_llms?.includes(llm)
            return (
              <div key={llm} className="flex items-center justify-between" style={{ marginBottom: '6px' }}>
                <span style={{ fontSize: '12px' }}>{label}</span>
                <div className="flex items-center gap-2">
                  <span className="mono text-muted" style={{ fontSize: '10px' }}>{env}</span>
                  <span className={`badge ${has ? 'badge-completed' : 'badge-failed'}`}>
                    {has ? '✓ Set' : '✗ Missing'}
                  </span>
                </div>
              </div>
            )
          })}
        </div>

        <div className="flex items-center gap-3">
          <button className="btn btn-primary" onClick={saveLLMConfig} disabled={saving || Object.keys(dirty).length === 0}>
            {saving ? 'Saving...' : 'Save LLM Config'}
          </button>
          {saved && <span className="badge badge-completed">✓ Saved</span>}
        </div>
      </div>

      {/* Scanner config */}
      <div className="glass-card" style={{ padding: '24px' }}>
        <div style={{ fontWeight: 700, fontSize: '15px', marginBottom: '4px' }}>🔍 Scanner Configuration</div>
        <p className="text-secondary" style={{ fontSize: '12px', marginBottom: '20px' }}>
          Active scanner: <b style={{ color: 'var(--accent-cyan)' }}>{scannerConfig.current}</b>.
          Override per-scan using the Dashboard scan trigger. Set credentials in <span className="mono">.env</span>.
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: '12px' }}>
          {scannerConfig.available?.map(scanner => {
            const isConfigured = scannerConfig.configured?.[scanner]
            const isCurrent = scannerConfig.current === scanner
            return (
              <div key={scanner} style={{
                padding: '16px',
                borderRadius: '10px',
                border: `1px solid ${isCurrent ? 'var(--accent-cyan)' : 'var(--bg-glass-border)'}`,
                background: isCurrent ? 'rgba(6,182,212,0.05)' : 'var(--bg-glass)',
              }}>
                <div className="flex items-center justify-between" style={{ marginBottom: '6px' }}>
                  <span style={{ fontWeight: 600, textTransform: 'capitalize' }}>{scanner}</span>
                  <div className="flex gap-1">
                    {isCurrent && <span className="badge badge-scanning">Active</span>}
                    <span className={`badge ${isConfigured ? 'badge-completed' : 'badge-skipped'}`}>
                      {isConfigured ? '✓ Ready' : '○ Setup needed'}
                    </span>
                  </div>
                </div>
                <p style={{ fontSize: '11px', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                  {SCANNER_DESCRIPTIONS[scanner]}
                </p>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
