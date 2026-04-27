import { NavLink } from 'react-router-dom'
import { useWebSocket } from '../hooks/useWebSocket'

const NAV = [
  { to: '/', icon: '⬡', label: 'Dashboard' },
  { to: '/vulnerabilities', icon: '🔍', label: 'Vulnerabilities' },
  { to: '/jobs', icon: '⚙', label: 'Jobs' },
  { to: '/patch', icon: '🩹', label: 'Patch Viewer' },
  { to: '/config', icon: '🔧', label: 'Configuration' },
]

export default function Sidebar() {
  const { connected } = useWebSocket()

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <div className="sidebar-logo-icon">🔐</div>
        <div>
          <div className="sidebar-logo-text">AutoHeal</div>
          <div className="sidebar-logo-sub">AI Security Patcher</div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
          >
            <span style={{ fontSize: '16px' }}>{item.icon}</span>
            {item.label}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="live-indicator">
          <div className={`live-dot${connected ? '' : ' disconnected'}`} />
          {connected ? 'Live updates active' : 'Reconnecting...'}
        </div>
      </div>
    </aside>
  )
}
