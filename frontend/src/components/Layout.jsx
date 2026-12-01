import { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  BarChart3, Brain, Database, FileText, FlaskConical, History, LayoutDashboard, LogOut, Menu, ScanSearch,
  Shield, UserCog, X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';
import { api } from '../api/client.js';

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/scan', label: 'URL Scanner', icon: ScanSearch },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/research', label: 'Research Evaluation', icon: FlaskConical },
  { to: '/datasets', label: 'Datasets', icon: Database },
  { to: '/models', label: 'Models', icon: Brain },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/profile', label: 'Profile & Settings', icon: UserCog },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [apiOk, setApiOk] = useState(null);

  useEffect(() => {
    let alive = true;
    const check = () => api.health().then((h) => alive && setApiOk(h.status === 'ok')).catch(() => alive && setApiOk(false));
    check();
    const t = setInterval(check, 30000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  const doLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="shell">
      <aside className={`sidebar ${open ? 'open' : ''}`}>
        <div className="brand">
          <Shield size={22} aria-hidden="true" />
          <div>
            <div className="brand-name">PhishGuard</div>
            <div className="brand-sub">URL Threat Analysis</div>
          </div>
          <button className="icon-btn only-mobile" onClick={() => setOpen(false)} aria-label="Close menu"><X size={18} /></button>
        </div>
        <nav>
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} onClick={() => setOpen(false)}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="api-status">
            <span className={`dot ${apiOk === null ? '' : apiOk ? 'dot-ok' : 'dot-bad'}`} />
            API {apiOk === null ? 'checking' : apiOk ? 'connected' : 'unreachable'}
          </div>
          <div className="user-chip">
            <BarChart3 size={14} aria-hidden="true" />
            <span title={user?.email}>{user?.username}</span>
          </div>
          <button className="btn btn-ghost btn-block" onClick={doLogout}><LogOut size={15} /> Log out</button>
        </div>
      </aside>
      {open && <div className="backdrop" onClick={() => setOpen(false)} />}
      <div className="main">
        <header className="topbar only-mobile">
          <button className="icon-btn" onClick={() => setOpen(true)} aria-label="Open menu"><Menu size={20} /></button>
          <span className="brand-name">PhishGuard</span>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
