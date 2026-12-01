import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { KeyRound, LogOut, PlugZap, User } from 'lucide-react';
import { API_BASE_URL, api, errorMessage } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { Card, ErrorState, Loading, Notice, useAsync } from '../components/ui.jsx';
import { fmtDate, humanize } from '../utils/format.js';

export default function Profile() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const health = useAsync(() => api.health(), []);
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' });
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);

  const changePw = async (e) => {
    e.preventDefault();
    setMsg(null);
    if (pw.next.length < 8 || !/[A-Za-z]/.test(pw.next) || !/\d/.test(pw.next)) {
      setMsg({ kind: 'error', text: 'New password needs at least 8 characters including a letter and a digit.' });
      return;
    }
    if (pw.next !== pw.confirm) { setMsg({ kind: 'error', text: 'New passwords do not match.' }); return; }
    setBusy(true);
    try {
      await api.changePassword(pw.current, pw.next);
      setPw({ current: '', next: '', confirm: '' });
      setMsg({ kind: 'ok', text: 'Password changed.' });
    } catch (err) {
      setMsg({ kind: 'error', text: await errorMessage(err) });
    } finally { setBusy(false); }
  };

  const doLogout = async () => { await logout(); navigate('/login'); };
  const h = health.data;

  return (
    <div className="page">
      <div className="page-head"><div><h1>Profile and settings</h1></div>
        <button className="btn btn-ghost" onClick={doLogout}><LogOut size={15} /> Log out</button>
      </div>
      <div className="grid-2">
        <Card title="Account" icon={User}>
          <dl className="kv-list">
            <div><dt>Username</dt><dd>{user.username}</dd></div>
            <div><dt>Email</dt><dd>{user.email}</dd></div>
            <div><dt>Full name</dt><dd>{user.full_name || '-'}</dd></div>
            <div><dt>Member since</dt><dd>{fmtDate(user.created_at)}</dd></div>
            <div><dt>Last login</dt><dd>{fmtDate(user.last_login_at)}</dd></div>
          </dl>
        </Card>

        <Card title="Change password" icon={KeyRound}>
          <form className="form-grid" onSubmit={changePw}>
            <label className="field span-2"><span>Current password</span>
              <input type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} /></label>
            <label className="field"><span>New password</span>
              <input type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} /></label>
            <label className="field"><span>Confirm</span>
              <input type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></label>
            <div className="span-2"><button className="btn btn-primary" disabled={busy}>Update password</button></div>
          </form>
          {msg && <Notice kind={msg.kind}>{msg.text}</Notice>}
        </Card>

        <Card title="API connection" icon={PlugZap} className="span-2"
          actions={<button className="btn btn-ghost btn-sm" onClick={health.reload}>Re-check</button>}>
          <p className="small muted">Endpoint: <span className="mono">{API_BASE_URL}</span> - API docs at <span className="mono">{API_BASE_URL}/docs</span></p>
          {health.loading ? <Loading /> : health.error ? <ErrorState message={health.error} onRetry={health.reload} /> : (
            <div className="two-col">
              <dl className="kv-list">
                <div><dt>Overall</dt><dd><span className={`pill pill-${h.status === 'ok' ? 'ok' : 'bad'}`}>{h.status}</span></dd></div>
                <div><dt>Database</dt><dd>{h.database.status} ({h.database.dialect || h.database.error})</dd></div>
                <div><dt>ML model</dt><dd>{h.model.available ? h.model.version : `unavailable - ${h.model.reason}`}</dd></div>
                <div><dt>Feature schema</dt><dd>v{h.feature_schema_version}</dd></div>
              </dl>
              <dl className="kv-list">
                {Object.entries(h.layers).map(([k, v]) => <div key={k}><dt>{humanize(k)}</dt><dd>{v ? 'enabled' : 'disabled'}</dd></div>)}
                {Object.entries(h.threat_intel).map(([k, v]) => <div key={k}><dt>{humanize(k)}</dt><dd>{humanize(v)}</dd></div>)}
              </dl>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
