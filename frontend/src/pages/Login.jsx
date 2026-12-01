import { useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { LogIn, Shield } from 'lucide-react';
import { errorMessage } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { Notice } from '../components/ui.jsx';

export default function Login() {
  const { user, login, sessionExpired } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [form, setForm] = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to={location.state?.from || '/'} replace />;

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    if (!form.username.trim() || !form.password) {
      setError('Enter your username (or email) and password.');
      return;
    }
    setBusy(true);
    try {
      await login(form.username.trim(), form.password);
      navigate(location.state?.from || '/', { replace: true });
    } catch (err) {
      setError(await errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-page">
      <form className="auth-card" onSubmit={submit} noValidate>
        <div className="auth-brand"><Shield size={28} aria-hidden="true" /><span>PhishGuard</span></div>
        <h1>Sign in</h1>
        <p className="muted">Real-time phishing URL detection with multi-layer analysis.</p>
        {location.state?.registered && <Notice kind="ok">Account created. You can sign in now.</Notice>}
        {sessionExpired && <Notice kind="warn">Your session expired. Please sign in again.</Notice>}
        {error && <Notice kind="error">{error}</Notice>}
        <label className="field">
          <span>Username or email</span>
          <input autoComplete="username" value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })} />
        </label>
        <label className="field">
          <span>Password</span>
          <input type="password" autoComplete="current-password" value={form.password}
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </label>
        <button className="btn btn-primary btn-block" disabled={busy}>
          <LogIn size={16} /> {busy ? 'Signing in...' : 'Sign in'}
        </button>
        <p className="muted small">No account? <Link to="/register">Create one</Link></p>
      </form>
    </div>
  );
}
