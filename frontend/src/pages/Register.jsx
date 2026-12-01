import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { Shield, UserPlus } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import { Notice } from '../components/ui.jsx';

function validate(f) {
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.email)) return 'Enter a valid email address.';
  if (!/^[A-Za-z0-9_.-]{3,64}$/.test(f.username)) return 'Username must be 3-64 characters: letters, digits, _ . -';
  if (f.password.length < 8) return 'Password must be at least 8 characters.';
  if (!/[A-Za-z]/.test(f.password) || !/\d/.test(f.password)) return 'Password must contain a letter and a digit.';
  if (new TextEncoder().encode(f.password).length > 72) return 'Password must be at most 72 bytes.';
  if (f.password !== f.confirm) return 'Passwords do not match.';
  return '';
}

export default function Register() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [f, setF] = useState({ email: '', username: '', full_name: '', password: '', confirm: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    const v = validate(f);
    if (v) { setError(v); return; }
    setBusy(true);
    setError('');
    try {
      await api.register({ email: f.email.trim(), username: f.username.trim(),
        full_name: f.full_name.trim() || null, password: f.password });
      navigate('/login', { state: { registered: true } });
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
        <h1>Create account</h1>
        {error && <Notice kind="error">{error}</Notice>}
        <label className="field"><span>Email</span>
          <input type="email" autoComplete="email" value={f.email} onChange={set('email')} /></label>
        <label className="field"><span>Username</span>
          <input autoComplete="username" value={f.username} onChange={set('username')} /></label>
        <label className="field"><span>Full name (optional)</span>
          <input autoComplete="name" value={f.full_name} onChange={set('full_name')} /></label>
        <label className="field"><span>Password</span>
          <input type="password" autoComplete="new-password" value={f.password} onChange={set('password')} /></label>
        <label className="field"><span>Confirm password</span>
          <input type="password" autoComplete="new-password" value={f.confirm} onChange={set('confirm')} /></label>
        <p className="muted small">At least 8 characters, including a letter and a digit.</p>
        <button className="btn btn-primary btn-block" disabled={busy}>
          <UserPlus size={16} /> {busy ? 'Creating...' : 'Create account'}
        </button>
        <p className="muted small">Already registered? <Link to="/login">Sign in</Link></p>
      </form>
    </div>
  );
}
