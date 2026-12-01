import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CircleHelp, Inbox, Loader2, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { errorMessage } from '../api/client.js';
import { CLASS_COLORS } from '../utils/format.js';

const CLASS_ICONS = {
  PHISHING: ShieldAlert,
  SUSPICIOUS: AlertTriangle,
  UNKNOWN: ShieldQuestion,
  LEGITIMATE: ShieldCheck,
};

export function ClassBadge({ value, large = false }) {
  if (!value) return <span className="badge badge-muted">-</span>;
  const Icon = CLASS_ICONS[value] || CircleHelp;
  return (
    <span className={`badge badge-${value.toLowerCase()} ${large ? 'badge-lg' : ''}`}>
      <Icon size={large ? 18 : 13} aria-hidden="true" />
      {value}
    </span>
  );
}

export function StatusBadge({ value }) {
  const cls = { COMPLETED: 'ok', FAILED: 'bad', RUNNING: 'run', PENDING: 'run', VALID: 'ok', INVALID: 'bad' }[value] || 'muted';
  return (
    <span className={`pill pill-${cls}`}>
      {(value === 'RUNNING' || value === 'PENDING') && <Loader2 size={12} className="spin" aria-hidden="true" />}
      {value}
    </span>
  );
}

export function Card({ title, icon: Icon, actions, children, className = '' }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <h2>{Icon && <Icon size={16} aria-hidden="true" />}{title}</h2>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      <div className="card-body">{children}</div>
    </section>
  );
}

export function StatTile({ label, value, sub, accent, icon: Icon }) {
  return (
    <div className="stat-tile">
      <div className="stat-label">
        {Icon && <Icon size={14} aria-hidden="true" style={accent ? { color: accent } : undefined} />}
        {label}
      </div>
      <div className="stat-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export function Loading({ label = 'Loading...' }) {
  return (
    <div className="state state-loading" role="status">
      <Loader2 size={20} className="spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <div className="state state-error" role="alert">
      <AlertTriangle size={18} aria-hidden="true" />
      <span>{message}</span>
      {onRetry && <button className="btn btn-ghost btn-sm" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function EmptyState({ title, children, icon: Icon = Inbox }) {
  return (
    <div className="state state-empty">
      <Icon size={22} aria-hidden="true" />
      <div>
        <strong>{title}</strong>
        {children && <div className="muted">{children}</div>}
      </div>
    </div>
  );
}

export function Notice({ kind = 'info', children }) {
  return <div className={`notice notice-${kind}`}>{children}</div>;
}

/** Runs an async loader, tracking loading/error state. */
export function useAsync(loader, deps = []) {
  const [state, setState] = useState({ data: null, loading: true, error: null });
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true; // reset on (StrictMode) re-mount
    return () => { mounted.current = false; };
  }, []);
  const run = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const data = await loader();
      if (mounted.current) setState({ data, loading: false, error: null });
    } catch (e) {
      const msg = await errorMessage(e);
      if (mounted.current) setState({ data: null, loading: false, error: msg });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { run(); }, [run]);
  return { ...state, reload: run };
}

export function ChartTooltip({ active, payload, label, valueFormatter = (v) => v, labelFormatter }) {
  if (!active || !payload || !payload.length) return null;
  return (
    <div className="chart-tooltip">
      {label !== undefined && <div className="tt-label">{labelFormatter ? labelFormatter(label) : label}</div>}
      {payload.map((p) => (
        <div className="tt-row" key={p.dataKey || p.name}>
          <span className="tt-swatch" style={{ background: p.color || p.payload?.fill }} />
          <span className="tt-name">{p.name}</span>
          <span className="tt-val">{valueFormatter(p.value, p)}</span>
        </div>
      ))}
    </div>
  );
}

export function Legend({ items }) {
  return (
    <ul className="legend">
      {items.map((it) => (
        <li key={it.label}><span className="tt-swatch" style={{ background: it.color }} />{it.label}</li>
      ))}
    </ul>
  );
}

export { CLASS_COLORS };
