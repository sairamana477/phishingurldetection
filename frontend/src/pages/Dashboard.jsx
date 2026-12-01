import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { Activity, AlertTriangle, Brain, Gauge, ScanSearch, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { api } from '../api/client.js';
import {
  Card, ChartTooltip, ClassBadge, EmptyState, ErrorState, Legend, Loading, StatTile, StatusBadge, useAsync,
} from '../components/ui.jsx';
import { CLASS_COLORS, CLASS_ORDER, MODEL_COLORS, MODEL_LABELS, fmtDate, fmtInt, fmtMs, fmtPct } from '../utils/format.js';

const AXIS = { stroke: '#5b6b84', fontSize: 11, tickLine: false };
const GRID = { stroke: '#22314a', strokeDasharray: '0', vertical: false };
const SURFACE = '#111c2e';

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const ov = useAsync(() => api.overview(), []);
  const tr = useAsync(() => api.trends(days), [days]);
  const mp = useAsync(() => api.modelPerformance(), []);

  if (ov.loading && !ov.data) return <Loading label="Loading dashboard..." />;
  if (ov.error) return <ErrorState message={ov.error} onRetry={ov.reload} />;
  const o = ov.data;
  const cc = o.classification_counts;
  const dist = CLASS_ORDER.map((c) => ({ name: c, count: cc[c] || 0 }));
  const hasTrend = tr.data?.series?.some((d) => CLASS_ORDER.some((c) => d[c] > 0));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">Your scan activity and the active detection model.</p>
        </div>
        <Link to="/scan" className="btn btn-primary"><ScanSearch size={16} /> Scan a URL</Link>
      </div>

      <div className="stat-grid">
        <StatTile label="Total URLs scanned" value={fmtInt(o.total_scans)} icon={Activity}
          sub={`${fmtInt(o.completed_scans)} completed, ${fmtInt(o.failed_scans)} failed, ${fmtInt(o.in_progress_scans)} in progress`} />
        <StatTile label="Phishing" value={fmtInt(cc.PHISHING)} icon={ShieldAlert} accent={CLASS_COLORS.PHISHING} />
        <StatTile label="Suspicious" value={fmtInt(cc.SUSPICIOUS)} icon={AlertTriangle} accent={CLASS_COLORS.SUSPICIOUS} />
        <StatTile label="Unknown" value={fmtInt(cc.UNKNOWN)} icon={ShieldQuestion} accent={CLASS_COLORS.UNKNOWN} />
        <StatTile label="Legitimate" value={fmtInt(cc.LEGITIMATE)} icon={ShieldCheck} accent={CLASS_COLORS.LEGITIMATE} />
        <StatTile label="Avg. scan time" value={fmtMs(o.average_duration_ms ? Math.round(o.average_duration_ms) : null)} icon={Gauge} />
      </div>

      <div className="grid-2">
        <Card title="Detection trends" icon={Activity} className="span-2"
          actions={(
            <div className="seg" role="group" aria-label="Time range">
              {[7, 30, 90].map((d) => (
                <button key={d} className={days === d ? 'active' : ''} onClick={() => setDays(d)}>{d}d</button>
              ))}
            </div>
          )}>
          {tr.loading && !tr.data ? <Loading /> : tr.error ? <ErrorState message={tr.error} onRetry={tr.reload} /> : !hasTrend ? (
            <EmptyState title="No completed scans in this period">Scan URLs to see daily detection trends.</EmptyState>
          ) : (
            <>
              <Legend items={CLASS_ORDER.map((c) => ({ label: c, color: CLASS_COLORS[c] }))} />
              <div className="chart-box">
                <ResponsiveContainer width="100%" height={260}>
                  <BarChart data={tr.data.series} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                    <CartesianGrid {...GRID} />
                    <XAxis dataKey="date" {...AXIS} tickFormatter={(d) => d.slice(5)} minTickGap={16} />
                    <YAxis {...AXIS} allowDecimals={false} axisLine={false} />
                    <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }} content={<ChartTooltip />} />
                    {CLASS_ORDER.map((c, i) => (
                      <Bar isAnimationActive={false} key={c} dataKey={c} name={c} stackId="a" fill={CLASS_COLORS[c]} stroke={SURFACE} strokeWidth={2}
                        radius={i === CLASS_ORDER.length - 1 ? [4, 4, 0, 0] : 0} maxBarSize={28} />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </>
          )}
        </Card>

        <Card title="Classification distribution" icon={ShieldQuestion}>
          {o.completed_scans === 0 ? <EmptyState title="No completed scans yet" /> : (
            <div className="chart-box">
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={dist} layout="vertical" margin={{ top: 4, right: 32, left: 24, bottom: 0 }}>
                  <CartesianGrid {...GRID} horizontal={false} vertical />
                  <XAxis type="number" {...AXIS} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" {...AXIS} width={86} axisLine={false} />
                  <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }} content={<ChartTooltip />} />
                  <Bar isAnimationActive={false} dataKey="count" name="Scans" radius={[0, 4, 4, 0]} maxBarSize={26}
                    label={{ position: 'right', fill: '#c9d4e5', fontSize: 11 }}>
                    {dist.map((d) => <Cell key={d.name} fill={CLASS_COLORS[d.name]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>

        <Card title="Active model" icon={Brain}>
          <ModelPanel model={o.model} perf={mp} />
        </Card>

        <Card title="Recent scans" icon={ScanSearch} className="span-2"
          actions={<Link className="btn btn-ghost btn-sm" to="/history">View all</Link>}>
          {o.recent_scans.length === 0 ? (
            <EmptyState title="No scans yet"><Link to="/scan">Scan your first URL</Link></EmptyState>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>URL</th><th>Classification</th><th>Status</th><th>Risk</th><th>Scanned</th></tr></thead>
                <tbody>
                  {o.recent_scans.map((s) => (
                    <tr key={s.id}>
                      <td className="url-cell"><Link to={`/scans/${s.id}`} title={s.normalized_url}>{s.normalized_url}</Link></td>
                      <td><ClassBadge value={s.classification} /></td>
                      <td><StatusBadge value={s.status} /></td>
                      <td className="num">{s.risk_score == null ? '-' : s.risk_score.toFixed(2)}</td>
                      <td className="muted nowrap">{fmtDate(s.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

function ModelPanel({ model, perf }) {
  if (!model?.available) {
    return (
      <EmptyState title="ML model unavailable" icon={Brain}>
        {model?.reason || 'No trained model.'} <Link to="/datasets">Upload a dataset</Link> and <Link to="/models">train models</Link>.
      </EmptyState>
    );
  }
  const rows = perf.data?.models || [];
  const chart = ['accuracy', 'precision', 'recall', 'f1'].map((k) => {
    const row = { metric: k === 'f1' ? 'F1' : k[0].toUpperCase() + k.slice(1) };
    rows.forEach((m) => { row[m.algorithm] = m[k]; });
    return row;
  });
  return (
    <div>
      <div className="kv">
        <span>Version</span><strong className="mono">{model.version}</strong>
        <span>Algorithm</span><strong>{MODEL_LABELS[model.algorithm]}</strong>
      </div>
      {perf.loading ? <Loading /> : perf.error ? <ErrorState message={perf.error} /> : rows.length > 0 && (
        <>
          <p className="muted small">Domain-separated hold-out test set ({fmtInt(rows[0].n_samples)} URLs)</p>
          <Legend items={rows.map((m) => ({ label: MODEL_LABELS[m.algorithm] + (m.is_active ? ' (active)' : ''), color: MODEL_COLORS[m.algorithm] }))} />
          <div className="chart-box">
            <ResponsiveContainer width="100%" height={190}>
              <BarChart data={chart} margin={{ top: 4, right: 4, left: -20, bottom: 0 }} barGap={2}>
                <CartesianGrid {...GRID} />
                <XAxis dataKey="metric" {...AXIS} />
                <YAxis {...AXIS} domain={[0.5, 1]} ticks={[0.5, 0.6, 0.7, 0.8, 0.9, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} axisLine={false} />
                <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }} content={<ChartTooltip valueFormatter={(v) => fmtPct(v)} />} />
                {rows.map((m) => (
                  <Bar isAnimationActive={false} key={m.algorithm} dataKey={m.algorithm} name={MODEL_LABELS[m.algorithm]} fill={MODEL_COLORS[m.algorithm]}
                    radius={[4, 4, 0, 0]} maxBarSize={14} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
          <Link to="/research" className="small">Full research evaluation</Link>
        </>
      )}
    </div>
  );
}
