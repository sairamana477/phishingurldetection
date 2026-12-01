import { useState } from 'react';
import { Link } from 'react-router-dom';
import { FileJson, FileSpreadsheet, FileText } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { Card, ClassBadge, EmptyState, ErrorState, Loading, Notice, useAsync } from '../components/ui.jsx';
import { CLASS_ORDER, fmtDate } from '../utils/format.js';

export default function Reports() {
  const [page, setPage] = useState(1);
  const { data, loading, error, reload } = useAsync(
    () => api.listScans({ status: 'COMPLETED', page, page_size: 15 }), [page]);
  const [csv, setCsv] = useState({ classification: '', date_from: '', date_to: '' });
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');

  const run = (key, fn) => async () => {
    setErr('');
    setBusy(key);
    try { await fn(); } catch (e) { setErr(await errorMessage(e)); } finally { setBusy(''); }
  };
  const csvParams = Object.fromEntries(Object.entries(csv).filter(([, v]) => v));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Reports</h1>
          <p className="muted">Reports are generated on the server from the stored scan records.</p>
        </div>
      </div>
      {err && <Notice kind="error">{err}</Notice>}

      <Card title="CSV export of scan history" icon={FileSpreadsheet}>
        <div className="filters">
          <select value={csv.classification} onChange={(e) => setCsv({ ...csv, classification: e.target.value })} aria-label="Classification">
            <option value="">All classifications</option>
            {CLASS_ORDER.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <label className="inline-field">From <input type="date" value={csv.date_from} onChange={(e) => setCsv({ ...csv, date_from: e.target.value })} /></label>
          <label className="inline-field">To <input type="date" value={csv.date_to} onChange={(e) => setCsv({ ...csv, date_to: e.target.value })} /></label>
          <button className="btn btn-primary btn-sm" disabled={busy === 'csv'} onClick={run('csv', () => api.downloadCsv(csvParams))}>
            <FileSpreadsheet size={14} /> {busy === 'csv' ? 'Exporting...' : 'Download CSV'}
          </button>
        </div>
      </Card>

      <Card title="Per-scan reports" icon={FileText}>
        {loading && !data ? <Loading /> : error ? <ErrorState message={error} onRetry={reload} /> : data.items.length === 0 ? (
          <EmptyState title="No completed scans">Reports become available after a scan completes. <Link to="/scan">Scan a URL</Link></EmptyState>
        ) : (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Scan</th><th>URL</th><th>Classification</th><th>Scanned</th><th>Download</th></tr></thead>
                <tbody>
                  {data.items.map((s) => (
                    <tr key={s.id}>
                      <td>#{s.id}</td>
                      <td className="url-cell"><Link to={`/scans/${s.id}`} title={s.normalized_url}>{s.normalized_url}</Link></td>
                      <td><ClassBadge value={s.classification} /></td>
                      <td className="muted nowrap">{fmtDate(s.created_at)}</td>
                      <td className="nowrap">
                        <button className="btn btn-ghost btn-sm" disabled={busy === `p${s.id}`} onClick={run(`p${s.id}`, () => api.downloadPdf(s.id))}><FileText size={14} /> PDF</button>
                        <button className="btn btn-ghost btn-sm" disabled={busy === `j${s.id}`} onClick={run(`j${s.id}`, () => api.downloadJson(s.id))}><FileJson size={14} /> JSON</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pager">
              <span className="muted small">Page {data.page} of {data.pages}</span>
              <button className="btn btn-ghost btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
              <button className="btn btn-ghost btn-sm" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
