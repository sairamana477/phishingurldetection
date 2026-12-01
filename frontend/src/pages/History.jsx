import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Download, Search, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { ClassBadge, EmptyState, ErrorState, Loading, Notice, StatusBadge, useAsync } from '../components/ui.jsx';
import { CLASS_ORDER, fmtDate, fmtMs } from '../utils/format.js';

const COLS = [
  { key: 'domain', label: 'URL / domain' },
  { key: 'classification', label: 'Classification' },
  { key: null, label: 'Status' },
  { key: 'risk_score', label: 'Risk' },
  { key: 'duration_ms', label: 'Duration' },
  { key: 'created_at', label: 'Scanned' },
];

export default function History() {
  const [filters, setFilters] = useState({ q: '', classification: '', status: '', date_from: '', date_to: '' });
  const [applied, setApplied] = useState(filters);
  const [sort, setSort] = useState({ by: 'created_at', dir: 'desc' });
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [actionError, setActionError] = useState('');

  const params = Object.fromEntries(Object.entries({
    ...applied, sort_by: sort.by, sort_dir: sort.dir, page, page_size: pageSize,
  }).filter(([, v]) => v !== '' && v !== null));
  const { data, loading, error, reload } = useAsync(() => api.listScans(params), [JSON.stringify(params)]);

  useEffect(() => { setPage(1); }, [applied, pageSize]);

  const apply = (e) => { e.preventDefault(); setApplied(filters); };
  const reset = () => {
    const empty = { q: '', classification: '', status: '', date_from: '', date_to: '' };
    setFilters(empty);
    setApplied(empty);
  };
  const toggleSort = (key) => {
    if (!key) return;
    setSort((s) => (s.by === key ? { by: key, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { by: key, dir: 'desc' }));
  };
  const doDelete = async (id) => {
    setActionError('');
    try {
      await api.deleteScan(id);
      setPendingDelete(null);
      reload();
    } catch (e) {
      setActionError(await errorMessage(e));
    }
  };
  const exportCsv = async () => {
    setActionError('');
    try {
      const { sort_by, sort_dir, page: _p, page_size, ...f } = params; // eslint-disable-line no-unused-vars
      await api.downloadCsv(f);
    } catch (e) { setActionError(await errorMessage(e)); }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Scan history</h1>
          <p className="muted">All of your scans, stored in the database.</p>
        </div>
        <button className="btn btn-ghost" onClick={exportCsv}><Download size={15} /> Export CSV</button>
      </div>

      <form className="filters card" onSubmit={apply}>
        <div className="search-box">
          <Search size={15} aria-hidden="true" />
          <input placeholder="Search URL or domain" value={filters.q} maxLength={200}
            onChange={(e) => setFilters({ ...filters, q: e.target.value })} />
        </div>
        <select value={filters.classification} onChange={(e) => setFilters({ ...filters, classification: e.target.value })} aria-label="Classification">
          <option value="">All classifications</option>
          {CLASS_ORDER.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })} aria-label="Status">
          <option value="">All statuses</option>
          {['COMPLETED', 'FAILED', 'RUNNING', 'PENDING'].map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <label className="inline-field">From <input type="date" value={filters.date_from} onChange={(e) => setFilters({ ...filters, date_from: e.target.value })} /></label>
        <label className="inline-field">To <input type="date" value={filters.date_to} onChange={(e) => setFilters({ ...filters, date_to: e.target.value })} /></label>
        <button className="btn btn-primary btn-sm">Apply</button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={reset}>Reset</button>
      </form>

      {actionError && <Notice kind="error">{actionError}</Notice>}

      <div className="card">
        {loading && !data ? <Loading /> : error ? <ErrorState message={error} onRetry={reload} /> : data.items.length === 0 ? (
          <EmptyState title="No scans match">Adjust the filters or <Link to="/scan">scan a URL</Link>.</EmptyState>
        ) : (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    {COLS.map((c) => (
                      <th key={c.label} className={c.key ? 'sortable' : ''} onClick={() => toggleSort(c.key)}
                        aria-sort={sort.by === c.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                        {c.label}
                        {sort.by === c.key && (sort.dir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                      </th>
                    ))}
                    <th aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((s) => (
                    <tr key={s.id}>
                      <td className="url-cell">
                        <Link to={`/scans/${s.id}`} title={s.normalized_url}>{s.normalized_url}</Link>
                        <div className="muted small">{s.domain}</div>
                      </td>
                      <td><ClassBadge value={s.classification} /></td>
                      <td><StatusBadge value={s.status} /></td>
                      <td className="num">{s.risk_score == null ? '-' : s.risk_score.toFixed(2)}</td>
                      <td className="num">{fmtMs(s.duration_ms)}</td>
                      <td className="muted nowrap">{fmtDate(s.created_at)}</td>
                      <td className="nowrap">
                        {pendingDelete === s.id ? (
                          <>
                            <button className="btn btn-danger btn-sm" onClick={() => doDelete(s.id)}>Confirm</button>
                            <button className="btn btn-ghost btn-sm" onClick={() => setPendingDelete(null)}>Cancel</button>
                          </>
                        ) : (
                          <button className="icon-btn" aria-label={`Delete scan ${s.id}`} title="Delete"
                            disabled={['PENDING', 'RUNNING'].includes(s.status)} onClick={() => setPendingDelete(s.id)}>
                            <Trash2 size={15} />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pager">
              <span className="muted small">{data.total} scan(s) - page {data.page} of {data.pages}</span>
              <select value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Page size">
                {[10, 20, 50, 100].map((n) => <option key={n} value={n}>{n} / page</option>)}
              </select>
              <button className="icon-btn" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="Previous page"><ChevronLeft size={16} /></button>
              <button className="icon-btn" disabled={page >= data.pages} onClick={() => setPage(page + 1)} aria-label="Next page"><ChevronRight size={16} /></button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
