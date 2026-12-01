import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Loader2, ScanSearch } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import ScanDetail from '../components/ScanDetail.jsx';
import { Notice, StatusBadge } from '../components/ui.jsx';

function clientValidate(url) {
  const u = url.trim();
  if (!u) return 'Enter a URL to scan.';
  if (u.length > 2048) return 'URL must be at most 2048 characters.';
  if (/\s/.test(u)) return 'URL must not contain spaces.';
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(u);
  if (m && !['http', 'https'].includes(m[1].toLowerCase())) return 'Only http:// and https:// URLs are supported.';
  return '';
}

export default function Scanner() {
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [scan, setScan] = useState(null); // latest scan detail
  const [elapsed, setElapsed] = useState(0);
  const timer = useRef(null);
  const started = useRef(0);

  useEffect(() => () => clearTimeout(timer.current), []);

  const poll = async (id) => {
    try {
      const d = await api.getScan(id);
      setScan(d);
      setElapsed(Date.now() - started.current);
      if (d.status === 'PENDING' || d.status === 'RUNNING') {
        timer.current = setTimeout(() => poll(id), 1000);
      }
    } catch (e) {
      setError(await errorMessage(e));
    }
  };

  const submit = async (e) => {
    e.preventDefault();
    clearTimeout(timer.current);
    const v = clientValidate(url);
    if (v) { setError(v); return; }
    setError('');
    setScan(null);
    setSubmitting(true);
    try {
      const res = await api.submitScan(url.trim());
      started.current = Date.now();
      setScan({ id: res.scan_id, status: res.status, normalized_url: res.normalized_url });
      poll(res.scan_id);
    } catch (err) {
      setError(await errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const inProgress = scan && (scan.status === 'PENDING' || scan.status === 'RUNNING');

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>URL Scanner</h1>
          <p className="muted">The backend validates the URL, runs lexical, DNS, RDAP, certificate, HTTP, threat-intelligence and ML analysis, and combines the results.</p>
        </div>
      </div>

      <form className="scan-form card" onSubmit={submit} noValidate>
        <label htmlFor="url" className="sr-only">URL</label>
        <input id="url" className="scan-input mono" placeholder="https://example.com/login" value={url}
          onChange={(e) => setUrl(e.target.value)} autoComplete="off" spellCheck="false" />
        <button className="btn btn-primary" disabled={submitting || inProgress}>
          {submitting || inProgress ? <Loader2 size={16} className="spin" /> : <ScanSearch size={16} />}
          {inProgress ? 'Scanning...' : 'Scan URL'}
        </button>
      </form>
      <p className="muted small">Submitted URLs are analyzed without rendering the page or executing scripts. Private, loopback and cloud-metadata addresses are refused.</p>
      {error && <Notice kind="error">{error}</Notice>}

      {inProgress && (
        <div className="card progress-card" role="status">
          <Loader2 size={18} className="spin" />
          <div>
            <div>Scan #{scan.id} <StatusBadge value={scan.status} /></div>
            <div className="muted small mono break">{scan.normalized_url}</div>
          </div>
          <div className="muted small">{(elapsed / 1000).toFixed(0)} s elapsed</div>
        </div>
      )}

      {scan?.status === 'FAILED' && (
        <Notice kind="error">Scan #{scan.id} failed: {scan.error_message}</Notice>
      )}
      {scan?.status === 'COMPLETED' && (
        <>
          <p className="small"><Link to={`/scans/${scan.id}`}>Permalink to scan #{scan.id}</Link></p>
          <ScanDetail scan={scan} />
        </>
      )}
    </div>
  );
}
