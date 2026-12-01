import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight, Database, Upload } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { Card, EmptyState, ErrorState, Loading, Notice, StatusBadge, useAsync } from '../components/ui.jsx';
import { fmtDate, fmtInt } from '../utils/format.js';

const EMPTY = { name: '', description: '', url_column: '', label_column: '', phishing_value: '', legitimate_value: '' };

export default function Datasets() {
  const list = useAsync(() => api.listDatasets(), []);
  const [form, setForm] = useState(EMPTY);
  const [file, setFile] = useState(null);
  const [progress, setProgress] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [open, setOpen] = useState(null);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    setResult(null);
    if (!file) { setError('Choose a CSV file.'); return; }
    if (!file.name.toLowerCase().endsWith('.csv')) { setError('Only .csv files are accepted.'); return; }
    if (!form.name.trim()) { setError('Give the dataset a name.'); return; }
    const fd = new FormData();
    fd.append('file', file);
    Object.entries(form).forEach(([k, v]) => { if (v.trim()) fd.append(k, v.trim()); });
    setBusy(true);
    setProgress(0);
    try {
      const res = await api.uploadDataset(fd, (ev) => { if (ev.total) setProgress(ev.loaded / ev.total); });
      setResult(res);
      setForm(EMPTY);
      setFile(null);
      e.target.reset();
      list.reload();
    } catch (err) {
      setError(await errorMessage(err));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Dataset management</h1>
          <p className="muted">Upload labelled URL datasets (CSV). Each upload is validated: URLs, labels, missing values and duplicates.</p>
        </div>
      </div>

      <div className="grid-2">
        <Card title="Upload CSV dataset" icon={Upload}>
          <form onSubmit={submit} className="form-grid" noValidate>
            <label className="field span-2"><span>CSV file</span>
              <input type="file" accept=".csv,text/csv" onChange={(e) => setFile(e.target.files?.[0] || null)} /></label>
            <label className="field span-2"><span>Name</span><input value={form.name} onChange={set('name')} maxLength={128} /></label>
            <label className="field span-2"><span>Description / source (optional)</span><input value={form.description} onChange={set('description')} /></label>
            <label className="field"><span>URL column</span><input placeholder="auto-detect (url)" value={form.url_column} onChange={set('url_column')} /></label>
            <label className="field"><span>Label column</span><input placeholder="auto-detect (label/status)" value={form.label_column} onChange={set('label_column')} /></label>
            <label className="field"><span>Phishing label value</span><input placeholder="required for 0/1 labels" value={form.phishing_value} onChange={set('phishing_value')} /></label>
            <label className="field"><span>Legitimate label value</span><input placeholder="optional" value={form.legitimate_value} onChange={set('legitimate_value')} /></label>
            <div className="span-2">
              <button className="btn btn-primary" disabled={busy}><Upload size={15} />{busy ? 'Uploading and validating...' : 'Upload and validate'}</button>
              {progress !== null && (
                <span className="muted small ml">{progress < 1 ? `Uploaded ${Math.round(progress * 100)}%` : 'Upload complete; validating on server...'}</span>
              )}
            </div>
          </form>
          <p className="small muted">Text labels such as phishing/malicious/bad and legitimate/benign/good are mapped automatically. Numeric labels are ambiguous between datasets (PhiUSIIL uses 1 = legitimate), so specify which value means phishing.</p>
          {error && <Notice kind="error">{error}</Notice>}
          {result && <ValidationReport ds={result} />}
        </Card>

        <Card title="Acquiring datasets" icon={Database}>
          <p className="small">Use publicly released, labelled datasets and cite them. Examples used during development:</p>
          <ul className="small plain-list">
            <li><strong>Web page phishing detection</strong> (Hannousse & Yahiouche, Mendeley Data, DOI 10.17632/c2gw7fy2j4.3): 11,430 URLs, columns <code>url</code>, <code>status</code>.</li>
            <li><strong>PhiUSIIL Phishing URL Dataset</strong> (UCI ML Repository #967): 235,795 URLs, columns <code>URL</code>, <code>label</code> with 0 = phishing, 1 = legitimate.</li>
          </ul>
          <p className="small muted">Check each dataset's licence and known biases. For example, PhiUSIIL's legitimate URLs are homepages only. See the README for download steps.</p>
        </Card>
      </div>

      <Card title="Datasets" icon={Database}>
        {list.loading && !list.data ? <Loading /> : list.error ? <ErrorState message={list.error} onRetry={list.reload} /> :
          list.data.items.length === 0 ? <EmptyState title="No datasets uploaded yet" /> : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th /><th>Name</th><th>Status</th><th>Rows</th><th>Valid unique</th><th>Phishing / legitimate</th><th>Duplicates</th><th>Invalid URLs</th><th>Uploaded</th></tr></thead>
                <tbody>
                  {list.data.items.map((d) => (
                    <DatasetRow key={d.id} d={d} open={open === d.id} onToggle={() => setOpen(open === d.id ? null : d.id)} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>
    </div>
  );
}

function DatasetRow({ d, open, onToggle }) {
  return (
    <>
      <tr>
        <td><button className="icon-btn" onClick={onToggle} aria-label="Toggle details">{open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</button></td>
        <td>#{d.id} {d.name}<div className="muted small">{d.original_filename}</div></td>
        <td><StatusBadge value={d.status} /></td>
        <td className="num">{fmtInt(d.row_count)}</td>
        <td className="num">{fmtInt(d.valid_row_count)}</td>
        <td className="num">{fmtInt(d.label_distribution?.phishing)} / {fmtInt(d.label_distribution?.legitimate)}</td>
        <td className="num">{fmtInt(d.duplicate_count)}</td>
        <td className="num">{fmtInt(d.invalid_url_count)}</td>
        <td className="muted nowrap">{fmtDate(d.uploaded_at)}</td>
      </tr>
      {open && (
        <tr className="detail-row"><td colSpan={9}><DatasetDetail id={d.id} /></td></tr>
      )}
    </>
  );
}

function DatasetDetail({ id }) {
  const { data, loading, error } = useAsync(() => api.getDataset(id), [id]);
  if (loading) return <Loading />;
  if (error) return <ErrorState message={error} />;
  return (
    <div className="two-col">
      <ValidationReport ds={data} />
      <div>
        <h3 className="sub-h">Training status</h3>
        {data.training_runs.length === 0 ? (
          <p className="muted small">Not used for training yet. {data.status === 'VALID' && <Link to="/models">Train models on this dataset</Link>}</p>
        ) : (
          <table className="table compact">
            <thead><tr><th>Run</th><th>Role</th><th>Status</th><th>Completed</th></tr></thead>
            <tbody>
              {data.training_runs.map((r) => (
                <tr key={r.id}><td>#{r.id}</td><td>{r.dataset_id === id ? 'training' : 'external test'}</td>
                  <td><StatusBadge value={r.status} /></td><td className="muted small">{fmtDate(r.completed_at)}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function ValidationReport({ ds }) {
  const r = ds.validation_report || {};
  return (
    <div className="validation">
      <h3 className="sub-h">Validation: <StatusBadge value={ds.status} /></h3>
      <dl className="kv-list">
        <div><dt>Columns used</dt><dd>url = <code>{r.url_column || '-'}</code>, label = <code>{r.label_column || '-'}</code></dd></div>
        <div><dt>Rows read</dt><dd>{fmtInt(r.row_count)}</dd></div>
        <div><dt>Valid unique URLs</dt><dd>{fmtInt(r.valid_row_count)}</dd></div>
        <div><dt>Missing values</dt><dd>{fmtInt(r.missing_count)}</dd></div>
        <div><dt>Invalid URLs</dt><dd>{fmtInt(r.invalid_url_count)}</dd></div>
        <div><dt>Unrecognized labels</dt><dd>{fmtInt(r.invalid_label_count)}</dd></div>
        <div><dt>Duplicates removed</dt><dd>{fmtInt(r.duplicate_count)}</dd></div>
        <div><dt>Conflicting labels removed</dt><dd>{fmtInt(r.conflicting_label_count)}</dd></div>
        <div><dt>Label distribution</dt><dd>{fmtInt(r.label_distribution?.phishing)} phishing / {fmtInt(r.label_distribution?.legitimate)} legitimate</dd></div>
        <div><dt>Label mapping</dt><dd>{Object.entries(r.label_mapping || {}).map(([k, v]) => `${k} -> ${v}`).join(', ') || '-'}</dd></div>
      </dl>
      {(r.errors || []).map((e) => <Notice kind="error" key={e}>{e}</Notice>)}
      {(r.warnings || []).map((w) => <Notice kind="warn" key={w}>{w}</Notice>)}
      {r.invalid_url_examples?.length > 0 && (
        <p className="small muted">Invalid URL examples: <span className="mono">{r.invalid_url_examples.slice(0, 3).join(' | ')}</span></p>
      )}
    </div>
  );
}
