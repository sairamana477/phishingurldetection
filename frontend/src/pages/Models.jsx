import { useEffect, useState } from 'react';
import { Brain, CheckCircle2, Cpu, Play, ScrollText } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { Card, EmptyState, ErrorState, Loading, Notice, StatusBadge, useAsync } from '../components/ui.jsx';
import { MODEL_LABELS, fmtDate, fmtInt, fmtNum, fmtPct, humanize } from '../utils/format.js';

export default function Models() {
  const models = useAsync(() => api.listModels(), []);
  const datasets = useAsync(() => api.listDatasets(), []);
  const [form, setForm] = useState({ dataset_id: '', external_dataset_id: '', external_max_rows: 20000 });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [watchRun, setWatchRun] = useState(null);
  const [selected, setSelected] = useState(null);

  const valid = (datasets.data?.items || []).filter((d) => d.status === 'VALID');
  const running = models.data?.training_runs?.find((r) => r.status === 'RUNNING' || r.status === 'PENDING');

  useEffect(() => { if (running && !watchRun) setWatchRun(running.id); }, [running, watchRun]);

  const train = async (e) => {
    e.preventDefault();
    setError('');
    if (!form.dataset_id) { setError('Choose a training dataset.'); return; }
    setBusy(true);
    try {
      const run = await api.train({
        dataset_id: Number(form.dataset_id),
        external_dataset_id: form.external_dataset_id ? Number(form.external_dataset_id) : null,
        external_max_rows: Number(form.external_max_rows) || 20000,
      });
      setWatchRun(run.id);
      models.reload();
    } catch (err) {
      setError(await errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const activate = async (id) => {
    setError('');
    try { await api.activateModel(id); models.reload(); } catch (e) { setError(await errorMessage(e)); }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Model management</h1>
          <p className="muted">Train Random Forest, Decision Tree, Logistic Regression and SVM models, then compare versions and choose the active model.</p>
        </div>
      </div>
      {error && <Notice kind="error">{error}</Notice>}

      <div className="grid-2">
        <Card title="Active model" icon={CheckCircle2}>
          {models.loading && !models.data ? <Loading /> : models.error ? <ErrorState message={models.error} onRetry={models.reload} /> :
            models.data.active.available ? (
              <dl className="kv-list">
                <div><dt>Version</dt><dd className="mono">{models.data.active.version}</dd></div>
                <div><dt>Algorithm</dt><dd>{MODEL_LABELS[models.data.active.algorithm]}</dd></div>
                <div><dt>Ensemble members (uncertainty)</dt><dd>{models.data.active.ensemble_members.map((m) => MODEL_LABELS[m] || m).join(', ')}</dd></div>
                <div><dt>Uncertainty artefacts</dt><dd>{models.data.active.uncertainty_artifacts ? 'Loaded (OOD detector, char n-gram model)' : 'Missing'}</dd></div>
              </dl>
            ) : <EmptyState title="ML model unavailable" icon={Brain}>{models.data.active.reason}</EmptyState>}
        </Card>

        <Card title="Train models" icon={Cpu}>
          {datasets.loading && !datasets.data ? <Loading /> : valid.length === 0 ? (
            <EmptyState title="No valid dataset">Upload and validate a dataset on the Datasets page first.</EmptyState>
          ) : (
            <form className="form-grid" onSubmit={train}>
              <label className="field span-2"><span>Training dataset</span>
                <select value={form.dataset_id} onChange={(e) => setForm({ ...form, dataset_id: e.target.value })}>
                  <option value="">Select...</option>
                  {valid.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name} ({fmtInt(d.valid_row_count)} URLs)</option>)}
                </select>
              </label>
              <label className="field"><span>External test dataset (optional)</span>
                <select value={form.external_dataset_id} onChange={(e) => setForm({ ...form, external_dataset_id: e.target.value })}>
                  <option value="">None</option>
                  {valid.filter((d) => String(d.id) !== form.dataset_id).map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
                </select>
              </label>
              <label className="field"><span>External max rows</span>
                <input type="number" min={100} max={250000} value={form.external_max_rows}
                  onChange={(e) => setForm({ ...form, external_max_rows: e.target.value })} /></label>
              <div className="span-2">
                <button className="btn btn-primary" disabled={busy || !!running}><Play size={15} />{running ? `Run #${running.id} in progress` : 'Start training'}</button>
              </div>
              <p className="small muted span-2">Training runs in the background on the server and takes a few minutes. The new best model (by cross-validated F1) becomes active automatically.</p>
            </form>
          )}
        </Card>
      </div>

      {watchRun && <RunMonitor id={watchRun} onFinished={() => models.reload()} />}

      <Card title="Model versions" icon={Brain}>
        {models.loading && !models.data ? <Loading /> : models.data?.versions?.length === 0 ? <EmptyState title="No trained models yet" /> : models.data && (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Version</th><th>Algorithm</th><th>Run</th><th>Train / test rows</th><th>F1</th><th>ROC-AUC</th><th>FPR</th><th>FNR</th><th>Fit time</th><th>Created</th><th /></tr></thead>
              <tbody>
                {models.data.versions.map((v) => (
                  <tr key={v.id} className={selected === v.id ? 'selected' : ''} onClick={() => setSelected(v.id)}>
                    <td className="mono small">{v.version}</td>
                    <td>{MODEL_LABELS[v.algorithm]}</td>
                    <td>#{v.training_run_id}</td>
                    <td className="num">{fmtInt(v.train_rows)} / {fmtInt(v.test_rows)}</td>
                    <td className="num">{fmtPct(v.test_metrics?.f1)}</td>
                    <td className="num">{fmtNum(v.test_metrics?.roc_auc)}</td>
                    <td className="num">{fmtPct(v.test_metrics?.fpr)}</td>
                    <td className="num">{fmtPct(v.test_metrics?.fnr)}</td>
                    <td className="num">{fmtNum(v.training_seconds, 1)} s</td>
                    <td className="muted small nowrap">{fmtDate(v.created_at)}</td>
                    <td>{v.is_active ? <span className="pill pill-ok">active</span> :
                      <button className="btn btn-ghost btn-sm" onClick={(e) => { e.stopPropagation(); activate(v.id); }}>Activate</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {selected && models.data && <VersionDetail v={models.data.versions.find((x) => x.id === selected)} />}
      </Card>

      <Card title="Training runs" icon={ScrollText}>
        {models.data?.training_runs?.length ? (
          <table className="table compact">
            <thead><tr><th>Run</th><th>Dataset</th><th>External</th><th>Status</th><th>Started</th><th>Duration</th><th /></tr></thead>
            <tbody>
              {models.data.training_runs.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td><td>#{r.dataset_id}</td><td>{r.external_dataset_id ? `#${r.external_dataset_id}` : '-'}</td>
                  <td><StatusBadge value={r.status} /></td><td className="muted small">{fmtDate(r.started_at)}</td>
                  <td className="num">{r.duration_seconds ? `${fmtNum(r.duration_seconds, 0)} s` : '-'}</td>
                  <td><button className="btn btn-ghost btn-sm" onClick={() => setWatchRun(r.id)}>Log</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <EmptyState title="No training runs yet" />}
      </Card>
    </div>
  );
}

function RunMonitor({ id, onFinished }) {
  const [run, setRun] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let alive = true;
    let t;
    const tick = async () => {
      try {
        const r = await api.trainingRun(id);
        if (!alive) return;
        setRun(r);
        if (r.status === 'PENDING' || r.status === 'RUNNING') t = setTimeout(tick, 2000);
        else onFinished?.();
      } catch (e) {
        if (alive) setError(await errorMessage(e));
      }
    };
    tick();
    return () => { alive = false; clearTimeout(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);
  return (
    <Card title={`Training run #${id}`} icon={ScrollText} actions={run && <StatusBadge value={run.status} />}>
      {error && <Notice kind="error">{error}</Notice>}
      {!run ? <Loading /> : (
        <>
          {run.error_message && <Notice kind="error">{run.error_message}</Notice>}
          <pre className="log">{(run.log || []).join('\n') || 'Waiting for the run to start...'}</pre>
        </>
      )}
    </Card>
  );
}

function VersionDetail({ v }) {
  if (!v) return null;
  return (
    <div className="two-col version-detail">
      <div>
        <h3 className="sub-h">Hyperparameters - {v.version}</h3>
        <dl className="kv-list">
          {Object.entries(v.hyperparameters || {}).map(([k, val]) => <div key={k}><dt>{humanize(k)}</dt><dd>{String(val)}</dd></div>)}
          <div><dt>Feature schema</dt><dd>v{v.feature_schema_version} ({v.n_features} features)</dd></div>
        </dl>
      </div>
      <div>
        <h3 className="sub-h">Global feature importance (native)</h3>
        {v.global_importance?.length ? (
          <ul className="member-list">
            {v.global_importance.slice(0, 10).map((g) => (
              <li key={g.feature}><span>{humanize(g.feature)}</span>
                <div className="meter"><span style={{ width: `${Math.min(100, (g.importance / v.global_importance[0].importance) * 100)}%` }} /></div>
                <span className="num small">{fmtNum(g.importance, 3)}</span></li>
            ))}
          </ul>
        ) : <p className="muted small">This algorithm has no native importance (see permutation importance on the Research page).</p>}
      </div>
    </div>
  );
}
