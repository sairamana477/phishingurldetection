import { Link } from 'react-router-dom';
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { Binary, Brain, Database, FlaskConical, Layers, Lightbulb, Scale, ShieldQuestion } from 'lucide-react';
import { api } from '../api/client.js';
import { Card, ChartTooltip, EmptyState, ErrorState, Legend, Loading, useAsync } from '../components/ui.jsx';
import { MODEL_COLORS, MODEL_LABELS, fmtInt, fmtNum, fmtPct, humanize } from '../utils/format.js';

const AXIS = { stroke: '#5b6b84', fontSize: 11, tickLine: false };
const GRID = { stroke: '#22314a', vertical: false };
const PROTOCOLS = [
  ['random_split_test', 'Random URL split'],
  ['domain_split_test', 'Domain-separated'],
  ['external_test', 'External (unseen domains)'],
];

export default function Research() {
  const { data, loading, error, reload } = useAsync(() => api.researchEvaluation(), []);
  if (loading && !data) return <Loading label="Loading research evaluation..." />;
  if (error) return <ErrorState message={error} onRetry={reload} />;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Research evaluation</h1>
          <p className="muted">All values are computed by the backend from stored training runs and scans. Nothing on this page is hard-coded.</p>
        </div>
      </div>
      {!data.available ? (
        <Card><EmptyState title="No completed training run" icon={FlaskConical}>{data.reason} <Link to="/models">Train models</Link>.</EmptyState></Card>
      ) : (
        <ResearchBody d={data} />
      )}
    </div>
  );
}

function ResearchBody({ d }) {
  const models = d.model_comparison;
  const hasExternal = models.some((m) => m.external_test);
  const protocols = PROTOCOLS.filter(([k]) => k !== 'external_test' || hasExternal);
  const f1Chart = protocols.map(([k, label]) => {
    const row = { protocol: label };
    models.forEach((m) => { row[m.algorithm] = m[k]?.metrics?.f1 ?? null; });
    return row;
  });
  const split = d.training_run.split_info || {};

  return (
    <div className="grid-2">
      <Card title="Dataset and experimental protocol" icon={Database} className="span-2">
        <div className="two-col">
          <dl className="kv-list">
            <div><dt>Training dataset</dt><dd>#{d.dataset?.id} {d.dataset?.name}</dd></div>
            <div><dt>Valid unique URLs</dt><dd>{fmtInt(d.dataset?.valid_row_count)} (of {fmtInt(d.dataset?.row_count)} rows)</dd></div>
            <div><dt>Label distribution</dt><dd>{fmtInt(d.dataset?.label_distribution?.phishing)} phishing / {fmtInt(d.dataset?.label_distribution?.legitimate)} legitimate</dd></div>
            <div><dt>Removed</dt><dd>{fmtInt(d.dataset?.duplicate_count)} duplicates, {fmtInt(d.dataset?.invalid_url_count)} invalid URLs, {fmtInt(d.dataset?.missing_count)} missing</dd></div>
            {d.external_dataset && <div><dt>External dataset</dt><dd>#{d.external_dataset.id} {d.external_dataset.name}</dd></div>}
          </dl>
          <dl className="kv-list">
            <div><dt>Split</dt><dd>{split.strategy}</dd></div>
            <div><dt>Train / test</dt><dd>{fmtInt(split.train_rows)} / {fmtInt(split.test_rows)} URLs</dd></div>
            <div><dt>Registered domains</dt><dd>{fmtInt(split.train_domains)} train / {fmtInt(split.test_domains)} test, {split.domain_overlap} shared</dd></div>
            <div><dt>Cross-validation</dt><dd>{split.cv_folds}-fold, grouped by domain (used for model selection)</dd></div>
            <div><dt>Features</dt><dd>{split.n_features} lexical features, schema v{split.feature_schema_version}</dd></div>
            <div><dt>Training run</dt><dd>#{d.training_run.id}, {fmtNum(d.training_run.duration_seconds, 0)} s</dd></div>
          </dl>
        </div>
      </Card>

      <Card title="Model comparison - domain-separated hold-out test" icon={Scale} className="span-2">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>ROC-AUC</th><th>FPR</th><th>FNR</th><th>CV F1 (mean ± sd)</th></tr>
            </thead>
            <tbody>
              {models.map((m) => {
                const t = m.domain_split_test?.metrics || {};
                const cv = m.cross_validation?.metrics?.f1;
                return (
                  <tr key={m.algorithm}>
                    <td><span className="tt-swatch" style={{ background: MODEL_COLORS[m.algorithm] }} /> {m.label}{m.is_active && <span className="pill pill-ok ml">active</span>}</td>
                    <td className="num">{fmtPct(t.accuracy)}</td>
                    <td className="num">{fmtPct(t.precision)}</td>
                    <td className="num">{fmtPct(t.recall)}</td>
                    <td className="num strong">{fmtPct(t.f1)}</td>
                    <td className="num">{fmtNum(t.roc_auc)}</td>
                    <td className="num">{fmtPct(t.fpr)}</td>
                    <td className="num">{fmtPct(t.fnr)}</td>
                    <td className="num">{cv ? `${fmtPct(cv.mean)} ± ${fmtPct(cv.std)}` : '-'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="small muted">Positive class = phishing. FPR = legitimate URLs flagged as phishing; FNR = phishing URLs missed. Test set: {fmtInt(models[0]?.domain_split_test?.n_samples)} URLs whose registered domains never appear in training.</p>
      </Card>

      <Card title="F1 by evaluation protocol" icon={Binary}>
        <Legend items={models.map((m) => ({ label: m.label, color: MODEL_COLORS[m.algorithm] }))} />
        <div className="chart-box">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={f1Chart} margin={{ top: 8, right: 8, left: -14, bottom: 0 }} barGap={2}>
              <CartesianGrid {...GRID} />
              <XAxis dataKey="protocol" {...AXIS} />
              <YAxis {...AXIS} domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} axisLine={false} />
              <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }} content={<ChartTooltip valueFormatter={(v) => fmtPct(v)} />} />
              {models.map((m) => (
                <Bar isAnimationActive={false} key={m.algorithm} dataKey={m.algorithm} name={m.label} fill={MODEL_COLORS[m.algorithm]} radius={[4, 4, 0, 0]} maxBarSize={18} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
        <p className="small muted">The random URL split lets URLs from the same site appear in both train and test ({models[0]?.random_split_test?.notes}). The gap to the domain-separated result shows how optimistic that protocol is.</p>
      </Card>

      <Card title="Confusion matrices (domain-separated test)" icon={Layers}>
        <div className="cm-grid">
          {models.map((m) => <ConfusionMatrix key={m.algorithm} label={m.label} cm={m.domain_split_test?.confusion_matrix} />)}
        </div>
      </Card>

      {hasExternal && (
        <Card title="External dataset evaluation (unseen domains)" icon={Database} className="span-2">
          <MetricsTable models={models} k="external_test" />
          <p className="small muted">{models[0]?.external_test?.notes}. Only URLs whose registered domain was absent from the training dataset are used.</p>
        </Card>
      )}

      <Card title="Previously unseen URLs - uncertainty and abstention" icon={ShieldQuestion} className="span-2">
        <UncertaintyBlock ev={d.unseen_uncertainty} title="Domain-separated test set" />
        {d.external_uncertainty && <UncertaintyBlock ev={d.external_uncertainty} title="External dataset" />}
        {d.auxiliary_char_model && (
          <p className="small muted">Auxiliary character n-gram model (used as an additional ensemble member for disagreement):
            F1 {fmtPct(d.auxiliary_char_model.metrics.f1)}, ROC-AUC {fmtNum(d.auxiliary_char_model.metrics.roc_auc)} on the same test set.</p>
        )}
      </Card>

      <Card title="Explainability evaluation" icon={Lightbulb} className="span-2">
        <ExplainabilityBlock ev={d.explainability} />
      </Card>

      <Card title="Multi-layer detection" icon={Brain} className="span-2">
        <MultiLayerBlock runtime={d.runtime_multilayer} experiments={d.multilayer_experiments} />
      </Card>
    </div>
  );
}

function MetricsTable({ models, k }) {
  return (
    <div className="table-wrap">
      <table className="table compact">
        <thead><tr><th>Model</th><th>n</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>ROC-AUC</th><th>FPR</th><th>FNR</th></tr></thead>
        <tbody>
          {models.filter((m) => m[k]).map((m) => {
            const t = m[k].metrics;
            return (
              <tr key={m.algorithm}>
                <td>{m.label}</td><td className="num">{fmtInt(m[k].n_samples)}</td>
                <td className="num">{fmtPct(t.accuracy)}</td><td className="num">{fmtPct(t.precision)}</td>
                <td className="num">{fmtPct(t.recall)}</td><td className="num strong">{fmtPct(t.f1)}</td>
                <td className="num">{fmtNum(t.roc_auc)}</td><td className="num">{fmtPct(t.fpr)}</td><td className="num">{fmtPct(t.fnr)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ConfusionMatrix({ label, cm }) {
  if (!cm) return null;
  const total = cm.tn + cm.fp + cm.fn + cm.tp;
  const cell = (v, kind) => {
    const a = total ? v / total : 0;
    return (
      <div className={`cm-cell cm-${kind}`} style={{ '--a': Math.min(0.15 + a * 1.6, 0.95) }}>
        <strong>{fmtInt(v)}</strong><span>{fmtPct(a, 1)}</span>
      </div>
    );
  };
  return (
    <div className="cm">
      <div className="cm-title">{label}</div>
      <div className="cm-table">
        <div /><div className="cm-h">Pred. legit</div><div className="cm-h">Pred. phish</div>
        <div className="cm-h cm-row">Actual legit</div>{cell(cm.tn, 'ok')}{cell(cm.fp, 'err')}
        <div className="cm-h cm-row">Actual phish</div>{cell(cm.fn, 'err')}{cell(cm.tp, 'ok')}
      </div>
    </div>
  );
}

function UncertaintyBlock({ ev, title }) {
  if (!ev) return <EmptyState title="No uncertainty evaluation recorded" />;
  const m = ev.metrics;
  const sweep = (m.risk_coverage_sweep || []).filter((s) => s.selective_accuracy != null)
    .map((s) => ({ ...s, label: s.disagreement_threshold == null ? 'off' : s.disagreement_threshold }));
  return (
    <div className="unc-block">
      <h3 className="sub-h">{title} - {fmtInt(m.n)} URLs, active model {MODEL_LABELS[m.active_model]}</h3>
      <div className="stat-grid compact">
        <Stat label="Accuracy without abstention" v={fmtPct(m.baseline_accuracy)} />
        <Stat label="Coverage (confident verdicts)" v={fmtPct(m.coverage)} />
        <Stat label="Accuracy on confident verdicts" v={fmtPct(m.selective_accuracy)} />
        <Stat label="Errors routed to SUSPICIOUS/UNKNOWN" v={`${fmtInt(m.errors_flagged_uncertain)} / ${fmtInt(m.total_errors)} (${fmtPct(m.error_capture_rate)})`} />
        <Stat label="Correct predictions also abstained" v={fmtInt(m.correct_flagged_uncertain)} />
        <Stat label="Phishing missed (no abstention -> with)" v={`${fmtInt(m.phishing_missed_without_abstention)} -> ${fmtInt(m.phishing_missed_after_abstention)}`} />
      </div>
      <div className="two-col">
        <div>
          <p className="small">Abstention reasons (a URL can have several): probability band {fmtInt(m.flag_reasons?.probability_band)},
            model disagreement {fmtInt(m.flag_reasons?.model_disagreement)}, out-of-distribution {fmtInt(m.flag_reasons?.out_of_distribution)}
            (OOD rate {fmtPct(m.ood_rate)}). Abstained as SUSPICIOUS: {fmtInt(m.abstained_as_suspicious)}; as UNKNOWN: {fmtInt(m.abstained_as_unknown)}.</p>
          <p className="small muted">{ev.notes}</p>
        </div>
        {sweep.length > 0 && (
          <div>
            <p className="small muted">Risk-coverage trade-off when varying the disagreement threshold (reported for transparency; the configured threshold was chosen on a validation split of the training data).</p>
            <Legend items={[{ label: 'Coverage', color: '#338ced' }, { label: 'Accuracy on confident verdicts', color: '#00a888' }]} />
            <div className="chart-box">
              <ResponsiveContainer width="100%" height={200}>
                <LineChart data={sweep} margin={{ top: 8, right: 8, left: -14, bottom: 0 }}>
                  <CartesianGrid {...GRID} />
                  <XAxis dataKey="label" {...AXIS} label={{ value: 'disagreement threshold (std-dev)', position: 'insideBottom', offset: -2, fill: '#5b6b84', fontSize: 10 }} height={34} />
                  <YAxis {...AXIS} domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} axisLine={false} />
                  <Tooltip content={<ChartTooltip valueFormatter={(v) => fmtPct(v)} labelFormatter={(l) => `threshold ${l}`} />} />
                  <Line isAnimationActive={false} dataKey="coverage" name="Coverage" stroke="#338ced" strokeWidth={2} dot={{ r: 4 }} />
                  <Line isAnimationActive={false} dataKey="selective_accuracy" name="Accuracy on confident verdicts" stroke="#00a888" strokeWidth={2} dot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Stat({ label, v }) {
  return <div className="stat-tile"><div className="stat-label">{label}</div><div className="stat-value sm">{v}</div></div>;
}

function ExplainabilityBlock({ ev }) {
  if (!ev) return <EmptyState title="No explainability evaluation recorded" />;
  const m = ev.metrics;
  const perm = (m.permutation_importance?.[m.active_model] || []).slice(0, 12)
    .map((p) => ({ feature: humanize(p.feature), importance: p.importance }));
  return (
    <div className="two-col">
      <div>
        <h3 className="sub-h">Deletion fidelity ({MODEL_LABELS[m.active_model]}, {m.n_samples} test URLs)</h3>
        <div className="stat-grid compact">
          <Stat label={`Confidence drop, top-${m.k} attributed features removed`} v={fmtNum(m.mean_confidence_drop_top_k)} />
          <Stat label={`Confidence drop, ${m.k} random features removed`} v={fmtNum(m.mean_confidence_drop_random_k)} />
          <Stat label="URLs where top-k drop exceeds random" v={fmtPct(m.fraction_top_k_drop_exceeds_random)} />
        </div>
        <p className="small muted">{m.method}. A larger drop for top-k than for random features indicates the per-URL explanations identify features the model actually relies on.</p>
        <h3 className="sub-h">Top-10 feature agreement between models (Jaccard)</h3>
        <table className="table compact">
          <tbody>
            {Object.entries(m.top10_jaccard_agreement || {}).map(([pair, v]) => (
              <tr key={pair}><td>{pair.split('|').map((a) => MODEL_LABELS[a]).join(' vs ')}</td><td className="num">{fmtNum(v, 2)}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
      <div>
        <h3 className="sub-h">Permutation importance - {MODEL_LABELS[m.active_model]} (drop in F1)</h3>
        <div className="chart-box">
          <ResponsiveContainer width="100%" height={340}>
            <BarChart data={perm} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }}>
              <CartesianGrid stroke="#22314a" horizontal={false} />
              <XAxis type="number" {...AXIS} />
              <YAxis type="category" dataKey="feature" width={160} {...AXIS} axisLine={false} />
              <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }} content={<ChartTooltip valueFormatter={(v) => fmtNum(v, 4)} />} />
              <Bar isAnimationActive={false} dataKey="importance" name="F1 drop" fill="#338ced" radius={[0, 4, 4, 0]} maxBarSize={14} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}

function MultiLayerBlock({ runtime, experiments }) {
  const layers = Object.entries(runtime?.layers || {});
  return (
    <div>
      <h3 className="sub-h">Offline multi-layer experiments</h3>
      {experiments?.length ? experiments.map((e) => (
        <div key={e.id} className="ml-exp">
          <p className="small">{e.notes} ({fmtInt(e.n_samples)} labelled URLs)</p>
          <div className="table-wrap">
            <table className="table compact">
              <thead><tr><th>Configuration</th><th>Decided</th><th>Accuracy (decided)</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>FNR</th></tr></thead>
              <tbody>
                {Object.entries(e.metrics.configurations || {}).map(([name, c]) => (
                  <tr key={name}>
                    <td>{humanize(name)}</td><td className="num">{fmtPct(c.coverage)}</td><td className="num">{fmtPct(c.accuracy)}</td>
                    <td className="num">{fmtPct(c.precision)}</td><td className="num">{fmtPct(c.recall)}</td><td className="num">{fmtPct(c.f1)}</td>
                    <td className="num">{fmtPct(c.fpr)}</td><td className="num">{fmtPct(c.fnr)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {e.metrics.layer_availability && (
            <p className="small muted">Layer availability: {Object.entries(e.metrics.layer_availability).map(([k, v]) => `${k} ${fmtPct(v)}`).join(', ')}</p>
          )}
          {e.metrics.caveat && <p className="small muted">{e.metrics.caveat}</p>}
        </div>
      )) : (
        <p className="muted small">No offline multi-layer experiment recorded yet. Run <code>python -m scripts.evaluate_multilayer</code> in the backend (see README).</p>
      )}

      <h3 className="sub-h">Your scans: layer outcomes</h3>
      {!runtime || runtime.completed_scans === 0 ? <p className="muted small">No completed scans yet.</p> : (
        <>
          <p className="small">{fmtInt(runtime.completed_scans)} completed scans; {fmtInt(runtime.scans_with_ml)} with an ML prediction.
            The final multi-layer classification differed from the ML-only label in {fmtInt(runtime.final_differs_from_ml_only)} scans;
            {' '}{fmtInt(runtime.ml_uncertain_scans)} were flagged uncertain and {fmtInt(runtime.ml_out_of_distribution_scans)} out-of-distribution.</p>
          <div className="table-wrap">
            <table className="table compact">
              <thead><tr><th>Layer</th><th>Status counts</th><th>Verdict counts</th></tr></thead>
              <tbody>
                {layers.map(([k, v]) => (
                  <tr key={k}>
                    <td>{humanize(k)}</td>
                    <td className="small">{Object.entries(v.status).map(([s, n]) => `${s}: ${n}`).join(', ')}</td>
                    <td className="small">{Object.entries(v.verdict).map(([s, n]) => `${s}: ${n}`).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="small muted">ML-only to final transitions: {Object.entries(runtime.ml_to_final_transitions || {}).map(([k, v]) => `${k} (${v})`).join(', ')}. {runtime.note}</p>
        </>
      )}
    </div>
  );
}
