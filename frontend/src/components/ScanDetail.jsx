import { useState } from 'react';
import { Bar, BarChart, CartesianGrid, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  AlertTriangle, Brain, FileJson, FileText, Fingerprint, Globe, Layers, Lock, Network, Radar,
  Server, Sigma,
} from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import { Card, ChartTooltip, ClassBadge, EmptyState, Legend, Notice, StatusBadge } from './ui.jsx';
import { MODEL_LABELS, fmtDate, fmtMs, fmtNum, fmtPct, humanize } from '../utils/format.js';

const TOWARDS_PHISH = '#eb6263';
const TOWARDS_LEGIT = '#338ced';

const VERDICT_CLASS = { phishing: 'bad', suspicious: 'warn', legitimate: 'ok', neutral: 'muted', unknown: 'muted' };
const LAYER_LABEL = {
  lexical: 'URL lexical analysis', dns: 'DNS analysis', domain: 'Domain registration (RDAP)',
  tls: 'HTTPS / certificate', http: 'HTTP inspection', threat_intel: 'Threat intelligence', ml: 'Machine learning',
};

function KV({ rows }) {
  return (
    <dl className="kv-list">
      {rows.filter(Boolean).map(([k, v]) => (
        <div key={k}><dt>{k}</dt><dd>{v === null || v === undefined || v === '' ? '-' : v}</dd></div>
      ))}
    </dl>
  );
}

function StatusLine({ status, reason }) {
  return (
    <p className="muted small">Status: <strong>{humanize(status)}</strong>{reason ? ` - ${reason}` : ''}</p>
  );
}

export default function ScanDetail({ scan }) {
  const [dlError, setDlError] = useState('');
  const r = scan.result;
  const da = scan.domain_analysis || {};
  const ml = r?.ml_details || {};
  const unc = r?.uncertainty || {};
  const expl = r?.explanation || {};

  const dl = (fn) => async () => {
    setDlError('');
    try { await fn(scan.id); } catch (e) { setDlError(await errorMessage(e)); }
  };

  return (
    <div className="scan-detail">
      <section className={`verdict-panel verdict-${(scan.classification || 'none').toLowerCase()}`}>
        <div className="verdict-main">
          <ClassBadge value={scan.classification} large />
          <div className="verdict-url">
            <div className="mono break" title="Normalized URL">{scan.normalized_url}</div>
            {scan.original_url !== scan.normalized_url && (
              <div className="muted small break">Submitted: <span className="mono">{scan.original_url}</span></div>
            )}
          </div>
        </div>
        <div className="verdict-metrics">
          <div><span>Risk score</span><strong>{fmtNum(r?.risk_score, 2)}</strong></div>
          <div><span>Model prediction</span><strong>{r?.ml_available ? r.ml_prediction : 'Unavailable'}</strong></div>
          <div><span>Model confidence</span><strong>{r?.ml_available ? fmtPct(r.ml_confidence) : '-'}</strong></div>
          <div><span>Duration</span><strong>{fmtMs(scan.duration_ms)}</strong></div>
        </div>
        <div className="verdict-foot">
          <span>Domain: <strong>{scan.domain}</strong></span>
          <span>Scanned: {fmtDate(scan.created_at)}</span>
          <span>Model: <span className="mono">{scan.model_version?.version || 'none'}</span></span>
          <span className="spacer" />
          <button className="btn btn-ghost btn-sm" onClick={dl(api.downloadPdf)}><FileText size={14} /> PDF</button>
          <button className="btn btn-ghost btn-sm" onClick={dl(api.downloadJson)}><FileJson size={14} /> JSON</button>
        </div>
      </section>
      {dlError && <Notice kind="error">{dlError}</Notice>}

      <div className="grid-2">
        <Card title="Explanation" icon={Sigma} className="span-2">
          <p className="lead">{expl.summary}</p>
          {expl.rules_fired?.length > 0 && (
            <p className="small muted">Decision rule: {expl.rules_fired.join(' | ')}</p>
          )}
          <p className="small muted">{expl.confidence_note}</p>
        </Card>

        <Card title="Warnings" icon={AlertTriangle}>
          {(r?.warnings || []).length === 0 ? <p className="muted">No warnings were raised.</p> : (
            <ul className="warn-list">{r.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
          )}
        </Card>

        <Card title="Threat intelligence" icon={Radar}>
          <table className="table compact">
            <thead><tr><th>Source</th><th>Result</th><th>Details</th></tr></thead>
            <tbody>
              {scan.threat_intel.map((t) => (
                <tr key={t.source}>
                  <td>{humanize(t.source)}</td>
                  <td><span className={`pill pill-${t.status === 'match' ? 'bad' : t.status === 'no_match' ? 'muted' : 'warn'}`}>{humanize(t.status)}</span></td>
                  <td className="small muted">{t.details?.reason || t.details?.note
                    || (t.details?.threat_types?.length ? t.details.threat_types.join(', ') : '')
                    || (t.details?.feed_size ? `feed of ${t.details.feed_size} URLs, ${t.details.feed_age_minutes} min old` : '')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="small muted">A "no match" is not proof of legitimacy. Unavailable or unconfigured sources are not counted as clean.</p>
        </Card>

        <Card title="Detection layers" icon={Layers} className="span-2">
          <div className="layers">
            {scan.layers.map((l) => (
              <div className="layer-row" key={l.layer}>
                <div className="layer-name">{LAYER_LABEL[l.layer] || l.layer}</div>
                <div><StatusBadge value={l.status.toUpperCase()} /></div>
                <div><span className={`pill pill-${VERDICT_CLASS[l.verdict] || 'muted'}`}>{humanize(l.verdict)}</span></div>
                <div className="layer-score">
                  {l.score == null ? <span className="muted small">no score</span> : (
                    <>
                      <div className="meter" aria-label={`risk ${l.score}`}><span style={{ width: `${l.score * 100}%` }} /></div>
                      <span className="num small">{l.score.toFixed(2)}</span>
                    </>
                  )}
                </div>
                <div className="layer-summary small">{l.summary}</div>
                <div className="muted small num">{fmtMs(l.duration_ms)}</div>
              </div>
            ))}
          </div>
          <p className="small muted">Layer scores are phishing-risk scores in [0, 1]. Layers without evidence (unavailable, not applicable, or "no match") contribute no score.</p>
        </Card>

        <Card title="Model explanation" icon={Brain} className="span-2">
          {!r?.ml_available ? (
            <EmptyState title="ML model unavailable" icon={Brain}>{ml.reason}</EmptyState>
          ) : (
            <MLExplanation ml={ml} unc={unc} contributions={expl.top_features || []} />
          )}
        </Card>

        <Card title="DNS analysis" icon={Network}>
          <DnsSection dns={da.dns || {}} status={da.dns_status} />
        </Card>

        <Card title="Domain registration (RDAP)" icon={Globe}>
          <StatusLine status={da.rdap_status} reason={da.rdap?.reason} />
          {da.rdap_status === 'completed' && (
            <KV rows={[
              ['Registered domain', da.registered_domain],
              ['Registration date', da.rdap?.registration_date ? fmtDate(da.rdap.registration_date) : null],
              ['Domain age', da.domain_age_days != null ? `${da.domain_age_days} days` : 'Not published'],
              ['Expiration', da.rdap?.expiration_date ? fmtDate(da.rdap.expiration_date) : null],
              ['Registrar', da.rdap?.registrar],
              ['RDAP server', da.rdap?.server],
            ]} />
          )}
        </Card>

        <Card title="HTTPS / certificate" icon={Lock}>
          <StatusLine status={da.tls_status} reason={da.tls?.reason} />
          {da.tls_status === 'completed' && (
            <KV rows={[
              ['Certificate valid', da.tls.certificate_valid ? 'Yes' : `No (${da.tls.verification_error})`],
              ['Subject', da.tls.subject_cn],
              ['Issuer', [da.tls.issuer_org, da.tls.issuer_cn].filter(Boolean).join(' / ')],
              ['Valid from', fmtDate(da.tls.not_before)],
              ['Valid until', fmtDate(da.tls.not_after)],
              ['Certificate age', `${da.tls.certificate_age_days} days`],
              ['Self-signed', da.tls.self_signed ? 'Yes' : 'No'],
              ['TLS version', da.tls.tls_version],
              ['SAN entries', da.tls.san_count],
              ['Connected IP', da.tls.connected_ip],
            ]} />
          )}
          <p className="small muted">A valid certificate shows the connection is encrypted; it does not prove the site is legitimate.</p>
        </Card>

        <Card title="HTTP inspection" icon={Server}>
          <StatusLine status={da.http_status} reason={da.http?.reason} />
          {da.http?.redirect_chain?.length > 0 && (
            <ol className="chain">
              {da.http.redirect_chain.map((h, i) => (
                <li key={`${h.url}-${i}`}><span className="mono break">{h.url}</span> <span className="pill pill-muted">{h.status_code}</span></li>
              ))}
            </ol>
          )}
          {da.http_status === 'completed' && (
            <KV rows={[
              ['Final URL', <span className="mono break" key="f">{da.http.final_url}</span>],
              ['Cross-domain redirect', da.http.cross_domain_redirect ? `Yes (${da.http.final_domain})` : 'No'],
              ['Content type', da.http.content_type],
              ['Page title', da.http.html?.title],
              ['Password fields', da.http.html?.password_inputs],
              ['External form targets', da.http.html?.external_form_actions?.join(', ') || 'None'],
              ['Bytes inspected', da.http.bytes_inspected],
            ]} />
          )}
          <p className="small muted">Pages are fetched with SSRF protections and inspected as text only; no scripts are executed.</p>
        </Card>

        <Card title="URL feature analysis" icon={Fingerprint} className="span-2">
          <FeatureTable features={scan.features} />
        </Card>
      </div>
    </div>
  );
}

function MLExplanation({ ml, unc, contributions }) {
  const data = contributions.map((c) => ({ ...c, label: c.description }));
  const members = Object.entries(ml.member_scores || {});
  return (
    <div className="ml-grid">
      <div>
        <KV rows={[
          ['Model', `${ml.algorithm_label} (${ml.model_version})`],
          ['Phishing score', fmtNum(ml.phishing_score, 3)],
          ['Baseline score', ml.baseline_score != null ? fmtNum(ml.baseline_score, 3) : null],
          ['Prediction', ml.prediction],
          ['Confidence', fmtPct(ml.confidence)],
        ]} />
        <h3 className="sub-h">Uncertainty</h3>
        <KV rows={[
          ['Uncertain', unc.is_uncertain ? 'Yes' : 'No'],
          ['Score in uncertainty band', unc.probability_band ? 'Yes' : 'No'],
          ['Model disagreement (std-dev)', `${fmtNum(unc.model_disagreement, 3)} (threshold ${unc.disagreement_threshold})`],
          ['Ensemble votes', unc.ensemble_votes ? `${unc.ensemble_votes.phishing} phishing / ${unc.ensemble_votes.legitimate} legitimate` : null],
          ['Out-of-distribution', unc.is_out_of_distribution == null ? 'Not available' : unc.is_out_of_distribution ? 'Yes' : 'No'],
          ['Isolation Forest score', unc.isolation_forest_score != null ? `${fmtNum(unc.isolation_forest_score, 3)} (threshold ${fmtNum(unc.ood_threshold, 3)})` : null],
          ['Unusual feature values', unc.out_of_range_features?.length ? unc.out_of_range_features.join(', ') : 'None'],
        ]} />
        <h3 className="sub-h">Per-model phishing scores</h3>
        <ul className="member-list">
          {members.map(([k, v]) => (
            <li key={k}>
              <span>{MODEL_LABELS[k] || k}{k === ml.algorithm ? ' (active)' : ''}</span>
              <div className="meter"><span style={{ width: `${v * 100}%` }} /></div>
              <span className="num small">{v.toFixed(2)}</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <h3 className="sub-h">Most influential features</h3>
        {data.length === 0 ? <p className="muted">No feature attributions available for this model.</p> : (
          <>
            <Legend items={[{ label: 'Pushes towards phishing', color: TOWARDS_PHISH }, { label: 'Pushes towards legitimate', color: TOWARDS_LEGIT }]} />
            <div className="chart-box">
              <ResponsiveContainer width="100%" height={Math.max(180, data.length * 30)}>
                <BarChart data={data} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }}>
                  <CartesianGrid stroke="#22314a" horizontal={false} />
                  <XAxis type="number" stroke="#5b6b84" fontSize={11} tickLine={false} tickFormatter={(v) => v.toFixed(2)} />
                  <YAxis type="category" dataKey="label" width={170} stroke="#5b6b84" fontSize={11} tickLine={false} axisLine={false} />
                  <ReferenceLine x={0} stroke="#5b6b84" />
                  <Tooltip cursor={{ fill: 'rgba(120,150,200,0.08)' }}
                    content={<ChartTooltip valueFormatter={(v, p) => `${v > 0 ? '+' : ''}${v.toFixed(3)} (value ${fmtNum(p.payload.value, 3)}, typical ${fmtNum(p.payload.typical_value, 3)})`} />} />
                  <Bar isAnimationActive={false} dataKey="contribution" name="Contribution" radius={3} maxBarSize={16}>
                    {data.map((d) => <Cell key={d.feature} fill={d.contribution > 0 ? TOWARDS_PHISH : TOWARDS_LEGIT} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <p className="small muted">{ml.attribution_method}. Contributions are in units of the phishing score.</p>
          </>
        )}
      </div>
    </div>
  );
}

function DnsSection({ dns, status }) {
  const rec = dns.records || {};
  return (
    <>
      <StatusLine status={status} reason={dns.reason} />
      <KV rows={['A', 'AAAA', 'CNAME', 'MX', 'NS'].map((t) => [t, (rec[t] || []).join(', ') || 'None'])} />
      {dns.errors && Object.keys(dns.errors).length > 0 && (
        <p className="small muted">Query errors: {Object.entries(dns.errors).map(([k, v]) => `${k}: ${v}`).join('; ')}</p>
      )}
    </>
  );
}

function FeatureTable({ features }) {
  if (!features) return <EmptyState title="No features stored" />;
  const ind = features.indicators || {};
  const entries = Object.entries(features.values || {});
  return (
    <>
      <div className="chips">
        {ind.registered_domain && <span className="chip">Registered domain: {ind.registered_domain}</span>}
        {ind.subdomain && <span className="chip">Subdomain: {ind.subdomain}</span>}
        {ind.tld && <span className="chip">Suffix: .{ind.tld}</span>}
        {(ind.suspicious_keywords || []).map((k) => <span className="chip chip-warn" key={k}>keyword: {k}</span>)}
        {(ind.brands_outside_domain || []).map((k) => <span className="chip chip-bad" key={k}>brand: {k}</span>)}
        {(ind.suspicious_patterns || []).map((k) => <span className="chip chip-warn" key={k}>{k}</span>)}
      </div>
      <div className="feature-grid">
        {entries.map(([k, v]) => (
          <div key={k} className="feature-cell">
            <span className="muted small">{humanize(k)}</span>
            <strong className="num">{Number.isInteger(v) ? v : Number(v).toFixed(3)}</strong>
          </div>
        ))}
      </div>
      <p className="small muted">Feature schema v{features.schema_version}. The same extractor is used for training and live scanning.</p>
    </>
  );
}

