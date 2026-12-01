export const CLASS_ORDER = ['PHISHING', 'SUSPICIOUS', 'UNKNOWN', 'LEGITIMATE'];

// Status colors validated for the dark navy surface. Red and green are never
// placed adjacent (stack order above) and are always paired with an icon + label.
export const CLASS_COLORS = {
  PHISHING: '#dc3c3d',
  SUSPICIOUS: '#d98410',
  UNKNOWN: '#7d8aa0',
  LEGITIMATE: '#0aac23',
};

// Categorical slots 1-4 (validated on #111c2e): blue, orange, aqua, yellow.
export const MODEL_COLORS = {
  random_forest: '#338ced',
  decision_tree: '#e76624',
  logistic_regression: '#00a888',
  svm: '#d28e05',
};

export const MODEL_LABELS = {
  random_forest: 'Random Forest',
  decision_tree: 'Decision Tree',
  logistic_regression: 'Logistic Regression',
  svm: 'SVM',
  char_ngram_lr: 'Char n-gram LR',
};

export function fmtDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function fmtPct(v, digits = 1) {
  if (v === null || v === undefined || Number.isNaN(v)) return '-';
  return `${(v * 100).toFixed(digits)}%`;
}

export function fmtNum(v, digits = 3) {
  if (v === null || v === undefined || Number.isNaN(v)) return '-';
  return Number(v).toFixed(digits);
}

export function fmtInt(v) {
  if (v === null || v === undefined) return '-';
  return Number(v).toLocaleString();
}

export function fmtMs(ms) {
  if (ms === null || ms === undefined) return '-';
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms} ms`;
}

export function humanize(s) {
  if (!s) return '-';
  return String(s).replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}
