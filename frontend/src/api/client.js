// Centralized API service. All detection/classification happens on the backend;
// this module only transports requests and normalizes errors.
import axios from 'axios';

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '');
const TOKEN_KEY = 'phishguard_token';

export const tokenStore = {
  get: () => {
    try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
  },
  set: (t) => {
    try { localStorage.setItem(TOKEN_KEY, t); } catch { /* storage unavailable */ }
  },
  clear: () => {
    try { localStorage.removeItem(TOKEN_KEY); } catch { /* storage unavailable */ }
  },
};

const http = axios.create({ baseURL: API_BASE_URL, timeout: 30000 });

http.interceptors.request.use((config) => {
  const token = tokenStore.get();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

http.interceptors.response.use(
  (res) => res,
  (error) => {
    const status = error.response?.status;
    const url = error.config?.url || '';
    if (status === 401 && !url.includes('/api/auth/login')) {
      tokenStore.clear();
      window.dispatchEvent(new CustomEvent('auth:unauthorized'));
    }
    return Promise.reject(error);
  },
);

export async function errorMessage(error) {
  if (error?.response) {
    let data = error.response.data;
    if (data instanceof Blob) {
      try { data = JSON.parse(await data.text()); } catch { data = null; }
    }
    const detail = data?.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) return detail.map((d) => d.msg || JSON.stringify(d)).join('; ');
    return `Request failed with status ${error.response.status}`;
  }
  if (error?.code === 'ECONNABORTED') return 'The request timed out. Please try again.';
  if (error?.request) return `Cannot reach the API at ${API_BASE_URL}. Is the backend running?`;
  return error?.message || 'Unexpected error';
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function filenameFrom(res, fallback) {
  const cd = res.headers?.['content-disposition'] || '';
  const m = /filename="?([^";]+)"?/i.exec(cd);
  return m ? m[1] : fallback;
}

async function download(path, fallback, params) {
  const res = await http.get(path, { responseType: 'blob', params, timeout: 60000 });
  saveBlob(res.data, filenameFrom(res, fallback));
}

export const api = {
  // auth
  register: (body) => http.post('/api/auth/register', body).then((r) => r.data),
  login: (username, password) => http.post('/api/auth/login', { username, password }).then((r) => r.data),
  logout: () => http.post('/api/auth/logout').then((r) => r.data),
  me: () => http.get('/api/auth/me').then((r) => r.data),
  changePassword: (current_password, new_password) =>
    http.post('/api/auth/change-password', { current_password, new_password }).then((r) => r.data),

  // health
  health: () => http.get('/api/health', { timeout: 8000 }).then((r) => r.data),

  // scans
  submitScan: (url) => http.post('/api/scan', { url }).then((r) => r.data),
  getScan: (id) => http.get(`/api/scan/${id}`).then((r) => r.data),
  listScans: (params) => http.get('/api/scans', { params }).then((r) => r.data),
  deleteScan: (id) => http.delete(`/api/scan/${id}`).then((r) => r.data),

  // analytics
  overview: () => http.get('/api/analytics/overview').then((r) => r.data),
  severity: () => http.get('/api/analytics/severity').then((r) => r.data),
  trends: (days = 30) => http.get('/api/analytics/detection-trends', { params: { days } }).then((r) => r.data),
  modelPerformance: () => http.get('/api/analytics/model-performance').then((r) => r.data),
  researchEvaluation: (run_id) =>
    http.get('/api/analytics/research-evaluation', { params: run_id ? { run_id } : {} }).then((r) => r.data),

  // datasets
  uploadDataset: (formData, onUploadProgress) =>
    http.post('/api/datasets/upload', formData, { timeout: 300000, onUploadProgress }).then((r) => r.data),
  listDatasets: () => http.get('/api/datasets').then((r) => r.data),
  getDataset: (id) => http.get(`/api/datasets/${id}`).then((r) => r.data),

  // models
  train: (body) => http.post('/api/models/train', body).then((r) => r.data),
  listModels: () => http.get('/api/models').then((r) => r.data),
  modelEvaluation: (run_id) =>
    http.get('/api/models/evaluation', { params: run_id ? { run_id } : {} }).then((r) => r.data),
  trainingRun: (id) => http.get(`/api/models/training-runs/${id}`).then((r) => r.data),
  activateModel: (id) => http.post(`/api/models/${id}/activate`).then((r) => r.data),

  // reports
  downloadPdf: (id) => download(`/api/reports/${id}/pdf`, `scan_${id}.pdf`),
  downloadJson: (id) => download(`/api/reports/${id}/json`, `scan_${id}.json`),
  downloadCsv: (params) => download('/api/reports/export/csv', 'phishguard_scans.csv', params),
};
