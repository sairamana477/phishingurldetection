import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../api/client.js';
import ScanDetail from '../components/ScanDetail.jsx';
import { ErrorState, Loading, Notice, StatusBadge, useAsync } from '../components/ui.jsx';

export default function ScanResult() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data, loading, error, reload } = useAsync(() => api.getScan(id), [id]);
  const [confirm, setConfirm] = useState(false);
  const [delError, setDelError] = useState('');

  // keep polling while the scan is still being processed
  useEffect(() => {
    if (data && (data.status === 'PENDING' || data.status === 'RUNNING')) {
      const t = setTimeout(reload, 1500);
      return () => clearTimeout(t);
    }
    return undefined;
  }, [data, reload]);

  const doDelete = async () => {
    try {
      await api.deleteScan(id);
      navigate('/history');
    } catch (e) {
      setDelError(await errorMessage(e));
      setConfirm(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <Link to="/history" className="small"><ArrowLeft size={13} /> Scan history</Link>
          <h1>Scan #{id}</h1>
        </div>
        {data && !['PENDING', 'RUNNING'].includes(data.status) && (
          confirm ? (
            <div className="confirm-row">
              <span className="small">Delete this scan permanently?</span>
              <button className="btn btn-danger btn-sm" onClick={doDelete}>Delete</button>
              <button className="btn btn-ghost btn-sm" onClick={() => setConfirm(false)}>Cancel</button>
            </div>
          ) : (
            <button className="btn btn-ghost" onClick={() => setConfirm(true)}><Trash2 size={15} /> Delete</button>
          )
        )}
      </div>
      {delError && <Notice kind="error">{delError}</Notice>}
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} onRetry={reload} /> : (
        data.status === 'COMPLETED' ? <ScanDetail scan={data} /> :
          data.status === 'FAILED' ? <Notice kind="error">This scan failed: {data.error_message}</Notice> :
            <div className="card progress-card"><Loading label="Scan in progress" /><StatusBadge value={data.status} /></div>
      )}
    </div>
  );
}
