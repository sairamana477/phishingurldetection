import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import Layout from './components/Layout.jsx';
import { Loading } from './components/ui.jsx';
import { useAuth } from './context/AuthContext.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Datasets from './pages/Datasets.jsx';
import History from './pages/History.jsx';
import Login from './pages/Login.jsx';
import Models from './pages/Models.jsx';
import Profile from './pages/Profile.jsx';
import Register from './pages/Register.jsx';
import Reports from './pages/Reports.jsx';
import Research from './pages/Research.jsx';
import ScanResult from './pages/ScanResult.jsx';
import Scanner from './pages/Scanner.jsx';

function RequireAuth({ children }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <div className="center-page"><Loading label="Checking session..." /></div>;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return children;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route element={<RequireAuth><Layout /></RequireAuth>}>
        <Route index element={<Dashboard />} />
        <Route path="scan" element={<Scanner />} />
        <Route path="scans/:id" element={<ScanResult />} />
        <Route path="history" element={<History />} />
        <Route path="research" element={<Research />} />
        <Route path="datasets" element={<Datasets />} />
        <Route path="models" element={<Models />} />
        <Route path="reports" element={<Reports />} />
        <Route path="profile" element={<Profile />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
