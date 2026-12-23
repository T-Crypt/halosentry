import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth";
import { Layout, Logo } from "./components/Layout";
import { Login } from "./pages/Login";
import { Dashboard } from "./pages/Dashboard";
import { Network } from "./pages/Network";
import { Threats } from "./pages/Threats";
import { Vulnerabilities } from "./pages/Vulnerabilities";
import { Incidents } from "./pages/Incidents";
import { IncidentDetail } from "./pages/IncidentDetail";
import { Ingest } from "./pages/Ingest";
import { Sandbox } from "./pages/Sandbox";

function Splash() {
  return (
    <div className="app-bg flex min-h-screen items-center justify-center">
      <div className="flex flex-col items-center gap-4">
        <Logo size={44} className="logo-pulse" />
        <div className="font-display text-[13px] tracking-[0.3em] text-faint uppercase">Initializing HALOSENTRY</div>
      </div>
    </div>
  );
}

function Shell() {
  const { user, loading } = useAuth();
  if (loading) return <Splash />;
  if (!user) return <Login />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="network" element={<Network />} />
        <Route path="threats" element={<Threats />} />
        <Route path="vulnerabilities" element={<Vulnerabilities />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="ingest" element={<Ingest />} />
        <Route path="sandbox" element={<Sandbox />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Shell />
      </AuthProvider>
    </BrowserRouter>
  );
}