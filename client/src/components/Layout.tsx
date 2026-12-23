import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth";
import { Dot, ToastHost } from "./ui";
import { ErrorBoundary } from "./ErrorBoundary";

const NAV = [
  { to: "/", label: "Dashboard", icon: IconGrid, end: true },
  { to: "/network", label: "Network", icon: IconNodes },
  { to: "/threats", label: "Threat Intel", icon: IconRadar },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: IconBug },
  { to: "/incidents", label: "Incidents", icon: IconFlag },
  { to: "/ingest", label: "Ingest", icon: IconImport },
  { to: "/sandbox", label: "Sandbox", icon: IconFlask },
];

const TITLES: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "Security Overview", subtitle: "Unified posture across assets, threats and incidents" },
  "/network": { title: "Network Topology", subtitle: "Live asset graph with threat indicators" },
  "/threats": { title: "Threat Intelligence", subtitle: "Actors, campaigns, MITRE techniques and IOCs" },
  "/vulnerabilities": { title: "Vulnerability Management", subtitle: "CVE inventory with risk prioritization" },
  "/incidents": { title: "Incident Center", subtitle: "Investigation workflow, evidence and remediation" },
  "/ingest": { title: "Scan Ingestion", subtitle: "Import real host, service and vulnerability findings" },
  "/sandbox": { title: "Counterfactual Sandbox", subtitle: "Fork the live graph, test containment, commit what works" },
};

export function Layout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [clock, setClock] = useState(() => new Date());
  const [mobileNav, setMobileNav] = useState(false);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    setMobileNav(false);
  }, [location.pathname]);

  const meta = TITLES[location.pathname] ?? {
    title: location.pathname.startsWith("/incidents/") ? "Incident Detail" : "HALOSENTRY",
    subtitle: "",
  };

  return (
    <div className="app-bg flex min-h-screen">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 flex w-56 flex-col border-r border-edge bg-carbon/95 backdrop-blur transition-transform lg:static lg:translate-x-0 ${
          mobileNav ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="hairline flex items-center gap-2.5 px-4 py-4">
          <Logo size={26} className="logo-pulse" />
          <div>
            <div className="font-display wordmark text-[15px] font-bold tracking-[0.18em]">HALOSENTRY</div>
            <div className="text-[9px] tracking-[0.22em] text-faint uppercase">Command Center</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 px-2.5 py-3" aria-label="Primary">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `group relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-[12.5px] font-medium transition-colors ${
                  isActive ? "bg-glow-cyan/10 text-glow-cyan" : "text-mist hover:bg-panel2 hover:text-snow"
                }`
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute top-1/2 left-0 h-4 w-0.5 -translate-y-1/2 rounded-full bg-glow-cyan" />}
                  <item.icon active={isActive} />
                  {item.label}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="hairline border-t border-t-edge px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex size-8 items-center justify-center rounded-full border border-edge2 bg-panel2 text-[11px] font-semibold text-glow-cyan">
              {user?.display_name
                .split(/[\s.]+/)
                .map((p) => p[0])
                .slice(0, 2)
                .join("") ?? "?"}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-[12px] font-medium text-snow">{user?.display_name}</div>
              <div className="text-[10px] text-faint capitalize">{user?.role}</div>
            </div>
            <button
              onClick={() => void logout()}
              title="Sign out"
              aria-label="Sign out"
              className="rounded-md p-1.5 text-faint transition-colors hover:bg-panel2 hover:text-snow"
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                <path d="m16 17 5-5-5-5" />
                <path d="M21 12H9" />
              </svg>
            </button>
          </div>
        </div>
      </aside>

      {mobileNav && <div className="fixed inset-0 z-20 bg-abyss/60 lg:hidden" onClick={() => setMobileNav(false)} />}

      {/* Main */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="hairline sticky top-0 z-10 flex items-center gap-3 border-b border-edge bg-abyss/80 px-4 py-3 backdrop-blur lg:px-6">
          <button
            className="rounded-md p-1.5 text-mist hover:bg-panel2 hover:text-snow lg:hidden"
            onClick={() => setMobileNav(true)}
            aria-label="Open navigation"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <path d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
          <div className="min-w-0 flex-1">
            <h1 className="font-display truncate text-[15px] font-semibold text-snow">{meta.title}</h1>
            {meta.subtitle && <p className="hidden truncate text-[11px] text-faint sm:block">{meta.subtitle}</p>}
          </div>
          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2.5 py-1 text-[10px] font-medium tracking-wider text-ok uppercase md:inline-flex">
              <Dot color="#34d399" pulse /> Live
            </span>
            <span className="hidden rounded-full border border-edge bg-panel px-2.5 py-1 text-[10px] tracking-wider text-faint uppercase sm:inline-block">
              Synthetic data
            </span>
            <span className="mono hidden text-[12px] text-mist md:block" aria-label="UTC clock">
              {clock.toISOString().slice(11, 19)} UTC
            </span>
          </div>
        </header>

        <main className="min-w-0 flex-1 p-4 lg:p-6">
          <ErrorBoundary resetKey={location.pathname}>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
      <ToastHost />
    </div>
  );
}

export function Logo({ size = 24, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" className={className} aria-hidden="true">
      <defs>
        <linearGradient id="logo-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#8b5cf6" />
        </linearGradient>
      </defs>
      <path d="M32 4 8 12v18c0 14 10 24 24 30 14-6 24-16 24-30V12L32 4z" fill="none" stroke="url(#logo-g)" strokeWidth="4" strokeLinejoin="round" />
      <circle cx="32" cy="30" r="5" fill="none" stroke="#22d3ee" strokeWidth="3" />
      <path d="M32 35v9" stroke="#22d3ee" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

function navCls(active: boolean) {
  return active ? "text-glow-cyan" : "text-faint group-hover:text-snow";
}

function IconGrid({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" className={navCls(active)}>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </svg>
  );
}

function IconNodes({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" className={navCls(active)}>
      <circle cx="5" cy="6" r="2.2" />
      <circle cx="19" cy="6" r="2.2" />
      <circle cx="12" cy="18" r="2.2" />
      <path d="M7 7.5 10.5 16M17 7.5 13.5 16M7.2 6h9.6" />
    </svg>
  );
}

function IconRadar({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" className={navCls(active)}>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <circle cx="12" cy="12" r="1" fill="currentColor" />
      <path d="M12 12 18 6" />
    </svg>
  );
}

function IconBug({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" className={navCls(active)}>
      <path d="M8 2l1.5 2.5M16 2l-1.5 2.5" />
      <path d="M12 20a6 6 0 0 0 6-6v-3a6 6 0 0 0-12 0v3a6 6 0 0 0 6 6z" />
      <path d="M12 11v9M6 13H3M21 13h-3M5 19l2-1.5M19 19l-2-1.5M5 7l2 1.5M19 7l-2 1.5" />
    </svg>
  );
}

function IconFlag({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" className={navCls(active)}>
      <path d="M4 21V4" />
      <path d="M4 5c3-2 6 2 9 0s5-1 7 0v9c-2-1-4-2-7 0s-6-2-9 0" />
    </svg>
  );
}

function IconImport({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={navCls(active)}>
      <path d="M12 3v10" />
      <path d="m8 9 4 4 4-4" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </svg>
  );
}

function IconFlask({ active }: { active: boolean }) {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={navCls(active)}>
      <path d="M10 3v6L5 18a2 2 0 0 0 1.8 3h10.4A2 2 0 0 0 19 18L14 9V3" />
      <path d="M8 3h8" />
      <path d="M7 15h10" />
    </svg>
  );
}

export function PageContainer({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`fade-up mx-auto w-full max-w-[1600px] ${className}`}>{children}</div>;
}