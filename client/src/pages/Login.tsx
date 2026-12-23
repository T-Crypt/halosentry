import { useState } from "react";
import { useAuth } from "../auth";
import { Logo } from "../components/Layout";
import { Button, Spinner } from "../components/ui";

const DEMO_USERS = [
  { role: "Admin", username: "admin", password: "halosentry-admin", desc: "Full access, user management" },
  { role: "Analyst", username: "analyst", password: "halosentry-analyst", desc: "Update incidents and vulnerabilities" },
  { role: "Viewer", username: "viewer", password: "halosentry-viewer", desc: "Read-only access" },
];

export function Login() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(username, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="app-bg flex min-h-screen items-center justify-center p-4">
      <div className="fade-up w-full max-w-85">
        <div className="mb-8 flex flex-col items-center gap-3 text-center">
          <Logo size={52} className="logo-pulse" />
          <div>
            <h1 className="font-display text-2xl font-bold tracking-[0.28em] text-snow">HALOSENTRY</h1>
            <p className="mt-1 text-[11px] tracking-[0.2em] text-faint uppercase">Security Command Center</p>
          </div>
        </div>

        <form onSubmit={submit} className="panel space-y-3 p-5">
          <label className="block">
            <span className="mb-1.5 block text-[11px] font-medium tracking-wider text-mist uppercase">Username</span>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoFocus
              autoComplete="username"
              required
              className="w-full rounded-lg border border-edge bg-carbon px-3 py-2.5 text-[13px] text-snow placeholder:text-faint focus:border-glow-cyan/50 focus:outline-none"
              placeholder="analyst"
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-[11px] font-medium tracking-wider text-mist uppercase">Password</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
              className="w-full rounded-lg border border-edge bg-carbon px-3 py-2.5 text-[13px] text-snow placeholder:text-faint focus:border-glow-cyan/50 focus:outline-none"
              placeholder="••••••••••••"
            />
          </label>

          {error && (
            <p role="alert" className="rounded-lg border border-crit/30 bg-crit/10 px-3 py-2 text-[12px] text-crit">
              {error}
            </p>
          )}

          <Button type="submit" variant="primary" disabled={busy} className="w-full py-2.5">
            {busy ? <Spinner size={15} /> : "Sign in"}
          </Button>
        </form>

        <div className="mt-4">
          <p className="mb-2 text-center text-[10px] tracking-[0.16em] text-faint uppercase">Demo roles — click to fill</p>
          <div className="grid grid-cols-3 gap-2">
            {DEMO_USERS.map((u) => (
              <button
                key={u.role}
                type="button"
                title={u.desc}
                onClick={() => {
                  setUsername(u.username);
                  setPassword(u.password);
                  setError(null);
                }}
                className="panel panel-hover px-2 py-2.5 text-center"
              >
                <div className="text-[11px] font-semibold text-glow-cyan">{u.role}</div>
                <div className="mono mt-0.5 text-[9px] text-faint">{u.username}</div>
              </button>
            ))}
          </div>
        </div>

        <p className="mt-6 text-center text-[10px] leading-relaxed text-faint">
          All data in this deployment is synthetic and labeled. No production systems are monitored.
        </p>
      </div>
    </div>
  );
}