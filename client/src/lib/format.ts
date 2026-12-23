export function timeAgo(iso: string): string {
  const ms = Date.now() - Date.parse(iso);
  if (Number.isNaN(ms)) return "—";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d}d ago`;
  const mo = Math.floor(d / 30);
  if (mo < 12) return `${mo}mo ago`;
  return `${Math.floor(mo / 12)}y ago`;
}

export function shortTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function shortDate(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleDateString([], { month: "short", day: "numeric" });
}

export function dateTime(iso: string): string {
  const d = new Date(iso);
  return `${d.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" })} ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}`;
}

export function num(n: number): string {
  return n.toLocaleString("en-US");
}

export function bytes(n: number | null): string {
  if (n === null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function pct(n: number): string {
  return `${Math.round(n * 100)}%`;
}

export function cvssColor(score: number): string {
  if (score >= 9) return "#ff4d6d";
  if (score >= 7) return "#fb923c";
  if (score >= 4) return "#f5c542";
  return "#38bdf8";
}

/**
 * Color for a projected compromise likelihood, 0-1: cyan while safe, amber
 * around the 50% blast-radius threshold, red once projected compromised.
 */
export function likelihoodColor(p: number): string {
  const t = Math.min(1, Math.max(0, p));
  const stops: Array<[number, [number, number, number]]> = [
    [0, [34, 211, 238]],
    [0.5, [251, 191, 36]],
    [1, [255, 77, 109]],
  ];
  let lo = stops[0];
  let hi = stops[stops.length - 1];
  for (let i = 0; i < stops.length - 1; i++) {
    if (t >= stops[i][0] && t <= stops[i + 1][0]) {
      lo = stops[i];
      hi = stops[i + 1];
      break;
    }
  }
  const span = hi[0] - lo[0] || 1;
  const k = (t - lo[0]) / span;
  const [r, g, b] = lo[1].map((c, i) => Math.round(c + (hi[1][i] - c) * k));
  return `rgb(${r}, ${g}, ${b})`;
}