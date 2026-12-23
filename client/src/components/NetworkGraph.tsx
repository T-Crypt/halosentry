import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { TopologyLink, TopologyNode } from "@shared/types";
import { computeLayout } from "../lib/force";
import { KIND_COLOR, KIND_LABEL, STATUS_COLOR } from "../lib/constants";
import { likelihoodColor, pct } from "../lib/format";

const VB_W = 1200;
const VB_H = 900;

interface Transform {
  x: number;
  y: number;
  k: number;
}

const THREAT_RING: Record<TopologyNode["threat"]["level"], string> = {
  critical: "#ff4d6d",
  elevated: "#fb923c",
  watch: "#f5c542",
  none: "transparent",
};

const LINK_STYLE: Record<TopologyLink["kind"], { color: string; width: number; dash?: string }> = {
  wired: { color: "#31415e", width: 1.6 },
  wifi: { color: "#31415e", width: 1.2, dash: "4 4" },
  vpn: { color: "#6d5bd0", width: 1.5, dash: "7 4" },
  internet: { color: "#2b6d80", width: 2.4 },
};

export function NetworkGraph({
  nodes,
  links,
  selectedId,
  onSelect,
  highlightSuspicious,
  likelihood,
  forecastHour,
}: {
  nodes: TopologyNode[];
  links: TopologyLink[];
  selectedId: number | null;
  onSelect: (id: number | null) => void;
  highlightSuspicious: boolean;
  /** Per-node projected compromise probability at the scrubbed hour. */
  likelihood?: Map<number, number>;
  forecastHour?: number | null;
}) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [t, setT] = useState<Transform>({ x: 0, y: 0, k: 1 });
  const tRef = useRef(t);
  tRef.current = t;
  const [hoverId, setHoverId] = useState<number | null>(null);
  const [mouse, setMouse] = useState<{ x: number; y: number } | null>(null);
  const drag = useRef<{ startX: number; startY: number; tx: number; ty: number; moved: boolean } | null>(null);

  const positions = useMemo(() => computeLayout(nodes, links), [nodes, links]);
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const neighbors = useMemo(() => {
    const map = new Map<number, Set<number>>();
    for (const l of links) {
      if (!map.has(l.source)) map.set(l.source, new Set());
      if (!map.has(l.target)) map.set(l.target, new Set());
      map.get(l.source)!.add(l.target);
      map.get(l.target)!.add(l.source);
    }
    return map;
  }, [links]);

  const toViewBox = useCallback((clientX: number, clientY: number) => {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const ctm = svg.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const p = new DOMPoint(clientX, clientY).matrixTransform(ctm.inverse());
    return { x: p.x, y: p.y };
  }, []);

  const toGraph = useCallback(
    (clientX: number, clientY: number) => {
      const v = toViewBox(clientX, clientY);
      const cur = tRef.current;
      return { x: (v.x - cur.x) / cur.k, y: (v.y - cur.y) / cur.k };
    },
    [toViewBox],
  );

  const fit = useCallback(() => {
    if (positions.size === 0) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of positions.values()) {
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x);
      maxY = Math.max(maxY, p.y);
    }
    const pad = 70;
    const k = Math.min(VB_W / (maxX - minX + pad * 2), VB_H / (maxY - minY + pad * 2), 1.6);
    setT({
      k,
      x: VB_W / 2 - ((minX + maxX) / 2) * k,
      y: VB_H / 2 - ((minY + maxY) / 2) * k,
    });
  }, [positions]);

  // Fit on first data load.
  const fitted = useRef(false);
  useEffect(() => {
    if (!fitted.current && positions.size > 0) {
      fit();
      fitted.current = true;
    }
  }, [positions, fit]);

  // Wheel zoom (non-passive so preventDefault works).
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const cur = tRef.current;
      const factor = Math.exp(-e.deltaY * 0.0016);
      const k = Math.max(0.3, Math.min(4, cur.k * factor));
      const v = toViewBox(e.clientX, e.clientY);
      const gx = (v.x - cur.x) / cur.k;
      const gy = (v.y - cur.y) / cur.k;
      setT({ k, x: v.x - gx * k, y: v.y - gy * k });
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, [toViewBox]);

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    (e.target as Element).setPointerCapture?.(e.pointerId);
    drag.current = { startX: e.clientX, startY: e.clientY, tx: t.x, ty: t.y, moved: false };
  };

  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    setMouse({ x: e.clientX, y: e.clientY });
    if (drag.current) {
      const v0 = toViewBox(drag.current.startX, drag.current.startY);
      const v1 = toViewBox(e.clientX, e.clientY);
      const dx = v1.x - v0.x;
      const dy = v1.y - v0.y;
      if (Math.abs(e.clientX - drag.current.startX) + Math.abs(e.clientY - drag.current.startY) > 4) {
        drag.current.moved = true;
      }
      setT((cur) => ({ ...cur, x: drag.current!.tx + dx, y: drag.current!.ty + dy }));
      return;
    }
    // Hover hit-test in graph space.
    const g = toGraph(e.clientX, e.clientY);
    let found: number | null = null;
    let best = 26 * 26;
    for (const p of positions.entries()) {
      const d2 = (p[1].x - g.x) ** 2 + (p[1].y - g.y) ** 2;
      if (d2 < best) {
        best = d2;
        found = p[0];
      }
    }
    setHoverId(found);
  };

  const onPointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    const wasDrag = drag.current?.moved;
    drag.current = null;
    if (wasDrag) return;
    const g = toGraph(e.clientX, e.clientY);
    let found: number | null = null;
    let best = 26 * 26;
    for (const p of positions.entries()) {
      const d2 = (p[1].x - g.x) ** 2 + (p[1].y - g.y) ** 2;
      if (d2 < best) {
        best = d2;
        found = p[0];
      }
    }
    onSelect(found);
  };

  const zoomBy = (factor: number) => {
    const cur = tRef.current;
    const k = Math.max(0.3, Math.min(4, cur.k * factor));
    const cx = VB_W / 2;
    const cy = VB_H / 2;
    const gx = (cx - cur.x) / cur.k;
    const gy = (cy - cur.y) / cur.k;
    setT({ k, x: cx - gx * k, y: cy - gy * k });
  };

  const focus = hoverId ?? selectedId;
  const neighborSet = focus !== null ? neighbors.get(focus) : undefined;
  const hoverNode = hoverId !== null ? byId.get(hoverId) : null;
  const hoverLik = hoverNode ? (likelihood?.get(hoverNode.id) ?? 0) : 0;

  const dimmed = (id: number): boolean => {
    if (focus === null) return false;
    if (id === focus) return false;
    return !neighborSet?.has(id);
  };

  return (
    <div className="relative h-full w-full overflow-hidden">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${VB_W} ${VB_H}`}
        className="h-full w-full touch-none select-none"
        style={{ cursor: drag.current ? "grabbing" : hoverId !== null ? "pointer" : "grab" }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => {
          setHoverId(null);
          setMouse(null);
        }}
        onDoubleClick={fit}
        role="application"
        aria-label="Interactive network topology map"
      >
        <defs>
          <radialGradient id="node-halo" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.25" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
          </radialGradient>
          <filter id="link-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        <g transform={`translate(${t.x},${t.y}) scale(${t.k})`}>
          {/* links */}
          {links.map((l) => {
            const a = positions.get(l.source);
            const b = positions.get(l.target);
            if (!a || !b) return null;
            const style = LINK_STYLE[l.kind];
            const isSusp = l.suspicious;
            const active = focus !== null && (l.source === focus || l.target === focus);
            const opacity = focus === null ? (isSusp && highlightSuspicious ? 1 : 0.72) : active ? 1 : 0.18;
            const midX = (a.x + b.x) / 2;
            const midY = (a.y + b.y) / 2;
            const bend = ((l.id % 5) - 2) * 6;
            const d = `M ${a.x} ${a.y} Q ${midX + bend} ${midY + bend} ${b.x} ${b.y}`;
            return (
              <g key={l.id} opacity={opacity} style={{ transition: "opacity 160ms ease" }}>
                {isSusp && highlightSuspicious && (
                  <path d={d} fill="none" stroke="#fbbf24" strokeWidth={4.5} opacity={0.25} filter="url(#link-glow)" />
                )}
                <path
                  d={d}
                  fill="none"
                  stroke={isSusp ? "#fbbf24" : active ? "#22d3ee" : style.color}
                  strokeWidth={isSusp ? 2 : active ? 2 : style.width}
                  strokeDasharray={isSusp ? "6 6" : style.dash}
                  className={isSusp ? "link-suspicious" : undefined}
                  strokeLinecap="round"
                />
              </g>
            );
          })}

          {/* nodes */}
          {nodes.map((n) => {
            const p = positions.get(n.id);
            if (!p) return null;
            const color = KIND_COLOR[n.kind];
            const ring = THREAT_RING[n.threat.level];
            const isSel = selectedId === n.id;
            const dim = dimmed(n.id);
            const r = n.kind === "external" ? 15 : 13;
            const lik = likelihood?.get(n.id) ?? 0;
            const likColor = likelihoodColor(lik);
            return (
              <g
                key={n.id}
                transform={`translate(${p.x},${p.y})`}
                opacity={dim ? 0.22 : 1}
                style={{ transition: "opacity 160ms ease" }}
              >
                {n.threat.level !== "none" && (
                  <circle r={r + 5} fill="none" stroke={ring} strokeWidth="1.5" opacity="0.9" className={n.threat.level === "watch" ? "" : "pulse-ring"} />
                )}
                {isSel && <circle r={r + 9} fill="url(#node-halo)" />}
                <circle
                  r={r + 2.5}
                  fill="#0b0f15"
                  stroke={isSel ? "#22d3ee" : hoverId === n.id ? color : "#273349"}
                  strokeWidth={isSel || hoverId === n.id ? 2 : 1.2}
                  style={{ transition: "stroke 140ms ease" }}
                />
                <circle r={r} fill="#101725" />
                {lik > 0.02 && (
                  <circle r={r} fill={likColor} opacity={0.14 + 0.5 * lik} style={{ transition: "opacity 160ms ease" }} />
                )}
                {lik >= 0.5 && <circle r={r + 8} fill="none" stroke={likColor} strokeWidth="1.4" opacity="0.85" />}
                <Glyph kind={n.kind} color={color} />
                {/* status dot */}
                <circle cx={r * 0.75} cy={-r * 0.75} r="3.2" fill={STATUS_COLOR[n.status] ?? "#8b98ab"} stroke="#0b0f15" strokeWidth="1.4" />
                <text y={r + 15} textAnchor="middle" fontSize="9.5" fill={isSel || hoverId === n.id ? "#e6edf6" : "#7c8a9e"} className="mono" style={{ pointerEvents: "none" }}>
                  {n.hostname}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      {/* hover tooltip */}
      {hoverNode && mouse && (
        <div
          className="panel pointer-events-none absolute z-20 min-w-48 px-3 py-2.5 text-[11px]"
          style={{
            left: Math.min(mouse.x + (window.innerWidth - mouse.x < 260 ? -250 : 14), window.innerWidth - 260),
            top: mouse.y + 14,
          }}
        >
          <div className="mb-1 flex items-center gap-2">
            <span className="size-2 rounded-full" style={{ backgroundColor: KIND_COLOR[hoverNode.kind] }} />
            <span className="font-semibold text-snow">{hoverNode.hostname}</span>
          </div>
          <div className="space-y-0.5 text-mist">
            <div className="flex justify-between gap-6">
              <span className="text-faint">Class</span>
              <span>{KIND_LABEL[hoverNode.kind]}</span>
            </div>
            <div className="flex justify-between gap-6">
              <span className="text-faint">Address</span>
              <span className="mono">{hoverNode.ip}</span>
            </div>
            <div className="flex justify-between gap-6">
              <span className="text-faint">Status</span>
              <span style={{ color: STATUS_COLOR[hoverNode.status] }}>{hoverNode.status}</span>
            </div>
            <div className="flex justify-between gap-6">
              <span className="text-faint">Risk</span>
              <span className="mono">{hoverNode.risk_score.toFixed(0)}/100</span>
            </div>
            {hoverLik > 0.02 && (
              <div className="flex justify-between gap-6">
                <span className="text-faint">Projected T+{forecastHour ?? 0}h</span>
                <span className="mono" style={{ color: likelihoodColor(hoverLik) }}>
                  {pct(hoverLik)}
                </span>
              </div>
            )}
            {hoverNode.threat.label && (
              <div className="mt-1 border-t border-edge pt-1" style={{ color: THREAT_RING[hoverNode.threat.level] }}>
                {hoverNode.threat.label}
              </div>
            )}
          </div>
          <div className="mt-1.5 text-[10px] text-faint">Click to inspect</div>
        </div>
      )}

      {/* controls */}
      <div className="absolute top-3 right-3 flex flex-col gap-1">
        <GraphButton label="Zoom in" onClick={() => zoomBy(1.3)}>
          <path d="M12 5v14M5 12h14" />
        </GraphButton>
        <GraphButton label="Zoom out" onClick={() => zoomBy(1 / 1.3)}>
          <path d="M5 12h14" />
        </GraphButton>
        <GraphButton label="Fit to view" onClick={fit}>
          <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" />
        </GraphButton>
      </div>

      {/* legend */}
      <div className="panel absolute bottom-3 left-3 hidden px-3 py-2.5 md:block">
        <div className="mb-1.5 text-[9px] font-medium tracking-[0.16em] text-faint uppercase">Node classes</div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-1">
          {(Object.keys(KIND_COLOR) as (keyof typeof KIND_COLOR)[])
            .filter((k) => nodes.some((n) => n.kind === k))
            .map((k) => (
              <span key={k} className="flex items-center gap-1.5 text-[10px] text-mist">
                <span className="size-1.5 rounded-full" style={{ backgroundColor: KIND_COLOR[k] }} />
                {KIND_LABEL[k]}
              </span>
            ))}
        </div>
        <div className="mt-2 border-t border-edge pt-1.5">
          <div className="mb-1 text-[9px] font-medium tracking-[0.16em] text-faint uppercase">Threat indicators</div>
          <div className="flex gap-3">
            <span className="flex items-center gap-1.5 text-[10px] text-mist">
              <span className="size-1.5 rounded-full bg-crit" /> In incident
            </span>
            <span className="flex items-center gap-1.5 text-[10px] text-mist">
              <span className="size-1.5 rounded-full bg-glow-amber" /> Suspicious link
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

function GraphButton({ children, label, onClick }: { children: React.ReactNode; label: string; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      aria-label={label}
      title={label}
      className="panel flex size-8 items-center justify-center text-mist transition-colors hover:text-snow"
    >
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
        {children}
      </svg>
    </button>
  );
}

function Glyph({ kind, color }: { kind: TopologyNode["kind"]; color: string }) {
  const common = { stroke: color, strokeWidth: 1.5, fill: "none", strokeLinecap: "round" as const, strokeLinejoin: "round" as const };
  switch (kind) {
    case "firewall":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="0" y="1" width="12" height="10" rx="1" />
          <path d="M0 4.5h12M0 7.5h12M4 1v3.5M8 4.5v3M4 7.5V11" />
        </g>
      );
    case "router":
      return (
        <g {...common} transform="translate(-6,-6)">
          <circle cx="6" cy="6" r="5" />
          <path d="M6 3v6M3 6h6" opacity="0.9" />
          <path d="M9.5 2.5 11 1M2.5 9.5 1 11" />
        </g>
      );
    case "switch":
      return (
        <g {...common} transform="translate(-6,-6)">
          <path d="M2 4h8M10 4 8 2M10 4 8 6" />
          <path d="M10 8H2M2 8l2-2M2 8l2 2" />
        </g>
      );
    case "dns":
    case "external":
      return (
        <g {...common} transform="translate(-6,-6)">
          <circle cx="6" cy="6" r="5" />
          <path d="M1 6h10M6 1c2 1.5 2 8.5 0 10M6 1c-2 1.5-2 8.5 0 10" />
        </g>
      );
    case "vpn":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="2" y="5.5" width="8" height="6" rx="1.2" />
          <path d="M4 5.5v-2a2 2 0 0 1 4 0v2" />
          <circle cx="6" cy="8.5" r="0.8" fill={color} />
        </g>
      );
    case "bastion":
      return (
        <g {...common} transform="translate(-6,-6)">
          <path d="M6 1 1.5 3v3.5C1.5 9.5 3.5 11 6 12c2.5-1 4.5-2.5 4.5-5.5V3L6 1z" />
          <path d="M6 4.5v3" />
        </g>
      );
    case "server":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="1.5" y="1.5" width="9" height="4" rx="0.8" />
          <rect x="1.5" y="7" width="9" height="4" rx="0.8" />
          <path d="M3.5 3.5h.01M3.5 9h.01" strokeWidth="2" />
        </g>
      );
    case "database":
      return (
        <g {...common} transform="translate(-6,-6)">
          <ellipse cx="6" cy="3" rx="4.5" ry="1.8" />
          <path d="M1.5 3v6c0 1 2 1.8 4.5 1.8s4.5-.8 4.5-1.8V3" />
          <path d="M1.5 6c0 1 2 1.8 4.5 1.8S10.5 7 10.5 6" />
        </g>
      );
    case "cloud":
      return (
        <g {...common} transform="translate(-6,-6)">
          <path d="M3.5 9.5h5.5a2.5 2.5 0 0 0 .4-5 3.5 3.5 0 0 0-6.7 1A2.2 2.2 0 0 0 3.5 9.5z" />
        </g>
      );
    case "workstation":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="1.5" y="2" width="9" height="6.5" rx="0.8" />
          <path d="M6 8.5v2M4 10.5h4" />
        </g>
      );
    case "endpoint":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="2.5" y="2" width="7" height="6" rx="0.8" />
          <path d="M1.5 10.5h9l-1-2.5h-7l-1 2.5z" />
        </g>
      );
    case "iot":
      return (
        <g {...common} transform="translate(-6,-6)">
          <rect x="3" y="3" width="6" height="6" rx="1" />
          <path d="M4.5 1v2M7.5 1v2M4.5 9v2M7.5 9v2M1 4.5h2M1 7.5h2M9 4.5h2M9 7.5h2" />
        </g>
      );
    default:
      return <circle r="4" {...common} />;
  }
}