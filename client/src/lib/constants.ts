import type { AssetKind, Severity } from "@shared/types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#ff4d6d",
  high: "#fb923c",
  medium: "#f5c542",
  low: "#38bdf8",
  info: "#64748b",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const STATUS_COLOR: Record<string, string> = {
  online: "#34d399",
  offline: "#ff4d6d",
  degraded: "#fbbf24",
};

export const KIND_LABEL: Record<AssetKind, string> = {
  firewall: "Firewall",
  router: "Router",
  switch: "Switch",
  dns: "DNS",
  vpn: "VPN",
  bastion: "Bastion",
  server: "Server",
  database: "Database",
  cloud: "Cloud",
  workstation: "Workstation",
  endpoint: "Endpoint",
  iot: "IoT",
  external: "External",
};

export const KIND_COLOR: Record<AssetKind, string> = {
  firewall: "#22d3ee",
  router: "#5b9dff",
  switch: "#5b9dff",
  dns: "#a78bfa",
  vpn: "#a78bfa",
  bastion: "#22d3ee",
  server: "#34d399",
  database: "#fbbf24",
  cloud: "#5b9dff",
  workstation: "#8b98ab",
  endpoint: "#8b98ab",
  iot: "#5c6a7e",
  external: "#fb923c",
};

export const INCIDENT_STATUS_LABEL: Record<string, string> = {
  new: "New",
  triaged: "Triaged",
  investigating: "Investigating",
  contained: "Contained",
  resolved: "Resolved",
};

export const INCIDENT_STATUS_COLOR: Record<string, string> = {
  new: "#ff4d6d",
  triaged: "#fb923c",
  investigating: "#f5c542",
  contained: "#5b9dff",
  resolved: "#34d399",
};

export const VULN_STATUS_LABEL: Record<string, string> = {
  open: "Open",
  in_progress: "In progress",
  patched: "Patched",
  accepted: "Accepted risk",
};

export const VULN_STATUS_COLOR: Record<string, string> = {
  open: "#ff4d6d",
  in_progress: "#fbbf24",
  patched: "#34d399",
  accepted: "#5b9dff",
};