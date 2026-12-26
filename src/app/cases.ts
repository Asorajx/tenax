/* =========================
   Cases
   ========================= */

/* These must match the structs in src-tauri/src/investigate. */
export interface Evidence {
  id: number;
  name: string;
  original: string;
  stored: string;
  size: number;
  sha256: string;
  modified: number | null;
  added: number;
  computer: string;
  windows: string;
  timezone: string;
  tenax: string;
  note: string;
  events: number | null;
  first: number | null;
  last: number | null;
  problem: string | null;
}

export interface CaseView {
  folder: string;
  name: string;
  created: number;
  evidence: Evidence[];
  history: { time: number; action: string; detail: string; hash: string }[];
  synced: boolean;
  notes: string;
  conclusion: string;
  /* The events marked for the report. */
  marks: { event: number; note: string }[];
}

export const SYNC_WARNING = "This folder is in OneDrive, so the case and its evidence are uploaded.";

/* The local date and time, or UTC, with the time zone. */
export function when(seconds: number, utc = false): string {
  return new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long", timeZone: utc ? "UTC" : undefined });
}

/* It must match the Filter struct in src-tauri/src/investigate/case.rs. */
export interface Filter {
  text?: string;
  from?: number | null;
  to?: number | null;
  evidence?: number | null;
  code?: number | null;
  user?: string;
  address?: string;
  oldest_first?: boolean;
  /* Only these events. */
  ids?: number[];
  marked?: boolean;
}

/* Only the name and folder of each recent case are remembered, on this PC. */
export interface RecentCase {
  name: string;
  folder: string;
}

const KEY = "tenax-cases";

export function recentCases(): RecentCase[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(saved) ? saved.filter((item) => typeof item?.folder === "string" && typeof item?.name === "string") : [];
  } catch {
    return [];
  }
}

export function saveRecentCases(list: RecentCase[]): RecentCase[] {
  const kept = list.slice(0, 8);
  localStorage.setItem(KEY, JSON.stringify(kept));
  return kept;
}
