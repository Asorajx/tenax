import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ChevronDown } from "lucide-react";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import AddToCase, { findingRows } from "../components/AddToCase";
import FindingCard, { type Finding } from "../components/Finding";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/connections.css";

/* =========================
   Startup & Services
   ========================= */

/* The most rows drawn at once, since Windows can list hundreds. */
const PAGE = 100;

/* They must match the structs in src-tauri/src/startup_items/mod.rs. */
interface Item {
  kind: "startup" | "service" | "task";
  name: string;
  path: string | null;
  when: string;
  runs_as: string;
  enabled: boolean;
  signature: "signed" | "windows" | "unsigned" | "invalid" | "unavailable";
  publisher: string;
  notes: string[];
  warned: boolean;
}

interface StartupReport {
  verdict: Verdict;
  findings: Finding[];
  items: Item[];
}

const VIEWS = [
  { kind: "startup", label: "Startup" },
  { kind: "service", label: "Services" },
  { kind: "task", label: "Tasks" },
] as const;

/* Nothing is read until the button is pressed. */
type Send = (tool: string, value: string) => void;

export default function StartupItems({ tool, onSend }: { tool: Tool; onSend: Send }) {
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<StartupReport | null>(null);
  const [view, setView] = useState<Item["kind"]>("startup");
  const [search, setSearch] = useState("");
  const [hideWindows, setHideWindows] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  async function read() {
    setLoading(true);
    setError("");
    const started = performance.now();
    try {
      setReport(await invoke<StartupReport>("check_startup"));
      setSeconds((performance.now() - started) / 1000);
    } catch (reason) {
      setReport(null);
      setError(String(reason));
    }
    setLoading(false);
  }

  function clear() {
    setReport(null);
    setSearch("");
    setLimit(PAGE);
  }

  const text = search.trim().toLowerCase();
  const shown = (report?.items ?? []).filter(
    (item) =>
      item.kind === view &&
      (!hideWindows || item.signature !== "windows") &&
      (!text || [item.name, item.publisher, item.path ?? ""].some((part) => part.toLowerCase().includes(text))),
  );

  return (
    <ToolPage
      tool={tool}
      info={
        <>
          <p>{tool.privacy}</p>
          <p>{tool.limits}</p>
        </>
      }
    >
      <div className="message-places">
        <button type="button" className="button button-primary" disabled={loading} onClick={read}>
          {loading ? "Reading…" : report ? "Read again" : "Read this PC"}
        </button>
        {report && !loading && (
          <button type="button" className="button" onClick={clear}>
            Clear
          </button>
        )}
      </div>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {report && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <AddToCase
            key={seconds}
            source="Startup & Services"
            title={report.verdict.headline}
            rows={() => [
              ...findingRows(report.findings),
              ...report.items.map((item): [string, string] => [
                VIEWS.find((option) => option.kind === item.kind)!.label,
                [item.name, item.path, item.publisher, item.when, item.runs_as, !item.enabled && "Off", item.warned && "Check this"].filter(Boolean).join(" · "),
              ]),
            ]}
          />
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>

          <div className="segmented connections-views" role="radiogroup" aria-label="View">
            {VIEWS.map((option) => (
              <label key={option.kind}>
                <input
                  type="radio"
                  name="startup-view"
                  checked={view === option.kind}
                  onChange={() => {
                    setView(option.kind);
                    setLimit(PAGE);
                  }}
                />
                {option.label}
              </label>
            ))}
          </div>

          <div className="connections-filters">
            <input
              type="search"
              aria-label="Search by name, publisher or path"
              placeholder="Name, publisher or path"
              spellCheck={false}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <label className="startup-hide">
              <input type="checkbox" checked={hideWindows} onChange={(event) => setHideWindows(event.target.checked)} />
              Hide Windows' own
            </label>
          </div>

          <p className="connections-count" role="status">
            {shown.length === 0 ? "Nothing matches." : `${shown.length.toLocaleString()} shown`}
          </p>

          <ul className="connections-list">
            {shown.slice(0, limit).map((item, index) => (
              <li key={`${view}-${item.name}-${index}`}>
                <Row item={item} onSend={onSend} />
              </li>
            ))}
          </ul>
          {shown.length > limit && (
            <button type="button" className="button button-small" onClick={() => setLimit(limit + PAGE)}>
              Show {Math.min(PAGE, shown.length - limit)} more
            </button>
          )}

          <ActivityLog
            title="Startup & Services"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Read what Windows already holds · Nothing changed or sent"
          />
        </>
      )}
    </ToolPage>
  );
}

/* =========================
   One Item
   ========================= */

function Row({ item, onSend }: { item: Item; onSend: Send }) {
  return (
    <details>
      <summary>
        <span className="connections-name">
          {item.name}
          {item.warned && <span className="connections-warned">Check this</span>}
        </span>
        <span className="connections-sub">
          {[item.publisher, item.when, !item.enabled && "Off"].filter(Boolean).join(" · ")}
        </span>
        <span className="connections-total">
          <ChevronDown size={14} aria-hidden="true" />
        </span>
      </summary>
      <div className="connections-body">
        <p className="connections-sub">
          <code>{item.path ?? "Program not identified"}</code>
        </p>
        {item.runs_as && <p className="connections-sub">Runs as {item.runs_as}</p>}
        {item.notes.map((note) => (
          <p key={note} className="connections-sub">
            {note}
          </p>
        ))}
        {item.path && (
          <div className="message-places">
            <button type="button" className="button button-small" onClick={() => onSend("permissions", item.path!)}>
              Permissions
            </button>
            <button type="button" className="button button-small" onClick={() => onSend("file-check", item.path!)}>
              Check file
            </button>
          </div>
        )}
      </div>
    </details>
  );
}
