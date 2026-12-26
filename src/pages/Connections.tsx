import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ChevronDown } from "lucide-react";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding } from "../components/Finding";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/connections.css";

/* =========================
   Connections
   ========================= */

/* The most rows drawn at once for one program, since Windows can list hundreds. */
const PAGE = 100;

/* They must match the structs in src-tauri/src/connections/mod.rs. */
interface Row {
  protocol: "TCP" | "UDP";
  local: string;
  local_port: number;
  remote: string | null;
  remote_port: number | null;
  state: string;
  reach: string | null;
  usual: string | null;
  lookup: boolean;
}

interface Program {
  key: string;
  name: string;
  pids: number[];
  path: string | null;
  signature: "signed" | "windows" | "unsigned" | "invalid" | "unavailable";
  publisher: string;
  services: string[];
  warned: boolean;
  listening: Row[];
  connected: Row[];
}

interface ConnectionReport {
  verdict: Verdict;
  findings: Finding[];
  programs: Program[];
}

const VIEWS = ["Listening", "Connected"] as const;
type View = (typeof VIEWS)[number];

interface Filters {
  text: string;
  protocol: string;
  state: string;
}

const NO_FILTERS: Filters = { text: "", protocol: "", state: "" };

type CheckState = "idle" | "loading" | "done" | "error";

function counted(count: number, word: string) {
  return `${count.toLocaleString()} ${word}${count === 1 ? "" : "s"}`;
}

/* TCP sockets listen for connections. A UDP endpoint only holds a port. */
function listeningWords(rows: Row[]) {
  const tcp = rows.filter((row) => row.protocol === "TCP").length;
  return `${tcp.toLocaleString()} TCP listening · ${counted(rows.length - tcp, "UDP endpoint")}`;
}

/* The programs with rows left after the search and filters. A number searches ports and process */
/* IDs exactly. Other text matches the program, or else the rows that hold it as an address. */
function matching(programs: Program[], view: View, filters: Filters) {
  const text = filters.text.trim().toLowerCase();
  const number = /^\d+$/.test(text) ? Number(text) : null;

  return programs.flatMap((program) => {
    const named =
      !text ||
      (number !== null
        ? program.pids.includes(number)
        : [program.name, program.publisher, ...program.services].some((part) => part.toLowerCase().includes(text)));
    const rows = (view === "Listening" ? program.listening : program.connected).filter(
      (row) =>
        (!filters.protocol || row.protocol === filters.protocol) &&
        (!filters.state || row.state === filters.state) &&
        (named ||
          (number !== null
            ? row.local_port === number || row.remote_port === number
            : row.local.includes(text) || !!row.remote?.includes(text))),
    );
    return rows.length ? [{ program, rows }] : [];
  });
}

/* Nothing is read until the button is pressed. */
export default function Connections({ tool, onSend }: { tool: Tool; onSend: (tool: string, value: string) => void }) {
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<ConnectionReport | null>(null);
  const [view, setView] = useState<View>("Listening");
  const [filters, setFilters] = useState(NO_FILTERS);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  async function read() {
    setState("loading");
    const started = performance.now();
    try {
      setReport(await invoke<ConnectionReport>("check_connections"));
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      setError(String(reason));
      setState("error");
    }
  }

  function clear() {
    setReport(null);
    setFilters(NO_FILTERS);
    setState("idle");
  }

  function changeView(next: View) {
    setView(next);
    /* Each view has its own filter: UDP has no connections, and only connections have a state. */
    setFilters({ ...filters, protocol: "", state: "" });
  }

  const shown = report ? matching(report.programs, view, filters) : [];
  const rows = shown.flatMap((item) => item.rows);
  const states = [...new Set(report?.programs.flatMap((p) => p.connected.map((row) => row.state)).filter(Boolean))].sort();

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
        <button type="button" className="button button-primary" disabled={state === "loading"} onClick={read}>
          {state === "loading" ? "Reading…" : report ? "Read again" : "Read this PC"}
        </button>
        {report && state !== "loading" && (
          <button type="button" className="button" onClick={clear}>
            Clear
          </button>
        )}
      </div>

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {report && state !== "error" && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>

          <div className="segmented connections-views" role="radiogroup" aria-label="View">
            {VIEWS.map((name) => (
              <label key={name}>
                <input type="radio" name="connections-view" checked={view === name} onChange={() => changeView(name)} />
                {name}
              </label>
            ))}
          </div>

          <div className="connections-filters">
            <input
              type="search"
              aria-label="Search by program, port or address"
              placeholder="Program, port or address"
              spellCheck={false}
              value={filters.text}
              onChange={(event) => setFilters({ ...filters, text: event.target.value })}
            />
            {view === "Listening" ? (
              <select
                aria-label="Protocol"
                value={filters.protocol}
                onChange={(event) => setFilters({ ...filters, protocol: event.target.value })}
              >
                <option value="">TCP and UDP</option>
                <option>TCP</option>
                <option>UDP</option>
              </select>
            ) : (
              <select
                aria-label="State"
                value={filters.state}
                onChange={(event) => setFilters({ ...filters, state: event.target.value })}
              >
                <option value="">All states</option>
                {states.map((name) => (
                  <option key={name}>{name}</option>
                ))}
              </select>
            )}
          </div>

          <p className="connections-count" role="status">
            {shown.length === 0
              ? "Nothing matches."
              : `${counted(shown.length, "program")} · ${view === "Listening" ? listeningWords(rows) : counted(rows.length, "TCP connection")}`}
          </p>
          {view === "Listening" && <p className="connections-count">The firewall may block a listening port.</p>}

          <ul className="connections-list">
            {shown.map(({ program, rows }) => (
              <li key={program.key}>
                <ProgramRows program={program} rows={rows} view={view} udpOpen={filters.protocol === "UDP"} onSend={onSend} />
              </li>
            ))}
          </ul>

          <ActivityLog
            title="Connections"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Read what Windows already holds · Nothing sent or saved"
          />
        </>
      )}
    </ToolPage>
  );
}

/* =========================
   One Program
   ========================= */

interface ProgramRowsProps {
  program: Program;
  rows: Row[];
  view: View;
  udpOpen: boolean;
  onSend: (tool: string, value: string) => void;
}

/* The rows are only drawn once the program is opened. */
function ProgramRows({ program, rows, view, udpOpen, onSend }: ProgramRowsProps) {
  const [open, setOpen] = useState(false);
  const tcp = rows.filter((row) => row.protocol === "TCP");
  const udp = rows.filter((row) => row.protocol === "UDP");

  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <span className="connections-name">
          {program.name}
          {program.warned && <span className="connections-warned">Check this</span>}
        </span>
        <span className="connections-sub">
          {program.publisher}
          {program.services.length > 0 && ` · ${program.services.join(", ")}`}
        </span>
        <span className="connections-total">
          {view === "Listening"
            ? [tcp.length && `${tcp.length} TCP`, udp.length && `${udp.length.toLocaleString()} UDP`].filter(Boolean).join(" · ")
            : rows.length.toLocaleString()}
          <ChevronDown size={14} aria-hidden="true" />
        </span>
      </summary>
      {open && (
        <div className="connections-body">
          <p className="connections-sub">
            {program.pids[0] > 4 && `Process ID ${program.pids.join(", ")}`}
            {program.path && (
              <>
                <br />
                <code>{program.path}</code>
              </>
            )}
          </p>
          {program.path && (
            <div className="message-places">
              <button type="button" className="button button-small" onClick={() => onSend("file-check", program.path!)}>
                Check file
              </button>
            </div>
          )}
          {(program.signature === "signed" || program.signature === "windows") && (
            <p className="connections-sub">Checked offline, so a withdrawn certificate is not noticed.</p>
          )}
          {view === "Connected" ? (
            <Sockets rows={rows} onSend={onSend} />
          ) : (
            <>
              {tcp.length > 0 && <Sockets rows={tcp} onSend={onSend} />}
              {udp.length > 0 && <Udp rows={udp} startOpen={udpOpen} onSend={onSend} />}
            </>
          )}
        </div>
      )}
    </details>
  );
}

/* A UDP endpoint only holds a port. It is not waiting for connections the way TCP does. */
function Udp({ rows, startOpen, onSend }: { rows: Row[]; startOpen: boolean; onSend: ProgramRowsProps["onSend"] }) {
  const [open, setOpen] = useState(startOpen);
  return (
    <details className="connections-udp" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        UDP endpoints ({rows.length})
      </summary>
      {open && <Sockets rows={rows} onSend={onSend} />}
    </details>
  );
}

/* IPv6 addresses go in brackets, so the port stands apart. */
function endpoint(address: string, port: number) {
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

function Sockets({ rows, onSend }: { rows: Row[]; onSend: ProgramRowsProps["onSend"] }) {
  const [limit, setLimit] = useState(PAGE);
  return (
    <>
      <ul className="connections-rows">
        {rows.slice(0, limit).map((row, index) => (
          <li key={index}>
            <span className="connections-protocol">{row.protocol}</span>
            <code>
              {endpoint(row.local, row.local_port)}
              {row.remote !== null && ` → ${endpoint(row.remote, row.remote_port!)}`}
            </code>
            <span className="connections-sub">
              {[row.remote !== null || row.reach === null ? row.state : row.reach, row.usual].filter(Boolean).join(" · ")}
            </span>
            {row.lookup && (
              <button type="button" className="button button-small" onClick={() => onSend("ip-info", row.remote!)}>
                IP Information
              </button>
            )}
          </li>
        ))}
      </ul>
      {rows.length > limit && (
        <button type="button" className="button button-small" onClick={() => setLimit(limit + PAGE)}>
          Show {Math.min(PAGE, rows.length - limit)} more
        </button>
      )}
    </>
  );
}
