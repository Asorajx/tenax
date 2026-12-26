import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { SYNC_WARNING, when, type CaseView } from "../app/cases";
import type { Tool } from "../app/tools";
import CopyButton from "../components/CopyButton";
import EventList from "../components/EventList";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/connections.css";
import "../styles/investigate.css";

/* =========================
   Evidence
   ========================= */

const STATES = { unchanged: "Unchanged", changed: "Changed", missing: "Missing" };

/* The ids must match LOGS in src-tauri/src/investigate/log.rs. */
const LOGS = [
  { id: "system", label: "System" },
  { id: "powershell", label: "PowerShell" },
  { id: "defender", label: "Microsoft Defender" },
];

/* Run as administrator, since Windows only lets an administrator read this log. */
const EXPORT_SECURITY = 'wevtutil epl Security "$env:USERPROFILE\\Security.evtx"';

/* It must match the CaseCheck struct in src-tauri/src/investigate/mod.rs. */
interface CaseCheck {
  view: CaseView;
  verdict: Verdict;
  result: {
    checked: { id: number; name: string; state: keyof typeof STATES }[];
    history_intact: boolean;
    unlisted: string[];
  };
}

interface EvidenceProps {
  tool: Tool;
  openCase: CaseView | null;
  onOpenCase: (next: CaseView) => void;
  onShowCases: () => void;
}

function size(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export default function Evidence({ tool, openCase, onOpenCase, onShowCases }: EvidenceProps) {
  const [note, setNote] = useState("");
  const [check, setCheck] = useState<CaseCheck | null>(null);
  const [removing, setRemoving] = useState<number | null>(null);
  const [logs, setLogs] = useState(LOGS.map((log) => log.id));
  const [problems, setProblems] = useState<string[]>([]);
  const [showing, setShowing] = useState<number | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  async function run(label: string, job: () => Promise<void>) {
    setBusy(label);
    setError("");
    setProblems([]);
    try {
      await job();
    } catch (reason) {
      setError(String(reason));
    }
    setBusy("");
  }

  if (!openCase) {
    return (
      <ToolPage tool={tool}>
        <p>No case is open.</p>
        <div className="message-places">
          <button type="button" className="button button-primary" onClick={onShowCases}>
            Go to Cases
          </button>
        </div>
      </ToolPage>
    );
  }

  const folder = openCase.folder;
  /* A result belongs to the case and the files it was worked out for. */
  const current = check && check.view.folder === folder && check.view.history[0]?.hash === openCase.history[0]?.hash ? check : null;
  const stateOf = (id: number) => current?.result.checked.find((item) => item.id === id)?.state;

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
      <p className="case-name">
        Case: <strong>{openCase.name}</strong>
      </p>
      {openCase.synced && <p className="notice">{SYNC_WARNING}</p>}

      <div className="field">
        <input type="text" value={note} placeholder="Where it came from (optional)" aria-label="Where it came from" maxLength={500} disabled={!!busy} onChange={(event) => setNote(event.target.value)} />
      </div>
      <div className="message-places">
        <button
          type="button"
          className="button button-primary"
          disabled={!!busy}
          onClick={() =>
            run("Copying…", async () => {
              const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
              const next = await invoke<CaseView | null>("add_evidence", { folder, note, timezone });
              if (next) {
                onOpenCase(next);
                setNote("");
              }
            })
          }
        >
          Add evidence
        </button>
        <button
          type="button"
          className="button"
          disabled={!!busy}
          onClick={() =>
            run("Verifying…", async () => {
              const next = await invoke<CaseCheck>("verify_case", { folder });
              setCheck(next);
              onOpenCase(next.view);
            })
          }
        >
          Verify
        </button>
      </div>

      <fieldset className="case-logs" disabled={!!busy}>
        <legend>Windows logs on this PC</legend>
        {LOGS.map((log) => (
          <label key={log.id}>
            <input
              type="checkbox"
              checked={logs.includes(log.id)}
              onChange={(event) => setLogs(event.target.checked ? [...logs, log.id] : logs.filter((id) => id !== log.id))}
            />
            {log.label}
          </label>
        ))}
        <button
          type="button"
          className="button"
          disabled={!logs.length}
          onClick={() =>
            run("Collecting…", async () => {
              const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
              const next = await invoke<{ view: CaseView; problems: string[] }>("collect_logs", { folder, logs, timezone });
              onOpenCase(next.view);
              setProblems(next.problems);
            })
          }
        >
          Collect logs
        </button>
      </fieldset>

      <details className="case-history">
        <summary>Security log</summary>
        <p className="connections-sub">Run in PowerShell as administrator, then add the file.</p>
        <div className="case-hash">
          <code>{EXPORT_SECURITY}</code>
          <CopyButton text={EXPORT_SECURITY} ariaLabel="Copy export command" />
        </div>
      </details>

      {busy && <p role="status">{busy}</p>}

      {problems.map((problem) => (
        <div key={problem} className="notice" data-tone="error" role="alert">
          {problem}
        </div>
      ))}

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {current && !busy && (
        <>
          <VerdictBlock verdict={current.verdict} />
          {!current.result.history_intact && <p className="notice" data-tone="error">The history or the evidence list was edited outside Tenax.</p>}
          {current.result.unlisted.length > 0 && (
            <p className="notice" data-tone="error">
              Not in the record: {current.result.unlisted.join(", ")}
            </p>
          )}
        </>
      )}

      {openCase.evidence.length > 0 && (
        <ul className="connections-list" aria-label="Evidence">
          {openCase.evidence.map((item) => (
            <li key={item.id} className="case-item">
              <div className="case-item-head">
                <span className="case-item-name">{item.name}</span>
                {stateOf(item.id) && (
                  <span className="case-state" data-state={stateOf(item.id)}>
                    {STATES[stateOf(item.id)!]}
                  </span>
                )}
              </div>
              <p className="connections-sub">
                {size(item.size)} · added {when(item.added)}
              </p>
              {item.events !== null && !item.name.toLowerCase().endsWith(".eml") && (
                <p className="connections-sub">
                  {item.events.toLocaleString()} events
                  {item.first !== null && item.last !== null && ` · ${when(item.first / 1000)} to ${when(item.last / 1000)}`}
                </p>
              )}
              {item.problem && <p className="notice">Incomplete. {item.problem}</p>}
              <div className="case-hash">
                <code>SHA-256 {item.sha256}</code>
                <CopyButton text={item.sha256} ariaLabel={`Copy fingerprint of ${item.name}`} />
              </div>
              <details>
                <summary>Details</summary>
                <dl className="case-details">
                  <dt>Original file</dt>
                  <dd>{item.original}</dd>
                  {item.modified !== null && (
                    <>
                      <dt>Last changed</dt>
                      <dd>{when(item.modified)}</dd>
                    </>
                  )}
                  <dt>Added on</dt>
                  <dd>
                    {item.computer} · {item.windows} · {item.timezone} · Tenax {item.tenax}
                  </dd>
                  <dt>Copy in the case</dt>
                  <dd>evidence\{item.stored}</dd>
                  {item.note && (
                    <>
                      <dt>Where it came from</dt>
                      <dd>{item.note}</dd>
                    </>
                  )}
                </dl>
              </details>
              <div className="message-places">
                {item.events !== null && item.events > 0 && (
                  <button type="button" className="button button-small" aria-expanded={showing === item.id} onClick={() => setShowing(showing === item.id ? null : item.id)}>
                    {item.name.toLowerCase().endsWith(".eml") ? (showing === item.id ? "Hide email" : "Show email") : showing === item.id ? "Hide events" : "Show events"}
                  </button>
                )}
                {item.events === null && /\.(evtx|eml)$/i.test(item.name) && (
                  <button
                    type="button"
                    className="button button-small"
                    disabled={!!busy}
                    onClick={() => run("Reading…", async () => onOpenCase(await invoke<CaseView>("read_events", { folder, id: item.id })))}
                  >
                    {item.name.toLowerCase().endsWith(".eml") ? "Read email" : "Read events"}
                  </button>
                )}
                {removing === item.id ? (
                  <>
                    <button
                      type="button"
                      className="button button-small"
                      disabled={!!busy}
                      onClick={() =>
                        run("Removing…", async () => {
                          onOpenCase(await invoke<CaseView>("remove_evidence", { folder, id: item.id }));
                          setRemoving(null);
                        })
                      }
                    >
                      Move copy to Recycle Bin
                    </button>
                    <button type="button" className="button button-small" disabled={!!busy} onClick={() => setRemoving(null)}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <button type="button" className="button button-small" disabled={!!busy} onClick={() => setRemoving(item.id)}>
                    Remove
                  </button>
                )}
              </div>
              {showing === item.id && item.events !== null && <EventList key={`${folder}-${item.id}`} openCase={openCase} onOpenCase={onOpenCase} filter={{ evidence: item.id }} />}
            </li>
          ))}
        </ul>
      )}

      <details className="case-history">
        <summary>History ({openCase.history.length})</summary>
        <ul className="connections-list">
          {openCase.history.map((entry) => (
            <li key={entry.hash} className="case-item">
              <span>{entry.action}</span>
              <p className="connections-sub">{when(entry.time)}</p>
              <p className="connections-sub">{entry.detail}</p>
            </li>
          ))}
        </ul>
        {openCase.history[0] && (
          <div className="case-hash">
            <code>Latest fingerprint {openCase.history[0].hash}</code>
            <CopyButton text={openCase.history[0].hash} ariaLabel="Copy latest fingerprint" />
          </div>
        )}
      </details>
    </ToolPage>
  );
}
