import { useEffect, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { when, type CaseView } from "../app/cases";
import type { Tool } from "../app/tools";
import EventList from "../components/EventList";
import ToolPage from "../components/ToolPage";
import "../styles/connections.css";
import "../styles/investigate.css";

/* =========================
   Alerts
   ========================= */

/* The values must match decide() in src-tauri/src/investigate/case.rs. */
const DECISIONS = [
  { value: "open", label: "Open" },
  { value: "relevant", label: "Relevant" },
  { value: "expected", label: "Expected" },
  { value: "unsure", label: "Unsure" },
];

/* These must match add_indicator() in case.rs. */
const KINDS = ["Address", "Domain", "File fingerprint", "Account", "File name"];

/* These must match Alert in detect.rs and Alerts in case.rs. */
interface Alert {
  key: string;
  title: string;
  severity: string;
  confidence: string;
  why: string;
  ordinary: string;
  check: string;
  summary: string;
  first: number;
  last: number;
  count: number;
  events: number[];
  status: string;
  reason: string;
}

interface Found {
  alerts: Alert[];
  missed: { title: string; log: string }[];
  indicators: { id: number; kind: string; value: string }[];
  failures: number;
  minutes: number;
}

type Change = (command: string, args: Record<string, unknown>) => Promise<boolean>;

/* What the user makes of one alert. */
function Decision({ alert, busy, change }: { alert: Alert; busy: boolean; change: Change }) {
  const [status, setStatus] = useState(alert.status);
  const [reason, setReason] = useState(alert.reason);

  return (
    <form
      className="case-decision"
      onSubmit={(event) => {
        event.preventDefault();
        change("decide_alert", { key: alert.key, about: `${alert.title}: ${alert.summary}`, status, reason });
      }}
    >
      <select value={status} aria-label="Your decision" onChange={(event) => setStatus(event.target.value)}>
        {DECISIONS.map((decision) => (
          <option key={decision.value} value={decision.value}>
            {decision.label}
          </option>
        ))}
      </select>
      <input type="text" value={reason} placeholder="Reason (optional)" aria-label="Reason" maxLength={500} onChange={(event) => setReason(event.target.value)} />
      <button type="submit" className="button button-small" disabled={busy || (status === alert.status && reason.trim() === alert.reason)}>
        Save
      </button>
    </form>
  );
}

interface AlertsProps {
  tool: Tool;
  openCase: CaseView | null;
  onOpenCase: (next: CaseView) => void;
  onShowCases: () => void;
  onShowEvidence: () => void;
}

export default function Alerts({ tool, openCase, onOpenCase, onShowCases, onShowEvidence }: AlertsProps) {
  const [found, setFound] = useState<Found | null>(null);
  const [opened, setOpened] = useState<string[]>([]);
  const [kind, setKind] = useState(KINDS[0]);
  const [value, setValue] = useState("");
  const [failures, setFailures] = useState("");
  const [minutes, setMinutes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const folder = openCase?.folder;
  /* Changes whenever the case does. */
  const version = openCase?.history[0]?.hash;
  const hasEvents = !!openCase?.evidence.some((item) => item.events);

  useEffect(() => {
    if (!folder || !hasEvents) return;
    let current = true;
    setBusy(true);
    invoke<Found>("find_alerts", { folder }).then(
      (next) => {
        if (!current) return;
        setFound(next);
        setFailures(String(next.failures));
        setMinutes(String(next.minutes));
        setBusy(false);
      },
      (reason) => {
        if (!current) return;
        setError(String(reason));
        setBusy(false);
      },
    );
    return () => {
      current = false;
    };
  }, [folder, version, hasEvents]);

  if (!openCase || !hasEvents) {
    return (
      <ToolPage tool={tool}>
        <p>{openCase ? "This case has no events yet." : "No case is open."}</p>
        <div className="message-places">
          <button type="button" className="button button-primary" onClick={openCase ? onShowEvidence : onShowCases}>
            {openCase ? "Go to Evidence" : "Go to Cases"}
          </button>
        </div>
      </ToolPage>
    );
  }

  const change: Change = async (command, args) => {
    setError("");
    try {
      onOpenCase(await invoke<CaseView>(command, { folder, ...args }));
      return true;
    } catch (reason) {
      setError(String(reason));
      return false;
    }
  };

  async function addIndicator(event: FormEvent) {
    event.preventDefault();
    if (await change("add_indicator", { kind, value })) setValue("");
  }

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

      {busy && <p role="status">Checking…</p>}
      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {found && (
        <>
          <p className="connections-sub" role="status">
            {found.alerts.length === 0 ? "No rule matched. That does not show nothing happened." : `${found.alerts.length} to look at`}
          </p>

          <ul className="connections-list" aria-label="Alerts">
            {found.alerts.map((alert) => (
              <li key={alert.key}>
                <details onToggle={(event) => event.currentTarget.open && !opened.includes(alert.key) && setOpened([...opened, alert.key])}>
                  <summary className="case-event">
                    <span>
                      <span className="case-state" data-severity={alert.severity}>
                        {alert.severity}
                      </span>{" "}
                      {alert.title}
                    </span>
                    <span className="connections-sub">
                      {when(alert.last / 1000)}
                      {alert.status !== "open" && ` · ${DECISIONS.find((decision) => decision.value === alert.status)?.label}`}
                    </span>
                    <span className="connections-sub case-alert-what">{alert.summary}</span>
                  </summary>
                  <dl className="case-details">
                    <dt>Why</dt>
                    <dd>{alert.why}</dd>
                    <dt>Ordinary reasons</dt>
                    <dd>{alert.ordinary}</dd>
                    <dt>Check</dt>
                    <dd>{alert.check}</dd>
                    <dt>Confidence</dt>
                    <dd>{alert.confidence}</dd>
                    <dt>Events</dt>
                    <dd>
                      {alert.count.toLocaleString()}
                      {alert.count > 1 && ` · from ${when(alert.first / 1000)}`}
                      {alert.count > alert.events.length && ` · ${alert.events.length} shown`}
                    </dd>
                  </dl>
                  <Decision alert={alert} busy={busy} change={change} />
                  {opened.includes(alert.key) && <EventList key={alert.events.join()} openCase={openCase} onOpenCase={onOpenCase} filter={{ ids: alert.events }} />}
                </details>
              </li>
            ))}
          </ul>

          {found.missed.length > 0 && (
            <details className="case-history">
              <summary>Not checked ({found.missed.length})</summary>
              <dl className="case-details">
                {found.missed.map((rule) => (
                  <div key={rule.title} className="case-field">
                    <dt>{rule.log} log</dt>
                    <dd>{rule.title}</dd>
                  </div>
                ))}
              </dl>
            </details>
          )}

          <details className="case-history">
            <summary>Indicators ({found.indicators.length})</summary>
            <form className="case-decision" onSubmit={addIndicator}>
              <select value={kind} aria-label="Kind" onChange={(event) => setKind(event.target.value)}>
                {KINDS.map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
              <input type="text" value={value} placeholder="Value" aria-label="Value" maxLength={300} spellCheck={false} onChange={(event) => setValue(event.target.value)} />
              <button type="submit" className="button button-small" disabled={busy || value.trim().length < 3}>
                Add
              </button>
            </form>
            <ul className="connections-list">
              {found.indicators.map((item) => (
                <li key={item.id} className="case-indicator">
                  <span>
                    {item.kind}: {item.value}
                  </span>
                  <button type="button" className="button button-small" aria-label={`Remove ${item.value}`} disabled={busy} onClick={() => change("remove_indicator", { id: item.id })}>
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          </details>

          <details className="case-history">
            <summary>Failed sign-in threshold</summary>
            <form
              className="case-decision"
              onSubmit={(event) => {
                event.preventDefault();
                change("set_thresholds", { failures: Number(failures), minutes: Number(minutes) });
              }}
            >
              <label>
                Failures
                <input type="number" min="2" max="1000" required value={failures} onChange={(event) => setFailures(event.target.value)} />
              </label>
              <label>
                Minutes
                <input type="number" min="1" max="1440" required value={minutes} onChange={(event) => setMinutes(event.target.value)} />
              </label>
              <button type="submit" className="button button-small" disabled={busy || (Number(failures) === found.failures && Number(minutes) === found.minutes)}>
                Save
              </button>
            </form>
          </details>
        </>
      )}
    </ToolPage>
  );
}
