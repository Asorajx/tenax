import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { when } from "../app/cases";

/* =========================
   Event List
   ========================= */

const PAGE = 100;

const LEVELS: Record<number, string> = { 1: "Critical", 2: "Error", 3: "Warning" };

/* These must match Row and EventDetail in src-tauri/src/investigate. */
interface Row {
  id: number;
  time: number;
  code: number;
  level: number;
  provider: string;
  computer: string;
  summary: string;
}

interface Detail {
  fields: { name: string; value: string }[];
  hidden: boolean;
}

/* The fields of one event, read only when it is opened. */
function EventFields({ folder, id }: { folder: string; id: number }) {
  const [detail, setDetail] = useState<Detail | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    invoke<Detail>("show_event", { folder, id, reveal: revealed }).then(setDetail, (reason) => setError(String(reason)));
  }, [folder, id, revealed]);

  if (error) return <p className="connections-sub">{error}</p>;
  if (!detail) return null;

  return (
    <>
      <dl className="case-details">
        {detail.fields.map((field, index) => (
          <div key={index} className="case-field">
            <dt>{field.name}</dt>
            <dd>{field.value}</dd>
          </div>
        ))}
      </dl>
      {(detail.hidden || revealed) && (
        <button type="button" className="button button-small" onClick={() => setRevealed(!revealed)}>
          {revealed ? "Hide values" : "Show hidden values"}
        </button>
      )}
    </>
  );
}

/* The events of one log, newest first, a page at a time. */
export default function EventList({ folder, evidence, total }: { folder: string; evidence: number; total: number }) {
  const [rows, setRows] = useState<Row[]>([]);
  const [wanted, setWanted] = useState(PAGE);
  const [opened, setOpened] = useState<number[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    invoke<Row[]>("list_events", { folder, id: evidence, offset: wanted - PAGE }).then(
      (page) => current && setRows((known) => [...known.slice(0, wanted - PAGE), ...page]),
      (reason) => current && setError(String(reason)),
    );
    return () => {
      current = false;
    };
  }, [folder, evidence, wanted]);

  return (
    <div className="case-events">
      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}
      <ul className="connections-list" aria-label="Events">
        {rows.map((row) => (
          <li key={row.id}>
            <details onToggle={(event) => event.currentTarget.open && !opened.includes(row.id) && setOpened([...opened, row.id])}>
              <summary className="case-event">
                <span>{row.summary}</span>
                <span className="connections-sub">
                  {when(row.time / 1000)} · Event {row.code}
                  {LEVELS[row.level] ? ` · ${LEVELS[row.level]}` : ""}
                </span>
              </summary>
              <p className="connections-sub">
                {row.provider} · {row.computer}
              </p>
              {opened.includes(row.id) && <EventFields folder={folder} id={row.id} />}
            </details>
          </li>
        ))}
      </ul>
      {rows.length > 0 && rows.length < total && (
        <button type="button" className="button button-small" onClick={() => setWanted(rows.length + PAGE)}>
          Show {Math.min(PAGE, total - rows.length)} more
        </button>
      )}
    </div>
  );
}
