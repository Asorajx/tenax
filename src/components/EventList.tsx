import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { when, type CaseView, type Filter } from "../app/cases";

/* =========================
   Event List
   ========================= */

const PAGE = 100;

const LEVELS: Record<number, string> = { 1: "Critical", 2: "Error", 3: "Warning" };

/* These must match Row, Page and EventDetail in src-tauri/src/investigate. */
interface Row {
  id: number;
  time: number;
  code: number;
  level: number;
  provider: string;
  computer: string;
  summary: string;
  source: string;
}

interface Page {
  rows: Row[];
  total: number;
}

interface EventListProps {
  openCase: CaseView;
  onOpenCase: (next: CaseView) => void;
  filter: Filter;
  utc?: boolean;
  /* Whether to say how many match, and which file each one came from. */
  counted?: boolean;
}

interface Detail {
  fields: { name: string; value: string }[];
  hidden: boolean;
}

/* Marks an event for the report, with a note. */
function EventMark({ openCase, onOpenCase, id }: { openCase: CaseView; onOpenCase: (next: CaseView) => void; id: number }) {
  const mark = openCase.marks.find((item) => item.event === id);
  const [note, setNote] = useState(mark?.note ?? "");
  const [error, setError] = useState("");

  function save(next: string | null) {
    setError("");
    invoke<CaseView>("mark_event", { folder: openCase.folder, id, note: next }).then(onOpenCase, (reason) => setError(String(reason)));
  }

  return (
    <form
      className="case-decision"
      onSubmit={(event) => {
        event.preventDefault();
        save(note);
      }}
    >
      <input type="text" value={note} placeholder="Note (optional)" aria-label="Note" maxLength={2000} onChange={(event) => setNote(event.target.value)} />
      <button type="submit" className="button button-small" disabled={!!mark && note.trim() === mark.note}>
        {mark ? "Save note" : "Mark"}
      </button>
      {mark && (
        <button
          type="button"
          className="button button-small"
          onClick={() => {
            setNote("");
            save(null);
          }}
        >
          Unmark
        </button>
      )}
      {error && (
        <span className="notice" data-tone="error" role="alert">
          {error}
        </span>
      )}
    </form>
  );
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

/* The events that match a filter, a page at a time. Give it a new key to change the filter. */
export default function EventList({ openCase, onOpenCase, filter, utc = false, counted = false }: EventListProps) {
  const { folder } = openCase;
  const [rows, setRows] = useState<Row[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [wanted, setWanted] = useState(PAGE);
  const [opened, setOpened] = useState<number[]>([]);
  const [error, setError] = useState("");
  /* The filter is fixed for the life of the list, so its first value is kept. */
  const [asked] = useState(filter);

  useEffect(() => {
    let current = true;
    invoke<Page>("search_events", { folder, filter: asked, offset: wanted - PAGE }).then(
      (page) => {
        if (!current) return;
        setRows((known) => [...known.slice(0, wanted - PAGE), ...page.rows]);
        setTotal(page.total);
      },
      (reason) => current && setError(String(reason)),
    );
    return () => {
      current = false;
    };
  }, [folder, asked, wanted]);

  return (
    <div className="case-events">
      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}
      {counted && total !== null && (
        <p className="connections-sub" role="status">
          {total === 1 ? "1 event" : `${total.toLocaleString()} events`}
        </p>
      )}
      <ul className="connections-list" aria-label="Events">
        {rows.map((row) => (
          <li key={row.id}>
            <details onToggle={(event) => event.currentTarget.open && !opened.includes(row.id) && setOpened([...opened, row.id])}>
              <summary className="case-event">
                <span>{row.summary}</span>
                <span className="connections-sub">
                  {when(row.time / 1000, utc)} · {row.code ? `Event ${row.code}` : row.provider === "Email" ? "Sender's date" : "Added"}
                  {counted ? ` · ${row.source}` : ""}
                  {openCase.marks.some((item) => item.event === row.id) ? " · Marked" : ""}
                  {LEVELS[row.level] ? ` · ${LEVELS[row.level]}` : ""}
                </span>
              </summary>
              <p className="connections-sub">
                {row.computer ? `${row.provider} · ${row.computer}` : row.provider}
              </p>
              {opened.includes(row.id) && (
                <>
                  <EventFields folder={folder} id={row.id} />
                  <EventMark openCase={openCase} onOpenCase={onOpenCase} id={row.id} />
                </>
              )}
            </details>
          </li>
        ))}
      </ul>
      {total !== null && rows.length > 0 && rows.length < total && (
        <button type="button" className="button button-small" onClick={() => setWanted(rows.length + PAGE)}>
          Show {Math.min(PAGE, total - rows.length)} more
        </button>
      )}
    </div>
  );
}
