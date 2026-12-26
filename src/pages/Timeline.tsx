import { useState } from "react";
import type { CaseView, Filter } from "../app/cases";
import type { Tool } from "../app/tools";
import EventList from "../components/EventList";
import ToolPage from "../components/ToolPage";
import "../styles/connections.css";
import "../styles/investigate.css";

/* =========================
   Timeline
   ========================= */

/* What is typed in the form, before it becomes a filter. */
const EMPTY = { text: "", from: "", to: "", evidence: "", code: "", user: "", address: "", oldestFirst: false };

/* The value of a date and time box, in milliseconds. It is read in the zone the times are shown in. */
function milliseconds(value: string, utc: boolean): number | null {
  if (!value) return null;
  const time = new Date(utc ? `${value}Z` : value).getTime();
  return Number.isNaN(time) ? null : time;
}

/* The same moment written for a box that is read in the other zone. */
function inZone(value: string, wasUtc: boolean, utc: boolean): string {
  const time = milliseconds(value, wasUtc);
  if (time === null) return value;
  const offset = utc ? 0 : new Date(time).getTimezoneOffset() * 60000;
  return new Date(time - offset).toISOString().slice(0, 19);
}

function toFilter(form: typeof EMPTY, utc: boolean): Filter {
  const to = milliseconds(form.to, utc);
  return {
    text: form.text,
    from: milliseconds(form.from, utc),
    /* The whole of the last second is included. */
    to: to === null ? null : to + 999,
    evidence: form.evidence ? Number(form.evidence) : null,
    code: form.code ? Number(form.code) : null,
    user: form.user,
    address: form.address,
    oldest_first: form.oldestFirst,
  };
}

interface TimelineProps {
  tool: Tool;
  openCase: CaseView | null;
  onOpenCase: (next: CaseView) => void;
  onShowCases: () => void;
  onShowEvidence: () => void;
}

export default function Timeline({ tool, openCase, onOpenCase, onShowCases, onShowEvidence }: TimelineProps) {
  const [form, setForm] = useState(EMPTY);
  const [filter, setFilter] = useState<Filter>(() => toFilter(EMPTY, false));
  const [utc, setUtc] = useState(false);

  const logs = openCase?.evidence.filter((item) => item.events) ?? [];

  if (!openCase || !logs.length) {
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

  const set = (name: keyof typeof EMPTY, value: string | boolean) => setForm({ ...form, [name]: value });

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

      <form
        className="case-form"
        onSubmit={(event) => {
          event.preventDefault();
          setFilter(toFilter(form, utc));
        }}
      >
        <div className="field">
          <input type="search" value={form.text} placeholder="Search events" aria-label="Search events" spellCheck={false} onChange={(event) => set("text", event.target.value)} />
        </div>
        <div className="case-filters">
          <label>
            From
            <input type="datetime-local" step="1" value={form.from} onChange={(event) => set("from", event.target.value)} />
          </label>
          <label>
            To
            <input type="datetime-local" step="1" value={form.to} onChange={(event) => set("to", event.target.value)} />
          </label>
          <label>
            Source
            <select value={form.evidence} onChange={(event) => set("evidence", event.target.value)}>
              <option value="">All</option>
              {logs.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Event number
            <input type="number" min="0" value={form.code} onChange={(event) => set("code", event.target.value)} />
          </label>
          <label>
            User
            <input type="text" value={form.user} spellCheck={false} onChange={(event) => set("user", event.target.value)} />
          </label>
          <label>
            Address
            <input type="text" value={form.address} spellCheck={false} onChange={(event) => set("address", event.target.value)} />
          </label>
          <label>
            Order
            <select value={form.oldestFirst ? "old" : "new"} onChange={(event) => set("oldestFirst", event.target.value === "old")}>
              <option value="new">Newest first</option>
              <option value="old">Oldest first</option>
            </select>
          </label>
        </div>
        <div className="message-places">
          <button type="submit" className="button button-primary">
            Search
          </button>
          <button
            type="button"
            className="button"
            onClick={() => {
              setForm(EMPTY);
              setFilter(toFilter(EMPTY, utc));
            }}
          >
            Clear
          </button>
          <label className="case-check">
            <input
              type="checkbox"
              checked={utc}
              onChange={(event) => {
                const next = event.target.checked;
                setForm({ ...form, from: inZone(form.from, utc, next), to: inZone(form.to, utc, next) });
                setUtc(next);
              }}
            />
            UTC
          </label>
        </div>
      </form>

      {/* A change to the filter or to the logs starts the list again from the top. */}
      <EventList key={JSON.stringify([logs.map((item) => [item.id, item.events]), filter])} openCase={openCase} onOpenCase={onOpenCase} filter={filter} utc={utc} counted />
    </ToolPage>
  );
}
