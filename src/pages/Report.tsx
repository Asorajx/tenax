import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { CaseView } from "../app/cases";
import type { Tool } from "../app/tools";
import CopyButton from "../components/CopyButton";
import EventList from "../components/EventList";
import ToolPage from "../components/ToolPage";
import "../styles/connections.css";
import "../styles/investigate.css";

/* =========================
   Report
   ========================= */

interface ReportProps {
  tool: Tool;
  openCase: CaseView | null;
  onOpenCase: (next: CaseView) => void;
  onShowCases: () => void;
}

export default function Report({ tool, openCase, onOpenCase, onShowCases }: ReportProps) {
  const [conclusion, setConclusion] = useState(openCase?.conclusion ?? "");
  const [notes, setNotes] = useState(openCase?.notes ?? "");
  const [saved, setSaved] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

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
  const unsaved = conclusion.trim() !== openCase.conclusion || notes.trim() !== openCase.notes;
  const marked = openCase.marks.map((mark) => mark.event).join();

  async function run(label: string, job: () => Promise<void>) {
    setBusy(label);
    setError("");
    try {
      await job();
    } catch (reason) {
      setError(String(reason));
    }
    setBusy("");
  }

  const write = async () => onOpenCase(await invoke<CaseView>("write_case", { folder, notes, conclusion }));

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
          run("Saving…", write);
        }}
      >
        <label className="case-text">
          Conclusion
          <textarea rows={5} maxLength={20000} value={conclusion} onChange={(event) => setConclusion(event.target.value)} />
        </label>
        <label className="case-text">
          Notes
          <textarea rows={4} maxLength={20000} value={notes} onChange={(event) => setNotes(event.target.value)} />
        </label>
        <div className="message-places">
          <button type="submit" className="button" disabled={!!busy || !unsaved}>
            Save
          </button>
          <button
            type="button"
            className="button button-primary"
            disabled={!!busy}
            onClick={() =>
              run("Making report…", async () => {
                /* Anything typed but not yet saved belongs in the report too. */
                if (unsaved) await write();
                const report = await invoke<{ view: CaseView; path: string }>("save_report", { folder });
                onOpenCase(report.view);
                setSaved(report.path);
              })
            }
          >
            Save report
          </button>
        </div>
      </form>

      {busy && <p role="status">{busy}</p>}
      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}
      {saved && !busy && (
        <div className="case-hash">
          <code>{saved}</code>
          <CopyButton text={saved} ariaLabel="Copy report location" />
        </div>
      )}

      <h2 className="case-heading">Marked events ({openCase.marks.length})</h2>
      {openCase.marks.length > 0 && <EventList key={marked} openCase={openCase} onOpenCase={onOpenCase} filter={{ marked: true, oldest_first: true }} />}
    </ToolPage>
  );
}
