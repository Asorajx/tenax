import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { recentCases, saveRecentCases, SYNC_WARNING, when, type CaseView } from "../app/cases";
import type { Tool } from "../app/tools";
import ToolPage from "../components/ToolPage";
import "../styles/connections.css";
import "../styles/investigate.css";

/* =========================
   Cases
   ========================= */

interface CasesProps {
  tool: Tool;
  openCase: CaseView | null;
  onOpenCase: (next: CaseView | null) => void;
  onShowEvidence: () => void;
}

export default function Cases({ tool, openCase, onOpenCase, onShowEvidence }: CasesProps) {
  const [name, setName] = useState("");
  const [parent, setParent] = useState("");
  const [synced, setSynced] = useState(false);
  const [recent, setRecent] = useState(recentCases);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  /* One action at a time, with its error shown in one place. */
  async function run(job: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await job();
    } catch (reason) {
      setError(String(reason));
    }
    setBusy(false);
  }

  function changeParent(next: string) {
    setParent(next);
    invoke<boolean>("synced_folder", { folder: next }).then(setSynced, () => setSynced(false));
  }

  function opened(next: CaseView) {
    onOpenCase(next);
    setConfirming(false);
    setRecent(saveRecentCases([{ name: next.name, folder: next.folder }, ...recent.filter((item) => item.folder !== next.folder)]));
  }

  const open = (folder: string) => run(async () => opened(await invoke<CaseView>("open_case", { folder })));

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
      {openCase && (
        <section className="case-open" aria-label="Open case">
          <h2>{openCase.name}</h2>
          <p className="connections-sub">{openCase.folder}</p>
          <p className="connections-sub">Created {when(openCase.created)}</p>
          {openCase.synced && <p className="notice">{SYNC_WARNING}</p>}
          <div className="message-places">
            <button type="button" className="button button-primary" onClick={onShowEvidence}>
              Evidence ({openCase.evidence.length})
            </button>
            <button type="button" className="button" disabled={busy} onClick={() => onOpenCase(null)}>
              Close case
            </button>
            {confirming ? (
              <>
                <button
                  type="button"
                  className="button"
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      await invoke("delete_case", { folder: openCase.folder });
                      setRecent(saveRecentCases(recent.filter((item) => item.folder !== openCase.folder)));
                      setConfirming(false);
                      onOpenCase(null);
                    })
                  }
                >
                  Move whole case folder to Recycle Bin
                </button>
                <button type="button" className="button" disabled={busy} onClick={() => setConfirming(false)}>
                  Cancel
                </button>
              </>
            ) : (
              <button type="button" className="button" disabled={busy} onClick={() => setConfirming(true)}>
                Delete case
              </button>
            )}
          </div>
        </section>
      )}

      <form
        className="case-form"
        onSubmit={(event) => {
          event.preventDefault();
          run(async () => {
            opened(await invoke<CaseView>("create_case", { parent, name }));
            setName("");
          });
        }}
      >
        <h2>New case</h2>
        <div className="field">
          <input type="text" value={name} placeholder="Case name" aria-label="Case name" maxLength={80} disabled={busy} onChange={(event) => setName(event.target.value)} />
        </div>
        <div className="field">
          <input type="text" value={parent} placeholder="Save in folder" aria-label="Save in folder" spellCheck={false} disabled={busy} onChange={(event) => changeParent(event.target.value)} />
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={() =>
              run(async () => {
                const chosen = await invoke<string | null>("choose_folder");
                if (chosen !== null) changeParent(chosen);
              })
            }
          >
            Choose folder
          </button>
        </div>
        {synced && <p className="notice">{SYNC_WARNING}</p>}
        <div className="message-places">
          <button type="submit" className="button button-primary" disabled={busy || !name.trim() || !parent.trim()}>
            Create case
          </button>
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={() =>
              run(async () => {
                const chosen = await invoke<string | null>("choose_folder");
                if (chosen !== null) opened(await invoke<CaseView>("open_case", { folder: chosen }));
              })
            }
          >
            Open existing case
          </button>
        </div>
      </form>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {recent.length > 0 && (
        <section aria-label="Recent cases">
          <h2 className="case-heading">Recent cases</h2>
          <ul className="connections-list">
            {recent.map((item) => (
              <li key={item.folder} className="permission">
                <span>{item.name}</span>
                <button type="button" className="button button-small" disabled={busy || item.folder === openCase?.folder} onClick={() => open(item.folder)}>
                  {item.folder === openCase?.folder ? "Open now" : "Open"}
                </button>
                <span className="connections-sub">{item.folder}</span>
              </li>
            ))}
          </ul>
          <button type="button" className="button button-small" onClick={() => setRecent(saveRecentCases([]))}>
            Clear list
          </button>
        </section>
      )}
    </ToolPage>
  );
}
