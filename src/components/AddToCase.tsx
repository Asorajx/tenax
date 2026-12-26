import { useContext, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { CaseContext } from "../app/caseContext";
import type { CaseView } from "../app/cases";
import type { Finding } from "./Finding";
import "../styles/investigate.css";

/* =========================
   Add to Case
   ========================= */

type Row = [name: string, value: string];

/* A tool's finding cards as names and values. */
export function findingRows(findings: Finding[]): Row[] {
  return findings.flatMap((finding): Row[] => [
    [finding.title, finding.summary],
    ...(finding.details ?? []).map((item): Row => [`${finding.title}: ${item.label}`, item.value]),
  ]);
}

interface AddToCaseProps {
  /* It must be one of SOURCES in src-tauri/src/investigate/entry.rs. */
  source: string;
  title: string;
  rows: () => Row[];
  /* A whole email, which is kept exactly as it is. */
  email?: Uint8Array;
}

/* Shows what would be saved, and saves it only when asked. It is hidden while no case is open. */
export default function AddToCase({ source, title, rows, email }: AddToCaseProps) {
  const { openCase, onOpenCase } = useContext(CaseContext);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  /* The folder of the case it was added to. */
  const [added, setAdded] = useState("");
  const [error, setError] = useState("");

  if (!openCase) return null;

  async function add() {
    if (!openCase) return;
    setBusy(true);
    setError("");
    const { folder } = openCase;
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    try {
      const next = email
        ? await invoke<CaseView>("add_email", { folder, bytes: Array.from(email), timezone })
        : await invoke<CaseView>("add_to_case", { folder, source, title, fields: rows(), timezone });
      onOpenCase(next);
      setAdded(folder);
      setAsking(false);
    } catch (reason) {
      setError(String(reason));
    }
    setBusy(false);
  }

  return (
    <div className="case-add">
      {added === openCase.folder ? (
        <p role="status">Added to {openCase.name}.</p>
      ) : !asking ? (
        <button type="button" className="button button-small" onClick={() => setAsking(true)}>
          Add to case
        </button>
      ) : (
        <>
          {email ? (
            <p>The whole email, with its text and attachments, will be copied into the case.</p>
          ) : (
            <dl className="case-details case-preview" aria-label="What will be saved">
              {rows().map(([name, value], index) => (
                <div key={index} className="case-field">
                  <dt>{name}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          )}
          <div className="message-places">
            <button type="button" className="button button-small button-primary" disabled={busy} onClick={add}>
              Add to {openCase.name}
            </button>
            <button type="button" className="button button-small" disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </button>
          </div>
        </>
      )}
      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}
    </div>
  );
}
