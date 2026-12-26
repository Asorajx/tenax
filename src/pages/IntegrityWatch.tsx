import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import AddToCase, { findingRows } from "../components/AddToCase";
import FindingCard, { type Finding } from "../components/Finding";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/connections.css";

/* =========================
   Integrity Watch
   ========================= */

const PAGE = 100;

const KINDS = { changed: "Changed", added: "Added", removed: "Removed", unread: "Not compared" };

/* It must match the IntegrityReport struct in src-tauri/src/integrity/mod.rs. */
interface IntegrityReport {
  verdict: Verdict;
  findings: Finding[];
  changes: { path: string; kind: keyof typeof KINDS }[];
  folder: string;
  taken: number;
}

interface IntegrityWatchProps {
  tool: Tool;
  onSend: (tool: string, value: string) => void;
}

export default function IntegrityWatch({ tool, onSend }: IntegrityWatchProps) {
  const [folder, setFolder] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<IntegrityReport | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* Results belong to the folder that was read, so changing it clears them. */
  function change(next: string) {
    setFolder(next);
    setReport(null);
    setError("");
  }

  /* Both commands open a Windows picker first, and return nothing if it is closed. */
  async function run(command: "save_snapshot" | "compare_snapshot") {
    setLoading(true);
    setError("");
    const started = performance.now();
    try {
      const result = await invoke<IntegrityReport | null>(command, { folder });
      if (result) {
        setReport(result);
        setFolder(result.folder);
        setLimit(PAGE);
        setSeconds((performance.now() - started) / 1000);
      }
    } catch (reason) {
      setReport(null);
      setError(String(reason));
    }
    setLoading(false);
  }

  async function choose() {
    try {
      const chosen = await invoke<string | null>("choose_folder");
      if (chosen !== null) change(chosen);
    } catch (reason) {
      setError(String(reason));
    }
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
      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
        }}
      >
        <input
          type="text"
          value={folder}
          placeholder="Folder path"
          aria-label="Folder path"
          spellCheck={false}
          disabled={loading}
          onChange={(event) => change(event.target.value)}
        />
        {folder && (
          <button type="button" className="button" disabled={loading} onClick={() => change("")}>
            Clear
          </button>
        )}
        <button type="button" className="button" disabled={loading} onClick={choose}>
          Choose folder
        </button>
      </form>

      <div className="message-places">
        <button type="button" className="button button-primary" disabled={loading || !folder.trim()} onClick={() => run("save_snapshot")}>
          Save fingerprints
        </button>
        <button type="button" className="button" disabled={loading} onClick={() => run("compare_snapshot")}>
          Compare with saved list
        </button>
      </div>

      {loading && <p role="status">Reading…</p>}

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {report && !loading && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <p className="connections-sub">List saved {new Date(report.taken * 1000).toLocaleString()}</p>
          <AddToCase
            key={`${report.folder}-${seconds}`}
            source="Integrity Watch"
            title={`${report.folder} · ${report.verdict.headline}`}
            rows={() => [
              ["Folder", report.folder],
              ["List saved", new Date(report.taken * 1000).toISOString()],
              ...findingRows(report.findings),
              ...report.changes.map((item): [string, string] => [KINDS[item.kind], item.path]),
            ]}
          />
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>

          <ul className="connections-list">
            {report.changes.slice(0, limit).map((item) => (
              <li key={item.path} className="permission">
                <code>{item.path}</code>
                <span>{KINDS[item.kind]}</span>
                {(item.kind === "changed" || item.kind === "added") && (
                  <button
                    type="button"
                    className="button button-small permission-send"
                    onClick={() => onSend("file-check", `${report.folder.replace(/\\$/, "")}\\${item.path}`)}
                  >
                    Check file
                  </button>
                )}
              </li>
            ))}
          </ul>
          {report.changes.length > limit && (
            <button type="button" className="button button-small" onClick={() => setLimit(limit + PAGE)}>
              Show {Math.min(PAGE, report.changes.length - limit)} more
            </button>
          )}

          <ActivityLog
            title="Integrity Watch"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Read locally · Nothing sent"
          />
        </>
      )}
    </ToolPage>
  );
}
