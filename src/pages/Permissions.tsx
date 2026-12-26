import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding } from "../components/Finding";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";
import "../styles/connections.css";

/* =========================
   Permissions
   ========================= */

/* They must match the structs in src-tauri/src/permissions/mod.rs. */
interface Line {
  name: string;
  allow: boolean;
  level: string;
  applies: string;
  inherited: boolean;
  broad: boolean;
}

interface PermissionReport {
  verdict: Verdict;
  findings: Finding[];
  owner: string;
  lines: Line[];
  folder: boolean;
}

interface PermissionsProps {
  tool: Tool;
  /* A location sent from another tool. */
  handoff: { value: string } | null;
  onHandoffUsed: () => void;
}

export default function Permissions({ tool, handoff, onHandoffUsed }: PermissionsProps) {
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<PermissionReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* Results belong to the path that was checked, so changing it clears them. */
  function change(next: string) {
    setPath(next);
    setReport(null);
    setError("");
  }

  async function check(target: string) {
    if (!target.trim() || loading) return;
    setLoading(true);
    setError("");
    const started = performance.now();
    try {
      setReport(await invoke<PermissionReport>("check_permissions", { path: target }));
      setSeconds((performance.now() - started) / 1000);
    } catch (reason) {
      setReport(null);
      setError(String(reason));
    }
    setLoading(false);
  }

  /* A location sent from another tool is read at once, which changes and sends nothing. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    change(handoff.value);
    void check(handoff.value);
    onHandoffUsed();
  }, [handoff]);

  async function choose() {
    try {
      const chosen = await invoke<string | null>("choose_folder");
      if (chosen === null) return;
      change(chosen);
      await check(chosen);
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
          check(path);
        }}
      >
        <input
          type="text"
          value={path}
          placeholder="Folder or file path"
          aria-label="Folder or file path"
          spellCheck={false}
          onChange={(event) => change(event.target.value)}
        />
        {path && (
          <button type="button" className="button" onClick={() => change("")}>
            Clear
          </button>
        )}
        <button type="button" className="button" disabled={loading} onClick={choose}>
          Choose folder
        </button>
        <button type="submit" className="button button-primary" disabled={loading || !path.trim()}>
          Check
        </button>
      </form>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {report && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>

          <ul className="connections-list">
            {report.lines.map((line, index) => (
              <li key={index} className="permission">
                <span className="connections-name">{line.name}</span>
                <span>
                  {line.allow ? "" : "Denied: "}
                  {line.level}
                </span>
                <span className="connections-sub">
                  {[line.applies, line.inherited ? "Inherited from above" : "Set here"].filter(Boolean).join(" · ")}
                </span>
              </li>
            ))}
          </ul>

          <ActivityLog
            title="Permissions"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Read the access list only · Nothing changed or sent"
          />
        </>
      )}
    </ToolPage>
  );
}
