import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { compareSha256 } from "../app/hashCompare";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import AddToCase, { findingRows } from "../components/AddToCase";
import type { Breakdown } from "../components/AddressBreakdown";
import CopyButton from "../components/CopyButton";
import FindingCard, { STATUSES, type Finding, type FindingStatus } from "../components/Finding";
import LinkResult from "../components/LinkResult";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";

/* =========================
   File Checker
   ========================= */

/* It must match the Link struct in src-tauri/src/url_check/mod.rs. */
interface FileLink {
  url: string;
  status: FindingStatus;
  host: string;
  cards: string[];
  breakdown: Breakdown | null;
}

interface FileReport {
  verdict: Verdict;
  findings: Finding[];
  name: string;
  kind: string;
  size: string;
  sha256: string;
  links: FileLink[];
  unlisted: number;
  seconds: number;
  /* Another tool that can look further into this file. */
  opens: "qr" | "message" | null;
  contents: number[] | null;
}

type CheckState = "idle" | "loading" | "done" | "error";

/* The largest file read. It must match MAX_BYTES in src-tauri/src/file_check/mod.rs. */
const MAX_BYTES = 100_000_000;

interface FileCheckerProps {
  tool: Tool;
  /* A file sent from another tool, such as an email attachment. */
  handoff: { file: File } | null;
  onHandoffUsed: () => void;
  /* Where a file is, sent from a Protect tool. */
  location: { value: string } | null;
  onLocationUsed: () => void;
  onSendFile: (tool: string, file: File) => void;
  /* Sends a link to the URL Checker. It is only given when the URL Checker is ready. */
  onAnalyseUrl?: (url: string) => void;
}

export default function FileChecker({ tool, handoff, onHandoffUsed, location, onLocationUsed, onSendFile, onAnalyseUrl }: FileCheckerProps) {
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<FileReport | null>(null);
  const [error, setError] = useState("");
  /* True while the Windows file picker is open. */
  const [choosing, setChoosing] = useState(false);
  const [dragging, setDragging] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  /* The file behind the results, kept until cleared so that it can be handed to another tool. */
  const source = useRef<File | null>(null);
  /* Only the newest file may show its result. */
  const latest = useRef(0);

  function show(result: FileReport) {
    if (result.contents) source.current = new File([new Uint8Array(result.contents)], result.name);
    setReport(result);
    setState("done");
  }

  function fail(reason: unknown) {
    setReport(null);
    setError(String(reason));
    setState("error");
  }

  /* A dropped or pasted file arrives as its contents, without its location on this PC. */
  async function check(file: File) {
    const mine = ++latest.current;
    source.current = file;
    setReport(null);
    if (file.size > MAX_BYTES) return fail("That file is too large to check. The most is 100 MB.");
    setState("loading");
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const result = await invoke<FileReport>("check_file", bytes, {
        headers: { "x-file-name": encodeURIComponent(file.name) },
      });
      if (mine === latest.current) show(result);
    } catch (reason) {
      if (mine === latest.current) fail(reason);
    }
  }

  /* The backend opens the file picker, so it knows where the file is. Closing it changes nothing. */
  async function choose() {
    const mine = ++latest.current;
    setChoosing(true);
    try {
      const result = await invoke<FileReport | null>("choose_file");
      if (mine === latest.current && result) {
        source.current = null;
        show(result);
      }
    } catch (reason) {
      if (mine === latest.current) fail(reason);
    } finally {
      setChoosing(false);
    }
  }

  /* A file sent from another tool is checked at once, and only once. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    void check(handoff.file);
    onHandoffUsed();
  }, [handoff]);

  /* A file another tool points to is read by the backend, which can also check its signature. */
  async function checkAt(path: string) {
    const mine = ++latest.current;
    source.current = null;
    setReport(null);
    setState("loading");
    try {
      const result = await invoke<FileReport>("check_file_at", { path });
      if (mine === latest.current) show(result);
    } catch (reason) {
      if (mine === latest.current) fail(reason);
    }
  }

  const followed = useRef<object | null>(null);
  useEffect(() => {
    if (!location || followed.current === location) return;
    followed.current = location;
    void checkAt(location.value);
    onLocationUsed();
  }, [location]);

  function openIn(target: string) {
    if (source.current) onSendFile(target, source.current);
  }

  /* A file can be dropped or pasted anywhere on this page. */
  useEffect(() => {
    const showing = () => root.current !== null && root.current.offsetParent !== null;
    const holdsFiles = (event: DragEvent) => event.dataTransfer?.types.includes("Files") ?? false;

    function onDragOver(event: DragEvent) {
      if (!showing() || !holdsFiles(event)) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
      setDragging(true);
    }
    function onDragLeave(event: DragEvent) {
      if (!event.relatedTarget) setDragging(false);
    }
    function onDrop(event: DragEvent) {
      setDragging(false);
      if (!showing() || !holdsFiles(event)) return;
      event.preventDefault();
      const file = event.dataTransfer?.files[0];
      if (file) void check(file);
    }
    function onPaste(event: ClipboardEvent) {
      const file = event.clipboardData?.files[0];
      if (!showing() || !file) return;
      event.preventDefault();
      void check(file);
    }

    document.addEventListener("dragover", onDragOver);
    document.addEventListener("dragleave", onDragLeave);
    document.addEventListener("drop", onDrop);
    document.addEventListener("paste", onPaste);
    return () => {
      document.removeEventListener("dragover", onDragOver);
      document.removeEventListener("dragleave", onDragLeave);
      document.removeEventListener("drop", onDrop);
      document.removeEventListener("paste", onPaste);
    };
  }, []);

  /* Removes everything found, and drops a check that is still running. */
  function clear() {
    latest.current++;
    source.current = null;
    setReport(null);
    setError("");
    setState("idle");
  }

  const again = state === "done" && (
    <div className="qr-actions">
      <button type="button" className="button" onClick={clear}>
        Clear
      </button>
      <button type="button" className="button button-primary" disabled={choosing} onClick={choose}>
        Check another
      </button>
    </div>
  );

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>} action={again}>
      <div className="file-checker" ref={root} data-dragging={dragging || undefined}>
        {state === "error" && (
          <div className="notice" data-tone="error" role="alert">
            {error}
          </div>
        )}

        {state !== "done" && (
          <div className="hero" data-phase={state === "loading" ? "loading" : "idle"}>
            <div className="hero-icon">
              <tool.icon size={28} strokeWidth={1.5} aria-hidden="true" />
              <tool.icon className="hero-icon-fill" size={28} strokeWidth={1.5} aria-hidden="true" />
            </div>
            <div className="hero-text" role="status">
              <h2>{state === "loading" ? "Checking the file…" : "Drop or choose a file"}</h2>
            </div>
            <button
              type="button"
              className="button button-primary button-large"
              disabled={state === "loading" || choosing}
              onClick={choose}
            >
              Choose file
            </button>
          </div>
        )}

        {state === "done" && report && (
          <>
            <VerdictBlock verdict={report.verdict} />
            <dl className="file-facts">
              <dt>File</dt>
              <dd>{report.name}</dd>
              <dt>Really is</dt>
              <dd>
                {report.kind} · {report.size}
              </dd>
              <dt>SHA-256</dt>
              <dd className="file-hash">
                <code>{report.sha256}</code>
                <CopyButton key={report.sha256} text={report.sha256} ariaLabel="Copy SHA-256" />
              </dd>
              <dt>Compare</dt>
              <dd>
                <HashCompare key={report.sha256} sha256={report.sha256} />
              </dd>
            </dl>
            <AddToCase
              key={report.sha256}
              source="File Checker"
              title={`${report.name} · ${report.verdict.headline}`}
              rows={() => [
                ["File", report.name],
                ["Really is", `${report.kind} · ${report.size}`],
                ["SHA-256", report.sha256],
                ["Result", report.verdict.detail],
                ...findingRows(report.findings),
                ...report.links.map((link): [string, string] => ["Link", link.url]),
              ]}
            />
            {report.opens && (
              <div className="message-places">
                <button type="button" className="button" onClick={() => openIn(report.opens === "qr" ? "qr-check" : "message-check")}>
                  {report.opens === "qr" ? "Check QR code" : "Check message"}
                </button>
              </div>
            )}
            <div className="findings">
              {report.findings
                .filter((finding) => !finding.id.startsWith("link-"))
                .map((finding) => (
                  <FindingCard key={`${report.sha256}-${finding.id}`} finding={finding} />
                ))}
            </div>
            {report.links.length > 0 && (
              <section aria-label="Links">
                <h2 className="message-heading">Links</h2>
                {report.links.map((link, index) => {
                  const { icon: Icon, label } = STATUSES[link.status];
                  return (
                    <details key={`${report.sha256}-${link.url}`} className="qr-link">
                      <summary>
                        <Icon className="qr-status" data-status={link.status} size={16} aria-label={label} />
                        <span>
                          Link {index + 1} · <code>{link.host}</code>
                        </span>
                      </summary>
                      {onAnalyseUrl && (
                        <div className="message-places">
                          <button type="button" className="button button-small" onClick={() => onAnalyseUrl(link.url)}>
                            Analyse in URL Checker
                          </button>
                        </div>
                      )}
                      <LinkResult breakdown={link.breakdown} findings={report.findings.filter((finding) => link.cards.includes(finding.id))} />
                    </details>
                  );
                })}
                {report.unlisted > 0 && (
                  <p className="notice">
                    {report.unlisted} more {report.unlisted === 1 ? "link is" : "links are"} not listed.
                  </p>
                )}
              </section>
            )}
            <ActivityLog
              title="File Checker"
              findings={report.findings}
              seconds={report.seconds}
              result={report.verdict.headline}
              footer="Read locally · Nothing run · No data sent"
            />
          </>
        )}
      </div>
    </ToolPage>
  );
}

/* =========================
   Fingerprint Compare
   ========================= */

const MATCHES = { empty: "", match: "Matches", differ: "Does not match", other: "Not a SHA-256" };

function HashCompare({ sha256 }: { sha256: string }) {
  const [expected, setExpected] = useState("");
  const result = compareSha256(expected, sha256);
  return (
    <span className="hash-compare">
      <input
        type="text"
        value={expected}
        placeholder="Expected SHA-256"
        aria-label="Expected SHA-256"
        spellCheck={false}
        onChange={(event) => setExpected(event.target.value)}
      />
      <strong role="status" data-match={result}>
        {MATCHES[result]}
      </strong>
    </span>
  );
}
