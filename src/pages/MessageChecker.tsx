import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import AddToCase, { findingRows } from "../components/AddToCase";
import type { Finding } from "../components/Finding";
import MessageResults, { type Attached, type MessageLink } from "../components/MessageResults";
import MessageView, { type Mark, type Segment } from "../components/MessageView";
import PasteBox from "../components/PasteBox";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";

/* =========================
   Message Checker
   ========================= */

interface MessageReport {
  verdict: Verdict;
  findings: Finding[];
  email: boolean;
  from: string | null;
  subject: boolean;
  segments: Segment[];
  marks: Mark[];
  cut: boolean;
  links: MessageLink[];
  unlisted: number;
  files: Attached[];
}

type CheckState = "idle" | "loading" | "done" | "error";

/* The largest file read. It must match MAX_BYTES in src-tauri/src/message_check/mod.rs. */
const MAX_BYTES = 10_000_000;

interface MessageCheckerProps {
  tool: Tool;
  /* A saved email sent from another tool. */
  handoff: { file: File } | null;
  onHandoffUsed: () => void;
  onSendFile: (tool: string, file: File) => void;
  /* Sends a link to the URL Checker. It is only given when the URL Checker is ready. */
  onAnalyseUrl?: (url: string) => void;
}

export default function MessageChecker({ tool, handoff, onHandoffUsed, onSendFile, onAnalyseUrl }: MessageCheckerProps) {
  const [text, setText] = useState("");
  /* The name of the file that was added. */
  const [fileName, setFileName] = useState("");
  /* What was checked, kept in memory until cleared so that its attachments can be opened. */
  const checked = useRef<Uint8Array | null>(null);
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<MessageReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");
  /* The chosen place in the message, counting from 1, and the link that is open. */
  const [selected, setSelected] = useState(0);
  const [openLink, setOpenLink] = useState(-1);
  const [dragging, setDragging] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const picker = useRef<HTMLInputElement>(null);
  /* Only the newest check may show its result. */
  const latest = useRef(0);

  /* Asks the Rust backend to read the message, then shows what it finds. */
  async function check(bytes: Uint8Array) {
    const mine = ++latest.current;
    setReport(null);
    setSelected(0);
    setState("loading");
    checked.current = bytes;
    const started = performance.now();
    try {
      const result = await invoke<MessageReport>("check_message", bytes);
      if (mine !== latest.current) return;
      setReport(result);
      /* The most serious link starts open. */
      const order = ["risk", "warning"];
      const worst = order.map((status) => result.links.findIndex((link) => link.status === status)).find((at) => at >= 0);
      setOpenLink(worst ?? -1);
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (mine !== latest.current) return;
      setError(String(reason));
      setState("error");
    }
  }

  function checkText(value: string) {
    if (value.trim()) void check(new TextEncoder().encode(value));
  }

  /* Removes the message and everything found in it, and drops a check that is still running. */
  function clear() {
    latest.current++;
    checked.current = null;
    setText("");
    setFileName("");
    setReport(null);
    setError("");
    setState("idle");
  }

  /* Results belong to the text that was checked, so changing it clears them. */
  function changeText(next: string) {
    if (!next) return clear();
    setText(next);
    if (state !== "idle") {
      latest.current++;
      setReport(null);
      setState("idle");
    }
  }

  async function addFile(file: File) {
    clear();
    if (file.size > MAX_BYTES) {
      setError("That file is too large to check. The most is 10 MB.");
      setState("error");
      return;
    }
    const mine = latest.current;
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (mine !== latest.current) return;
    setFileName(file.name);
    await check(bytes);
  }

  function addText(value: string) {
    clear();
    setText(value);
    checkText(value);
  }

  /* An email sent from another tool is checked at once, and only once. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    void addFile(handoff.file);
    onHandoffUsed();
  }, [handoff]);

  /* Takes one file out of the email and opens it in another tool. */
  async function openFile(index: number, target: string) {
    const bytes = checked.current;
    const file = report?.files[index];
    if (!bytes || !file) return;
    const mine = latest.current;
    try {
      const data = await invoke<ArrayBuffer>("message_file", bytes, { headers: { "x-index": String(index) } });
      if (mine === latest.current) onSendFile(target, new File([data], file.name));
    } catch (reason) {
      if (mine !== latest.current) return;
      setError(String(reason));
      setState("error");
    }
  }

  /* A message or a file can be dropped or pasted anywhere on this page. */
  useEffect(() => {
    const showing = () => root.current !== null && root.current.offsetParent !== null;
    const inBox = (event: Event) => event.target instanceof Element && event.target.closest("input, textarea") !== null;
    const wanted = (event: DragEvent) => {
      const types = event.dataTransfer?.types ?? [];
      /* Text dropped on the text box is left to the box. */
      return showing() && (types.includes("Files") || (types.includes("text/plain") && !inBox(event)));
    };

    function onDragOver(event: DragEvent) {
      if (!wanted(event)) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
      setDragging(true);
    }
    function onDragLeave(event: DragEvent) {
      if (!event.relatedTarget) setDragging(false);
    }
    function onDrop(event: DragEvent) {
      setDragging(false);
      if (!wanted(event)) return;
      event.preventDefault();
      const file = event.dataTransfer?.files[0];
      if (file) void addFile(file);
      else addText(event.dataTransfer?.getData("text/plain") ?? "");
    }
    function onPaste(event: ClipboardEvent) {
      if (!showing() || inBox(event)) return;
      const file = event.clipboardData?.files[0];
      const value = event.clipboardData?.getData("text/plain");
      if (file) void addFile(file);
      else if (value) addText(value);
      else return;
      event.preventDefault();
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

  /* The message and the results lead to each other. */
  function scrollTo(id: string) {
    requestAnimationFrame(() => document.getElementById(id)?.scrollIntoView({ block: "nearest", behavior: "smooth" }));
  }

  /* Chosen in the message: show what explains it. */
  function showResult(mark: number) {
    const found = report?.marks[mark - 1];
    if (!found) return;
    setSelected(mark);
    if (found.link === null) scrollTo(`message-card-${found.card}`);
    else {
      const listed = found.link < (report?.links.length ?? 0);
      setOpenLink(listed ? found.link : -1);
      scrollTo(listed ? `message-link-${found.link}` : "message-card-links");
    }
  }

  /* Chosen in the results: show where it is in the message. */
  function showPlace(mark: number) {
    setSelected(mark);
    scrollTo(`message-mark-${mark}`);
  }

  const choose = (
    <button type="button" className="button" onClick={() => picker.current?.click()}>
      Choose file
    </button>
  );

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <div className="message-checker" ref={root} data-dragging={dragging || undefined}>
        <input
          ref={picker}
          type="file"
          accept=".eml,.txt,message/rfc822,text/plain"
          aria-label="Message file"
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void addFile(file);
            event.target.value = "";
          }}
        />

        {fileName ? (
          <div className="input-summary">
            <span>{fileName}</span>
            <div className="message-actions">
              <button type="button" className="button" onClick={clear}>
                Clear
              </button>
              {choose}
            </div>
          </div>
        ) : (
          <PasteBox
            value={text}
            onChange={changeText}
            placeholder="Paste or drop a message or a saved email (.eml)"
            ariaLabel="Message to check"
            summaryLabel="Message provided"
            loading={state === "loading"}
            done={state === "done"}
            onAnalyse={() => checkText(text)}
            actions={choose}
          />
        )}

        {state === "error" && (
          <div className="notice" data-tone="error" role="alert">
            {error}
          </div>
        )}

        {state === "done" && report && (
          <>
            <VerdictBlock verdict={report.verdict} />
            <AddToCase
              source="Message Checker"
              title={report.verdict.headline}
              /* A whole email is kept as it is; other text is kept with what was found. */
              email={report.email ? (checked.current ?? undefined) : undefined}
              rows={() => [
                ["Message", new TextDecoder().decode(checked.current ?? new Uint8Array())],
                ["Result", report.verdict.detail],
                ...findingRows(report.findings),
              ]}
            />
            <div className="message-layout">
              <MessageView
                from={report.from}
                subject={report.subject}
                segments={report.segments}
                marks={report.marks}
                cut={report.cut}
                selected={selected}
                onSelect={showResult}
              />
              <MessageResults
                findings={report.findings}
                marks={report.marks}
                links={report.links}
                unlisted={report.unlisted}
                selected={selected}
                openLink={openLink}
                onOpenLink={setOpenLink}
                onShowMark={showPlace}
                onAnalyseUrl={onAnalyseUrl}
                files={report.files}
                onOpenFile={openFile}
              />
            </div>
            <ActivityLog
              title="Message Checker"
              findings={report.findings}
              seconds={seconds}
              result={report.verdict.headline}
              footer="Checked locally · No data sent"
            />
          </>
        )}
      </div>
    </ToolPage>
  );
}
