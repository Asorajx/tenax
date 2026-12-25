import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ImageProblem, MAX_CODES, readQrCodes, type Outline } from "../app/qrImage";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import type { Finding } from "../components/Finding";
import QrPreview from "../components/QrPreview";
import QrResult, { type QrCode } from "../components/QrResult";
import ToolPage from "../components/ToolPage";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";

/* =========================
   QR Code Checker
   ========================= */

interface QrReport {
  verdict: Verdict;
  findings: Finding[];
  codes: QrCode[];
}

/* The picture that was checked and where its codes are, kept only while its results are showing. */
interface Checked {
  image: Blob;
  places: Outline[][];
}

type CheckState = "idle" | "loading" | "done" | "error";

interface QrCheckerProps {
  tool: Tool;
  /* A picture sent from another tool. */
  handoff: { file: File } | null;
  onHandoffUsed: () => void;
  onAnalyseUrl?: (url: string) => void;
}

export default function QrChecker({ tool, handoff, onHandoffUsed, onAnalyseUrl }: QrCheckerProps) {
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<QrReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");
  /* Said above the results when they may not be everything in the image. */
  const [note, setNote] = useState("");
  const [checked, setChecked] = useState<Checked | null>(null);
  /* The code whose result is open and whose outline is marked. */
  const [selected, setSelected] = useState(0);
  const [dragging, setDragging] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const picker = useRef<HTMLInputElement>(null);

  /* Only the newest image may show its result, in case two are given close together. */
  const latest = useRef(0);

  /* Reads the codes out of the image on this PC, then asks the backend what they are. Nothing in a */
  /* code is opened, and the image itself never leaves this page. */
  async function check(image: Blob) {
    const mine = ++latest.current;
    setReport(null);
    setChecked(null);
    setState("loading");
    const started = performance.now();
    try {
      const { codes, places, incomplete } = await readQrCodes(image);
      if (mine !== latest.current) return;
      /* A code that could not be read is not a safe one, and the message says so. */
      if (codes.length === 0) {
        throw new ImageProblem(
          incomplete
            ? "The search ran out of time before it found a QR code. That does not mean the image is safe."
            : "No readable QR code was found in that image. That does not mean it is safe.",
        );
      }
      const result = await invoke<QrReport>("check_qr", { payloads: codes });
      if (mine !== latest.current) return;
      setReport(result);
      setChecked({ image, places });
      /* The most serious code is opened first. Statuses are listed from most to least serious. */
      const order = ["risk", "warning", "unknown", "limited", "info", "ok"];
      const ranks = result.codes.map((code) => order.indexOf(code.status));
      setSelected(ranks.indexOf(Math.min(...ranks)));
      setNote(
        incomplete
          ? "The search stopped early, so other codes in the image may not have been read."
          : codes.length >= MAX_CODES
            ? `Only the first ${MAX_CODES} codes were read.`
            : "",
      );
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (mine !== latest.current) return;
      setError(reason instanceof ImageProblem ? reason.message : String(reason));
      setState("error");
    }
  }

  /* Pasting an image, such as a screenshot, checks it. Every page that has been opened stays loaded, */
  /* so this only acts while this page is showing, and never while a text box has the focus. */
  useEffect(() => {
    function onPaste(event: ClipboardEvent) {
      if (!root.current || root.current.offsetParent === null) return;
      if (event.target instanceof Element && event.target.closest("input, textarea, [contenteditable]")) return;
      const image = [...(event.clipboardData?.items ?? [])]
        .find((item) => item.kind === "file" && item.type.startsWith("image/"))
        ?.getAsFile();
      if (!image) return;
      event.preventDefault();
      void check(image);
    }

    document.addEventListener("paste", onPaste);
    return () => document.removeEventListener("paste", onPaste);
  }, []);

  /* An image can also be dropped anywhere on this page. */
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

    document.addEventListener("dragover", onDragOver);
    document.addEventListener("dragleave", onDragLeave);
    document.addEventListener("drop", onDrop);
    return () => {
      document.removeEventListener("dragover", onDragOver);
      document.removeEventListener("dragleave", onDragLeave);
      document.removeEventListener("drop", onDrop);
    };
  }, []);

  /* A picture sent from another tool is checked at once, and only once. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    void check(handoff.file);
    onHandoffUsed();
  }, [handoff]);

  /* Removes the picture and everything read from it, and drops a check that is still running. */
  function clear() {
    latest.current++;
    setState("idle");
    setReport(null);
    setChecked(null);
    setNote("");
    setError("");
  }

  /* The preview and the result lead to each other. */
  function show(index: number) {
    setSelected(index);
    requestAnimationFrame(() => document.getElementById(`qr-result-${index + 1}`)?.scrollIntoView({ block: "nearest", behavior: "smooth" }));
  }

  const preview = useMemo(
    () =>
      checked && report
        ? report.codes.map((code, index) => ({ places: checked.places[index] ?? [], status: code.status, secret: code.secret }))
        : [],
    [checked, report],
  );

  /* The file picker is hidden, and the button opens it. The same file can be chosen twice in a row. */
  function chosen(files: FileList | null) {
    const image = files?.[0];
    if (picker.current) picker.current.value = "";
    if (image) void check(image);
  }

  const again = state === "done" && (
    <div className="qr-actions">
      <button type="button" className="button" onClick={clear}>
        Clear
      </button>
      <button type="button" className="button button-primary" onClick={() => picker.current?.click()}>
        Check another
      </button>
    </div>
  );

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>} action={again}>
      <div className="qr-checker" ref={root} data-dragging={dragging || undefined}>
        <input
          ref={picker}
          type="file"
          accept="image/png,image/jpeg"
          hidden
          aria-label="QR code image"
          onChange={(event) => chosen(event.target.files)}
        />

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
              <h2>{state === "loading" ? "Reading the image…" : "Paste, drop or choose a QR code image"}</h2>
            </div>
            <button
              type="button"
              className="button button-primary button-large"
              disabled={state === "loading"}
              onClick={() => picker.current?.click()}
            >
              Choose image
            </button>
          </div>
        )}

        {state === "done" && report && (
          <>
            {note && (
              <div className="notice" role="status">
                {note}
              </div>
            )}
            <VerdictBlock verdict={report.verdict} />
            <div className="qr-layout">
              {checked && <QrPreview image={checked.image} codes={preview} selected={selected} onSelect={show} />}
              <div className="qr-results">
                {report.codes.map((code, index) => (
                  <QrResult
                    key={code.card}
                    code={code}
                    number={index + 1}
                    several={report.codes.length > 1}
                    open={report.codes.length === 1 || index === selected}
                    onOpen={() => show(index)}
                    findings={report.findings}
                    onAnalyseUrl={onAnalyseUrl}
                  />
                ))}
              </div>
            </div>
            <ActivityLog
              title="QR Code Checker"
              findings={report.findings}
              seconds={seconds}
              result={report.verdict.headline}
              footer="Read locally · Nothing opened · No data sent"
            />
          </>
        )}
      </div>
    </ToolPage>
  );
}
