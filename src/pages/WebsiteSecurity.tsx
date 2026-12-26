import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding } from "../components/Finding";
import NetworkNotice from "../components/NetworkNotice";
import ToolPage from "../components/ToolPage";
import { useNetwork } from "../app/network";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";

/* =========================
   Website Security
   ========================= */

/* The most that can be typed. It must match MAX_INPUT in src-tauri/src/web_check/address.rs. */
const MAX_LENGTH = 2048;

interface WebReport {
  verdict: Verdict;
  findings: Finding[];
  host: string | null;
}

type CheckState = "idle" | "confirm" | "loading" | "done" | "error";

interface WebsiteSecurityProps {
  tool: Tool;
  onSend: (tool: string, value: string) => void;
  /* A website sent from another Network tool. */
  handoff: { value: string } | null;
  onHandoffUsed: () => void;
}

/* A check only ever runs when a button is pressed. A specific page is shown first, exactly as */
/* it would be sent, and only sent once that is confirmed. */
export default function WebsiteSecurity({ tool, handoff, onHandoffUsed, onSend }: WebsiteSecurityProps) {
  const { enabled } = useNetwork();
  const [address, setAddress] = useState("");
  const [page, setPage] = useState(false);
  const [preview, setPreview] = useState("");
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<WebReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* Only the newest check may show its result, in case two are started close together. */
  const latest = useRef(0);

  /* Results belong to what was checked, so changing it clears them and stops a running check. */
  function reset() {
    latest.current++;
    if (state === "loading") void invoke("cancel_web_check");
    setState("idle");
  }

  /* A website sent here only fills the box, and Check still has to be pressed. The same one */
  /* keeps the results already here. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    if (page || handoff.value.toLowerCase() !== address.trim().toLowerCase()) {
      setAddress(handoff.value);
      setPage(false);
      reset();
    }
    onHandoffUsed();
  }, [handoff]);

  function fail(reason: unknown) {
    setError(String(reason));
    setState("error");
  }

  async function submit() {
    if (!enabled || !address.trim() || state === "loading") return;
    if (!page) return check();
    const mine = ++latest.current;
    try {
      const exact = await invoke<string>("preview_page", { address });
      if (mine !== latest.current) return;
      setPreview(exact);
      setState("confirm");
    } catch (reason) {
      if (mine === latest.current) fail(reason);
    }
  }

  async function check() {
    const mine = ++latest.current;
    setState("loading");
    const started = performance.now();
    try {
      const result = await invoke<WebReport>("check_website", { address, page });
      if (mine !== latest.current) return;
      setReport(result);
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (mine === latest.current) fail(reason);
    }
  }

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <NetworkNotice />
      <p className="network-note">
        Tenax sends ordinary web requests to the site you enter, which can see your public IP address. No cookies or sign-in
        are sent.
      </p>

      <div className="segmented web-scope" role="radiogroup" aria-label="What to check">
        {[false, true].map((specific) => (
          <label key={String(specific)}>
            <input
              type="radio"
              name="web-check-scope"
              checked={page === specific}
              onChange={() => {
                setPage(specific);
                reset();
              }}
            />
            {specific ? "Check specific page" : "Check website"}
          </label>
        ))}
      </div>

      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <input
          type="text"
          value={address}
          maxLength={MAX_LENGTH}
          placeholder={page ? "Paste the address of a page" : "Enter a website, such as example.com"}
          aria-label="Website to check"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          onChange={(event) => {
            setAddress(event.target.value);
            reset();
          }}
        />
        {state === "loading" ? (
          <button type="button" className="button" onClick={reset}>
            Cancel
          </button>
        ) : (
          address && (
            <button
              type="button"
              className="button"
              onClick={() => {
                setAddress("");
                reset();
              }}
            >
              Clear
            </button>
          )
        )}
        <button type="submit" className="button button-primary" disabled={!enabled || !address.trim() || state === "loading"}>
          {state === "loading" ? "Checking…" : "Check"}
        </button>
      </form>

      {state === "confirm" && (
        <div className="notice web-confirm" role="alertdialog" aria-label="Confirm the address to send">
          <span>This address will be sent to the website:</span>
          <code>{preview}</code>
          <div className="message-places">
            <button type="button" className="button button-small button-primary" disabled={!enabled} onClick={check}>
              Send and check
            </button>
            <button type="button" className="button button-small" onClick={reset}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {state === "done" && report && (
        <>
          <VerdictBlock verdict={report.verdict} />
          {report.host && (
            <div className="message-places">
              <button type="button" className="button button-small" onClick={() => onSend("dns-lookup", report.host!)}>
                DNS Lookup
              </button>
              <button type="button" className="button button-small" onClick={() => onSend("tls-check", report.host!)}>
                TLS Certificate
              </button>
            </div>
          )}
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
          <ActivityLog
            title="Website Security"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Ordinary web requests only · No cookies or sign-in sent · Nothing on the page was loaded or run"
          />
        </>
      )}
    </ToolPage>
  );
}
