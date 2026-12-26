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
   TLS Certificate
   ========================= */

/* The most that can be typed. It must match MAX_INPUT in src-tauri/src/tls_check/target.rs. */
const MAX_LENGTH = 2048;

interface TlsReport {
  verdict: Verdict;
  findings: Finding[];
  host: string | null;
  address: string | null;
}

type CheckState = "idle" | "loading" | "done" | "error";

interface TlsCertificateProps {
  tool: Tool;
  /* A host name sent from another Network tool. */
  handoff: { value: string } | null;
  onHandoffUsed: () => void;
  onSend: (tool: string, value: string) => void;
}

/* A check only ever runs when Check is pressed. A name sent from another tool only fills the box, */
/* because a check connects to the server. */
export default function TlsCertificate({ tool, handoff, onHandoffUsed, onSend }: TlsCertificateProps) {
  const { enabled } = useNetwork();
  const [host, setHost] = useState("");
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<TlsReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* Only the newest check may show its result, in case two are started close together. */
  const latest = useRef(0);

  /* Results belong to the host that was checked, so changing it clears them. If a check is */
  /* still waiting for its answer, that answer is thrown away, so it is never shown beside a */
  /* different host. */
  function changeHost(next: string) {
    setHost(next);
    if (state === "loading") stopCheck();
    if (state !== "idle") setState("idle");
  }

  /* Throws away the answer that is being waited for, and tells the backend to stop. */
  function stopCheck() {
    latest.current++;
    void invoke("cancel_tls");
    setState("idle");
  }

  /* The same handoff is never handled twice. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    /* The same name keeps the results already here. */
    if (handoff.value.toLowerCase() !== host.trim().toLowerCase()) changeHost(handoff.value);
    onHandoffUsed();
  }, [handoff]);

  /* Asks the Rust backend to connect and read the certificate. */
  async function checkCertificate() {
    if (!enabled || !host.trim() || state === "loading") return;
    const mine = ++latest.current;
    setState("loading");
    const started = performance.now();
    try {
      const result = await invoke<TlsReport>("check_tls", { host });
      if (mine !== latest.current) return;
      setReport(result);
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (mine !== latest.current) return;
      setError(String(reason));
      setState("error");
    }
  }

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <NetworkNotice />
      <p className="network-note">
        Tenax connects to the server you enter, which can see your public IP address. Windows may also contact certificate
        authorities and their revocation services.
      </p>

      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          checkCertificate();
        }}
      >
        <input
          type="text"
          value={host}
          maxLength={MAX_LENGTH}
          placeholder="Enter a host name, such as example.com"
          aria-label="Host name to check"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          onChange={(event) => changeHost(event.target.value)}
        />
        {state === "loading" ? (
          <button type="button" className="button" onClick={stopCheck}>
            Cancel
          </button>
        ) : (
          host && (
            <button type="button" className="button" onClick={() => changeHost("")}>
              Clear
            </button>
          )
        )}
        <button type="submit" className="button button-primary" disabled={!enabled || !host.trim() || state === "loading"}>
          {state === "loading" ? "Checking…" : "Check"}
        </button>
      </form>

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      {state === "done" && report && (
        <>
          <VerdictBlock verdict={report.verdict} />
          <div className="message-places">
            {report.host && (
              <button type="button" className="button button-small" onClick={() => onSend("dns-lookup", report.host!)}>
                DNS Lookup
              </button>
            )}
            {report.host && (
              <button type="button" className="button button-small" onClick={() => onSend("web-check", report.host!)}>
                Website Security
              </button>
            )}
            {report.address && (
              <button type="button" className="button button-small" onClick={() => onSend("ip-info", report.address!)}>
                IP Information
              </button>
            )}
          </div>
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
          <ActivityLog
            title="TLS Certificate"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Connected to the server · No web request sent · Windows may have contacted certificate authorities"
          />
        </>
      )}
    </ToolPage>
  );
}
