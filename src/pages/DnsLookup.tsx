import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding, type FindingDetail } from "../components/Finding";
import NetworkNotice from "../components/NetworkNotice";
import ToolPage from "../components/ToolPage";
import { useNetwork } from "../app/network";
import VerdictBlock, { type Verdict } from "../components/VerdictBlock";

/* =========================
   DNS Lookup
   ========================= */

/* The most that can be typed. It must match MAX_INPUT in src-tauri/src/dns_lookup/mod.rs. */
const MAX_LENGTH = 2048;

interface DnsReport {
  verdict: Verdict;
  findings: Finding[];
  name: string;
}

type CheckState = "idle" | "loading" | "done" | "error";

interface DnsLookupProps {
  tool: Tool;
  /* A name sent from another Network tool. */
  handoff: { value: string } | null;
  onHandoffUsed: () => void;
  onSend: (tool: string, value: string) => void;
}

/* A lookup only ever runs when Look up is pressed. A name sent from another tool only fills the */
/* box, because a lookup sends the domain name over the network. */
export default function DnsLookup({ tool, handoff, onHandoffUsed, onSend }: DnsLookupProps) {
  const { enabled } = useNetwork();
  const [domain, setDomain] = useState("");
  const [state, setState] = useState<CheckState>("idle");
  const [report, setReport] = useState<DnsReport | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* Only the newest lookup may show its result, in case two are started close together. */
  const latest = useRef(0);

  /* Results belong to the name that was looked up, so changing it clears them. If a lookup is */
  /* still waiting for its answer, that answer is thrown away, so it is never shown beside a */
  /* different name. */
  function changeDomain(next: string) {
    setDomain(next);
    if (state === "loading") latest.current++;
    if (state !== "idle") setState("idle");
  }

  /* The same handoff is never handled twice. */
  const handled = useRef<object | null>(null);
  useEffect(() => {
    if (!handoff || handled.current === handoff) return;
    handled.current = handoff;
    /* The same name keeps the results already here. */
    if (handoff.value.toLowerCase() !== domain.trim().toLowerCase()) changeDomain(handoff.value);
    onHandoffUsed();
  }, [handoff]);

  /* An address row can be opened in IP Information. Its value is the address, then how long it lasts. */
  function addressAction(detail: FindingDetail) {
    if (detail.label !== "IPv4" && detail.label !== "IPv6") return null;
    return { label: "IP Information", onClick: () => onSend("ip-info", detail.value.split(" ")[0]) };
  }

  /* Asks the Rust backend to look the name up with this PC's DNS server. */
  async function lookUp() {
    if (!enabled || !domain.trim() || state === "loading") return;
    const mine = ++latest.current;
    setState("loading");
    const started = performance.now();
    try {
      const result = await invoke<DnsReport>("lookup_dns", { domain });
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
      <p className="network-note">The domain name is sent to this PC's DNS server.</p>

      <form
        className="field"
        onSubmit={(event) => {
          event.preventDefault();
          lookUp();
        }}
      >
        <input
          type="text"
          value={domain}
          maxLength={MAX_LENGTH}
          placeholder="Enter a domain name, such as example.com"
          aria-label="Domain name to look up"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          onChange={(event) => changeDomain(event.target.value)}
        />
        {domain && (
          <button type="button" className="button" onClick={() => changeDomain("")}>
            Clear
          </button>
        )}
        <button type="submit" className="button button-primary" disabled={!enabled || !domain.trim() || state === "loading"}>
          {state === "loading" ? "Looking up…" : "Look up"}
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
            <button type="button" className="button button-small" onClick={() => onSend("tls-check", report.name)}>
              TLS Certificate
            </button>
            <button type="button" className="button button-small" onClick={() => onSend("web-check", report.name)}>
              Website Security
            </button>
          </div>
          {/* The addresses and mail servers are the answers most often wanted, so they start open. */}
          <div className="findings">
            {report.findings.map((finding) => (
              <FindingCard
                key={finding.id}
                finding={finding}
                expanded={finding.id === "addresses" || finding.id === "mail"}
                rowAction={finding.id === "addresses" ? addressAction : undefined}
              />
            ))}
          </div>
          <ActivityLog
            title="DNS Lookup"
            findings={report.findings}
            seconds={seconds}
            result={report.verdict.headline}
            footer="Domain name sent to this PC's DNS server"
          />
        </>
      )}
    </ToolPage>
  );
}
