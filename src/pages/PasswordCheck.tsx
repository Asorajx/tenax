import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import { analyse, loadAnalyser, type Analyser } from "../app/passwordAnalysis";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding } from "../components/Finding";
import PasswordField from "../components/PasswordField";
import NetworkNotice from "../components/NetworkNotice";
import ToolPage from "../components/ToolPage";
import { useNetwork } from "../app/network";

/* =========================
   Password Check
   ========================= */

/* What the verdict says for each result. It never claims a password is safe. */
const STRENGTH = {
  risk: "This password is easy to guess.",
  warning: "This password could be guessed with some effort.",
  info: "No obvious weaknesses found.",
} as const;

/* What is added about breaches. Not being found never means a password is safe. */
const BREACH = {
  risk: "This password has appeared in data breaches.",
  info: "It wasn't found in the checked breach database.",
  unknown: "The breach check could not run.",
  unchecked: "Breaches haven't been checked.",
} as const;

type CheckState = "idle" | "loading" | "done" | "error";

interface PasswordCheckProps {
  tool: Tool;
  /* Whether this page is the one showing. */
  active: boolean;
}

export default function PasswordCheck({ tool, active }: PasswordCheckProps) {
  const { enabled } = useNetwork();
  const [password, setPassword] = useState("");
  const [analyser, setAnalyser] = useState<Analyser | null>(null);
  const [failed, setFailed] = useState(false);
  const [state, setState] = useState<CheckState>("idle");
  const [breach, setBreach] = useState<Finding[]>([]);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* The password being worked on, so an answer for one that has been cleared is thrown away. */
  const latest = useRef("");

  /* A password and its results are not kept once you leave the page. */
  useEffect(() => {
    if (!active) changePassword("");
  }, [active]);

  /* The word lists load once, the first time this page opens. */
  useEffect(() => {
    loadAnalyser().then(setAnalyser, () => setFailed(true));
  }, []);

  /* The strength results update as you type. */
  const strength = useMemo(
    () => (analyser && password ? analyse(analyser, password) : []),
    [analyser, password],
  );

  /* A breach result belongs to the password that was checked, so changing it clears it. */
  function changePassword(next: string) {
    latest.current = next;
    setPassword(next);
    setBreach([]);
    setState("idle");
  }

  /* Asks the Rust backend to hash the password and look it up, then shows what comes back. */
  async function checkBreaches() {
    if (!enabled || !password || state === "loading") return;
    setState("loading");
    const started = performance.now();
    try {
      const found = await invoke<Finding[]>("check_breached_password", { password });
      if (latest.current !== password) return;
      setBreach(found);
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (latest.current !== password) return;
      setError(String(reason));
      setState("error");
    }
  }

  const findings = [...breach, ...strength];
  const rating = strength[0]?.status;
  const rated = rating === "risk" || rating === "warning" || rating === "info" ? rating : undefined;
  const found = breach[0]?.status;
  const breached = found === "risk" || found === "info" || found === "unknown" ? found : "unchecked";

  /* A leaked password comes first, however hard it is to guess. */
  const status = breached === "risk" ? "risk" : rated;
  const verdict =
    breached === "risk" ? BREACH.risk : [rated && STRENGTH[rated], password && BREACH[breached]].filter(Boolean).join(" ");

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <NetworkNotice />
      <p className="network-note">
        Check breaches sends the first 5 characters of the password's hash to Have I Been Pwned. The password itself is
        never sent.
      </p>
      <PasswordField value={password} onChange={changePassword}>
        <button
          type="button"
          className="button button-primary"
          disabled={!enabled || !password || state === "loading"}
          onClick={checkBreaches}
        >
          {state === "loading" ? "Checking…" : "Check breaches"}
        </button>
      </PasswordField>

      {failed && (
        <div className="notice" data-tone="error" role="alert">
          The word lists could not be loaded, so the strength cannot be estimated.
        </div>
      )}

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          The breach check could not run. {error}
        </div>
      )}

      {verdict && (
        <p className="verdict" data-status={status} role="status">
          {verdict}
        </p>
      )}

      {findings.length > 0 && (
        <>
          <div className="findings">
            {findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
          <ActivityLog
            title="Password Check"
            findings={findings}
            seconds={(strength[0]?.steps?.[0].ms ?? 0) / 1000 + (breach.length ? seconds : 0)}
            footer={
              breach.length
                ? "First 5 characters of the password's hash sent to Have I Been Pwned · Password not sent"
                : "Checked locally · No data sent"
            }
          />
        </>
      )}
    </ToolPage>
  );
}
