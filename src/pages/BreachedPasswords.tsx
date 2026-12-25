import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import ActivityLog from "../components/ActivityLog";
import FindingCard, { type Finding } from "../components/Finding";
import PasswordField from "../components/PasswordField";
import NetworkNotice from "../components/NetworkNotice";
import ToolPage from "../components/ToolPage";
import { useNetwork } from "../app/network";

/* =========================
   Breached Passwords
   ========================= */

/* What the verdict says for each result. Not being found never means a password is safe. */
const VERDICTS = {
  risk: "This password has appeared in data breaches.",
  info: "This password wasn't found in the checked breach database.",
  unknown: "The check could not run.",
} as const;

type CheckState = "idle" | "loading" | "done" | "error";

interface BreachedPasswordsProps {
  tool: Tool;
  /* Whether this page is the one showing. */
  active: boolean;
  /* Opens Password Strength with this password already entered. */
  onCheckStrength: (password: string) => void;
}

export default function BreachedPasswords({ tool, active, onCheckStrength }: BreachedPasswordsProps) {
  const { enabled } = useNetwork();
  const [password, setPassword] = useState("");
  const [state, setState] = useState<CheckState>("idle");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");

  /* The password being worked on, so an answer for one that has been cleared is thrown away. */
  const latest = useRef("");

  /* A password and its results are not kept once you leave the page. */
  useEffect(() => {
    if (active) return;
    latest.current = "";
    setPassword("");
    setFindings([]);
    setState("idle");
  }, [active]);

  /* Results belong to the password that was checked, so changing it clears them. */
  function changePassword(next: string) {
    latest.current = next;
    setPassword(next);
    if (state === "done" || state === "error") setState("idle");
  }

  /* Asks the Rust backend to hash the password and look it up, then shows what comes back. */
  async function runCheck() {
    if (!enabled || !password || state === "loading") return;
    setState("loading");
    const started = performance.now();
    try {
      const found = await invoke<Finding[]>("check_breached_password", { password });
      if (latest.current !== password) return;
      setFindings(found);
      setSeconds((performance.now() - started) / 1000);
      setState("done");
    } catch (reason) {
      if (latest.current !== password) return;
      setError(String(reason));
      setState("error");
    }
  }

  const status = findings[0]?.status;
  const verdict = status === "risk" || status === "info" || status === "unknown" ? VERDICTS[status] : "";

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <NetworkNotice />
      <p className="network-note">
        Sends the first 5 characters of the password's hash to Have I Been Pwned. The password itself is never sent.
      </p>
      <PasswordField value={password} onChange={changePassword} onSubmit={runCheck}>
        <button
          type="submit"
          className="button button-primary"
          disabled={!enabled || !password || state === "loading"}
        >
          {state === "loading" ? "Checking…" : "Check"}
        </button>
      </PasswordField>

      {state === "error" && (
        <div className="notice" data-tone="error" role="alert">
          The check could not run, so there are no findings to show. {error}
        </div>
      )}

      {state === "done" && (
        <>
          <p className="verdict" data-status={status} role="status">
            {verdict}
          </p>
          <div className="findings">
            {findings.map((finding) => (
              <FindingCard
                key={finding.id}
                finding={finding}
                link={{ text: "Password Strength", onClick: () => onCheckStrength(password) }}
              />
            ))}
          </div>
          <ActivityLog
            title="Breached Passwords"
            findings={findings}
            seconds={seconds}
            footer="First 5 characters of the password's hash sent to Have I Been Pwned · Password not sent"
          />
        </>
      )}
    </ToolPage>
  );
}
