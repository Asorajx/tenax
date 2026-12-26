import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Tool } from "../app/tools";
import { analyse, loadAnalyser, type Analyser } from "../app/passwordAnalysis";
import PasswordField from "../components/PasswordField";
import ToolPage from "../components/ToolPage";

/* =========================
   Encrypt Files
   ========================= */

const MODES = [
  { mode: "encrypt", label: "Encrypt", done: "Encrypted copy saved" },
  { mode: "decrypt", label: "Decrypt", done: "Decrypted copy saved" },
] as const;

type Mode = (typeof MODES)[number]["mode"];

/* What is said about the new password. It never claims a password is safe. */
const STRENGTH: Record<string, string> = {
  risk: "This password is easy to guess.",
  warning: "This password could be guessed with some effort.",
  info: "No obvious weaknesses found.",
};

export default function EncryptFiles({ tool, active }: { tool: Tool; active: boolean }) {
  const [mode, setMode] = useState<Mode>("encrypt");
  const [path, setPath] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [analyser, setAnalyser] = useState<Analyser | null>(null);
  const [loading, setLoading] = useState(false);
  const [saved, setSaved] = useState("");
  const [error, setError] = useState("");

  const encrypting = mode === "encrypt";
  const current = MODES.find((option) => option.mode === mode)!;
  const rating = encrypting && analyser && password ? analyse(analyser, password)[0]?.status : undefined;
  const differ = encrypting && repeat !== "" && repeat !== password;
  const ready = path !== "" && password !== "" && (!encrypting || repeat === password);

  useEffect(() => {
    loadAnalyser().then(setAnalyser, () => {});
  }, []);

  /* Passwords are not kept once you leave the page. */
  useEffect(() => {
    if (!active) forget();
  }, [active]);

  function forget() {
    setPassword("");
    setRepeat("");
  }

  function reset() {
    setSaved("");
    setError("");
  }

  function changeMode(next: Mode) {
    setMode(next);
    setPath("");
    forget();
    reset();
  }

  async function choose() {
    try {
      const chosen = await invoke<string | null>("pick_file");
      if (chosen === null) return;
      setPath(chosen);
      reset();
    } catch (reason) {
      setError(String(reason));
    }
  }

  /* The backend asks where to save. Closing that picker changes nothing. */
  async function run() {
    setLoading(true);
    reset();
    try {
      const result = await invoke<{ name: string } | null>(`${mode}_file`, { path, password });
      if (result) {
        setSaved(result.name);
        setPath("");
        forget();
      }
    } catch (reason) {
      setError(String(reason));
    }
    setLoading(false);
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
      <div className="segmented connections-views" role="radiogroup" aria-label="Encrypt or decrypt">
        {MODES.map((option) => (
          <label key={option.mode}>
            <input
              type="radio"
              name="encrypt-mode"
              checked={mode === option.mode}
              disabled={loading}
              onChange={() => changeMode(option.mode)}
            />
            {option.label}
          </label>
        ))}
      </div>

      <div className="message-places">
        <button type="button" className="button" disabled={loading} onClick={choose}>
          Choose file
        </button>
        {path && <code className="encrypt-path">{path}</code>}
      </div>

      <PasswordField
        value={password}
        label="Password"
        onChange={(next) => {
          setPassword(next);
          reset();
        }}
      />
      {encrypting && <PasswordField value={repeat} label="Repeat password" onChange={setRepeat} />}

      {rating && STRENGTH[rating] && (
        <p className="connections-sub" role="status">
          {STRENGTH[rating]}
        </p>
      )}
      {differ && (
        <p className="connections-sub" role="status">
          The passwords don't match.
        </p>
      )}
      {encrypting && (
        <p className="network-note">A forgotten password cannot be recovered. The original file is not changed.</p>
      )}

      <div className="message-places">
        <button type="button" className="button button-primary" disabled={loading || !ready} onClick={run}>
          {loading ? "Working…" : current.label}
        </button>
      </div>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}
      {saved && (
        <p className="verdict" data-status="ok" role="status">
          {current.done}: {saved}
        </p>
      )}
    </ToolPage>
  );
}
