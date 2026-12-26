import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check } from "lucide-react";
import type { Tool } from "../app/tools";
import {
  CHARACTER_SETS,
  generatePassphrase,
  generatePassword,
  guessingTime,
  parseWordList,
  passphraseBits,
  passwordBits,
  type PassphraseOptions,
  type PasswordOptions,
} from "../app/passwordGenerator";
import ToolPage from "../components/ToolPage";

/* =========================
   Password Generator
   ========================= */

const SEPARATORS = [
  { value: "-", label: "Hyphen" },
  { value: " ", label: "Space" },
  { value: ".", label: "Full stop" },
  { value: "_", label: "Underscore" },
];

/* The same two cases, and speeds, as Password Check uses. */
const ATTACKS = [
  { label: "Stolen, stored well", perSecond: 1e4 },
  { label: "Stolen, stored badly", perSecond: 1e10 },
];

interface PasswordGeneratorProps {
  tool: Tool;
  /* Whether this page is the one showing. */
  active: boolean;
}

export default function PasswordGenerator({ tool, active }: PasswordGeneratorProps) {
  const [kind, setKind] = useState<"password" | "passphrase">("password");
  const [password, setPassword] = useState<PasswordOptions>({
    length: 20, lower: true, upper: true, digits: true, symbols: true, noLookAlikes: false,
  });
  const [phrase, setPhrase] = useState<PassphraseOptions>({ words: 6, separator: "-", capitals: false, number: false });
  const [words, setWords] = useState<string[]>([]);
  const [value, setValue] = useState("");
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");

  /* The word list loads the first time it is needed. */
  useEffect(() => {
    if (kind !== "passphrase" || words.length) return;
    import("../app/eff_large_wordlist.txt?raw").then(
      (file) => setWords(parseWordList(file.default)),
      () => setError("The word list could not be loaded."),
    );
  }, [kind, words.length]);

  const make = useCallback(() => {
    if (kind === "password") return generatePassword(password);
    return words.length ? generatePassphrase(words, phrase) : "";
  }, [kind, password, phrase, words]);

  const show = useCallback((next: string) => {
    setValue(next);
    setCopied(false);
    setError("");
  }, []);

  /* A new one appears when an option changes. It is not kept once you leave the page. */
  useEffect(() => show(active ? make() : ""), [active, make, show]);

  async function copy() {
    try {
      await invoke("copy_secret", { text: value });
      setCopied(true);
      setError("");
    } catch (reason) {
      setError(`Could not copy. ${reason}`);
    }
  }

  const bits = kind === "password" ? passwordBits(password) : passphraseBits(words.length, phrase);
  const chosen = CHARACTER_SETS.filter((set) => password[set.key]).length;

  return (
    <ToolPage tool={tool} info={<p>{tool.privacy}</p>}>
      <div className="segmented generator-kind" role="radiogroup" aria-label="Type">
        {(["password", "passphrase"] as const).map((option) => (
          <label key={option}>
            <input type="radio" name="generator-kind" checked={kind === option} onChange={() => setKind(option)} />
            {option === "password" ? "Password" : "Passphrase"}
          </label>
        ))}
      </div>

      <output className="generated" aria-label={kind === "password" ? "Generated password" : "Generated passphrase"}>
        {value}
      </output>

      <div className="generator-actions">
        <button type="button" className="button" onClick={() => show(make())}>
          Regenerate
        </button>
        <button type="button" className="button button-primary" disabled={!value} onClick={copy}>
          {copied ? (
            <span className="copied">
              <Check size={12} strokeWidth={2.5} aria-hidden="true" />
              Copied
            </span>
          ) : (
            "Copy"
          )}
        </button>
      </div>

      {error && (
        <div className="notice" data-tone="error" role="alert">
          {error}
        </div>
      )}

      <div className="panel">
        {kind === "password" ? (
          <>
            <label className="row">
              <span>Length</span>
              <span className="generator-length">
                <input
                  type="range"
                  min={15}
                  max={64}
                  value={password.length}
                  onChange={(event) => setPassword({ ...password, length: Number(event.target.value) })}
                />
                <span>{password.length}</span>
              </span>
            </label>
            {CHARACTER_SETS.map((set) => (
              <label key={set.key} className="row">
                <span>{set.label}</span>
                <input
                  type="checkbox"
                  checked={password[set.key]}
                  /* At least one kind stays on. */
                  disabled={password[set.key] && chosen === 1}
                  onChange={(event) => setPassword({ ...password, [set.key]: event.target.checked })}
                />
              </label>
            ))}
            <label className="row">
              <span>No look-alikes (l, I, 1, O, 0)</span>
              <input
                type="checkbox"
                checked={password.noLookAlikes}
                onChange={(event) => setPassword({ ...password, noLookAlikes: event.target.checked })}
              />
            </label>
          </>
        ) : (
          <>
            <label className="row">
              <span>Words</span>
              <span className="generator-length">
                <input
                  type="range"
                  min={4}
                  max={10}
                  value={phrase.words}
                  onChange={(event) => setPhrase({ ...phrase, words: Number(event.target.value) })}
                />
                <span>{phrase.words}</span>
              </span>
            </label>
            <div className="row">
              <span id="separator-label">Separator</span>
              <div className="segmented" role="radiogroup" aria-labelledby="separator-label">
                {SEPARATORS.map((option) => (
                  <label key={option.label}>
                    <input
                      type="radio"
                      name="separator"
                      checked={phrase.separator === option.value}
                      onChange={() => setPhrase({ ...phrase, separator: option.value })}
                    />
                    {option.label}
                  </label>
                ))}
              </div>
            </div>
            <label className="row">
              <span>Capital letters</span>
              <input
                type="checkbox"
                checked={phrase.capitals}
                onChange={(event) => setPhrase({ ...phrase, capitals: event.target.checked })}
              />
            </label>
            <label className="row">
              <span>Add a number</span>
              <input
                type="checkbox"
                checked={phrase.number}
                onChange={(event) => setPhrase({ ...phrase, number: event.target.checked })}
              />
            </label>
          </>
        )}
      </div>

      {value && (
        <div className="panel">
          <div className="row">
            <span>Randomness</span>
            <span>{Math.floor(bits)} bits</span>
          </div>
          {ATTACKS.map((attack) => (
            <div key={attack.label} className="row">
              <span>{attack.label}</span>
              <span>{guessingTime(bits, attack.perSecond)}</span>
            </div>
          ))}
        </div>
      )}
    </ToolPage>
  );
}
