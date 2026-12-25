import type { FindingDetail, FindingStatus } from "./Finding";

/* =========================
   Address Breakdown
   ========================= */

/* It must match the Breakdown struct in src-tauri/src/url_check/mod.rs. */
export interface Breakdown {
  host: string;
  registered: string | null;
  parts: { kind: PartKind; text: string; flag: FindingStatus | null }[];
  parameters: FindingDetail[];
  notes: string[];
}

type PartKind = "scheme" | "user" | "subdomain" | "domain" | "port" | "path" | "query" | "fragment";

const LABELS: Record<PartKind, string> = {
  scheme: "Protocol",
  user: "Before the @",
  subdomain: "Subdomain",
  domain: "Registrable domain",
  port: "Port",
  path: "Path",
  query: "Query",
  fragment: "Fragment",
};

/* The address split into its pieces, with the host a browser would connect to stated first. */
/* Only a piece with a concern is coloured, and it says so in words as well. */
export default function AddressBreakdown({ breakdown }: { breakdown: Breakdown }) {
  const { host, registered, parts, parameters, notes } = breakdown;

  /* A numeric address or a local name has no registered domain, so the whole of it is the host. */
  function label(kind: PartKind, text: string) {
    if (kind === "domain" && !registered) return "Host";
    if (kind === "scheme" && text === "http://") return "Protocol · not encrypted";
    return LABELS[kind];
  }

  return (
    <section className="breakdown" aria-label="Address breakdown">
      <p className="breakdown-host">
        Connects to <strong>{host}</strong>
      </p>
      {registered && (
        <p className="breakdown-owner">
          <strong>{registered}</strong> is the registrable domain. Whoever registered it controls this host.
        </p>
      )}
      <ul className="breakdown-parts">
        {parts.map((part) => (
          <li key={part.kind} data-kind={part.kind} data-status={part.flag ?? undefined}>
            <code tabIndex={part.text.length > 200 ? 0 : undefined}>{part.text}</code>
            <span>
              {label(part.kind, part.text)}
              {part.flag && " · check this"}
            </span>
          </li>
        ))}
      </ul>
      {parameters.length > 0 && (
        <details className="breakdown-parameters">
          <summary>
            {parameters.length} {parameters.length === 1 ? "query parameter" : "query parameters"}
          </summary>
          <dl>
            {parameters.map((parameter, index) => (
              <div key={index}>
                <dt>{parameter.label}</dt>
                <dd>{parameter.value}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
      {notes.map((note) => (
        <p key={note} className="breakdown-note">
          {note}
        </p>
      ))}
    </section>
  );
}
