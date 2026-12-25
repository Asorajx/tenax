import { ChevronDown } from "lucide-react";
import type { Breakdown } from "./AddressBreakdown";
import FindingCard, { STATUSES, type Finding, type FindingStatus } from "./Finding";
import LinkResult from "./LinkResult";

/* =========================
   QR Result
   ========================= */

/* It must match the Code struct in src-tauri/src/qr_scam/mod.rs. */
export interface QrCode {
  status: FindingStatus;
  summary: string;
  card: string;
  links: { address: string; status: FindingStatus; host: string; cards: string[]; breakdown: Breakdown | null }[];
  unchecked: number;
  secret: boolean;
}

interface QrResultProps {
  code: QrCode;
  number: number;
  /* Whether there are other codes, which gives each one a heading to open it by. */
  several: boolean;
  open: boolean;
  onOpen: () => void;
  findings: Finding[];
  onAnalyseUrl?: (url: string) => void;
}

function StatusIcon({ status }: { status: FindingStatus }) {
  const { icon: Icon, label } = STATUSES[status];
  return <Icon className="qr-status" data-status={status} size={16} aria-label={label} />;
}

/* Everything found out about one code. Only the open one is shown in full, so several codes stay easy */
/* to scan, and so do several links in one code. */
export default function QrResult({ code, number, several, open, onOpen, findings, onAnalyseUrl }: QrResultProps) {
  /* The headings already say which code and link a card belongs to, so its title need not. */
  const cards = (ids: string[]) =>
    findings
      .filter((finding) => ids.includes(finding.id))
      .map((finding) => ({ ...finding, title: finding.title.replace(/^((Code|Link) \d+ · )+/, "") }));
  const worst = code.links.findIndex((link) => link.status === code.status);

  const analyse = (address: string) =>
    onAnalyseUrl && (
      <div className="message-places">
        <button type="button" className="button button-small" onClick={() => onAnalyseUrl(address)}>
          Analyse in URL Checker
        </button>
      </div>
    );

  return (
    <section id={`qr-result-${number}`} className="qr-result" data-selected={several && open ? true : undefined}>
      {several && (
        <button type="button" className="qr-heading" aria-expanded={open} onClick={onOpen}>
          <StatusIcon status={code.status} />
          <span>
            {number} · {code.summary}
          </span>
          <span className="qr-host">{code.links[0]?.host}</span>
          <ChevronDown size={16} aria-hidden="true" />
        </button>
      )}
      {open && (
        <>
          <div className="findings">
            {cards([code.card]).map((finding) => (
              <FindingCard key={finding.id} finding={finding} expanded />
            ))}
          </div>
          {code.links.length === 1 && (
            <>
              {analyse(code.links[0].address)}
              <LinkResult breakdown={code.links[0].breakdown} findings={cards(code.links[0].cards)} />
            </>
          )}
          {code.links.length > 1 &&
            code.links.map((link, index) => (
              <details key={index} className="qr-link" open={index === Math.max(worst, 0)}>
                <summary>
                  <StatusIcon status={link.status} />
                  <span>
                    Link {index + 1} · <code>{link.host}</code>
                  </span>
                </summary>
                {analyse(link.address)}
                <LinkResult breakdown={link.breakdown} findings={cards(link.cards)} />
              </details>
            ))}
          {code.unchecked > 0 && (
            <p className="notice">
              {code.unchecked} more {code.unchecked === 1 ? "link was" : "links were"} not checked.
            </p>
          )}
        </>
      )}
    </section>
  );
}
