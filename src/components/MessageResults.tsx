import { STATUSES, type Finding, type FindingStatus } from "./Finding";
import FindingCard from "./Finding";
import type { Breakdown } from "./AddressBreakdown";
import LinkResult from "./LinkResult";
import type { Mark } from "./MessageView";

/* =========================
   Message Results
   ========================= */

/* It must match the Link struct in src-tauri/src/message_check/mod.rs. */
export interface MessageLink {
  url: string;
  status: FindingStatus;
  host: string;
  cards: string[];
  breakdown: Breakdown | null;
}

/* It must match the Attached struct in src-tauri/src/message_check/mod.rs. */
export interface Attached {
  name: string;
  size: string;
  picture: boolean;
}

/* The cards under each heading, in the order they are shown. */
const SECTIONS = [
  { title: "Sender", cards: ["authentication", "identity", "path"] },
  { title: "Wording", cards: ["requests", "pressure", "other"] },
  { title: "Links", cards: ["links"] },
  { title: "Attachments", cards: ["attachments"] },
];

interface MessageResultsProps {
  findings: Finding[];
  marks: Mark[];
  links: MessageLink[];
  unlisted: number;
  selected: number;
  openLink: number;
  onOpenLink: (index: number) => void;
  onShowMark: (mark: number) => void;
  onAnalyseUrl?: (url: string) => void;
  files: Attached[];
  onOpenFile: (index: number, tool: string) => void;
}

/* The results beside the message. Each card with wording or links in the message has a button for */
/* each place, and each link can be opened for the same breakdown the URL Checker gives. */
export default function MessageResults(props: MessageResultsProps) {
  const { findings, marks, links, unlisted, selected, openLink, onOpenLink, onShowMark, onAnalyseUrl, files, onOpenFile } = props;
  const marked = selected > 0 ? marks[selected - 1] : undefined;

  function places(card: string) {
    const numbers = marks.flatMap((mark, index) => (mark.card === card && mark.link === null ? [index + 1] : []));
    if (numbers.length === 0) return null;
    return (
      <div className="message-places">
        <span>In the message</span>
        {numbers.map((number) => (
          <button
            key={number}
            type="button"
            className="message-place"
            data-status={marks[number - 1].status}
            aria-pressed={number === selected}
            aria-label={`Show place ${number} in the message`}
            onClick={() => onShowMark(number)}
          >
            {number}
          </button>
        ))}
      </div>
    );
  }

  return (
    <div className="message-results">
      {SECTIONS.map((section) => {
        const cards = section.cards.flatMap((id) => findings.filter((finding) => finding.id === id));
        const listed = section.title === "Attachments" ? files : [];
        if (cards.length === 0 && listed.length === 0) return null;
        return (
          <section key={section.title} aria-label={section.title}>
            <h2 className="message-heading">{section.title}</h2>
            <div className="findings">
              {cards.map((finding) => {
                const chosen = marked?.card === finding.id && marked.link === null;
                return (
                  <div key={finding.id} id={`message-card-${finding.id}`} data-selected={chosen || undefined}>
                    {/* A new key opens a folded card when its wording is chosen. */}
                    <FindingCard key={String(chosen)} finding={finding} expanded={chosen} />
                    {places(finding.id)}
                  </div>
                );
              })}
            </div>
            {listed.map((file, index) => (
              <div key={index} className="message-file">
                <span>
                  {file.name} · {file.size}
                </span>
                <button type="button" className="button button-small" onClick={() => onOpenFile(index, "file-check")}>
                  Check file
                </button>
                {file.picture && (
                  <button type="button" className="button button-small" onClick={() => onOpenFile(index, "qr-check")}>
                    Check QR code
                  </button>
                )}
              </div>
            ))}
            {section.title === "Links" && (
              <>
                {links.map((link, index) => {
                  const { icon: Icon, label } = STATUSES[link.status];
                  const at = marks.findIndex((mark) => mark.link === index) + 1;
                  return (
                    <details key={link.url} id={`message-link-${index}`} className="qr-link" open={openLink === index}>
                      <summary
                        onClick={(event) => {
                          event.preventDefault();
                          onOpenLink(openLink === index ? -1 : index);
                        }}
                      >
                        <Icon className="qr-status" data-status={link.status} size={16} aria-label={label} />
                        <span>
                          Link {index + 1} · <code>{link.host}</code>
                        </span>
                      </summary>
                      {openLink === index && (
                        <>
                          <div className="message-places">
                            {at > 0 && (
                              <button type="button" className="button button-small" onClick={() => onShowMark(at)}>
                                Show in message
                              </button>
                            )}
                            {onAnalyseUrl && (
                              <button type="button" className="button button-small" onClick={() => onAnalyseUrl(link.url)}>
                                Analyse in URL Checker
                              </button>
                            )}
                          </div>
                          <LinkResult breakdown={link.breakdown} findings={findings.filter((finding) => link.cards.includes(finding.id))} />
                        </>
                      )}
                    </details>
                  );
                })}
                {unlisted > 0 && (
                  <p className="notice">
                    {unlisted} more {unlisted === 1 ? "link is" : "links are"} not listed.
                  </p>
                )}
              </>
            )}
          </section>
        );
      })}
    </div>
  );
}
