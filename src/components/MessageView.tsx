import { STATUSES, type FindingStatus } from "./Finding";

/* =========================
   Message View
   ========================= */

/* These must match the Segment and Mark structs in src-tauri/src/message_check/highlight.rs. */
export interface Segment {
  text: string;
  mark: number | null;
}

export interface Mark {
  card: string;
  status: FindingStatus;
  link: number | null;
}

interface MessageViewProps {
  from: string | null;
  subject: boolean;
  segments: Segment[];
  marks: Mark[];
  cut: boolean;
  selected: number;
  onSelect: (mark: number) => void;
}

/* The message as plain text, with the flagged wording and links numbered. It is never shown as a */
/* page, so nothing in it can load, run or be opened. */
export default function MessageView({ from, subject, segments, marks, cut, selected, onSelect }: MessageViewProps) {
  return (
    <section className="message-view" aria-label="The message you checked">
      {from && <p className="message-from">From {from}</p>}
      <div className="message-text" data-subject={subject || undefined} tabIndex={0}>
        {segments.map((segment, index) => {
          if (segment.mark === null) return <span key={index}>{segment.text}</span>;
          const { status } = marks[segment.mark - 1];
          const number = segment.mark;
          return (
            <button
              key={index}
              id={`message-mark-${number}`}
              type="button"
              className="message-mark"
              data-status={status}
              aria-pressed={number === selected}
              aria-label={`${number}, ${STATUSES[status].label}: ${segment.text}`}
              onClick={() => onSelect(number)}
            >
              <span aria-hidden="true">{number}</span>
              {segment.text}
            </button>
          );
        })}
      </div>
      {cut && <p className="notice">Only the start of this long message is shown.</p>}
    </section>
  );
}
