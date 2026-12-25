import AddressBreakdown, { type Breakdown } from "./AddressBreakdown";
import FindingCard, { type Finding } from "./Finding";

/* =========================
   Link Result
   ========================= */

/* What the URL checks found about one address: the breakdown, then a card for each check. The tools */
/* that check links all show it, so a link looks the same wherever it was found. */
export default function LinkResult({ breakdown, findings }: { breakdown: Breakdown | null; findings: Finding[] }) {
  return (
    <>
      {breakdown && <AddressBreakdown breakdown={breakdown} />}
      <div className="findings">
        {/* The breakdown already shows what the address card holds. */}
        {findings
          .filter((finding) => !breakdown || !finding.id.endsWith("address"))
          .map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
      </div>
    </>
  );
}
