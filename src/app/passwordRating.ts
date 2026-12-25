import type { FindingStatus } from "../components/Finding";

/* =========================
   Password Rating
   ========================= */

const DAY = 86_400;
const YEAR = 365 * DAY;

/* The shortest length current guidance gives for a password used on its own (NIST SP 800-63B). */
export const RECOMMENDED_LENGTH = 15;

/* Rates a password by the guessing time shown on its card, so the two always agree. A long */
/* time is only a note, since an estimate cannot show that a password is safe. */
export function rateGuessingTime(seconds: number): FindingStatus {
  if (seconds < DAY) return "risk";
  if (seconds < YEAR) return "warning";
  return "info";
}
