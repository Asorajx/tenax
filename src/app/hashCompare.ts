/* =========================
   Fingerprint Compare
   ========================= */

export type HashMatch = "empty" | "match" | "differ" | "other";

/* Accepts a bare SHA-256, one with spaces or colons, or lines copied from a checksum list. */
export function compareSha256(expected: string, actual: string): HashMatch {
  const text = expected.trim().replace(/^sha-?256\s*[:=]\s*/i, "");
  if (!text) return "empty";

  const found = /^[0-9a-f\s:-]+$/i.test(text) ? [text.replace(/[\s:-]/g, "")] : (text.match(/\b[0-9a-f]{64}\b/gi) ?? []);
  const hashes = found.filter((hash) => hash.length === 64);
  if (hashes.length === 0) return "other";
  return hashes.some((hash) => hash.toLowerCase() === actual.toLowerCase()) ? "match" : "differ";
}
