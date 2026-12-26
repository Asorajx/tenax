/* =========================
   Password Generator
   ========================= */

/* No screen code here, so it can be tested on its own and used elsewhere. */
export interface PasswordOptions {
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  noLookAlikes: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitals: boolean;
  number: boolean;
}

export const CHARACTER_SETS = [
  { key: "lower", label: "Lowercase", characters: "abcdefghijklmnopqrstuvwxyz" },
  { key: "upper", label: "Capitals", characters: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
  { key: "digits", label: "Digits", characters: "0123456789" },
  { key: "symbols", label: "Symbols", characters: "!@#$%^&*()-_=+[]{};:,.?" },
] as const;

/* Characters that are easy to mistake for one another. */
const LOOK_ALIKES = /[lI1O0]/g;

/* A whole number from 0 to below the limit, each one equally likely. It uses the secure */
/* random source, and throws away the few values that would favour the low numbers. */
function randomBelow(limit: number) {
  const top = 2 ** 32 - (2 ** 32 % limit);
  const value = new Uint32Array(1);
  do crypto.getRandomValues(value);
  while (value[0] >= top);
  return value[0] % limit;
}

function chosenSets(options: PasswordOptions) {
  return CHARACTER_SETS.filter((set) => options[set.key]).map((set) =>
    options.noLookAlikes ? set.characters.replace(LOOK_ALIKES, "") : set.characters,
  );
}

/* Every chosen kind of character appears. A password missing one is thrown away whole, so */
/* all the ones that qualify stay equally likely. */
export function generatePassword(options: PasswordOptions) {
  const sets = chosenSets(options);
  const all = sets.join("");
  if (!all) return "";
  let password: string;
  do password = Array.from({ length: options.length }, () => all[randomBelow(all.length)]).join("");
  while (!sets.every((set) => [...password].some((character) => set.includes(character))));
  return password;
}

/* The exact randomness in bits: how many passwords qualify, as a power of two. */
export function passwordBits(options: PasswordOptions) {
  const sets = chosenSets(options);
  const size = sets.join("").length;
  if (!size) return 0;
  /* The share of all passwords that have every chosen kind, by inclusion and exclusion. */
  let share = 0;
  for (let mask = 0; mask < 1 << sets.length; mask += 1) {
    const missing = sets.filter((_, index) => mask & (1 << index));
    const left = size - missing.join("").length;
    share += (missing.length % 2 ? -1 : 1) * (left / size) ** options.length;
  }
  return options.length * Math.log2(size) + Math.log2(share);
}

export function generatePassphrase(list: string[], options: PassphraseOptions) {
  const words = Array.from({ length: options.words }, () => list[randomBelow(list.length)]);
  const shown = options.capitals ? words.map((word) => word[0].toUpperCase() + word.slice(1)) : words;
  if (options.number) shown[randomBelow(shown.length)] += randomBelow(10);
  return shown.join(options.separator);
}

/* A number adds which digit it is and which word it follows. Capitals add nothing. */
export function passphraseBits(listSize: number, options: PassphraseOptions) {
  return options.words * Math.log2(listSize) + (options.number ? Math.log2(10 * options.words) : 0);
}

/* Each line of the list is a dice roll, a tab and a word. */
export function parseWordList(text: string) {
  return text.split(/\r?\n/).flatMap((line) => line.split("\t")[1] ?? []);
}

/* How long guessing would take on average, which is after half of the possibilities. */
export function guessingTime(bits: number, perSecond: number) {
  const seconds = 2 ** (bits - 1) / perSecond;
  if (seconds < 60) return "Less than a minute";
  const count = (value: number, unit: string) => {
    const whole = Math.floor(value);
    return `About ${whole} ${unit}${whole === 1 ? "" : "s"}`;
  };
  if (seconds < 3600) return count(seconds / 60, "minute");
  if (seconds < 86_400) return count(seconds / 3600, "hour");
  const years = seconds / 31_536_000;
  if (years < 1) return count(seconds / 86_400, "day");
  if (years < 1000) return count(years, "year");
  if (years < 1e6) return "Thousands of years";
  if (years < 1e9) return "Millions of years";
  return "Over a billion years";
}
