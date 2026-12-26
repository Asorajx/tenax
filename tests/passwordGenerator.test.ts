import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  generatePassphrase,
  generatePassword,
  guessingTime,
  parseWordList,
  passphraseBits,
  passwordBits,
} from "../src/app/passwordGenerator.ts";

const ALL = { length: 15, lower: true, upper: true, digits: true, symbols: true, noLookAlikes: true };
const WORDS = parseWordList(readFileSync(new URL("../src/app/eff_large_wordlist.txt", import.meta.url), "utf8"));

test("every chosen kind appears and look-alikes do not", () => {
  for (let run = 0; run < 500; run += 1) {
    const password = generatePassword(ALL);
    assert.equal(password.length, 15);
    assert.match(password, /[a-z]/);
    assert.match(password, /[A-Z]/);
    assert.match(password, /[2-9]/);
    assert.match(password, /[^a-zA-Z0-9]/);
    assert.doesNotMatch(password, /[lI1O0]/);
  }
});

test("only the chosen kinds are used", () => {
  const digits = { ...ALL, lower: false, upper: false, symbols: false, noLookAlikes: false };
  assert.match(generatePassword(digits), /^[0-9]{15}$/);
  assert.equal(passwordBits(digits).toFixed(3), (15 * Math.log2(10)).toFixed(3));
});

test("requiring every kind lowers the randomness a little", () => {
  const plain = 15 * Math.log2(26 + 26 + 10 + 23 - 5);
  assert.ok(passwordBits(ALL) < plain && passwordBits(ALL) > plain - 1);
});

test("the word list is whole", () => {
  assert.equal(WORDS.length, 7776);
  assert.equal(new Set(WORDS).size, 7776);
});

test("passphrases follow the options", () => {
  const options = { words: 4, separator: " ", capitals: true, number: true };
  const phrase = generatePassphrase(WORDS, options);
  assert.equal(phrase.split(" ").length, 4);
  assert.equal(phrase.match(/[0-9]/g)?.length, 1);
  assert.ok(phrase.split(" ").every((word) => /^[A-Z]/.test(word)));
  assert.equal(passphraseBits(7776, { ...options, number: false }).toFixed(1), "51.7");
});

test("guessing times read plainly", () => {
  assert.equal(guessingTime(20, 1e10), "Less than a minute");
  assert.equal(guessingTime(51.7, 1e10), "About 2 days");
  assert.equal(guessingTime(128, 1e10), "Over a billion years");
});
