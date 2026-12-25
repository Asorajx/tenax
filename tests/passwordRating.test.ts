import assert from "node:assert/strict";
import { test } from "node:test";
import { rateGuessingTime } from "../src/app/passwordRating.ts";

test("a password guessed within a day is never rated as fine", () => {
  assert.equal(rateGuessingTime(1), "risk");
  assert.equal(rateGuessingTime(86_399), "risk");
});

test("a password guessed within a year needs attention", () => {
  assert.equal(rateGuessingTime(86_400), "warning");
  assert.equal(rateGuessingTime(1_000_000), "warning");
});

test("a long guessing time is a note, not a pass", () => {
  assert.equal(rateGuessingTime(31_536_000), "info");
});
