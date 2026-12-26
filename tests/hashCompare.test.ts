import assert from "node:assert/strict";
import { test } from "node:test";
import { compareSha256 } from "../src/app/hashCompare.ts";

const hash = "ab".repeat(32);

test("a fingerprint matches however it was copied", () => {
  for (const pasted of [hash, hash.toUpperCase(), `SHA256: ${hash}`, `${hash}  setup.exe`, hash.match(/../g)!.join(" ")]) {
    assert.equal(compareSha256(pasted, hash), "match", pasted);
  }
});

test("a different or unusable value is never a match", () => {
  assert.equal(compareSha256("cd".repeat(32), hash), "differ");
  assert.equal(compareSha256(hash.slice(1), hash), "other");
  assert.equal(compareSha256(`${hash}ab`, hash), "other");
  assert.equal(compareSha256("d41d8cd98f00b204e9800998ecf8427e", hash), "other");
  assert.equal(compareSha256("  ", hash), "empty");
});
