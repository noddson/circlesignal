import assert from "node:assert/strict";
import test from "node:test";

import { entropyBits, entropyClassification, strengthOptionLabel, strengthSummary } from "./strength.js";

test("strength estimates use the exact number of possibilities before rounding bits", () => {
  assert.deepEqual(strengthSummary(100_000_000_000n), {
    bits: 36, label: "Mediocre", rate: "20 billion", average: "2.5 seconds", exhaustive: "5 seconds",
  });
  assert.deepEqual(strengthSummary(1n), {
    bits: 0, label: "Very Weak", rate: "20 billion", average: "under 1 second", exhaustive: "under 1 second",
  });
  for (const invalid of [0n, -1n, 1]) assert.throws(() => strengthSummary(invalid));
});

test("guessing estimates show thousands as digits with the same three significant figures", () => {
  const fiveWords = strengthSummary(18_325n ** 5n);
  assert.equal(fiveWords.average, "1640 years");
  assert.equal(fiveWords.exhaustive, "3270 years");

  const year = 20_000_000_000n * 31_557_600n;
  assert.equal(strengthSummary(1_000n * year).exhaustive, "1000 years");
  assert.equal(strengthSummary(1_000_000n * year).exhaustive, "1 million years");
});

test("large counts keep whole-bit precision and finite time estimates", () => {
  const boundary = strengthSummary(2n ** 177n - 1n);
  assert.equal(boundary.bits, 176);
  assert.equal(boundary.label, "Legendary");
  for (const count of [94n ** 128n, 36_650n ** 24n * 32n ** 23n]) {
    const { average, exhaustive } = strengthSummary(count);
    for (const duration of [average, exhaustive]) {
      assert.match(duration, /^\d.*years$/);
      assert.doesNotMatch(duration, /NaN|Infinity|∞/);
    }
  }
});

test("entropy anchors use the shared classification table", () => {
  const levels = [
    [110, "Legendary"],
    [99, "Fantastic"],
    [88, "Excellent"],
    [77, "Great"],
    [66, "Strong"],
    [55, "Good"],
    [44, "OK"],
    [33, "Mediocre"],
    [26, "Poor"],
    [19, "Weak"],
    [13, "Very Weak"],
  ];
  for (const [bits, classification] of levels) assert.equal(entropyClassification(bits), classification);
});

test("values between anchors use the greatest threshold they meet", () => {
  assert.equal(entropyClassification(109), "Fantastic");
  assert.equal(entropyClassification(65), "Good");
  assert.equal(entropyClassification(43), "Mediocre");
  assert.equal(entropyClassification(25), "Weak");
  assert.equal(entropyClassification(12), "Very Weak");
});

test("new mutual and one-way word options use the full AgileWords list", () => {
  const expected = new Map([
    [4, "4 words · 56 bits"],
    [5, "5 words · 70 bits"],
    [6, "6 words · 84 bits"],
    [7, "7 words · 99 bits"],
    [8, "8 words · 113 bits"],
    [9, "9 words · 127 bits"],
    [10, "10 words · 141 bits"],
  ]);
  for (const [words, label] of expected) {
    assert.equal(entropyBits("words", words), Math.floor(words * Math.log2(18325)));
    assert.equal(strengthOptionLabel("words", words), label);
  }
});

test("numeric and Base32 options show their entropy in bits", () => {
  assert.equal(strengthOptionLabel("numeric", 4), "4 characters · 13 bits");
  assert.equal(strengthOptionLabel("numeric", 8), "8 characters · 26 bits");
  assert.equal(strengthOptionLabel("base32", 8), "8 characters · 40 bits");
  assert.equal(strengthOptionLabel("base32", 12), "12 characters · 60 bits");
});
