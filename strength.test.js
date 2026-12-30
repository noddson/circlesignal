import assert from "node:assert/strict";
import test from "node:test";

import { entropyBits, entropyClassification, strengthOptionLabel } from "./strength.js";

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
