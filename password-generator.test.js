import assert from "node:assert/strict";
import test from "node:test";
import { generatePassword, passwordEntropy, passwordPossibilities, SYMBOLS } from "./password-generator.js";
import { AGILE_WORDS } from "./vendor/agile-words.js";

const random = { mode: "random", length: 24, digits: 4, symbols: 4 };
const memorable = { mode: "memorable", words: 6, wordCase: "lower", separator: "-" };

test("random passwords contain the exact requested counts, including zero and full-length counts", () => {
  for (const [length, digits, symbols] of [[1, 0, 0], [24, 4, 3], [12, 5, 7], [16, 16, 0], [128, 0, 128]]) {
    const password = generatePassword({ mode: "random", length, digits, symbols });
    assert.equal(password.length, length);
    assert.match(password, /^[!-~]+$/);
    assert.equal(password.replace(/\D/g, "").length, digits);
    assert.equal(password.replace(/[a-zA-Z0-9]/g, "").length, symbols);
    assert.equal(password.replace(/[^a-zA-Z]/g, "").length, length - digits - symbols);
  }
});

test("random entropy counts both character choices and distinct arrangements", () => {
  // Five positions allow 10 pairs of digit positions and 3 remaining symbol positions.
  const settings = { ...random, length: 5, digits: 2, symbols: 1 };
  const possibilities = 10n * 3n * 10n ** 2n * 32n * 52n ** 2n;
  assert.equal(passwordPossibilities(settings), possibilities);
  assert.equal(passwordEntropy(settings), Math.floor(Math.log2(Number(possibilities))));
  assert.equal(passwordEntropy({ ...random, digits: 0, symbols: 0 }), Math.floor(24 * Math.log2(52)));
  assert.equal(passwordEntropy({ ...random, digits: 24, symbols: 0 }), Math.floor(24 * Math.log2(10)));
  assert.equal(passwordEntropy({ ...random, length: 128, digits: 0, symbols: 128 }), 640);
});

test("the allowed symbol set controls both output and entropy", () => {
  assert.equal(SYMBOLS.length, 32);
  assert.equal(new Set(SYMBOLS).size, 32);
  assert.doesNotMatch(SYMBOLS, /[A-Za-z0-9\s]/);
  const onlySymbols = { ...random, digits: 0, symbols: 24, allowedSymbols: "!" };
  assert.equal(generatePassword(onlySymbols), "!".repeat(24));
  assert.equal(passwordPossibilities(onlySymbols), 1n);
  assert.equal(passwordEntropy(onlySymbols), 0);
  const pair = { ...onlySymbols, allowedSymbols: "<&" };
  assert.match(generatePassword(pair), /^[<&]{24}$/);
  assert.equal(passwordEntropy(pair), 24);
  const noSymbols = { ...random, allowedSymbols: "", symbols: 0 };
  assert.match(generatePassword(noSymbols), /^[A-Za-z0-9]{24}$/);
  assert.equal(passwordEntropy(noSymbols), passwordEntropy({ ...random, symbols: 0 }));
});

test("the generator's AgileWords list has 18,325 unique lowercase words", () => {
  assert.equal(AGILE_WORDS.length, 18325);
  assert.equal(new Set(AGILE_WORDS).size, AGILE_WORDS.length);
  assert.ok(AGILE_WORDS.every(word => /^[a-z]{3,8}$/.test(word)));
});

test("lowercase passwords use the requested number of dictionary words", () => {
  const dictionary = new Set(AGILE_WORDS);
  for (const [words, separator] of [[1, "-"], [6, " "], [8, "."], [24, "_"]]) {
    const settings = { ...memorable, words, separator };
    const parts = generatePassword(settings).split(separator);
    assert.equal(parts.length, words);
    for (const word of parts) assert.ok(dictionary.has(word));
    assert.equal(passwordEntropy(settings), Math.floor(Math.log2(18325) * words));
  }
});

test("mixed case independently chooses uppercase or lowercase for each whole word", (t) => {
  const options = { ...memorable, words: 2, wordCase: "mixed", separator: "random", allowedSymbols: "!@" };
  const draws = [];
  t.mock.method(crypto, "getRandomValues", values => {
    assert.ok(draws.length, "Unexpected random draw");
    return values.fill(draws.shift());
  });
  for (const [first, second, expected] of [
    [0, 1, "aardvark@ABACI"], [1, 0, "AARDVARK@abaci"],
    [0, 0, "aardvark@abaci"], [1, 1, "AARDVARK@ABACI"],
  ]) {
    draws.push(0, 1, 1, first, second);
    assert.equal(generatePassword(options), expected);
    assert.equal(draws.length, 0);
  }
});

test("mixed case adds one bit per word with fixed or random separators", () => {
  for (const words of [1, 6, 24]) {
    for (const separator of ["-", "random"]) {
      const options = { ...memorable, words, separator, allowedSymbols: "@#!" };
      assert.equal(passwordEntropy({ ...options, wordCase: "mixed" }), passwordEntropy(options) + words);
    }
  }
});

test("memorable counts include case choices per word and symbol choices per gap", () => {
  const lower = { ...memorable, words: 5 };
  const mixed = { ...lower, wordCase: "mixed" };
  const gaps = { ...mixed, separator: "random", allowedSymbols: "#!@" };
  assert.equal(passwordPossibilities(lower), 18_325n ** 5n);
  assert.equal(passwordPossibilities(mixed), (18_325n * 2n) ** 5n);
  assert.equal(passwordPossibilities(gaps), (18_325n * 2n) ** 5n * 3n ** 4n);
  assert.equal(passwordPossibilities({ ...gaps, words: 1, allowedSymbols: "" }), 36_650n);
});

test("each random word separator comes from the allowed symbols and adds entropy", () => {
  const options = { ...memorable, words: 8, separator: "random", allowedSymbols: "!$#@" };
  assert.match(generatePassword(options), /^[a-z]+(?:[!$#@][a-z]+){7}$/);
  assert.equal(passwordEntropy(options), 127);
  assert.equal(passwordEntropy({ ...options, allowedSymbols: "!" }), 113);
  assert.equal(passwordEntropy({ ...options, words: 1, allowedSymbols: "" }), 14);
  assert.equal(passwordEntropy({ ...options, allowedSymbols: SYMBOLS }), 148);
});

test("a fresh random draw selects the symbol in each gap", (t) => {
  let draw = 0;
  t.mock.method(crypto, "getRandomValues", values => {
    for (let index = 0; index < values.length; index++) values[index] = draw++;
    return values;
  });
  const phrase = generatePassword({ ...memorable, words: 4, separator: "random", allowedSymbols: "@#$%" });
  assert.equal(new Set(phrase.replace(/[a-z]/g, "")).size, 3);
});

test("generation and entropy reject invalid or impossible settings", () => {
  for (const settings of [
    { ...random, mode: "unknown" }, { ...random, length: 0 }, { ...random, length: 129 },
    { ...random, digits: -1 }, { ...random, symbols: 1.5 }, { ...random, length: 7 },
    { ...random, allowedSymbols: "" }, { ...random, allowedSymbols: "!!" },
    { ...random, allowedSymbols: "a" }, { ...random, allowedSymbols: "3" },
    { ...memorable, words: 0 }, { ...memorable, words: 25 }, { ...memorable, words: 2.5 },
    { ...memorable, wordCase: "upper" }, { ...memorable, separator: "abc" },
    { ...memorable, separator: "random", allowedSymbols: "" },
  ]) {
    assert.throws(() => generatePassword(settings));
    assert.throws(() => passwordPossibilities(settings));
    assert.throws(() => passwordEntropy(settings));
  }
});
