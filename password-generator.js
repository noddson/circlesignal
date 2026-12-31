import { randomIndex } from "./random.js";
import { wholeEntropyBits } from "./strength.js";
import { AGILE_WORDS } from "./vendor/agile-words.js";

export const WORD_COUNT = AGILE_WORDS.length;

const LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
export const SYMBOLS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

function validateSymbols(allowedSymbols, count) {
  if (typeof allowedSymbols !== "string" || allowedSymbols.length > SYMBOLS.length
    || new Set(allowedSymbols).size !== allowedSymbols.length
    || [...allowedSymbols].some((symbol) => !SYMBOLS.includes(symbol))) {
    throw new RangeError("Choose distinct punctuation marks from the symbol list.");
  }
  if (count > 0 && !allowedSymbols.length) {
    throw new RangeError("Select at least one allowed symbol.");
  }
}

export function validatePasswordOptions({ mode, length, digits, symbols, allowedSymbols = SYMBOLS, words, wordCase, separator }) {
  if (mode === "memorable") {
    if (!Number.isInteger(words) || words < 1 || words > 24) {
      throw new RangeError("Choose a whole number of words from 1 to 24.");
    }
    if (!["lower", "mixed"].includes(wordCase) || !["random", " ", "-", ".", "_"].includes(separator)) {
      throw new RangeError("Choose a word case and separator.");
    }
    validateSymbols(allowedSymbols, separator === "random" ? words - 1 : 0);
    return;
  }
  if (mode !== "random") throw new RangeError("Choose a password type.");
  if (!Number.isInteger(length) || length < 1 || length > 128) {
    throw new RangeError("Choose a whole number of characters from 1 to 128.");
  }
  if (!Number.isInteger(digits) || !Number.isInteger(symbols) || digits < 0 || symbols < 0) {
    throw new RangeError("Enter whole numbers of digits and symbols, starting at zero.");
  }
  if (digits + symbols > length) {
    throw new RangeError("Digits and symbols together can’t exceed the total length.");
  }
  validateSymbols(allowedSymbols, symbols);
}

function sample(pool, count) {
  return Array.from({ length: count }, () => pool[randomIndex(pool.length)]);
}

export function generatePassword(options) {
  validatePasswordOptions(options);
  const { allowedSymbols = SYMBOLS } = options;
  if (options.mode === "memorable") {
    const words = sample(AGILE_WORDS, options.words);
    const separators = options.separator === "random"
      ? sample(allowedSymbols, words.length - 1)
      : Array(words.length - 1).fill(options.separator);
    return words.map((word, index) => {
      const uppercase = options.wordCase === "mixed" && randomIndex(2) === 1;
      return (uppercase ? word.toUpperCase() : word) + (separators[index] ?? "");
    }).join("");
  }

  const { length, digits, symbols } = options;
  const characters = [
    ...sample(LETTERS, length - digits - symbols),
    ...sample(DIGITS, digits),
    ...sample(allowedSymbols, symbols),
  ];
  // Fisher–Yates makes every placement of the requested counts equally likely.
  for (let i = characters.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [characters[i], characters[j]] = [characters[j], characters[i]];
  }
  return characters.join("");
}

function combinations(n, k) {
  let count = 1n;
  for (let i = 1; i <= k; i++) {
    count = count * BigInt(n - i + 1) / BigInt(i);
  }
  return count;
}

export function passwordPossibilities(options) {
  validatePasswordOptions(options);
  const { allowedSymbols = SYMBOLS } = options;
  if (options.mode === "memorable") {
    const choices = options.separator === "random" ? allowedSymbols.length : 1;
    const casesPerWord = options.wordCase === "mixed" ? 2 : 1;
    return BigInt(WORD_COUNT * casesPerWord) ** BigInt(options.words)
      * BigInt(choices) ** BigInt(options.words - 1);
  }

  const { length, digits, symbols } = options;
  const placements = combinations(length, digits) * combinations(length - digits, symbols);
  return placements
    * BigInt(DIGITS.length) ** BigInt(digits)
    * BigInt(allowedSymbols.length) ** BigInt(symbols)
    * BigInt(LETTERS.length) ** BigInt(length - digits - symbols);
}

export function passwordEntropy(options) {
  return wholeEntropyBits(passwordPossibilities(options));
}
