import { AGILE_WORDS } from "./vendor/agile-words.js";

const ENTROPY_LEVELS = [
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

export function entropyBits(format, length) {
  if (!Number.isSafeInteger(length) || length < 1) throw new Error("Unsupported strength length.");
  if (format === "numeric") return Math.floor(length * Math.log2(10));
  if (format === "base32") return length * 5;
  if (format === "words") return Math.floor(length * Math.log2(AGILE_WORDS.length));
  throw new Error("Unsupported strength format.");
}

export function entropyClassification(bits) {
  if (!Number.isSafeInteger(bits) || bits < 0) throw new Error("Unsupported entropy strength.");
  return ENTROPY_LEVELS.find(([minimum]) => bits >= minimum)?.[1] || "Very Weak";
}

export function strengthOptionLabel(format, length) {
  const unit = format === "words" ? "words" : "characters";
  return `${length} ${unit} · ${entropyBits(format, length)} bits`;
}

const GUESSES_PER_SECOND = 20_000_000_000;

export function wholeEntropyBits(possibilities) {
  if (typeof possibilities !== "bigint" || possibilities < 1n) throw new RangeError("Expected a positive possibility count.");
  // The binary length gives floor(log2) without rounding a large integer first.
  return possibilities.toString(2).length - 1;
}

function durationIn(value, unit) {
  const number = value.toLocaleString("en-US", { maximumFractionDigits: value < 10 ? 2 : value < 100 ? 1 : 0 });
  return `${number} ${unit}${number === "1" ? "" : "s"}`;
}

function formatDuration(seconds) {
  if (seconds < 1) return "under 1 second";
  if (seconds < 60) return durationIn(seconds, "second");
  if (seconds < 3600) return durationIn(seconds / 60, "minute");
  if (seconds < 86_400) return durationIn(seconds / 3600, "hour");
  if (seconds < 31_557_600) return durationIn(seconds / 86_400, "day");
  const years = seconds / 31_557_600;
  if (years >= 1e15) {
    const [coefficient, exponent] = years.toExponential(2).split("e+");
    const power = exponent.replace(/\d/g, digit => "⁰¹²³⁴⁵⁶⁷⁸⁹"[digit]);
    return `${coefficient} × 10${power} years`;
  }
  if (years >= 1000) {
    const number = years.toLocaleString("en-US", {
      notation: years < 1_000_000 ? "standard" : "compact",
      compactDisplay: "long",
      maximumSignificantDigits: 3,
      useGrouping: false,
    });
    return `${number} years`;
  }
  return durationIn(years, "year");
}

export function strengthSummary(possibilities) {
  const bits = wholeEntropyBits(possibilities);
  const seconds = Number(possibilities) / GUESSES_PER_SECOND;
  return {
    bits,
    label: entropyClassification(bits),
    rate: `${GUESSES_PER_SECOND / 1e9} billion`,
    average: formatDuration(seconds / 2),
    exhaustive: formatDuration(seconds),
  };
}
