import { validatePasswordOptions } from "./password-generator.js";

const STORAGE_KEY = "circle-signal-password-settings";

// Only these settings may cross the storage boundary, never the generated password.
function preferences(mode, value) {
  if (typeof value?.allowedSymbols !== "string") return null;
  const { length, digits, symbols, words, wordCase, separator, allowedSymbols } = value;
  const options = mode === "random"
    ? { mode, length, digits, symbols, allowedSymbols }
    : { mode, words, wordCase, separator, allowedSymbols };
  try {
    validatePasswordOptions(options);
    return options;
  } catch {
    return null;
  }
}

export function readPasswordSettings(storage) {
  let saved;
  try {
    saved = JSON.parse((storage ?? globalThis.localStorage).getItem(STORAGE_KEY));
  } catch { /* Use the page defaults if storage is blocked or unreadable. */ }
  const random = preferences("random", saved?.random);
  const memorable = preferences("memorable", saved?.memorable);
  const mode = saved?.mode === "memorable" && memorable ? "memorable" : "random";
  return { mode, random, memorable };
}

export function writePasswordSettings(options, storage) {
  const next = preferences(options.mode, options);
  if (!next) return;
  // Preserve the other mode's latest preferences, including changes made in another tab.
  const settings = readPasswordSettings(storage);
  settings.mode = next.mode;
  settings[next.mode] = next;
  try {
    (storage ?? globalThis.localStorage).setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch { /* Settings still work in this tab if the browser blocks storage. */ }
}
