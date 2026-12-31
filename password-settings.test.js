import assert from "node:assert/strict";
import test from "node:test";
import { readPasswordSettings, writePasswordSettings } from "./password-settings.js";

const random = { mode: "random", length: 32, digits: 7, symbols: 3, allowedSymbols: "!@" };
const memorable = { mode: "memorable", words: 6, wordCase: "mixed", separator: "random", allowedSymbols: "#&" };
const defaults = { mode: "random", random: null, memorable: null };

function memoryStorage(value = null) {
  return { getItem: () => value, setItem: (_, next) => { value = next; } };
}

test("only the selected mode and each mode's settings persist", () => {
  const storage = memoryStorage();
  assert.deepEqual(readPasswordSettings(storage), defaults);
  writePasswordSettings({ ...random, password: "do not save", extra: true }, storage);
  writePasswordSettings({ ...memorable, current: "do not save" }, storage);
  const expected = { mode: "memorable", random, memorable };
  assert.deepEqual(JSON.parse(storage.getItem()), expected);
  assert.deepEqual(readPasswordSettings(storage), expected);

  const letters = { ...random, digits: 0, symbols: 0, allowedSymbols: "" };
  writePasswordSettings(letters, storage);
  assert.deepEqual(readPasswordSettings(storage), { mode: "random", random: letters, memorable });
});

test("fixed separators retain the symbol selection and invalid edits preserve the last valid settings", () => {
  const storage = memoryStorage();
  const fixed = { ...memorable, wordCase: "lower", separator: " " };
  writePasswordSettings(random, storage);
  writePasswordSettings(fixed, storage);
  for (const invalid of [
    { ...random, length: 4 }, { ...random, allowedSymbols: "" },
    { ...memorable, words: NaN }, { ...memorable, wordCase: "upper" },
    { ...fixed, separator: "other" }, { ...fixed, allowedSymbols: "a" },
  ]) {
    writePasswordSettings(invalid, storage);
    assert.deepEqual(readPasswordSettings(storage), { mode: "memorable", random, memorable: fixed });
  }
});

test("unreadable settings fall back to defaults without losing a valid mode", () => {
  assert.deepEqual(readPasswordSettings(memoryStorage("{")), defaults);
  const storage = memoryStorage(JSON.stringify({
    mode: "memorable", random, memorable: { ...memorable, words: 100 },
  }));
  assert.deepEqual(readPasswordSettings(storage), { ...defaults, random });
  const blocked = {
    getItem() { throw new Error("Storage blocked"); },
    setItem() { throw new Error("Storage blocked"); },
  };
  assert.deepEqual(readPasswordSettings(blocked), defaults);
  assert.doesNotThrow(() => writePasswordSettings(memorable, blocked));
});
