import { generatePassword, passwordPossibilities, SYMBOLS, WORD_COUNT } from "./password-generator.js";
import { readPasswordSettings, writePasswordSettings } from "./password-settings.js";
import { strengthSummary } from "./strength.js";

const $ = (selector) => document.querySelector(selector);
const password = $("#password");
const problem = $("#problem");
const copy = $("#copy");
const picker = $("#picker");
const counters = [...document.querySelectorAll('input[type="number"]')];
let current = "";
let copyTimer;

for (const symbol of SYMBOLS) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = symbol;
  button.setAttribute("aria-pressed", "true");
  picker.append(button);
}

const settings = readPasswordSettings();
settings.random ??= readOptions("random");
settings.memorable ??= readOptions("memorable");

function readOptions(mode) {
  const allowedSymbols = [...picker.querySelectorAll('[aria-pressed="true"]')]
    .map(button => button.textContent).join("");
  if (mode === "memorable") {
    return {
      mode, allowedSymbols, words: $("#words").valueAsNumber,
      wordCase: $('input[name="case"]:checked').value,
      separator: $("#separator").value,
    };
  }
  return {
    mode, allowedSymbols, length: $("#length").valueAsNumber,
    digits: $("#digits").valueAsNumber, symbols: $("#symbols").valueAsNumber,
  };
}

function restoreMode(mode) {
  const options = settings[mode];
  if (mode === "random") {
    $("#length").value = options.length;
    $("#digits").value = options.digits;
    $("#symbols").value = options.symbols;
  } else {
    $("#words").value = options.words;
    $(`input[name="case"][value="${options.wordCase}"]`).checked = true;
    $("#separator").value = options.separator;
  }
  for (const button of picker.children) {
    button.setAttribute("aria-pressed", options.allowedSymbols.includes(button.textContent));
  }
}

function syncControls(options) {
  const memorable = options.mode === "memorable";
  $("#random").hidden = memorable;
  $("#memorable").hidden = !memorable;
  $("#allowed").hidden = memorable && options.separator !== "random";
  $("#symbol-count").textContent = `${options.allowedSymbols.length} of ${SYMBOLS.length}`;

  for (const field of counters) {
    const slider = field.previousElementSibling;
    if (options.mode === "random" && ["digits", "symbols"].includes(field.id)) {
      const other = field.id === "digits" ? options.symbols : options.digits;
      const available = options.length - other;
      // After a length reduction, keep the sliders usable to lower either count.
      const maximum = Math.max(available, field.valueAsNumber);
      slider.max = Number.isInteger(maximum) ? Math.max(0, Math.min(128, maximum)) : 128;
    }
    slider.value = field.value || slider.min;
    const fraction = (slider.valueAsNumber - slider.min) / (slider.max - slider.min);
    slider.style.setProperty("--fill", `${(fraction || 0) * 100}%`);
    slider.disabled = slider.min === slider.max;
  }
}

function displayPassword() {
  password.replaceChildren();
  // Keep each word and its separator together when a long phrase wraps.
  let container = password;
  for (const part of current.match(/[A-Za-z]+|[0-9]+|[^A-Za-z0-9]+/g) || []) {
    const span = document.createElement("span");
    span.className = /[A-Za-z]/.test(part) ? "letters" : /[0-9]/.test(part) ? "digits" : "symbols";
    span.textContent = part;
    if (!$("#memorable").hidden && span.className === "letters") {
      container = document.createElement("span");
      container.className = "word";
      password.append(container);
    }
    container.append(span);
  }
}

function explain(options) {
  if (options.mode === "random") {
    const letters = options.length - options.digits - options.symbols;
    return `The generator fills ${letters} ${letters === 1 ? "position" : "positions"} with uppercase or lowercase letters. The estimate counts every possible arrangement of letters, digits and symbols, including the choices available at each position.`;
  }
  const separator = options.separator === "random" && options.words > 1
    ? `Each gap gets an independent choice from ${options.allowedSymbols.length} allowed symbols.`
    : "A fixed separator adds no entropy.";
  const casing = options.wordCase === "mixed"
    ? "Each word independently has a 50% chance of being uppercase, adding one bit per word."
    : "Keeping every word lowercase adds no entropy.";
  return `Each word comes from ${WORD_COUNT.toLocaleString("en-US")} AgileWords entries, adding about ${Math.log2(WORD_COUNT).toFixed(2)} bits. ${casing} ${separator}`;
}

function showStrength(options) {
  const possibilities = passwordPossibilities(options);
  const { bits, label, rate, average, exhaustive } = strengthSummary(possibilities);
  const entropy = `${bits} ${bits === 1 ? "bit" : "bits"} of entropy`;
  $("#entropy").textContent = entropy + (bits < 55 ? " · Low" : "");
  $("#signal").classList.toggle("low", bits < 55);
  $("#rating").classList.toggle("low", bits < 55);
  $("#rating-label").textContent = label;
  $("#rating-bits").textContent = entropy;
  $("#guess-rate").textContent = `${rate} guesses/sec`;
  $("#average-time").textContent = average;
  $("#exhaustive-time").textContent = exhaustive;
  // Keep groups of three digits intact when a long count wraps.
  const groups = possibilities.toLocaleString("en-US").split(",");
  $("#possibilities").replaceChildren(...groups.flatMap((group, index) =>
    index === 0 ? [group] : [",", document.createElement("wbr"), group]));
  $("#explanation").textContent = explain(options);
}

function resetCopy() {
  clearTimeout(copyTimer);
  copy.querySelector("span").textContent = "Copy password";
  $("#copy-help").hidden = true;
  $("#status").textContent = "";
}

function refresh({ remember = false } = {}) {
  const options = readOptions($('input[name="mode"]:checked').value);
  syncControls(options);
  resetCopy();
  current = "";
  try {
    showStrength(options);
    current = generatePassword(options);
    problem.hidden = true;
  } catch (error) {
    problem.textContent = error instanceof RangeError ? error.message : "Secure randomness is unavailable in this browser.";
    problem.hidden = false;
    $("#about").hidePopover?.();
  }
  $(".entropy").hidden = !current;
  password.hidden = !current;
  copy.disabled = $("#regenerate").disabled = !current;
  displayPassword();
  if (remember && current) {
    settings[options.mode] = options;
    writePasswordSettings(options);
  }
}

document.addEventListener("input", event => {
  if (event.target.type === "range") event.target.nextElementSibling.value = event.target.value;
  if (event.target.name === "mode") restoreMode(event.target.value);
  refresh({ remember: true });
});

picker.addEventListener("click", event => {
  const button = event.target.closest("button");
  if (!button) return;
  button.setAttribute("aria-pressed", button.getAttribute("aria-pressed") !== "true");
  refresh({ remember: true });
});

for (const action of [$("#all"), $("#none")]) {
  action.addEventListener("click", () => {
    for (const button of picker.children) button.setAttribute("aria-pressed", action.id === "all");
    refresh({ remember: true });
  });
}

$("#regenerate").addEventListener("click", () => {
  refresh();
  if (current) $("#status").textContent = "New password generated.";
});

copy.addEventListener("click", async () => {
  const value = current;
  if (!value) return;
  resetCopy();
  try {
    await navigator.clipboard.writeText(value);
    if (value !== current) return;
    copy.querySelector("span").textContent = "Copied!";
    $("#status").textContent = "Password copied.";
    copyTimer = setTimeout(resetCopy, 2000);
  } catch {
    if (value !== current) return;
    $("#copy-help").hidden = false;
    $("#status").textContent = $("#copy-help").textContent;
  }
});

window.addEventListener("pagehide", () => {
  current = "";
  displayPassword();
  resetCopy();
});
window.addEventListener("pageshow", event => {
  if (event.persisted) refresh();
});
$(`input[name="mode"][value="${settings.mode}"]`).checked = true;
restoreMode(settings.mode);
refresh();
