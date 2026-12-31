import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { bindPasswordActions, isAppleDevice } from "./password-actions.js";

test("Apple devices include desktop-mode iPads and exclude other WebKit user agents", () => {
  for (const platform of ["MacIntel", "iPhone", "iPad", "iPod"]) {
    assert.equal(isAppleDevice({ platform }), true);
  }
  assert.ok(isAppleDevice({ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Mobile/15E148" }));
  assert.ok(isAppleDevice({ userAgentData: { platform: "macOS" } }));
  for (const platform of ["Android", "Windows", "Linux", "Chrome OS"]) {
    assert.equal(isAppleDevice({ userAgentData: { platform } }), false);
  }
  assert.equal(isAppleDevice({ userAgent: "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36" }), false);
  assert.equal(isAppleDevice({}), false);
});

function memoryStorage() {
  const data = new Map();
  return {
    getItem: key => data.get(key) ?? null,
    setItem: (key, value) => data.set(key, value),
    removeItem: key => data.delete(key),
  };
}

function setup(platform = "MacIntel", localStorage = memoryStorage()) {
  const html = readFileSync("password.html", "utf8");
  const href = html.match(/id="shortcut-retry" href="([^"]+)"/)[1];
  const control = () => ({
    addEventListener(event, handler) { this[event] = () => handler({ currentTarget: this }); },
  });
  const copy = { ...control(), querySelector: () => copy.label, label: {} };
  const apple = { ...control(), hidden: true };
  const retry = { href };
  const row = { hidden: true };
  const toggle = control();
  const done = control();
  const dialog = {
    ...control(), open: false,
    showModal() { this.open = true; },
    close() { this.open = false; },
  };
  const failure = {};
  const elements = {
    "#apple-passwords": apple, "#copy": copy, "#status": {}, "#copy-help": failure,
    "#apple-setup-row": row, "#apple-setup": toggle, "#apple-setup-confirm": done,
    "#apple-setup-dialog": dialog, "#shortcut-retry": retry, ".result": { classList: { toggle() {} } },
  };
  const calls = [];
  const clipboard = { writeText: async value => calls.push(value) };
  const location = { assign: url => calls.push(url) };
  const document = { querySelector: selector => elements[selector] };
  const reset = bindPasswordActions({ document, navigator: { platform, clipboard }, location, localStorage }, () => "example&?#");
  reset();
  function setToggle(on) {
    toggle.checked = on;
    toggle.change();
  }
  function enable() {
    setToggle(true);
    done.click();
  }
  return { copy, apple, retry, failure, clipboard, location, calls, reset, row, toggle, dialog, done, setToggle, enable };
}

test("only Done enables the Apple action and switching off clears the saved preference", () => {
  const storage = memoryStorage();
  const { row, apple, toggle, dialog, done, setToggle, calls } = setup("iPhone", storage);
  assert.equal(row.hidden, false);
  assert.ok(!toggle.checked && apple.hidden && apple.disabled);
  setToggle(true);
  assert.ok(dialog.open && apple.hidden);
  dialog.cancel();
  dialog.close();
  assert.ok(!toggle.checked && apple.hidden);
  assert.ok(setup("iPhone", storage).apple.hidden);
  setToggle(true);
  done.click();
  assert.ok(!dialog.open && toggle.checked && !apple.hidden && !apple.disabled);
  assert.deepEqual(calls, []);

  const reopened = setup("iPhone", storage);
  assert.ok(reopened.toggle.checked && !reopened.apple.hidden && !reopened.dialog.open);
  const windows = setup("Win32", storage);
  assert.ok(windows.row.hidden && windows.apple.hidden);
  reopened.setToggle(false);
  assert.ok(reopened.apple.hidden && reopened.apple.disabled);
  assert.ok(setup("iPhone", storage).apple.hidden);
});

test("Apple setup works in memory if browser storage is unavailable", () => {
  const { apple, enable, setToggle } = setup("MacIntel", null);
  assert.ok(apple.hidden);
  enable();
  assert.equal(apple.hidden, false);
  setToggle(false);
  assert.ok(apple.hidden);
});

test("only a completed Apple copy launches Open Passwords with no password input", async () => {
  const { apple, clipboard, calls, retry, enable, setToggle } = setup();
  enable();
  assert.equal(apple.hidden, false);
  let finish;
  clipboard.writeText = value => new Promise(resolve => { calls.push(value); finish = resolve; });
  const pending = apple.click();
  assert.deepEqual(calls, ["example&?#"]);
  finish();
  await pending;
  assert.deepEqual(calls, ["example&?#", "shortcuts://run-shortcut?name=Open%20Passwords"]);
  assert.equal(retry.hidden, false);
  setToggle(false);
  assert.ok(apple.hidden && retry.hidden);
});

test("ordinary copy stays local and non-Apple devices have no shortcut handler", async () => {
  const { apple, copy, calls, reset } = setup("Win32");
  assert.ok(apple.hidden && apple.disabled && !apple.click);
  await copy.click();
  assert.deepEqual(calls, ["example&?#"]);
  assert.equal(copy.label.textContent, "Copied!");
  reset();
});

test("failed and outdated copies never launch Shortcuts", async () => {
  const { apple, clipboard, calls, setToggle, failure, retry, enable } = setup();
  enable();
  clipboard.writeText = async () => { throw new Error("Denied"); };
  await apple.click();
  assert.equal(failure.hidden, false);
  clipboard.writeText = async () => {};
  const pending = apple.click();
  setToggle(false);
  await pending;
  assert.deepEqual(calls, []);
  assert.ok(failure.hidden && retry.hidden);
});

test("a blocked app launch keeps a manual retry available", async () => {
  const { apple, location, retry, failure, reset, enable } = setup();
  enable();
  location.assign = () => { throw new Error("Navigation blocked"); };
  await apple.click();
  assert.equal(retry.hidden, false);
  assert.ok(failure.hidden);
  reset();
  assert.ok(retry.hidden);
});
