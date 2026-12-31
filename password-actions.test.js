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

function setup(platform = "MacIntel") {
  const html = readFileSync("password.html", "utf8");
  const href = html.match(/id="shortcut-retry" href="([^"]+)"/)[1];
  const button = () => ({
    addEventListener(event, handler) { this[event] = () => handler({ currentTarget: this }); },
  });
  const copy = { ...button(), querySelector: () => copy.label, label: {} };
  const apple = { ...button(), hidden: true };
  const retry = {};
  const failure = {};
  const elements = {
    "#apple-passwords": apple, "#copy": copy, "#status": {}, "#copy-help": failure,
    "#shortcut-help": retry, "#shortcut-retry": { href }, ".result": { classList: new Set() },
  };
  const calls = [];
  const clipboard = { writeText: async value => calls.push(value) };
  const location = { assign: url => calls.push(url) };
  const reset = bindPasswordActions({
    document: { querySelector: selector => elements[selector] },
    navigator: { platform, clipboard }, location,
  }, () => "example&?#");
  reset();
  return { copy, apple, retry, failure, clipboard, location, calls, reset };
}

test("only a completed Apple copy launches Open Passwords with no password input", async () => {
  const { apple, clipboard, calls, retry } = setup();
  assert.equal(apple.hidden, false);
  let finish;
  clipboard.writeText = value => new Promise(resolve => { calls.push(value); finish = resolve; });
  const pending = apple.click();
  assert.deepEqual(calls, ["example&?#"]);
  finish();
  await pending;
  assert.deepEqual(calls, ["example&?#", "shortcuts://run-shortcut?name=Open%20Passwords"]);
  assert.equal(retry.hidden, false);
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
  const { apple, clipboard, calls, reset, failure, retry } = setup();
  clipboard.writeText = async () => { throw new Error("Denied"); };
  await apple.click();
  assert.equal(failure.hidden, false);
  clipboard.writeText = async () => {};
  const pending = apple.click();
  reset();
  await pending;
  assert.deepEqual(calls, []);
  assert.ok(failure.hidden && retry.hidden);
});

test("a blocked app launch keeps a manual retry available", async () => {
  const { apple, location, retry, failure, reset } = setup();
  location.assign = () => { throw new Error("Navigation blocked"); };
  await apple.click();
  assert.equal(retry.hidden, false);
  assert.ok(failure.hidden);
  reset();
  assert.ok(retry.hidden);
});
