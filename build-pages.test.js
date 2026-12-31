import assert from "node:assert/strict";
import test from "node:test";
import { versionAssets } from "./build-pages.mjs";

const sha = "a".repeat(40);

test("Pages gives local styles and scripts release URLs without changing navigation or remote links", () => {
  const html = [
    '<link href="password.css">',
    '<script type="module" src="password-page.js"></script>',
    '<a href="./">CircleSignal</a>',
    '<a href="https://example.com/remote.js">External</a>',
  ].join("\n");
  const output = versionAssets("password.html", html, sha);
  assert.equal(output, html.replace("password.css", `password.css?v=${sha}`)
    .replace("password-page.js", `password-page.js?v=${sha}`));
});

test("each local module uses the release key even for nested, re-exported and dynamic imports", () => {
  const source = [
    'import { bindPasswordActions } from "./password-actions.js";',
    'import "./setup.js";',
    'export { randomIndex } from "./random.js";',
    'const metadata = await import("./version-data.js");',
    'const qr = await import("./vendor/qrcode.mjs");',
  ].join("\n");
  const output = versionAssets("password-page.js", source, sha);
  assert.equal(output, source.replaceAll('js"', `js?v=${sha}"`));
  assert.equal(versionAssets("password-page.js", output, sha), output);
  assert.doesNotMatch(versionAssets("password-page.js", source, "b".repeat(40)), new RegExp(sha));
});
