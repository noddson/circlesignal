import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("new mutual channels default to time-based six-word codes", () => {
  const html = readFileSync("index.html", "utf8");
  assert.match(html, /<input type="radio" name="method" value="totp" checked>/);
  assert.match(html, /<option value="words" selected>Memorable words<\/option>/);
  assert.match(html, /<select id="code-length" data-default-length="6"><\/select>/);
});

test("simple mode keeps the shared responsive header width", () => {
  const html = readFileSync("index.html", "utf8");
  const styles = readFileSync("styles.css", "utf8");
  assert.match(html, /<header class="site-header simple-header">/);
  assert.match(styles, /\.simple-header\{width:100%;max-width:1180px;/);
  assert.doesNotMatch(styles, /\.simple-header\.site-header\{[^}]*width:auto/);
});

test("homepage trust labels and separators share one text element", () => {
  const html = readFileSync("index.html", "utf8");
  assert.match(html, /<div class="hero-trust">Private by design · Post-quantum-encryption ready · No account · Works offline<\/div>/);
});

test("the password generator shares the main app's responsive logo and names its local operation", () => {
  const main = readFileSync("index.html", "utf8");
  const generator = readFileSync("password.html", "utf8");
  const brand = /<picture class="brand-mark-picture">[\s\S]*?<\/picture>/;
  assert.match(generator, /href="brand-icon\.css"/);
  assert.match(generator, brand);
  const logo = html => html.match(brand)[0].replace(/>\s+</g, "><");
  assert.equal(logo(generator), logo(main));
  assert.match(generator, /class="privacy-pill"><i><\/i><span>Password generation runs on this device<\/span>/);
});

test("the main footer always shows the limitation and only the generator has a disclosure", () => {
  const footer = file => readFileSync(file, "utf8").match(/<footer\b[\s\S]*?<\/footer>/)[0];
  const main = footer("index.html");
  assert.match(main, /id="app-version"[\s\S]*class="app-footer-details"[\s\S]*Important limitation/);
  assert.doesNotMatch(main, /<details|<summary|app-footer-chevron|\bhidden\b/);

  const generator = footer("password.html");
  assert.match(generator, /<footer class="app-footer" data-collapsible>/);
  assert.match(generator, /<details id="app-footer-disclosure" class="app-footer-disclosure">/);
  assert.match(generator, /<summary class="app-footer-summary">[\s\S]*<span id="app-version"/);
  assert.match(generator, /<span class="sr-only">Important limitation and details<\/span>/);
  assert.match(generator, /<span class="app-footer-chevron" aria-hidden="true">⌄<\/span>/);
});

test("both pages share a clickable build version", () => {
  assert.match(readFileSync("app.js", "utf8"), /initializeVersionFooter\(loadBuildVersion\(/);
  assert.match(readFileSync("password-page.js", "utf8"), /initializeVersionFooter\(loadStaticBuildVersion\(/);
  const footer = readFileSync("build-version.js", "utf8");
  assert.match(footer, /link\.textContent = version\.displayVersion/);
  assert.match(footer, /link\.addEventListener\("click", \(event\) => event\.stopPropagation\(\)\)/);
  assert.match(footer, /versionElement\.replaceChildren\(label, link\)/);
});
