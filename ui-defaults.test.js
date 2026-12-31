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

test("only the generator lets users toggle the limitation on desktop", () => {
  const generator = readFileSync("password.html", "utf8");
  const main = readFileSync("index.html", "utf8");
  const collapsible = /<footer class="app-footer" data-collapsible>/;
  assert.match(generator, collapsible);
  assert.doesNotMatch(main, collapsible);
  assert.match(generator, /<span class="sr-only">Important limitation and details<\/span>/);
  const footer = readFileSync("build-version.js", "utf8");
  assert.match(footer, /if \(!footer\.closest\("\[data-collapsible\]"\)\) keepFooterOpenOnDesktop\(footer\)/);
});

test("both pages use the shared responsive version footer", () => {
  for (const file of ["index.html", "password.html"]) {
    const html = readFileSync(file, "utf8");
    assert.match(html, /<details id="app-footer-disclosure" class="app-footer-disclosure">/);
    assert.doesNotMatch(html, /class="app-footer-disclosure" open/);
    assert.match(html, /<summary class="app-footer-summary">[\s\S]*<span id="app-version"/);
    assert.match(html, /<span class="app-footer-chevron" aria-hidden="true">⌄<\/span>/);
    assert.doesNotMatch(html, /View this version on GitHub/);
  }
  assert.match(readFileSync("app.js", "utf8"), /initializeVersionFooter\(loadBuildVersion\(/);
  assert.match(readFileSync("password-page.js", "utf8"), /initializeVersionFooter\(loadStaticBuildVersion\(/);
  const footer = readFileSync("build-version.js", "utf8");
  assert.match(footer, /matchMedia\("\(max-width: 900px\)"\)/);
  assert.match(footer, /footer\.open = !compact\.matches/);
  assert.match(footer, /link\.textContent = version\.displayVersion/);
  assert.match(footer, /link\.addEventListener\("click", \(event\) => event\.stopPropagation\(\)\)/);
  assert.match(footer, /versionElement\.replaceChildren\(label, link\)/);
  assert.match(footer, /if \(compact\.matches\) footer\.open = !footer\.open/);
});
