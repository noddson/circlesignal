import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const appCsp = [
  "default-src 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "script-src 'self' https://accounts.google.com",
  "connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com https://www.googleapis.com",
  "form-action 'self'",
  "upgrade-insecure-requests",
];
const passwordCsp = [
  "default-src 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "upgrade-insecure-requests",
];

test("HTML pages enforce CSP and no-referrer before loading resources", () => {
  const pages = { "index.html": appCsp, "privacy.html": appCsp, "password.html": passwordCsp };
  for (const [page, requiredCsp] of Object.entries(pages)) {
    const html = readFileSync(page, "utf8");
    const head = html.split(/<(?:link|script|style)\b/i, 1)[0];
    const csp = head.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
    assert.ok(csp, `${page} must declare CSP before resources`);
    assert.match(head, /<meta name="referrer" content="no-referrer">/);
    const directives = csp[1].split(";").map(value => value.trim());
    for (const directive of requiredCsp) assert.ok(directives.includes(directive), `${page} CSP is missing ${directive}`);
  }
});

test("the portable response-header policy includes response-only protections", () => {
  const headers = readFileSync("_headers", "utf8");
  for (const header of [
    "Content-Security-Policy:",
    "frame-ancestors 'none'",
    "Referrer-Policy: no-referrer",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "X-XSS-Protection: 0",
    "Permissions-Policy:",
    "Cross-Origin-Opener-Policy: same-origin-allow-popups",
    "Cross-Origin-Resource-Policy: same-origin",
    "Strict-Transport-Security:",
  ]) assert.ok(headers.includes(header), `_headers is missing ${header}`);
});
