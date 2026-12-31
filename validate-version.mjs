import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";

function run(command) {
  return execSync(command, { encoding: "utf8" }).trim();
}

function fail(message) {
  console.error(message);
  process.exit(1);
}

run("VERSION_ASSUME_CLEAN=true npm run build:pages");

const headSha = run("git rev-parse HEAD");
let version;

try {
  version = JSON.parse(readFileSync("./dist/version.json", "utf8"));
} catch {
  fail("version.json was not generated as valid JSON.");
}

if (version.fullSha !== headSha || version.shortSha !== headSha.slice(0, 7)) {
  fail("version.json was not generated for the current commit.");
}

if (version.dirty !== false || !version.displayVersion.endsWith(version.shortSha)) {
  fail("version.json does not contain clean commit version metadata.");
}

const { default: generatorVersion } = await import("./dist/version-data.js");
assert.deepEqual(generatorVersion, version, "The password generator and main app must use the same build metadata.");
for (const [file, asset] of [
  ["index.html", "app.js"],
  ["app.js", "build-version.js"],
  ["password.html", "password.css"],
  ["password.html", "password-page.js"],
  ["password-page.js", "password-actions.js"],
  ["build-version.js", "version-data.js"],
]) {
  const source = readFileSync(`dist/${file}`, "utf8");
  assert.ok(source.includes(`${asset}?v=${headSha}`), `${file} must request this release of ${asset}`);
}
console.log("Version metadata generated correctly for both pages.");
