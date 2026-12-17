import test from "node:test";
import assert from "node:assert/strict";
import { assessVaultPassword, generateVaultRecoveryCode, isGeneratedVaultRecoveryCode } from "./vault-password.js";

test("new recovery codes encode 256 random bits and legacy recovery codes still validate", () => {
  const code = generateVaultRecoveryCode(new Uint8Array(32).fill(255));
  assert.equal(code, `CSVR-${"ZZZZ-".repeat(12)}ZZZG`);
  assert.equal(isGeneratedVaultRecoveryCode(code), true);
  assert.equal(isGeneratedVaultRecoveryCode("CSVR-000G-40R4-0M30-E209-185G-R38E-1W81-24GK"), true);
  assert.equal(isGeneratedVaultRecoveryCode(`${code.slice(0, -1)}A`), false);
  assert.equal(assessVaultPassword(code).label, "Excellent");
});

test("user-chosen recovery passwords require length but not composition", () => {
  assert.match(assessVaultPassword("seven7").problem, /8/);
  assert.equal(assessVaultPassword("8charsok").acceptable, true);
  assert.equal(assessVaultPassword("8charsok").label, "Weak");
  assert.equal(assessVaultPassword("orchid lantern meadow riverstone").acceptable, true);
  assert.equal(assessVaultPassword("alllowercasebutlongandunique").acceptable, true);
});

test("common, predictable, sequential, and repeated passwords remain a warned user choice", () => {
  for (const password of ["Password123!!!!", "P@ssw0rd1234567", "CircleSignal2026!!!", "recovery-password-123", "abcabcabcabcabc", "0123456789012345", "password password password password password"]) {
    const assessment = assessVaultPassword(password);
    assert.equal(assessment.acceptable, true, password);
    assert.equal(assessment.label, "Weak", password);
    assert.match(assessment.warning, /allowed|easier to compromise/i, password);
  }
});

test("Good passwords are accepted with a warning and longer values rate higher", () => {
  const good = assessVaultPassword("moss-cabin-47-owl");
  assert.equal(good.label, "Good");
  assert.equal(good.acceptable, true);
  assert.match(good.warning, /Strong or Excellent/);
  assert.equal(assessVaultPassword("moss cabin zephyr violet").label, "Strong");
  assert.equal(assessVaultPassword("moss cabin zephyr violet lantern").label, "Excellent");
});
