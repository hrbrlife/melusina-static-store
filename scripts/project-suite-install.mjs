// The Alpha development frontend has its own policy, shell origin, and
// individual-install path. Project only the suite UI onto a disposable copy.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const [, , target, flag] = process.argv;
if (!target || (flag && flag !== "--write")) {
  throw new Error("Usage: node scripts/project-suite-install.mjs DEVELOPMENT_UI [--write]");
}
const src = fileURLToPath(new URL("../src", import.meta.url));
const dest = resolve(target, "src");
assert.notEqual(src, dest);
const read = file => readFileSync(file, "utf8");
assert.match(read(resolve(dest, "installation-policy.js")), /const DEVELOPMENT_EDITION = true;/);
assert.equal(read(resolve(dest, "bureau-suite.mjs")), read(resolve(src, "bureau-suite.mjs")));
const canonical = read(resolve(src, "main.jsx"));
const file = resolve(dest, "main.jsx");
const original = read(file);
let updated = original;
const imports = 'import { openSuiteInstall, suiteSelection } from "./suite-install.mjs";';
if (!updated.includes(imports)) updated = imports + "\n" + updated;
for (const [begin, end] of [[".bureau-suite header{", ".bureau-suite header img{"],
  ["function AppSuite(", "function AppCard("]]) {
  const a = canonical.indexOf(begin), b = canonical.indexOf(end, a);
  const c = updated.indexOf(begin), d = updated.indexOf(end, c);
  assert(a >= 0 && b > a && c >= 0 && d > c);
  updated = updated.slice(0, c) + canonical.slice(a, b) + updated.slice(d);
}
const moduleText = read(resolve(src, "suite-install.mjs"));
const modulePath = resolve(dest, "suite-install.mjs");
if (flag === "--write") {
  writeFileSync(modulePath, moduleText);
  writeFileSync(file, updated);
}
assert.equal(read(file), updated);
assert.equal(read(modulePath), moduleText);
console.log("Suite install controls match the release source.");
