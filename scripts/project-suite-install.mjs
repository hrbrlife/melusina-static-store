// Project the shared catalog into a disposable Alpha frontend. The development
// checkout owns its installation policy, endpoint selection and signed icon map.
import { cpSync, readdirSync, readFileSync, writeFileSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const [, , target, flag] = process.argv;
if (!target || (flag && flag !== "--write")) {
  throw new Error("Usage: node scripts/project-suite-install.mjs DEVELOPMENT_UI [--write]");
}
const src = realpathSync(fileURLToPath(new URL("../src", import.meta.url)));
const dest = realpathSync(resolve(target, "src"));
assert.notEqual(src, dest);
const read = (dir, file) => readFileSync(resolve(dir, file), "utf8");
assert.match(read(dest, "installation-policy.js"), /const DEVELOPMENT_EDITION = true;/);
assert.equal(read(dest, "alpha-install.js"), read(src, "alpha-install.js"), "Unexpected install destinations");
const installHandler = dir => {
  const match = read(dir, "main.jsx").match(/  const onInstall = useCallback\([\s\S]*?\n  \}, \[\]\);/);
  assert.ok(match, "Unknown individual install handler");
  return match[0];
};
assert.equal(installHandler(dest), installHandler(src), "Preserve the development install handler");

// Copy complete UI modules together. Splicing JSX by class name left stale
// plan panels and failed whenever the surrounding layout changed.
for (const name of ["bureau-suite.mjs", "suite-install.mjs", "market-navigation.mjs",
    "market-theme.mjs", "display-categories.js", "price.jsx", "price-summary.mjs",
    "account-pricing.mjs", "app-notice.mjs", "workspace.svg", "market.css", "main.jsx",
    "Tour.jsx", "tour.css", "tour-scenes.json"]) {
  const shared = read(src, name);
  if (flag === "--write") writeFileSync(resolve(dest, name), shared);
  assert.equal(read(dest, name), shared, name);
}
console.log("Suite install controls and catalog match the release source.");

// Publish the exact local images referenced by the trusted tour manifest.
const media = resolve(src, "../public/assets/tours");
const destination = resolve(dest, "../public/assets/tours");
if (flag === "--write") cpSync(media, destination, { recursive: true });
for (const name of readdirSync(media)) {
  assert.match(name, /^[a-z0-9-]+(?:[.][a-z0-9-]+)*[.]webp$/);
  assert.deepEqual(readFileSync(resolve(media,name)),readFileSync(resolve(destination,name)),name);
}
for (const name of ["pearl-bay.svg", "ailagoon.svg"]) {
  const logo = "../public/icons/" + name;
  if (flag === "--write") writeFileSync(resolve(dest,logo), read(src,logo));
  assert.equal(read(dest,logo),read(src,logo));
}
