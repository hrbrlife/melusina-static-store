#!/usr/bin/env node
// Run against an isolated Alpha build after selecting packages and before Vite.
// Without --write this is a read-only release check. It never selects releases.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, lstatSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { AILAGOON, COMS, COMPLIANCE, TOOLBOX, SUITES, suiteActionIndex, suiteMembership } from "../src/bureau-suite.mjs";

const [stage, ui, ...flags] = process.argv.slice(2);
const flag = flags.includes("--write");
const choices = flags.filter(option => option !== "--write");
const selected = choices[0] || "--bureau";
const definition = SUITES.find(entry => selected === "--" + entry.id);
if (!stage || !ui || choices.length > 1 || !definition) {
  throw new Error("Usage: node scripts/project-bureau-suite.mjs STAGE DEVELOPMENT_UI " +
    "[--bureau|--robofolio|--mipropti|--hrbock|--keesbuch|--ailagoon|--coms|--compliance|--toolbox] [--write]");
}
const configPath = join(stage, "config.json");
const catalogPath = join(stage, "apps/index.json");
const mapPath = join(ui, "src/app-icon-map.js");
const json = path => JSON.parse(readFileSync(path, "utf8"));
const config = json(configPath), catalog = json(catalogPath);
const extractor = fileURLToPath(new URL("./audit-spk-icon.cjs", import.meta.url));
const family = definition.apps;
let iconMap = readFileSync(mapPath, "utf8");
assert.equal(config.profile, "melusina-remote-development-v1");
assert.ok(iconMap.startsWith("// Generated from the verified low-security native package manifests."),
  "Use the generated development map. The governed icon lock is managed separately.");

const members = Object.entries(family).map(([id, appId]) => ({ id, appId, actionIndex: suiteActionIndex(appId) }));
for (const doc of [config, catalog]) {
  const { id, name } = definition;
  if (flag) {
    const suites = doc.suites ??= [];
    const index = suites.findIndex(suite => suite.id === id);
    suites[index < 0 ? suites.length : index] = { id, name, members };
  }
  assert.deepEqual(suiteMembership(doc.suites, doc.apps)[id], Object.values(family));
}

// Some packages are large and use different artwork formats. Read their verified
// manifest without loading a decompressed application archive into the JS heap.
function memberArt(spk, appId, format, variant) {
  const temp = mkdtempSync(join(tmpdir(), "suite-art-"));
  try {
    const dir = join(temp, "app");
    assert.equal(execFileSync("spk", ["unpack", spk, dir], { encoding: "utf8" }).trim(), appId);
    const manifest = join(dir, "sandstorm-manifest");
    assert.ok(lstatSync(manifest).isFile());
    return execFileSync(process.execPath, [extractor, "--member", String(suiteActionIndex(appId)),
      format, variant], { input: readFileSync(manifest) });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

const assets = new Map(), hashes = new Set();
for (const { id, appId } of members) {
  const row = config.apps.find(a => a.appId === appId);
  const card = catalog.apps.find(a => a.appId === appId);
  assert.equal(config.apps.filter(a => a.appId === appId).length, 1);
  assert.equal(catalog.apps.filter(a => a.appId === appId).length, 1);
  assert.ok(!card.appStallOnly && !row.appStallOnly && !card.dev && !row.dev);
  for (const key of ["packageId", "sha256", "sizeBytes", "version", "versionNumber", "packageUrl"]) {
    assert.equal(card[key], row[key], id + " mismatched " + key);
  }
  assert.match(row.packageId, /^[0-9a-f]{32}$/);
  assert.equal(row.packageUrl, config.storeOrigin + "/packages/" + row.packageId);
  const spk = join(stage, "packages", row.packageId);
  assert.equal(statSync(spk).size, row.sizeBytes);
  const digest = createHash("sha256");
  for await (const chunk of createReadStream(spk)) digest.update(chunk);
  assert.equal(digest.digest("hex"), row.sha256);
  assert.equal(row.sha256.slice(0, 32), row.packageId);
  const verified = execFileSync("spk", ["verify", spk], { encoding: "utf8" });
  assert.equal(verified.match(/"appId"\s*:\s*"([^"]+)"/)?.[1], appId);
  assert.equal(verified.match(/"packageId"\s*:\s*"([^"]+)"/)?.[1], row.packageId);
  assert.equal(Number(verified.match(/"version"\s*:\s*(\d+)/)?.[1]), row.versionNumber);
  assert.equal(verified.match(/"marketingVersion"\s*:\s*\{\s*"defaultText"\s*:\s*"([^"]+)"/)?.[1], row.version);
  if (selected !== "--bureau") {
    assert.equal(card.name, row.name);
    assert.equal(verified.match(/"title"\s*:\s*\{\s*"defaultText"\s*:\s*"([^"]+)"/)?.[1], row.name);
  }
  if (selected === "--robofolio") {
    const title = { contacts: "Robofolio Contacts", cal: "Robofolio Cal",
      secrets: "Robofolio Secrets", robovous: "RoboVous", concept: "Concept" }[id];
    assert.equal(card.name, title);
    assert.equal(row.name, title);
  }
  const svg = [AILAGOON.jinn, COMPLIANCE.creeper, COMPLIANCE.opensanctions].includes(appId);
  const format = svg ? "svg" : "png";
  const small = appId === COMS.teleport || appId === TOOLBOX.vintage;
  const bytes = [AILAGOON, COMS, COMPLIANCE, TOOLBOX].includes(family)
    ? memberArt(spk, appId, format, small ? "dpi1x" : "dpi2x")
    : execFileSync("bash", ["-o", "pipefail", "-c",
      'tail -c +9 -- "$1" | xz -dc | "$2" "$3" --extract appGrid png dpi2x',
      "extract", spk, process.execPath, extractor]);
  const path = "/icons/apps/" + appId + "." + format;
  if (svg) {
    // Existing reviewed SVGs may be verified but never replaced automatically.
    assert.ok(bytes.equals(readFileSync(join(ui, "public", path))), id + " SVG requires review");
  } else {
    assert.equal(bytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    assert.equal(bytes.readUInt32BE(16), small ? 128 : 256);
    assert.equal(bytes.readUInt32BE(20), small ? 128 : 256);
  }
  hashes.add(createHash("sha256").update(bytes).digest("hex"));
  const entry = '"' + appId + '": "' + path + '"';
  const pattern = new RegExp('"' + appId + '": "/icons/apps/' + appId + '[.](png|svg)"', "g");
  if (flag && !iconMap.includes('"' + appId + '"')) {
    const start = "export const APP_ICON_PATHS = Object.freeze({";
    assert.ok(iconMap.includes(start));
    iconMap = iconMap.replace(start, start + "\n  " + entry + ",");
  }
  assert.equal(iconMap.match(pattern)?.length, 1, "Missing or duplicate member in development icon map");
  if (flag) iconMap = iconMap.replace(pattern, entry);
  assert.ok(iconMap.includes(entry));
  assets.set(join(ui, "public", path), bytes);
  console.log(id, row.version, row.packageId);
}
assert.equal(hashes.size, members.length, "Each member needs a distinct icon");
const logo = readFileSync(new URL("../public/icons" + definition.icon, import.meta.url));
assets.set(join(ui, "public/icons", definition.icon), logo);
if (flag) {
  for (const [file, bytes] of assets) writeFileSync(file, bytes);
  writeFileSync(mapPath, iconMap);
  for (const [file, doc] of [[configPath, config], [catalogPath, catalog]]) {
    writeFileSync(file, JSON.stringify(doc, null, 2) + "\n");
  }
} else {
  for (const [file, bytes] of assets) assert.ok(readFileSync(file).equals(bytes), file + " differs");
}
