#!/usr/bin/env node
// Compiles one operator-approved manifest into identical Shell and Store inputs.
// Usage: node scripts/publish-prices.mjs pricing/alpha.json apps/index.json output.json
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

function units(text) {
  assert(typeof text === "string" && /^(0|[1-9]\d{0,4})(\.\d{1,3})?$/.test(text), "Use exact MLSNA decimals");
  const [whole, fraction = ""] = text.split(".");
  const n = Number(whole) * 1000 + Number(fraction.padEnd(3, "0"));
  assert(n > 0 && n <= 10000000);
  return n;
}
function count(n, max) {
  assert(Number.isSafeInteger(n) && n >= 0 && n <= max);
  return n;
}

import { receiptAppName } from "../src/bureau-suite.mjs";
import { accountPolicy } from "../src/account-pricing.mjs";

export function compile(input, index) {
  assert.equal(input.network, "synthetic");
  const apps = new Map(index.apps.map(row => [row.appId, row]));
  const seen = new Set(), offers = [];
  for (const app of input.apps) {
    const { appId, name, scope } = app;
    assert(/^[a-z0-9]{52}$/.test(appId) && !seen.has(appId));
    seen.add(appId);
    assert(apps.has(appId) && (apps.get(appId).name || apps.get(appId).title) === name, "App ID/name mismatch");
    assert(["app", "pearl"].includes(scope) && !app.tiers);
    const free = count(app.free ?? 0, 1000), trial = count(app.trial ?? 0, 365);
    const prices = Object.entries(app.prices);
    assert(prices.length && prices.length <= 2);
    const ai = appId === "v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh";
    if (ai) assert(!input.account, "Account plans include AiLagoon. Remove its license offer before publishing.");
    if (ai) assert(name === "AiLagoon" && scope === "pearl" && free === 2 && !trial &&
      prices.length === 1 && app.euroCents === 200 && units(app.prices.once) === app.euroCents * 10);
    for (const [term, price] of prices) {
      assert(term === "year" || term === "once");
      const sku = [appId, scope, term].join("-");
      offers.push({ sku, appId, scope, name: receiptAppName(appId, name),
        free, trial, amount: units(price), term,
        ...(ai ? { euroCents: app.euroCents } : {}) });
    }
  }
  if (!input.account) assert(seen.has("v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh"));
  assert(input.freeAllowance === "0" && input.hosted.currency === "EUR" && input.hosted.per === 1000000);
  const seenModels = new Set();
  const models = input.hosted.models.map(({ id, name, country, available, inputMicros, outputMicros }) => {
    assert(typeof id === "string" && /^[A-Za-z0-9._:/-]{1,128}$/.test(id) && !seenModels.has(id));
    seenModels.add(id);
    assert(typeof name === "string" && name.trim() && name.length <= 64 && /^[A-Z]{2}$/.test(country));
    assert(available === false && count(inputMicros, 1000000000) && count(outputMicros, 1000000000));
    return { id, name, country, available, inputMicros, outputMicros };
  });
  assert(models.length && models.length <= 50);
  const plan = { schema: "alpha-mlsna-1", network: "synthetic", feeBps: count(input.feeBps, 2500),
    freeAllowance: 0, offers, hosted: { currency: "EUR", per: 1000000, models } };
  if (input.resources !== undefined) {
    assert(Array.isArray(input.resources) && [2, 3].includes(input.resources.length));
    const workloads = new Set(["browser", "desktop"]);
    if (input.resources.length === 3) workloads.add("storage");
    plan.resources = input.resources.map(({ appId, name, workload, perMinute, included, perBlock, unit, block }) => {
      const row = apps.get(appId);
      assert(appId === "yea96s13pj9d7ugxzjuc8447u0ar42drx8ty8vcy61zw130c1ueh" && !seen.has(appId));
      assert(name === "Vintage" && row && (row.name || row.title) === name, "Station app mismatch");
      assert(workloads.delete(workload), "Missing or duplicate workload");
      if (workload === "storage") {
        assert(perMinute === undefined && unit === "byte-day" && block === 256 * 2 ** 20);
        const amount = units(perBlock);
        assert(amount <= 1000 && included === 64 * 2 ** 20);
        return { appId, name, workload, unit, block, amount, included };
      }
      assert(unit === undefined && block === undefined && perBlock === undefined);
      const amount = units(perMinute);
      assert(amount <= 1000, "Review rates above 1 MLSNA per minute");
      return { appId, name, workload, amount, included: count(included, 1440) };
    });
  }
  if (input.account !== undefined) {
    assert(plan.resources?.length === 2, "Account storage replaces the per-Pearl disk meter");
    plan.account = accountPolicy(input.account, assert);
  }
  const revision = createHash("sha256").update(JSON.stringify(plan)).digest("hex");
  return { ...plan, revision };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [, , manifest, catalog, output] = process.argv;
  const read = path => JSON.parse(readFileSync(path, "utf8"));
  const plan = compile(read(manifest), read(catalog));
  writeFileSync(output, JSON.stringify(plan, null, 2) + "\n");
  console.log("Published", plan.offers.length, "offers at", plan.revision);
}
