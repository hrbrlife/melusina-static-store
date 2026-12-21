import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compile } from "../scripts/publish-prices.mjs";

const source = JSON.parse(readFileSync(new URL("../pricing/alpha.json", import.meta.url)));
const catalog = { apps: source.apps.map(({ appId, name }) => ({ appId, name })) };
test("stable published units, scope and revision", () => {
  const result = compile(source, catalog);
  assert.equal(result.offers.length, 10);
  assert.equal(result.freeAllowance, 1000);
  assert.equal(result.offers[0].amount, 25000);
  assert.equal(new Set(result.offers.map(o => o.sku)).size, 10);
  assert.equal(result.offers.filter(o => o.scope === "lagoon").length, 6);
  assert.deepEqual(result, compile(source, catalog));
  assert.notEqual(result.revision, compile({ ...source, feeBps: 0 }, catalog).revision);
});
test("reject malformed prices, wrong release, duplicate app and extra decimals", () => {
  assert.throws(() => compile(source, { apps: [] }));
  for (const price of ["-1", "12.0001", "1e9", "2,50", 0.1, "0"]) {
    const bad = structuredClone(source);
    bad.apps[0].prices.once = price;
    assert.throws(() => compile(bad, catalog));
  }
  assert.throws(() => compile({ ...source, apps: [...source.apps, source.apps[0]] }, catalog));
});
