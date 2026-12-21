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
  assert.equal(result.feeBps, 1000);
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

import { priceSummary, priceText } from "./price-summary.mjs";

test("the Store distinguishes extra Pearls from whole-app prices and includes the full fee", () => {
  const book = compile(source, catalog);
  const read = scope => priceSummary(book.offers.filter(o => o.scope === scope), book.feeBps);
  const diagram = read("pearl");
  assert.equal(diagram.title, "Per extra Pearl");
  assert.equal(diagram.terms, "3 free Pearls · One 14-day trial");
  assert.equal(diagram.plans[0].base, "8 MLSNA once or 3 MLSNA/year");
  assert.equal(diagram.plans[0].card, "8.80 MLSNA once or 3.30 MLSNA/year");
  assert.equal(read("app").title, "Whole app");
  assert.equal(read("app").plans[0].card, "27.50 MLSNA once or 11 MLSNA/year");
  assert.equal(read("lagoon").plans.length, 3);
  assert.equal(priceText({ term: "once", amount: 50001 }, 1000), "55.002 MLSNA once");
});
