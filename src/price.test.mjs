import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compile } from "../scripts/publish-prices.mjs";

const source = JSON.parse(readFileSync(new URL("../pricing/alpha.json", import.meta.url)));
const catalog = { apps: [...source.apps, source.resources[0]].map(({ appId, name }) => ({ appId, name })) };
test("stable published units, scope and revision", () => {
  const result = compile(source, catalog);
  assert.equal(result.offers.length, 5);
  assert.equal(result.freeAllowance, 0);
  assert.equal(result.feeBps, 1000);
  assert.equal(result.offers[0].amount, 25000);
  assert.equal(new Set(result.offers.map(o => o.sku)).size, 5);
  assert.equal(result.offers.filter(o => o.scope === "lagoon").length, 0);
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
  const read = scope => priceSummary(book.offers.filter(o => o.scope === scope && o.name !== "AiLagoon"), book.feeBps);
  const diagram = read("pearl");
  assert.equal(diagram.title, "Per extra Pearl");
  assert.equal(diagram.terms, "3 free Pearls · One 14-day trial");
  assert.equal(diagram.plans[0].base, "8 MLSNA once or 3 MLSNA/year");
  assert.equal(diagram.plans[0].card, "8.80 MLSNA once or 3.30 MLSNA/year");
  assert.equal(read("app").title, "Whole app");
  assert.equal(read("app").plans[0].card, "27.50 MLSNA once or 11 MLSNA/year");
  const ai = book.offers.filter(o => o.name === "AiLagoon");
  assert.equal(priceSummary(ai, book.feeBps).plans[0].card, "2.20 MLSNA once");
  assert.equal(ai[0].euroCents, 200);
  assert.throws(() => compile({ ...source, hosted: { ...source.hosted, models: [{...source.hosted.models[0],available:true}] } }, catalog));
  assert.equal(priceText({ term: "once", amount: 50001 }, 1000), "55.002 MLSNA once");
});

import { validateBook, previewPrice } from "./price-summary.mjs";
import { chooseTheme } from "./market-theme.mjs";

test("a broken or incomplete price list never masquerades as a free store", async () => {
  const book = compile(source, catalog);
  assert.equal(await validateBook(book), true);
  for (const altered of [{}, { ...book, offers: [] }, { ...book, feeBps: 0 },
    { ...book, offers: book.offers.slice(1) }, { ...book, network: "other" }]) {
    assert.equal(await validateBook(altered), false);
  }
  const read = scope => previewPrice(book.offers.filter(o => o.scope === scope && o.name !== "AiLagoon"));
  assert.equal(read("pearl").scope, "Per extra Pearl");
  assert.equal(read("pearl").terms, "8 MLSNA once or 3 MLSNA/year");
  assert.equal(read("app").title, "3 free Pearls · 14-day trial");
  assert.equal(read("app").scope, "Whole app");
  assert.equal(previewPrice(book.offers.filter(o => o.name === "AiLagoon")).terms, "€2 once · 2 test MLSNA");
  assert.equal(read("none").title, "Free Pearls");
});

test("explicit Shell theme wins over a saved Bazaar choice and system default", () => {
  assert.equal(chooseTheme("light", "dark", true), "light");
  assert.equal(chooseTheme("dark", "light", false), "dark");
  assert.equal(chooseTheme("other", "dark", false), "dark");
  assert.equal(chooseTheme("", "other", false), "light");
  assert.equal(chooseTheme(null, null, true), "dark");
});

test("Vintage prices bind both workloads to the published app and revision", async () => {
  const book = compile(source, catalog);
  assert.deepEqual(book.resources.map(r => [r.workload, r.amount, r.included]),
    [["browser", 7, 10], ["desktop", 11, 5], ["storage", 1, 67108864]]);
  assert.ok(await validateBook(book));
  const edited = structuredClone(book);
  edited.resources[1].amount++;
  assert.equal(await validateBook(edited), false);
  for (const change of [{ appId: source.apps[0].appId }, { name: "Other" }, { included: -1 },
    { workload: "browser" }, { workload: "unknown" }, { perMinute: "0.0001" }]) {
    const bad = structuredClone(source);
    Object.assign(bad.resources[1], change);
    assert.throws(() => compile(bad, catalog));
  }
  for (const change of [{ unit: "minute" }, { block: 1 }, { included: 0 }, { perMinute: "1" }, { perBlock: "0" }]) {
    const bad = structuredClone(source);
    Object.assign(bad.resources[2], change);
    assert.throws(() => compile(bad, catalog));
  }
  assert.ok(await validateBook(compile({ ...source, resources: source.resources.slice(0, 2) }, catalog)));
  const older = compile({ ...source, resources: undefined }, catalog);
  assert.ok(await validateBook(older));
  assert.notEqual(older.revision, book.revision);
});
