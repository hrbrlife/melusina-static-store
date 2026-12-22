import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { compile } from "../scripts/publish-prices.mjs";
import {
  euros, gigabytes, runtimePrice, storagePackPrice, priceSummary, priceText, validateBook, previewPrice,
} from "./price-summary.mjs";
import { chooseTheme } from "./market-theme.mjs";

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

test("a broken or incomplete price list never masquerades as a free store", async () => {
  const book = compile(source, catalog);
  assert.equal(await validateBook(book), true);
  for (const altered of [null, {}, { ...book, offers: [] }, { ...book, feeBps: 0 },
    { ...book, offers: book.offers.slice(1) }, { ...book, network: "other" }]) {
    assert.equal(await validateBook(altered), false);
  }
  const read = scope => previewPrice(book.offers.filter(o => o.scope === scope && o.name !== "AiLagoon"));
  assert.equal(read("pearl").scope, "Per extra Pearl");
  assert.equal(read("pearl").terms, "8 MLSNA once or 3 MLSNA/year");
  assert.equal(read("app").title, "3 free Pearls · 14-day trial");
  assert.equal(read("app").scope, "Whole app");
  assert.equal(previewPrice(book.offers.filter(o => o.name === "AiLagoon")).terms, "€2 once · 2 test MLSNA");
  assert.equal(read("none").title, "Free app license");
});

test("explicit Shell theme wins over a saved Bazaar choice and system default", () => {
  assert.equal(chooseTheme("light", "dark", true), "light");
  assert.equal(chooseTheme("dark", "light", false), "dark");
  assert.equal(chooseTheme("other", "dark", false), "dark");
  assert.equal(chooseTheme("", "other", false), "light");
  assert.equal(chooseTheme(null, null, true), "dark");
});

test("the published plans separate account capacity, licenses and usage on all tiers", async () => {
  const book = compile(source, catalog);
  const { plans, extraPearls, pearlPrice, extraMB, storagePrice } = book.account;
  assert.deepEqual(plans.map(p => [p.id, euros(p.month), euros(p.year), p.pearls,
    gigabytes(p.storageMB), p.discountBps, p.runtimeBps, p.allLicenses]), [
    ["payg", "€0", "€0", 50, "2.5 GB", 0, 0, false],
    ["pro", "€10", "€84", 150, "7.5 GB", 1500, 300, false],
    ["executive", "€40", "€336", 500, "25 GB", 3000, 500, false],
    ["ultra", "€99", "€831.60", null, "100 GB", 4000, 800, true],
  ]);
  assert.deepEqual([extraPearls, euros(pearlPrice), euros(pearlPrice / extraPearls),
    gigabytes(extraMB), euros(storagePrice)], [50, "€5", "€0.10", "1 GB", "€0.20"]);
  assert.deepEqual(plans.map(p => storagePackPrice(book.account, p)), [200, 170, 140, 120]);
  assert.equal(storagePackPrice({ storagePrice: 201 }, plans[1]), 171);
  assert.ok(await validateBook(book));
  const changed = structuredClone(source);
  changed.account.plans[2].month += 1000;
  const revision = compile(changed, catalog);
  assert.notEqual(revision.revision, book.revision);
  assert.equal(await validateBook({ ...revision, revision: book.revision }), false);
  assert.ok(await validateBook(revision));
});

test("even a matching digest cannot enable incomplete plans, metering twice or hosted models", async () => {
  const { revision, ...plan } = compile(source, catalog);
  for (const breakBook of [
    p => p.account = null,
    p => delete p.account.storagePrice,
    p => p.account.extraPearls = 0,
    p => p.account.plans.pop(),
    p => p.account.plans.reverse(),
    p => p.account.plans[0].month = 1,
    p => p.account.plans[1].allLicenses = true,
    p => p.account.plans[2].storageMB = -1,
    p => p.account.plans[2].pearls = null,
    p => p.account.plans[3].runtimeBps = 10000,
    p => p.account.plans[3].discountBps = 1500,
    p => p.resources.push({ ...p.resources[0], workload: "storage", block: 268435456,
      unit: "byte-day", included: 67108864, amount: 1 }),
    p => delete p.resources,
    p => p.offers[1].free++,
    p => p.offers[0].euroCents = 1,
    p => p.offers.push(p.offers[0]),
    p => p.hosted.models[0].available = true,
    p => p.hosted.models[0].name = {},
  ]) {
    const data = structuredClone(plan);
    breakBook(data);
    const digest = createHash("sha256").update(JSON.stringify(data)).digest("hex");
    assert.equal(await validateBook({ ...data, revision: digest }), false, breakBook.toString());
  }
});

test("Vintage projections retain minute fractions and never apply the hosted AI discount", () => {
  const book = compile(source, catalog);
  const [browser, desktop] = book.resources;
  assert.deepEqual(book.account.plans.map(p => [runtimePrice(browser.amount, 60, p.runtimeBps),
    runtimePrice(desktop.amount, 60, p.runtimeBps)]),
    [["0.42", "0.66"], ["0.4074", "0.6402"], ["0.399", "0.627"], ["0.3864", "0.6072"]]);
  assert.equal(runtimePrice(browser.amount, 1, 800), "0.00644");
  assert.equal(euros(book.hosted.models[0].inputMicros, 1e6), "€0.50");
});

test("Vintage prices bind both workloads to the published app and revision", async () => {
  const book = compile(source, catalog);
  assert.deepEqual(book.resources.map(r => [r.workload, r.amount, r.included]),
    [["browser", 7, 10], ["desktop", 11, 5]]);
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
  const legacy = { ...source, account: undefined, resources: [...source.resources,
    { appId: source.resources[0].appId, name: "Vintage", workload: "storage", unit: "byte-day",
      block: 268435456, perBlock: "0.001", included: 67108864 }] };
  assert.throws(() => compile({ ...legacy, account: source.account }, catalog));
  assert.ok(await validateBook(compile(legacy, catalog)));
  for (const change of [{ unit: "minute" }, { block: 1 }, { included: 0 }, { perMinute: "1" }, { perBlock: "0" }]) {
    const bad = structuredClone(legacy);
    Object.assign(bad.resources[2], change);
    assert.throws(() => compile(bad, catalog));
  }
  assert.ok(await validateBook(compile({ ...source, account: undefined }, catalog)));
  const older = compile({ ...legacy, resources: undefined }, catalog);
  assert.ok(await validateBook(older));
  assert.notEqual(older.revision, book.revision);
});
