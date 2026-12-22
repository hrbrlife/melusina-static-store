import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { compile } from "../scripts/publish-prices.mjs";
import {
  euros, gigabytes, suiteRate, runtimePrice, storagePackPrice, priceSummary, priceText, validateBook, previewPrice,
} from "./price-summary.mjs";
import { chooseTheme } from "./market-theme.mjs";

const source = JSON.parse(readFileSync(new URL("../pricing/alpha.json", import.meta.url)));
const catalog = { apps: [...source.apps, source.resources[0]].map(({ appId, name }) => ({ appId, name })) };
test("stable published units, scope and revision", () => {
  const result = compile(source, catalog);
  assert.equal(result.offers.length, 18);
  assert.equal(result.freeAllowance, 0);
  assert.equal(result.feeBps, 1000);
  assert.equal(result.offers[0].amount, 2000);
  assert.equal(new Set(result.offers.map(o => o.sku)).size, 18);
  assert.equal(result.offers.filter(o => o.scope === "lagoon").length, 0);
  assert.deepEqual(result, compile(source, catalog));
  assert.notEqual(result.revision, compile({ ...source, feeBps: 0 }, catalog).revision);
});
test("all three business suites have an independent annual price for every member", () => {
  const book = compile(source, catalog);
  const apps = book.offers.slice(5);
  assert.deepEqual(suiteRate(book, apps), { free: 2, amount: 5000 });
  for (const patch of [{ amount: 6000 }, { trial: 14 }, { scope: "app" }, { term: "once" }, { free: 3 }]) {
    const changed = structuredClone(book);
    Object.assign(changed.offers[5], patch);
    assert.equal(suiteRate(changed, apps), null);
  }
  assert.equal(suiteRate(book, [...apps, { appId: "unknown" }]), null);
  assert.equal(suiteRate(null, apps), null);
  assert.equal(suiteRate(book, []), null);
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
  const actual = book.offers.filter(o => !o.euroCents);
  assert.deepEqual(actual.map(o => [o.name, o.free, o.amount, o.term, o.scope, o.trial]), [
    ["DueProcess Compliance Console", 3, 2000], ["MerMail", 2, 1000], ["Teleport", 2, 2000],
    ["Jinn", 2, 1000], ["MiniGit", 2, 1000],
    ["MiPropti Building", 2, 5000],
    ["MiPropti Operator Desk", 2, 5000],
    ["MiPropti Owner Mandate", 2, 5000],
    ["HrBock Register", 2, 5000],
    ["HrBock Deploy", 2, 5000],
    ["HrBock Payroll", 2, 5000],
    ["HrBock Safety", 2, 5000],
    ["HrBock Academy", 2, 5000],
    ["KeesBbuch Book", 2, 5000],
    ["KeesBbuch Group", 2, 5000],
    ["KeesBbuch Portal", 2, 5000],
    ["KeesBbuch Drop", 2, 5000],
    ["KeesBbuch Practice", 2, 5000],
  ].map(a => [...a, "year", "pearl", 0]));
  assert.equal(read("pearl").plans[0].card, "2.20 MLSNA/year");
  assert.equal(previewPrice(book.offers.filter(o => o.name === "Jinn")).terms, "1 MLSNA/year");
  const pair = (scope, once, year) => ["once","year"].map((term, i) =>
    ({ term, scope, name: "Fixture", free: 3, trial: 14, amount: i ? year : once }));
  const diagram = priceSummary(pair("pearl", 8000, 3000), 1000);
  const whole = priceSummary(pair("app", 25000, 10000), 1000);
  assert.equal(diagram.title, "Per extra Pearl");
  assert.equal(diagram.terms, "3 free Pearls · One 14-day trial");
  assert.equal(diagram.plans[0].base, "8 MLSNA once or 3 MLSNA/year");
  assert.equal(diagram.plans[0].card, "8.80 MLSNA once or 3.30 MLSNA/year");
  assert.equal(whole.title, "Whole app");
  assert.equal(whole.plans[0].card, "27.50 MLSNA once or 11 MLSNA/year");
  const ai = book.offers.filter(o => o.name === "AiLagoon");
  assert.deepEqual(ai, []);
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
  assert.equal(previewPrice([book.offers[0]]).terms, "2 MLSNA/year");
  assert.equal(read("app").title, "Free app license");
  const old = previewPrice([{ ...book.offers[0], scope: "app", trial: 14 }]);
  assert.equal(old.title, "3 free Pearls · 14-day trial");
  assert.equal(old.scope, "Whole app");
  assert.equal(previewPrice(book.offers.filter(o => o.name === "AiLagoon")).title, "Free app license");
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
    ["starter", "€6", "€54", 150, "30 GB", 1000, 0, false],
    ["indie", "€29", "€261", 500, "100 GB", 2500, 500, false],
    ["pro", "€99", "€891", null, "250 GB", 4000, 1000, false],
    ["ultra", "€799", "€7,191", null, "1,000 GB", 4000, 1500, true],
  ]);
  assert.deepEqual([extraPearls, euros(pearlPrice), euros(pearlPrice / extraPearls),
    gigabytes(extraMB), euros(storagePrice)], [50, "€5", "€0.10", "1 GB", "€0.20"]);
  assert.deepEqual(plans.map(p => storagePackPrice(book.account, p)), [200, 200, 190, 180, 170]);
  assert.deepEqual(plans.map(p => book.account.cpuHour * (10000 - p.runtimeBps) / 10000), [300,300,285,270,255]);
  assert.deepEqual(plans.map(p => p.aiCredits), [100,500,2000,5000,5000]);
  assert.equal(storagePackPrice({ storagePrice: 201 }, plans[1]), 201);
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
    p => p.account.cpuHour = -1,
    p => p.account.extraPearls = 0,
    p => p.account.plans.pop(),
    p => p.account.plans.reverse(),
    p => p.account.plans[0].month = 1,
    p => p.account.plans[1].allLicenses = true,
    p => p.account.plans[2].storageMB = -1,
    p => p.account.plans[2].pearls = null,
    p => p.account.plans[2].runtimeBps = 10000,
    p => p.account.plans[4].discountBps = 1500,
    p => p.resources.push({ ...p.resources[0], workload: "storage", block: 268435456,
      unit: "byte-day", included: 67108864, amount: 1 }),
    p => delete p.resources,
    p => p.offers[1].free = -1,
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
    [["0.42", "0.66"], ["0.42", "0.66"], ["0.399", "0.627"], ["0.378", "0.594"], ["0.357", "0.561"]]);
  assert.equal(runtimePrice(browser.amount, 1, 1500), "0.00595");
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
  const ai = { name: "AiLagoon", appId: "v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh",
    free: 2, scope: "pearl", prices: { once: "2" }, euroCents: 200 };
  const oldIndex = { apps: [...catalog.apps, ai] };
  assert.throws(() => compile({ ...source, apps: [...source.apps, ai] }, oldIndex), /Remove its license offer/);
  const legacy = { ...source, apps: [...source.apps, ai], account: undefined, resources: [...source.resources,
    { appId: source.resources[0].appId, name: "Vintage", workload: "storage", unit: "byte-day",
      block: 268435456, perBlock: "0.001", included: 67108864 }] };
  assert.throws(() => compile({ ...legacy, account: source.account }, catalog));
  assert.ok(await validateBook(compile(legacy, oldIndex)));
  for (const change of [{ unit: "minute" }, { block: 1 }, { included: 0 }, { perMinute: "1" }, { perBlock: "0" }]) {
    const bad = structuredClone(legacy);
    Object.assign(bad.resources[2], change);
    assert.throws(() => compile(bad, catalog));
  }
  assert.ok(await validateBook(compile({ ...legacy, resources: source.resources }, oldIndex)));
  const older = compile({ ...legacy, resources: undefined }, oldIndex);
  assert.ok(await validateBook(older));
  assert.notEqual(older.revision, book.revision);
});
