import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { appNotice } from "./app-notice.mjs";

const book = { resources: [{ appId: "remote" }], offers: [
  { appId: "chat", scope: "pearl", free: 2, amount: 2000, term: "year" },
  { appId: "demo", scope: "app", trial: 14, amount: 12000, term: "month" },
  { appId: "older", scope: "lagoon", amount: 9000 },
] };

test("only app-specific access and limits appear in the catalog", () => {
  assert.equal(appNotice(book, "chat"), "2 free Pearls · extras paid");
  assert.equal(appNotice(book, "remote"), "Usage billed separately");
  assert.equal(appNotice(book, "demo"), "14-day trial");
  assert.equal(appNotice(book, "older"), "In-app purchases");
  assert.equal(appNotice(book, "editor"), null);
  assert.equal(appNotice(null, "chat"), null);
});

test("storefront does not include account comparison or fee panels", () => {
  for (const file of ["main.jsx", "price.jsx"]) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.doesNotMatch(source, /PlanComparison|MarketPrices|AccountSummary|ComparePlans|BillingLink|AlphaTerms|account\.plans/);
  }
});
