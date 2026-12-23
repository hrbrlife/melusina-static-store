import test from "node:test";
import assert from "node:assert/strict";
import { readMarketPage, visitMarketApp, leaveMarketApp, marketReportUrl } from "./market-navigation.mjs";

const apps = [{ appId: "academy" }, { appId: "booking" }];
function browserFor(href) {
  const pages = [{ href, state: { other: true } }];
  let index = 0;
  return {
    scrollY: 820,
    get location() { return pages[index]; },
    history: {
      get state() { return pages[index].state; },
      replaceState(state, title, url) {
        pages[index] = { state, href: String(url || pages[index].href) };
      },
      pushState(state, title, url) {
        pages.splice(++index, Infinity, { state, href: String(url) });
      },
      back() { assert.ok(index > 0); index--; },
      forward() { assert.ok(index < pages.length - 1); index++; },
    },
  };
}

test("a bookmark opens the public app and Back stays on the marketplace", () => {
  const browser = browserFor("https://example.test/market?lang=en&app=booking#section");
  assert.deepEqual(readMarketPage(browser, apps), { id: "booking" });
  assert.equal(leaveMarketApp(browser, "booking"), false);
  assert.equal(browser.location.href, "https://example.test/market?lang=en#section");
});

test("a missing or nonpublic app cannot become the selected detail", () => {
  const browser = browserFor("https://example.test/?app=unlisted");
  assert.deepEqual(readMarketPage(browser, apps), { id: null, missing: "unlisted", list: undefined });
  assert.equal(browser.location.href, "https://example.test/");
  assert.deepEqual(browser.history.state, { other: true });
});

test("Back, Forward and the detail Back button preserve the list and originating app", () => {
  const browser = browserFor("https://example.test/?lang=en");
  visitMarketApp(browser, "academy", "training", "Suites");
  assert.equal(browser.location.href, "https://example.test/?lang=en&app=academy");
  browser.history.back();
  const expected = { id: "academy", query: "training", category: "Suites", y: 820 };
  assert.deepEqual(readMarketPage(browser, apps).list, expected);
  assert.equal(browser.history.state.other, true);
  browser.history.forward();
  assert.deepEqual(readMarketPage(browser, apps), { id: "academy" });
  assert.equal(leaveMarketApp(browser, "academy"), true);
  assert.deepEqual(readMarketPage(browser, apps).list, expected);
});

test("restricted history APIs permit local detail dismissal", () => {
  const browser = browserFor("https://example.test/");
  browser.history.replaceState = () => { throw new Error("unavailable"); };
  visitMarketApp(browser, "academy", "", "All");
  assert.equal(leaveMarketApp(browser, "academy"), false);
});

test("report links only open the Alpha Shell from its two storefronts", () => {
  for (const page of ["bazaar", "store"]) {
    const origin = "https://" + page + ".alpha.pbay.lu";
    const expected = "https://alpha.pbay.lu/?report=" + page;
    const app = { appId: "a".repeat(52), packageUrl: "private", name: "test" };
    assert.equal(marketReportUrl(origin), expected);
    assert.equal(marketReportUrl(origin, app), expected + "&app=" + app.appId);
    for (const extra of [{ dev: true }, { appStallOnly: true }, { appId: "?token=secret" },
      { appId: [app.appId] }, { installation: { audience: "operator", install_mode: "owner-only",
        pearl_role: "authority", client_access: "none", admin_surface: "hidden-authority" } }]) {
      assert.equal(marketReportUrl(origin, { ...app, ...extra }), expected);
    }
    assert.equal(marketReportUrl(origin + ".example.org", app), null);
  }
  assert.equal(marketReportUrl("https://example.test"), null);
});
