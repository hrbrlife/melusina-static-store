import { ALPHA_SHELL, ALPHA_STORE } from "./alpha-install.js";
import { isVisibleInPublicBazaar } from "./installation-policy.js";

// Start fresh at the Shell. Never forward the current URL, search text or a
// package link. Only the displayed public catalog entry can identify an app.
export function marketReportUrl(origin, app) {
  const page = origin === ALPHA_STORE ? "bazaar" :
    origin === "https://store.alpha.pbay.lu" ? "store" : null;
  if (!page) return null;
  const url = new URL("/", ALPHA_SHELL);
  url.searchParams.set("report", page);
  if (app && !app.dev && !app.appStallOnly && isVisibleInPublicBazaar(app) &&
      typeof app.appId === "string" && /^[a-z0-9]{52}$/.test(app.appId)) {
    url.searchParams.set("app", app.appId);
  }
  return url.href;
}

// The URL carries a public app identity. Keep search text and position local
// to this tab, and keep the catalog authoritative for the selected release.
export function readMarketPage(browser, apps) {
  const url = new URL(browser.location.href);
  const requested = url.searchParams.get("app");
  const selected = apps.find(app => app.appId === requested);
  if (selected) return { id: selected.appId };
  if (url.searchParams.has("app")) {
    url.searchParams.delete("app");
    try { browser.history.replaceState(browser.history.state, "", url); } catch { /* embedded browser */ }
  }
  return { id: null, missing: requested, list: browser.history.state?.bazaarList };
}

export function visitMarketApp(browser, id, query, category) {
  const url = new URL(browser.location.href);
  url.searchParams.set("app", id);
  const bazaarList = { id, query, category, y: browser.scrollY };
  try {
    browser.history.replaceState({ ...browser.history.state, bazaarList }, "");
    browser.history.pushState({ bazaarDetail: id }, "", url);
  } catch { /* Selection still works where the host disallows history writes. */ }
}

export function leaveMarketApp(browser, id) {
  try {
    // A bookmarked detail has no catalog entry behind it. The on-page Back
    // button must open this catalog even when the previous site was external.
    if (browser.history.state?.bazaarDetail === id) {
      browser.history.back();
      return true;
    }
    const url = new URL(browser.location.href);
    url.searchParams.delete("app");
    browser.history.replaceState(browser.history.state, "", url);
  } catch { /* embedded browser */ }
  return false;
}
