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
