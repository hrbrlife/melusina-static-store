import { BUREAU, ROBOFOLIO } from "./bureau-suite.mjs";

// The release profile fixes both destinations. A catalog, query parameter,
// or app card can never choose a Shell or provide an install command.
export function suiteSelection(suite, eligible, profile) {
  const targets = profile === "melusina-remote-development-v1" ?
    { shell: "https://alpha.pbay.lu", store: "https://store.alpha.pbay.lu" } :
    profile === "melusina-local-development-v1" ?
      { shell: "http://local.sandstorm.io:6090", store: "http://local.sandstorm.io:6092" } : null;
  if (!targets || !Array.isArray(suite?.members)) return null;
  const id = suite.appTitle === "Bureau Suite" ? "bureau" :
    suite.appTitle === "Robofolio" ? "robofolio" : null;
  if (!id) return null;
  const allowed = Object.values(id === "bureau" ? BUREAU : ROBOFOLIO);
  const rows = suite.members;
  if (rows.length !== allowed.length || !allowed.every(key => rows.some(row => row?.appId === key)) ||
      rows.some(row => !eligible(row) || row.dev || row.appStallOnly ||
        typeof row.packageId !== "string" || !/^[0-9a-f]{32}$/.test(row.packageId) ||
        row.packageUrl !== targets.store + "/packages/" + row.packageId)) return null;
  const packages = rows.map(row => row.packageId);
  if (new Set(packages).size !== packages.length) return null;
  return { shell: targets.shell, id, packages };
}

// A fresh tab and an exact-origin reply bind this one click to one Shell.
// Reloading or copying the URL opens a manual review only.
export function openSuiteInstall(selection, browser = window) {
  if (!selection || browser.self !== browser.top) return;
  const { shell, id, packages } = selection;
  const path = shell + "/install-suite/" + id;
  const tab = browser.open(path, "_blank");
  if (!tab) {
    browser.location.assign(path);
    return;
  }
  function stop() {
    browser.removeEventListener("message", receive);
    browser.clearTimeout(timeout);
  }
  function receive(event) {
    if (event.origin !== shell || event.source !== tab ||
        event.data?.type !== "pearl-bay.suite-ready" || event.data.suite !== id) return;
    stop();
    tab.postMessage({ type: "pearl-bay.install-suite", suite: id, packages }, shell);
  }
  const timeout = browser.setTimeout(stop, 90000);
  browser.addEventListener("message", receive);
}
