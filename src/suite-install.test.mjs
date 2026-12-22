import test from "node:test";
import assert from "node:assert/strict";
import { BUREAU, ROBOFOLIO } from "./bureau-suite.mjs";
import { suiteSelection, openSuiteInstall } from "./suite-install.mjs";

const profile = "melusina-remote-development-v1";
const members = ids => Object.values(ids).map((appId, i) => {
  const packageId = String(i).repeat(32);
  return { appId, packageId, packageUrl: "https://store.alpha.pbay.lu/packages/" + packageId };
});
const suite = { appTitle: "Bureau Suite", members: members(BUREAU) };
const allow = () => true;
test("only complete, eligible selections from the pinned catalog get Install all", () => {
  const books = { appTitle: "Robofolio", members: members(ROBOFOLIO) };
  assert.equal(suiteSelection(books, allow, profile).packages.length, 5);
  assert.deepEqual(suiteSelection(books, allow, profile).packages, books.members.map(r => r.packageId));
  for (const appId of [ROBOFOLIO.robovous, ROBOFOLIO.concept]) {
    assert.equal(suiteSelection(books, row => row.appId !== appId, profile), null);
    assert.equal(suiteSelection({ ...books, members: books.members.filter(row => row.appId !== appId) },
      allow, profile), null);
  }
  assert.equal(suiteSelection(suite, allow, profile).packages.length, 4);
  assert.equal(suiteSelection(suite, () => false, profile), null);
  assert.equal(suiteSelection(suite, allow), null);
  assert.equal(suiteSelection({ ...suite, members: suite.members.slice(1) }, allow, profile), null);
  for (const patch of [{ dev: true }, { appStallOnly: true }, { packageId: "other" },
    { packageUrl: "https://example.invalid" }, { appId: books.members[0].appId },
    { appId: suite.members[2].appId }]) {
    const changed = [{ ...suite.members[0], ...patch }, ...suite.members.slice(1)];
    assert.equal(suiteSelection({ ...suite, members: changed }, allow, profile), null);
  }
});

test("one new tab receives one exact selection, with fallback review if blocked", () => {
  const plan = suiteSelection(suite, allow, profile);
  let listener;
  const sent = [];
  const tab = { postMessage: (...args) => sent.push(args) };
  const path = "https://alpha.pbay.lu/install-suite/bureau";
  const browser = { open(url) { assert.equal(url, path); return tab; },
    setTimeout() {}, clearTimeout() {},
    addEventListener(name, fn) { listener = fn; },
    removeEventListener() { listener = null; } };
  openSuiteInstall(plan, browser);
  const event = { origin: plan.shell, source: tab, data: { type: "pearl-bay.suite-ready", suite: "bureau" } };
  listener({ ...event, origin: "https://example.invalid" });
  listener({ ...event, source: {} });
  listener({ ...event, data: { ...event.data, suite: "robofolio" } });
  assert.equal(sent.length, 0);
  listener(event);
  assert.equal(listener, null);
  assert.deepEqual(sent, [[{ type: "pearl-bay.install-suite", suite: "bureau",
    packages: plan.packages }, plan.shell]]);
  browser.open = () => null;
  let fallback;
  browser.location = { assign: url => { fallback = url; } };
  openSuiteInstall(plan, browser);
  assert.equal(fallback, path);
});

import { SUITES, ROBOVOUS } from "./bureau-suite.mjs";

test("property, HR and accounting suites keep separate install selections and exclude RoboVous", () => {
  for (const { name, apps } of SUITES.slice(2)) {
    const group = { appTitle: name, members: members(apps) };
    assert.deepEqual(suiteSelection(group, allow, profile).packages,
      group.members.map(row => row.packageId));
    const [first, ...others] = group.members;
    assert.equal(suiteSelection(group, row => row !== first, profile), null);
    for (const rows of [others, [{ ...first, appId: ROBOVOUS }, ...others],
      [{ ...first, packageId: others[0].packageId, packageUrl: others[0].packageUrl }, ...others]]) {
      assert.equal(suiteSelection({ ...group, members: rows }, allow, profile), null);
    }
  }
  assert.equal(suiteSelection({ appTitle: "RoboVous", members: members({ ROBOVOUS }) }, allow, profile), null);
});
