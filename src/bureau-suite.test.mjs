import { test } from "node:test";
import assert from "node:assert/strict";
import { bureauMembers, groupBureau, BUREAU, groupSuites, robofolioMembers, ROBOFOLIO, matchesSuite } from "./bureau-suite.mjs";

const members = Object.entries(BUREAU).map(([id, appId]) => ({ id, appId, actionIndex: 0 }));
const apps = members.map(({ appId }, i) => ({ appId, packageId: "pkg-" + i }));
const suite = { id: "bureau", name: "Bureau Suite", members };
const ids = bureauMembers([suite], apps);
const other = { appId: "calendar", name: "Unrelated app" };

test("suite is ordered by the catalog and retains the exact visible member objects", () => {
  assert.deepEqual(ids, Object.values(BUREAU));
  const result = groupBureau([apps[3], other, apps[0]], ids);
  assert.equal(result.length, 2);
  assert.equal(result[0].appTitle, "Bureau Suite");
  assert.equal(result[0].members[0], apps[0]);
  assert.equal(result[0].members[1], apps[3]);
  assert.equal(result[1], other);
  assert.deepEqual(Object.keys(result[0]), ["appTitle", "members", "suiteIcon"]);
});

test("one visible match and local developer overrides keep their normal entries", () => {
  const visible = [other, apps[0], { ...apps[1], dev: true }];
  assert.equal(groupBureau(visible, ids), visible);
  assert.equal(groupBureau(apps, []), apps);
});

test("incomplete or ambiguous membership falls back to standalone apps", () => {
  for (const bad of [null, [], [suite, suite], [{ ...suite, members: members.slice(0, 3) }],
    ...[members[1], null, { ...members[0], actionIndex: 1 }, { ...members[0], appId: other.appId }]
        .map(row => [{ ...suite, members: [row, ...members.slice(1)] }])]) {
    assert.deepEqual(bureauMembers(bad, apps.concat(other)), []);
  }
  assert.deepEqual(bureauMembers([suite], apps.concat(apps[0])), []);
  assert.deepEqual(bureauMembers([suite], apps.slice(1)), []);
});

const trio = Object.entries(ROBOFOLIO).map(([id, appId]) => ({ id, appId, actionIndex: 0 }));
const robo = { id: "robofolio", name: "Robofolio", members: trio };
const rows = trio.map(({ appId }, i) => ({ appId, packageId: "native-" + i }));
const all = [...apps, other, ...rows];

test("Robofolio and Bureau group independently after filtering and retain original pins", () => {
  const valid = robofolioMembers([suite, robo], all);
  assert.deepEqual(valid, Object.values(ROBOFOLIO));
  const result = groupSuites(all, { bureau: ids, robofolio: valid });
  assert.deepEqual(result.map(r => r.appTitle || r.name), ["Bureau Suite", other.name, "Robofolio"]);
  assert.equal(result[2].suiteIcon, "/robofolio.svg");
  rows.forEach((row, i) => assert.equal(result[2].members[i], row));
  assert.equal(groupSuites([rows[0], { ...rows[2], dev: true }], { bureau: ids, robofolio: valid })[0], rows[0]);
  for (const bad of [[robo, robo], [{...robo, name: "Fake"}],
    ...[trio[1], members[0], null, { ...trio[0], actionIndex: 2 }].map(first =>
      [{ ...robo, members: [first, ...trio.slice(1)] }])]) {
    assert.deepEqual(robofolioMembers(bad, all), []);
  }
  assert.deepEqual(robofolioMembers([robo], all.slice(1, -1)), []);
  assert.deepEqual(robofolioMembers([robo], all.concat(rows[1])), []);
});

test("old labels find only the matching member of a verified suite", () => {
  const find = q => rows.filter(r => matchesSuite(q, r.appId, { bureau: ids, robofolio: Object.values(ROBOFOLIO) }));
  assert.deepEqual(find("bureau"), []);
  assert.deepEqual(find("goldkey"), [rows[2]]);
  assert.deepEqual(find("goldenkey"), [rows[2]]);
  assert.deepEqual(find("bureau contacts"), [rows[0]]);
  assert.deepEqual(find("bureau calendar"), [rows[1]]);
  assert.deepEqual(find("robofolio"), rows);
  assert.equal(matchesSuite("goldkey", ROBOFOLIO.secrets, { bureau: ids }), false);
});

import { SUITES, MIPROPTI, HRBOCK, ROBOVOUS, suiteMembership } from "./bureau-suite.mjs";

const catalog = SUITES.map(({ id, name, apps: allowed }) => ({
  id, name,
  members: Object.entries(allowed).map(([id, appId]) => ({ id, appId, actionIndex: 0 })),
}));
const installed = [...catalog.flatMap(s => s.members.map(({ appId }) => ({ appId }))),
  { appId: ROBOVOUS, name: "RoboVous" }];
const sets = suiteMembership(catalog, installed);

test("four independent groups retain the selected launcher while RoboVous stays standalone", () => {
  const view = groupSuites(installed, sets);
  assert.deepEqual(view.map(r => r.appTitle || r.name),
    ["Bureau Suite", "Robofolio", "MiPropti Suite", "HRbock Suite", "RoboVous"]);
  assert.deepEqual(view.map(r => r.members?.length), [4, 3, 3, 5, undefined]);
  assert.equal(view.at(-1), installed.at(-1));
  assert.deepEqual(view.flatMap(r => r.members || r), installed);
  for (const [family, members] of [["mipropti", MIPROPTI], ["hrbock", HRBOCK]]) {
    const keys = Object.values(members);
    for (const needle of [family, family + " suite"]) {
      assert.deepEqual(installed.filter(r => matchesSuite(needle, r.appId, sets)).map(r => r.appId), keys);
    }
    const first = installed.find(r => r.appId === keys[0]);
    const second = installed.find(r => r.appId === keys[1]);
    assert.equal(groupSuites([first], sets)[0], first);
    assert.deepEqual(groupSuites([second, first], sets)[0].members, [first, second]);
    const dev = { ...second, dev: true };
    assert.deepEqual(groupSuites([first, dev], sets), [first, dev]);
  }
});

test("incomplete or private membership never leaks through the suite projection", () => {
  for (const family of catalog.slice(2)) {
    const [first, ...others] = family.members;
    for (const bad of [others, [first, first, ...others], [{ ...first, appId: ROBOVOUS }, ...others],
      [{ ...first, actionIndex: 1 }, ...others]]) {
      assert.deepEqual(suiteMembership([{ ...family, members: bad }], installed), {});
    }
    assert.deepEqual(suiteMembership([family, family], installed), {});
    for (const patch of [{ dev: true }, { appStallOnly: true }]) {
      const altered = installed.map(row => row.appId === first.appId ? { ...row, ...patch } : row);
      assert.equal(suiteMembership(catalog, altered)[family.id], undefined);
    }
  }
});
