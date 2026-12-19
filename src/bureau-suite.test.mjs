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
  const result = groupSuites(all, ids, valid);
  assert.deepEqual(result.map(r => r.appTitle || r.name), ["Bureau Suite", other.name, "Robofolio"]);
  assert.equal(result[2].suiteIcon, "/robofolio.svg");
  rows.forEach((row, i) => assert.equal(result[2].members[i], row));
  assert.equal(groupSuites([rows[0], { ...rows[2], dev: true }], ids, valid)[0], rows[0]);
  for (const bad of [[robo, robo], [{...robo, name: "Fake"}],
    ...[trio[1], members[0], null, { ...trio[0], actionIndex: 2 }].map(first =>
      [{ ...robo, members: [first, ...trio.slice(1)] }])]) {
    assert.deepEqual(robofolioMembers(bad, all), []);
  }
  assert.deepEqual(robofolioMembers([robo], all.slice(1, -1)), []);
  assert.deepEqual(robofolioMembers([robo], all.concat(rows[1])), []);
});

test("old labels find only the matching member of a verified suite", () => {
  const find = q => rows.filter(r => matchesSuite(q, r.appId, ids, Object.values(ROBOFOLIO)));
  assert.deepEqual(find("bureau"), []);
  assert.deepEqual(find("goldkey"), [rows[2]]);
  assert.deepEqual(find("goldenkey"), [rows[2]]);
  assert.deepEqual(find("bureau contacts"), [rows[0]]);
  assert.deepEqual(find("bureau calendar"), [rows[1]]);
  assert.deepEqual(find("robofolio"), rows);
  assert.equal(matchesSuite("goldkey", ROBOFOLIO.secrets, ids, []), false);
});
