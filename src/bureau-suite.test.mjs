import { test } from "node:test";
import assert from "node:assert/strict";
import { bureauMembers, groupBureau, BUREAU } from "./bureau-suite.mjs";

const members = Object.entries(BUREAU).map(([id, appId]) => ({ id, appId, actionIndex: 0 }));
const apps = members.map(({ appId }, i) => ({ appId, packageId: "pkg-" + i }));
const suite = { id: "bureau", name: "Bureau Suite", members };
const ids = bureauMembers([suite], apps);
const other = { appId: "calendar", name: "Bureau Calendar" };

test("suite is ordered by the catalog and retains the exact visible member objects", () => {
  assert.deepEqual(ids, Object.values(BUREAU));
  const result = groupBureau([apps[3], other, apps[0]], ids);
  assert.equal(result.length, 2);
  assert.equal(result[0].appTitle, "Bureau Suite");
  assert.equal(result[0].members[0], apps[0]);
  assert.equal(result[0].members[1], apps[3]);
  assert.equal(result[1], other);
  assert.deepEqual(Object.keys(result[0]), ["appTitle", "members"]);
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
