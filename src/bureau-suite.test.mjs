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

const roboMembers = Object.entries(ROBOFOLIO).map(([id, appId]) => ({ id, appId, actionIndex: 0 }));
const robo = { id: "robofolio", name: "Robofolio", members: roboMembers };
const rows = roboMembers.map(({ appId }, i) => ({ appId, packageId: "native-" + i }));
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
    ...[roboMembers[1], members[0], null, { ...roboMembers[0], actionIndex: 2 }].map(first =>
      [{ ...robo, members: [first, ...roboMembers.slice(1)] }])]) {
    assert.deepEqual(robofolioMembers(bad, all), []);
  }
  assert.deepEqual(robofolioMembers([robo], all.slice(1, -1)), []);
  assert.deepEqual(robofolioMembers([robo], all.concat(rows[1])), []);
});

test("search uses the public suite name and selected members", () => {
  const groups = { bureau: ids, robofolio: Object.values(ROBOFOLIO) };
  assert.deepEqual(rows.filter(r => matchesSuite("robofolio", r.appId, groups)), rows);
  assert.deepEqual(rows.filter(r => matchesSuite("bureau", r.appId, groups)), []);
  assert.equal(matchesSuite("robofolio", ROBOFOLIO.secrets, { bureau: ids }), false);
});

import { SUITES, COMS, suiteActionIndex, receiptAppName, MIPROPTI, HRBOCK, KEESBUCH, displayAppName, ROBOVOUS, suiteMembership } from "./bureau-suite.mjs";

const catalog = SUITES.map(({ id, name, apps: allowed }) => ({
  id, name,
  members: Object.entries(allowed).map(([id, appId]) => ({ id, appId, actionIndex: suiteActionIndex(appId) })),
}));
const installed = catalog.flatMap(s => s.members.map(({ appId }) => ({ appId })));
const sets = suiteMembership(catalog, installed);

test("nine suites retain all thirty-four launchers and group both RoboVous and Concept", () => {
  const view = groupSuites(installed, sets);
  assert.deepEqual(view.map(r => r.appTitle),
    ["Bureau Suite", "Robofolio", "MiPropti Suite", "HrBock Suite", "KeesBbuch Suite",
      "AiLagoon Suite", "Coms Suite", "Compliance Suite", "Toolbox Suite"]);
  assert.deepEqual(view.map(r => r.members.length), [4, 5, 3, 5, 5, 2, 3, 4, 3]);
  assert.deepEqual(view[1].members.map(m => m.appId), [
    ROBOFOLIO.contacts, ROBOFOLIO.cal, ROBOFOLIO.secrets, ROBOVOUS, ROBOFOLIO.concept,
  ]);
  assert.equal(new Set(installed.map(r => r.appId)).size, 34);
  assert.deepEqual(view.flatMap(r => r.members || r), installed);
  for (const { id: family, apps: members } of SUITES.slice(2)) {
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
  for (const family of catalog) {
    const [first, ...others] = family.members;
    for (const bad of [others, [first, first, ...others], [{ ...first, appId: other.appId }, ...others],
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

import { APP_PURPOSE, matchesAppTerms, searchTerms } from "./bureau-suite.mjs";

test("search combines suite, app and task words without changing membership", () => {
  const groups = Object.fromEntries(SUITES.map(s => [s.id, Object.values(s.apps)]));
  const search = (text, id, fields = "", allowed = groups) =>
    matchesAppTerms(searchTerms(text), id, allowed, term => fields.includes(term));
  const ids = SUITES.flatMap(s => Object.values(s.apps));
  assert.equal(ids.length, 34);
  assert(ids.every(id => APP_PURPOSE[id]));
  assert.deepEqual(ids.filter(id => search(" office ", id)), groups.bureau);
  assert(search("MiPropti   Operator Desk", groups.mipropti[1], "operator desk"));
  assert(search("register HRBOCK", groups.hrbock[0], "register"));
  assert(search("HRbock job assignments", groups.hrbock[1]));
  assert(search("CALENDAR", groups.robofolio[1]));
  assert(search("toolbox sensors", groups.toolbox[0]));
  assert(search("toolbox git", groups.toolbox[1]));
  assert(search("toolbox desktop", groups.toolbox[2]));
  assert(search("bookings calendar", ROBOVOUS));
  assert(search("robofolio bookings", ROBOVOUS));
  assert(search("robofolio notebook", ROBOFOLIO.concept));
  assert(!search("robofolio", ROBOVOUS, "", {}));
  assert(!search("robofolio", ROBOFOLIO.concept, "", {}));
  assert(!search("payroll", groups.bureau[1]));
  assert(!search("hrbock job", groups.hrbock[1], "", {}));
});

test("booking and notes apps remain usable independently and share the Robofolio picker", () => {
  const [bookings, notes] = [ROBOFOLIO.robovous, ROBOFOLIO.concept].map(appId =>
    installed.find(row => row.appId === appId));
  for (const app of [bookings, notes]) {
    assert.equal(groupSuites([app], sets)[0], app);
    const partial = installed.filter(row => row !== app);
    assert.equal(suiteMembership(catalog, partial).robofolio, undefined);
  }
  assert.deepEqual(groupSuites([notes, bookings], sets)[0].members, [bookings, notes]);
});


test("suite branding stays separate from package identity and preserves search", () => {
  assert.equal(displayAppName(HRBOCK.deploy, "HRbock Deploy"), "HrBock Deploy");
  assert.equal(displayAppName(MIPROPTI.desk, "Operator Desk"), "MiPropti Operator Desk");
  assert.equal(displayAppName(KEESBUCH.drop, "Keesbuch Drop"), "KeesBbuch Drop");
  assert.equal(displayAppName("unknown", "Operator Desk"), "Operator Desk");
  for (const q of ["Keesbuch", "KeesBbuch", "KeesBbuch receipts"]) {
    assert(matchesAppTerms(searchTerms(q), KEESBUCH.drop, sets, () => false));
  }
  const legacy = catalog.map(s => s.id === "hrbock" ? { ...s, name: "HRbock Suite" } : s);
  assert.deepEqual(suiteMembership(legacy, installed).hrbock, sets.hrbock);
});

test("AI, communications, compliance and toolbox groups use the exact member IDs and public labels", () => {
  const expected = {
    "ailagoon": [
      "AiRouter",
      "Jinn"
    ],
    "coms": [
      "Mermail",
      "Teleport",
      "BotMother"
    ],
    "toolbox": ["Habitat", "MiniGit", "Vintage"],
    "compliance": [
      "DueProcess",
      "NamedCoin",
      "Creeper",
      "OpenSanctions"
    ]
  };
  const titles = new Map([
    ["uzf9ywxnkkuye221vfs3w63mhfm4f106g538qq59u0gap3u32p4h", "Habitat"],
    ["pe3k6wapfczy7797n8xxu3qsn40sd1k4mvfmqv8kz2200dqavv50", "MiniGit"],
    ["yea96s13pj9d7ugxzjuc8447u0ar42drx8ty8vcy61zw130c1ueh", "Vintage"],
    ["v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh", "AiLagoon"],
    ["vau6r6xst3mg96npt6zf0wkc1hzycrtzprd2su7z38myaudam3kh", "Jinn"],
    ["wfy0c4706yw6rp70t4a4pse8c2spm0d4hdasya6vkc4fdhhyw86h", "MerMail"],
    ["ar4the0nec9myt6k4h5qw7x4fgwnyg8r8nf42t84jygst97c7e3h", "Teleport"],
    ["xjdtxcy392qtrf317pyutxt2h5m022h291juzj1fs7023qsck3j0", "BotMother"],
    ["47der88w353m8ne2j009yj7yzh9dhhmgqfy8an66qt0za1cj0ax0", "DueProcess Compliance Console"],
    ["8kea8reanvm5cw7awrxj8udguh5hf3yfcns01fmq7vq42ps2hvuh", "NamedCoin"],
    ["pm1afskzvf2vfasvxhwktk0u0sq7um0942psrdzdhf7w463n92eh", "Creeper"],
    ["msgn23jkp96yrup53t1yv71ens7kpda7yw10p8aepdzg7rhqssdh", "OpenSanctions"],
  ]);
  for (const [family, names] of Object.entries(expected)) {
    assert.deepEqual(sets[family].map(id => displayAppName(id, titles.get(id))), names);
    assert.deepEqual(groupSuites(installed.filter(row => sets[family].includes(row.appId)).reverse(), sets)
      [0].members.map(m => m.appId), sets[family]);
  }
  assert(matchesAppTerms(searchTerms("ai router"), sets.ailagoon[0], sets, () => false));
  assert(matchesAppTerms(searchTerms("communications"), sets.coms[0], sets, () => false));
  assert.equal(displayAppName("unknown", "AiLagoon"), "AiLagoon");
});

test("only Teleport uses the second action and discovery names leave receipts unchanged", () => {
  const coms = catalog.find(family => family.id === "coms");
  assert.deepEqual(coms.members.map(m => m.actionIndex), [0, 1, 0]);
  for (const index of [0, 2, "1", null, undefined]) {
    const members = coms.members.map(m => m.appId === COMS.teleport ? { ...m, actionIndex: index } : m);
    assert.deepEqual(suiteMembership([{ ...coms, members }], installed), {});
  }
  for (const id of [...sets.ailagoon, ...sets.coms, ...sets.compliance, ...sets.toolbox]) {
    assert.equal(receiptAppName(id, "approved name"), "approved name");
  }
});
