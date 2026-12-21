// Public suite identities. Only the release catalog selects versions and packages.
export const BUREAU = Object.freeze({
  doc: "v38a293urgrhgpppr5q15j3chfv965zhqvte5v3terdhfxrd4h5h",
  sheets: "fz7r56h1kr79g4v65cgxf7dv85ymt3ysas2em90739ry3vczt8t0",
  diagram: "sexh707e9gpems03ae8c71wn02ummdahaxh40tsnd1snapfp8420",
  paint: "q4332kctv72tw70z8cgfk0adxve57p12fe34vfyhcftactv6w360",
});

export const ROBOFOLIO = Object.freeze({
  contacts: "trymnqgywrmc3pskv6160e7h2gjscm9kentjkeah6pnvyeqeq0kh",
  cal: "p0wjp099ry06x0shap6ts270x55tn24pa5pt5029qdyhpqkaztv0",
  secrets: "quckdm544ydg12dmx8jt7t6vgnmy2trtt8jnsjv3afxvcfas4hvh",
  robovous: "yrj9mjcakaz4rmadm6w4dcyqekdtfqdvhxxjensxh03crp96cg6h",
  concept: "3d7mcsfj1c5xtuyg3ycxfq1fxd26vcwupa4w5ua7t8ypcsupd6uh",
});

export const MIPROPTI = Object.freeze({
  building: "trnexckeqk52ueny78tu571791g6e8s1wmyfq0c9djcdcr5xfchh",
  desk: "t3s9wv96ss92ka3eftxqg5qm8e5ezw07xyuk1xdm2prj1kn058wh",
  mandate: "kwr1wh28napqprfqg585g4qtj9xvm7qyme5n0fhpz2ux3s9g8vhh",
});

export const HRBOCK = Object.freeze({
  register: "z9rf4c9x2shvsdyze467jwaqh8ntpzvd5q6gfmzht4apa5m4cv70",
  deploy: "ktkcf0aspy4eqqs079e3dnw3v5rkn54eg4vf3kxx1wvtx18xqsg0",
  payroll: "s3441hau5p52vc8vhfzmzkkp16p13ya1tmvp15ku5hm2kyqueaqh",
  safety: "te50yudqxksm9ghu3t4cpvfaaph4sh19a92n3u00z05m1uf46cd0",
  academy: "6jgjw71rjqffp9r6w3hph0w2t8js3yfzpt9tkrcm2kfajmzqst4h",
});

export const SUITES = Object.freeze([
  { id: "bureau", name: "Bureau Suite", icon: "/bureau-suite.svg", apps: BUREAU },
  { id: "robofolio", name: "Robofolio", icon: "/robofolio.svg", apps: ROBOFOLIO },
  { id: "mipropti", name: "MiPropti Suite", icon: "/mipropti.svg", apps: MIPROPTI },
  { id: "hrbock", name: "HRbock Suite", icon: "/hrbock.svg", apps: HRBOCK },
].map(Object.freeze));

export const ROBOVOUS = ROBOFOLIO.robovous;

// Keep these labels identical in discovery and the installed-app search.
// They never determine membership, package eligibility or launch commands.
export const APP_PURPOSE = Object.freeze({
  [BUREAU.doc]: "Write and edit documents",
  [BUREAU.sheets]: "Build spreadsheets and track budgets",
  [BUREAU.diagram]: "Draw flowcharts and diagrams",
  [BUREAU.paint]: "Edit images and paint on a canvas",
  [ROBOFOLIO.contacts]: "Organize contacts and address books",
  [ROBOFOLIO.cal]: "Schedule events and manage calendars",
  [ROBOFOLIO.secrets]: "Keep passwords in a private vault",
  [ROBOFOLIO.robovous]: "Book appointments and group classes",
  [ROBOFOLIO.concept]: "Share notes, photos and ideas",
  [MIPROPTI.building]: "Shared property, inspections and repairs",
  [MIPROPTI.desk]: "Manage work across properties",
  [MIPROPTI.mandate]: "Owner agreements, leases and rent",
  [HRBOCK.register]: "Staff records, contracts and leave",
  [HRBOCK.deploy]: "Staffing and job assignments",
  [HRBOCK.payroll]: "Pay runs, approvals and payslips",
  [HRBOCK.safety]: "Site risks and incidents",
  [HRBOCK.academy]: "Courses and qualifications",
});

const keywords = new Map([
  [BUREAU.doc, "word processor"], [BUREAU.paint, "photo editor"],
  [ROBOFOLIO.cal, "agenda"], [ROBOFOLIO.robovous, "bookings scheduling calendar teams"],
  [ROBOFOLIO.concept, "notebook writing"],
  [MIPROPTI.desk, "property management"], [MIPROPTI.mandate, "rental management"],
]);

export function searchTerms(value) {
  return value.trim().toLowerCase().split(/\s+/).filter(Boolean);
}

export function matchesAppTerms(terms, appId, groups, matchesField) {
  if (!terms.length) return true;
  const family = SUITES.find(s => groups[s.id]?.includes(appId));
  const purpose = family ? APP_PURPOSE[appId] : "";
  const termsText = [family?.name, family?.id === "bureau" ? "office" : "",
    purpose, purpose && keywords.get(appId)].filter(Boolean).join(" ").toLowerCase();
  return terms.every(term => termsText.includes(term) || matchesField(term));
}

export function matchesSuite(needle, appId, groups) {
  return SUITES.some(({ id, name }) =>
    groups[id]?.includes(appId) && name.toLowerCase().includes(needle));
}

export function suiteMembership(suites, apps) {
  const groups = {};
  for (const { id, name, apps: allowed } of SUITES) {
    const ids = validatedMembers(suites, apps, id, name, allowed);
    if (ids.length) groups[id] = Object.freeze(ids);
  }
  return Object.freeze(groups);
}

export const bureauMembers = (suites, apps) =>
  validatedMembers(suites, apps, "bureau", "Bureau Suite", BUREAU);

export const robofolioMembers = (suites, apps) =>
  validatedMembers(suites, apps, "robofolio", "Robofolio", ROBOFOLIO);

function validatedMembers(suites, apps, id, name, allowed) {
  if (!Array.isArray(suites) || !Array.isArray(apps)) return [];
  const matches = suites.filter(suite => suite?.id === id);
  if (matches.length !== 1 || matches[0].name !== name) return [];
  const members = matches[0].members;
  if (!Array.isArray(members) || members.length !== Object.keys(allowed).length) return [];
  const ids = [];
  for (const member of members) {
    if (!member || !Object.hasOwn(allowed, member.id) || allowed[member.id] !== member.appId ||
        member.actionIndex !== 0 || ids.includes(member.appId) ||
        apps.filter(app => app?.appId === member.appId).length !== 1 ||
        apps.some(app => app?.appId === member.appId && (app.appStallOnly || app.dev))) return [];
    ids.push(member.appId);
  }
  return ids;
}

// Apply this after access checks, favorites, categories and search. Keep the original
// member objects so a group can never supply an install URL, package or command.
export function groupBureau(rows, ids) {
  return groupRows(rows, ids, "Bureau Suite", "/bureau-suite.svg");
}

export function groupSuites(rows, groups) {
  return SUITES.reduce((result, family) =>
    groupRows(result, groups[family.id], family.name, family.icon), rows);
}

function groupRows(rows, ids, appTitle, suiteIcon) {
  if (!Array.isArray(ids) || !ids.length) return rows;
  const members = ids.map(id => rows.find(row => row.appId === id && !row.dev)).filter(Boolean);
  if (members.length < 2) return rows;
  const first = rows.find(row => members.includes(row));
  return rows.flatMap(row => {
    if (row === first) return [{ appTitle, members, suiteIcon }];
    return members.includes(row) ? [] : [row];
  });
}
