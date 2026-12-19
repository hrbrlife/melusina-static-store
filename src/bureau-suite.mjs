// Display only. The catalog still controls installation and each app owns its launches.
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
});

const formerNames = new Map([
  [ROBOFOLIO.contacts, ["bureau contacts"]],
  [ROBOFOLIO.cal, ["bureau calendar", "bureau cal", "robofolio calendar"]],
  [ROBOFOLIO.secrets, ["goldkey", "goldenkey", "gold key", "golden key"]],
]);

export function matchesSuite(needle, appId, bureauIds, robofolioIds) {
  if (bureauIds.includes(appId)) return "bureau suite".includes(needle);
  if (!robofolioIds.includes(appId)) return false;
  if ("robofolio".includes(needle)) return true;
  // A search for the old suite alone should only surface that suite.
  if ("bureau".startsWith(needle)) return false;
  return Boolean(formerNames.get(appId)?.some(name => name.includes(needle)));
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
        apps.filter(app => app?.appId === member.appId).length !== 1) return [];
    ids.push(member.appId);
  }
  return ids;
}

// Apply this after access checks, favorites, categories and search. Keep the original
// member objects so a group can never supply an install URL, package or command.
export function groupBureau(rows, ids) {
  return groupRows(rows, ids, "Bureau Suite", "/bureau-suite.svg");
}

export function groupSuites(rows, bureauIds, robofolioIds) {
  return groupRows(groupBureau(rows, bureauIds), robofolioIds, "Robofolio", "/robofolio.svg");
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
