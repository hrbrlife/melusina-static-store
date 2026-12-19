// Display only. The catalog still controls installation and each app owns its launches.
export const BUREAU = Object.freeze({
  doc: "v38a293urgrhgpppr5q15j3chfv965zhqvte5v3terdhfxrd4h5h",
  sheets: "fz7r56h1kr79g4v65cgxf7dv85ymt3ysas2em90739ry3vczt8t0",
  diagram: "sexh707e9gpems03ae8c71wn02ummdahaxh40tsnd1snapfp8420",
  paint: "q4332kctv72tw70z8cgfk0adxve57p12fe34vfyhcftactv6w360",
});

export function bureauMembers(suites, apps) {
  if (!Array.isArray(suites) || !Array.isArray(apps)) return [];
  const matches = suites.filter(suite => suite?.id === "bureau");
  if (matches.length !== 1 || matches[0].name !== "Bureau Suite") return [];
  const members = matches[0].members;
  if (!Array.isArray(members) || members.length !== Object.keys(BUREAU).length) return [];
  const ids = [];
  for (const member of members) {
    if (!member || !Object.hasOwn(BUREAU, member.id) || BUREAU[member.id] !== member.appId ||
        member.actionIndex !== 0 || ids.includes(member.appId) ||
        apps.filter(app => app?.appId === member.appId).length !== 1) return [];
    ids.push(member.appId);
  }
  return ids;
}

// Apply this after access checks, favorites, categories and search. Keep the original
// member objects so a group can never supply an install URL, package or command.
export function groupBureau(rows, ids) {
  if (!Array.isArray(ids) || !ids.length) return rows;
  const members = ids.map(id => rows.find(row => row.appId === id && !row.dev)).filter(Boolean);
  if (members.length < 2) return rows;
  const first = rows.find(row => members.includes(row));
  return rows.flatMap(row => {
    if (row === first) return [{ appTitle: "Bureau Suite", members }];
    return members.includes(row) ? [] : [row];
  });
}
