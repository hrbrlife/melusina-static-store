import { projectNavigation } from "./project-market-navigation.mjs";
// The Alpha development frontend has its own policy, shell origin, and
// individual-install path. Project only the suite UI onto a disposable copy.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const [, , target, flag] = process.argv;
if (!target || (flag && flag !== "--write")) {
  throw new Error("Usage: node scripts/project-suite-install.mjs DEVELOPMENT_UI [--write]");
}
const src = fileURLToPath(new URL("../src", import.meta.url));
const dest = resolve(target, "src");
assert.notEqual(src, dest);
const read = file => readFileSync(file, "utf8");
assert.match(read(resolve(dest, "installation-policy.js")), /const DEVELOPMENT_EDITION = true;/);
const groupsPath = resolve(dest, "bureau-suite.mjs");
const groupsModule = read(resolve(src, "bureau-suite.mjs"));
const canonical = read(resolve(src, "main.jsx"));
const file = resolve(dest, "main.jsx");
const original = read(file);
// Migrate the original two-suite UI while preserving its Alpha-specific
// access policy, public-app filtering and individual install path.
let updated = original
  .replace("bureauMembers, robofolioMembers, groupSuites", "suiteMembership, groupSuites")
  .replace("import { suiteMembership, groupSuites", "import { MIPROPTI, HRBOCK, suiteMembership, groupSuites")
  .replace("  const [robofolioIds, setRobofolioIds] = useState([]);\n" +
    "  const [bureauIds, setBureauIds] = useState([]);", "  const [suiteIds, setSuiteIds] = useState({});")
  .replace("            setBureauIds(bureauMembers(j.suites, projected));\n" +
    "            setRobofolioIds(robofolioMembers(j.suites, projected));",
    "            setSuiteIds(suiteMembership(j.suites, projected));")
  .replaceAll("bureauIds, robofolioIds", "suiteIds");
for (const statement of ["setSuiteIds(suiteMembership(j.suites, projected));",
  "groupSuites(filtered, suiteIds)"]) {
  assert.ok(updated.includes(statement) && canonical.includes(statement), statement);
}
assert.doesNotMatch(updated, /bureauIds|robofolioIds/);
const imports = 'import { openSuiteInstall, suiteSelection } from "./suite-install.mjs";';
if (!updated.includes(imports)) updated = imports + "\n" + updated;
const suiteImport = canonical.match(/^import .* from "\.\/bureau-suite\.mjs";$/m)?.[0];
assert.ok(suiteImport);
updated = updated.replace(/^import .* from "\.\/bureau-suite\.mjs";$/m, suiteImport);

// The shared suite header and license summary need matching price components.
const priceImport = /^import .* from "\.\/price\.jsx";$/m;
assert.ok(priceImport.test(updated) && priceImport.test(canonical));
updated = updated.replace(priceImport, canonical.match(priceImport)[0]);
for (const name of ["price.jsx", "price-summary.mjs", "market.css"]) {
  const shared = read(resolve(src, name));
  const targetFile = resolve(dest, name);
  if (flag === "--write") writeFileSync(targetFile, shared);
  assert.equal(read(targetFile), shared, name);
}
updated = updated.replace("return { ...projected, categories: displayCategories(projected.categories) };",
  "return { ...projected, name: displayAppName(projected.dev ? null : projected.appId, projected.name),\n" +
  "        categories: displayCategories(projected.categories) };");
assert.ok(updated.includes("name: displayAppName("));

function projectBlock(begin, end, initial = begin) {
  const a = canonical.indexOf(begin), b = canonical.indexOf(end, a);
  const c = updated.indexOf(updated.includes(begin) ? begin : initial);
  const d = updated.indexOf(end, c);
  assert(a >= 0 && b > a && c >= 0 && d > c, begin);
  updated = updated.slice(0, c) + canonical.slice(a, b) + updated.slice(d);
}
projectBlock("const runtimeContractInfo = (app) => {", "\n};");
projectBlock(".suite-shortcuts{display:grid;", ".bureau-suite header img{", ".bureau-suite{grid-column:");
projectBlock("function AppSuite(", "function AppCard(");
projectBlock("  const families = useMemo(", "  const selectedApp =", "  const categories = useMemo(");
projectBlock('      <div className="market-wrap market-catalog">', "      {/* grid */}");
projectBlock('          <section className="catalog-empty"', '      </main>',
  '          <div style={{ textAlign: "center", padding: "80px 20px", color: T.textDim }}>\n            <div style={{\n              fontSize: 56, marginBottom: 16, opacity: .3,');
projectBlock("          <span id=\"catalog-summary\"", '        {catalogState === "loading" ? (',
  '          <span style={{\n            fontSize: 11, color: T.textDim,\n            fontFamily: "\'JetBrains Mono\', monospace",\n            letterSpacing: ".06em",');
projectBlock('            <input type="search" aria-label="Search apps"', '          </label>');
updated = updated.replace('{DEVELOPMENT_EDITION && (\n          <section className="appstall-entry"',
    '{DEVELOPMENT_EDITION && category === "All" && !query.trim() && (\n          <section className="appstall-entry"');
updated = projectNavigation(canonical, updated, src, dest, flag);
const moduleText = read(resolve(src, "suite-install.mjs"));
const modulePath = resolve(dest, "suite-install.mjs");
if (flag === "--write") {
  writeFileSync(groupsPath, groupsModule);
  writeFileSync(modulePath, moduleText);
  writeFileSync(file, updated);
}
assert.equal(read(groupsPath), groupsModule);
assert.equal(read(file), updated);
assert.equal(read(modulePath), moduleText);
console.log("Suite install controls match the release source.");
