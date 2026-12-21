import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import assert from "node:assert/strict";

// Copy the navigation shared by both frontends. The development build keeps
// its own installation destination, availability policy and popup handling.
export function projectNavigation(canonical, updated, src, dest, flag) {
  const name = "market-navigation.mjs";
  const moduleText = readFileSync(resolve(src, name), "utf8");
  const file = resolve(dest, name);
  if (flag === "--write") writeFileSync(file, moduleText);
  assert.equal(readFileSync(file, "utf8"), moduleText);

  const declaration = canonical.match(/^import .* from "\.\/market-navigation\.mjs";$/m)?.[0];
  assert.ok(declaration);
  if (!updated.includes(declaration)) updated = declaration + "\n" + updated;
  const copy = (begin, end, targetBegin = begin) => {
    const a = canonical.indexOf(begin), b = canonical.indexOf(end, a);
    const c = updated.indexOf(targetBegin), d = updated.indexOf(end, c);
    assert.ok(a >= 0 && b > a && c >= 0 && d > c, "Missing navigation boundary " + begin);
    updated = updated.slice(0, c) + canonical.slice(a, b) + updated.slice(d);
  };
  copy("function AppCard(", "function ScreenshotGallery(");
  copy("function DetailPage(", "  if (!app) return null;");
  copy("  const renderBtnStyle = ", "  /* ---- OVERVIEW TAB");
  copy("          <button ref={backButton}", "          <span style={{",
    updated.includes("ref={backButton}") ? "          <button ref={backButton}" :
      "          <button onClick={onClose} {...renderBtnStyle");
  const navigation = "  // Read deep links only after";
  copy(navigation, "  const onInstall = useCallback",
    updated.includes(navigation) ? navigation : "  /* ─── ?app=<appId>");
  copy("  const onSelect = useCallback((id, initTab, initSubTab)", "  if (selectedApp) {");
  return updated;
}
