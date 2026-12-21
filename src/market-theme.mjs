export function chooseTheme(parameter, stored, dark) {
  return [parameter, stored].find(item => item === "dark" || item === "light") || (dark ? "dark" : "light");
}

export function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="theme-color"]').content = theme === "dark" ? "#172332" : "#ffffff";
  try { localStorage.setItem("bazaar.theme", theme); } catch { /* Private tab. */ }
}

export function initTheme() {
  let stored;
  try { stored = localStorage.getItem("bazaar.theme"); } catch { /* Private tab. */ }
  const param = new URLSearchParams(location.search).get("theme");
  setTheme(chooseTheme(param, stored, matchMedia("(prefers-color-scheme: dark)").matches));
}
