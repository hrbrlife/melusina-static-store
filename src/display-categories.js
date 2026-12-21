// SPK releases use both schema enum names and human-readable category labels.
// Keep signed catalog rows untouched. Normalize only the display and filter keys.
const names = new Map([
  ["communications", "Communications"],
  ["developertools", "Developer Tools"],
  ["office", "Office"],
  ["productivity", "Productivity"],
  ["social", "Social"],
]);

export function displayCategories(values) {
  const labels = new Set();
  if (!Array.isArray(values)) return [];
  for (const raw of values) {
    if (typeof raw !== "string") continue;
    const label = raw.trim().replace(/\s+/gu, " ");
    if (label && label.toLowerCase() !== "all") {
      labels.add(names.get(label.replaceAll(" ", "").toLowerCase()) ?? label);
    }
  }
  return [...labels];
}
