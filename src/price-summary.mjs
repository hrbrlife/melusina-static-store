// Prices arrive in milli-MLSNA. Round the service fee up once, just as the Shell does.
export function priceText(row, feeBps = 0) {
  const total = (row.amount + Math.ceil(row.amount * feeBps / 10000)) / 1000;
  const amount = total.toLocaleString(undefined, {
    minimumFractionDigits: Number.isInteger(total) ? 0 : 2, maximumFractionDigits: 3,
  });
  return amount + " MLSNA" + ({ month: "/month", year: "/year", once: " once" })[row.term];
}

export function priceSummary(rows, feeBps) {
  const { scope, trial, free } = rows[0];
  const lagoon = scope === "lagoon";
  const terms = lagoon ? "Free + 3 plans" :
    [free ? free + " free " + (free === 1 ? "Pearl" : "Pearls") : "",
      trial ? "One " + trial + "-day trial" : ""].filter(Boolean).join(" · ");
  const title = lagoon ? "AiLagoon plans" : scope === "app" ? "Whole app" : "Per extra Pearl";
  const plans = [...new Set(rows.map(r => r.name))].map(name => {
    const prices = rows.filter(r => r.name === name);
    return { name, base: prices.map(r => priceText(r)).join(" or "),
      card: prices.map(r => priceText(r, feeBps)).join(" or ") };
  });
  return { title, terms, plans, lagoon };
}

// A missing, partial or stale response must never appear as a free catalog.
// The revision checks consistency with the publisher's format. Only the Shell
// can quote or confirm a payment.
export async function validateBook(book) {
  const { revision, ...data } = book;
  if (data.schema !== "alpha-mlsna-1" || data.network !== "synthetic" ||
      !Number.isSafeInteger(data.feeBps) || data.feeBps < 0 || data.feeBps > 2500 ||
      !Number.isSafeInteger(data.freeAllowance) || data.freeAllowance <= 0 ||
      !Array.isArray(data.offers) || !data.offers.length) return false;
  if (data.resources !== undefined) {
    const kinds = new Set(["browser", "desktop"]);
    if (data.resources?.length === 3) kinds.add("storage");
    if (!Array.isArray(data.resources) || data.resources.length !== kinds.size ||
      data.resources.some(r => !r || r.appId !== "yea96s13pj9d7ugxzjuc8447u0ar42drx8ty8vcy61zw130c1ueh" ||
        r.name !== "Vintage" || !kinds.delete(r.workload) ||
        !Number.isSafeInteger(r.amount) || r.amount < 1 || r.amount > 1000 ||
        (r.workload === "storage" ?
          r.unit !== "byte-day" || r.block !== 268435456 || r.included !== 67108864 :
          r.unit !== undefined || r.block !== undefined || !Number.isSafeInteger(r.included) || r.included < 0 || r.included > 1440) ||
        data.offers.some(o => o?.appId === r.appId))) return false;
  }
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  const result = await crypto.subtle.digest("SHA-256", bytes);
  const digest = Array.from(new Uint8Array(result), n => n.toString(16).padStart(2, "0")).join("");
  return digest === revision && data.offers.every(row =>
    row && typeof row.appId === "string" && Number.isSafeInteger(row.amount) && row.amount > 0 &&
    ["lagoon", "app", "pearl"].includes(row.scope) && ["once", "year", "month"].includes(row.term));
}

export function previewPrice(rows) {
  if (!rows.length) return { title: "Free Pearls" };
  const { scope, free, trial } = rows[0];
  if (scope === "lagoon") {
    const monthly = rows.filter(r => r.term === "month");
    const choices = monthly.length ? monthly : rows;
    const lowest = choices.reduce((a, b) => a.amount < b.amount ? a : b);
    return { title: "Free plan", terms: "Paid plans from " + priceText(lowest) };
  }
  const title = [free && (free + " free " + (free === 1 ? "Pearl" : "Pearls")),
    trial && (trial + "-day trial")].filter(Boolean).join(" · ");
  return { title, terms: rows.map(row => priceText(row)).join(" or "),
    scope: scope === "app" ? "Whole app" : "Per extra Pearl" };
}
