import { accountPolicy } from "./account-pricing.mjs";

// The Alpha book uses milli-MLSNA for license and account prices and euro
// millionths for token previews. Keep the two units separate.
export function euros(amount, scale = 1000) {
  const value = amount / scale;
  return "€" + value.toLocaleString(undefined, {
    minimumFractionDigits: Number.isInteger(value) ? 0 : 2, maximumFractionDigits: 6,
  });
}

export function gigabytes(mb) {
  return (mb / 1000).toLocaleString() + " GB";
}

// A storage pack is billed as a single purchase, rounded up to milli-MLSNA.
export function storagePackPrice(account, plan) {
  return Math.ceil(account.storagePrice * (10000 - plan.runtimeBps) / 10000);
}

// Display the underlying rate. Only the Shell rounds cumulative paid time
// up to the nearest milli-MLSNA, never each individual minute.
export function runtimePrice(amount, minutes, runtimeBps = 0) {
  const rate = amount * minutes * (10000 - runtimeBps) / 10000000;
  return rate.toLocaleString(undefined, { maximumFractionDigits: minutes === 60 ? 4 : 7 });
}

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
  if (!book || typeof book !== "object") return false;
  const { revision, ...data } = book;
  if (data.schema !== "alpha-mlsna-1" || data.network !== "synthetic" ||
      !Number.isSafeInteger(data.feeBps) || data.feeBps < 0 || data.feeBps > 2500 ||
      !Number.isSafeInteger(data.freeAllowance) || data.freeAllowance < 0 ||
      !Array.isArray(data.offers) || !data.offers.length) return false;
  if (data.account !== undefined) {
    // Account storage replaces Vintage's daily meter. Never present both.
    if (!data.hosted || data.resources?.length !== 2 || data.freeAllowance !== 0) return false;
    try {
      accountPolicy(data.account, ok => { if (!ok) throw new Error("Invalid account prices"); });
    } catch { return false; }
  }
  if (data.hosted) {
    const ai = data.offers.filter(o => o?.appId === "v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh");
    if (data.freeAllowance !== 0 || (data.account ? ai.length !== 0 : (ai.length !== 1 || ai[0].name !== "AiLagoon" || ai[0].scope !== "pearl" ||
        ai[0].amount !== 2000 ||
        ai[0].euroCents !== 200 || ai[0].term !== "once" || ai[0].free !== 2 || ai[0].trial !== 0)) ||
        data.hosted.currency !== "EUR" || data.hosted.per !== 1000000 ||
        !Array.isArray(data.hosted.models) || !data.hosted.models.length || data.hosted.models.length > 50 ||
        new Set(data.hosted.models.map(m => m?.id)).size !== data.hosted.models.length ||
        data.hosted.models.some(m => m?.available !== false || !/^[A-Z]{2}$/.test(m.country) ||
          typeof m.id !== "string" || !m.id || typeof m.name !== "string" || !m.name.trim() ||
          !Number.isSafeInteger(m.inputMicros) || !Number.isSafeInteger(m.outputMicros) ||
          m.inputMicros < 1 || m.outputMicros < 1 || m.inputMicros > 1e9 || m.outputMicros > 1e9)) return false;
    const apps = new Map(), skus = new Set();
    for (const offer of data.offers) {
      if (!offer || typeof offer.name !== "string" || !offer.name.trim() ||
          !["app", "pearl"].includes(offer.scope) || !["once", "year"].includes(offer.term) ||
          offer.sku !== [offer.appId, offer.scope, offer.term].join("-") || skus.has(offer.sku) ||
          !Number.isSafeInteger(offer.free) || offer.free < 0 || offer.free > 1000 ||
          !Number.isSafeInteger(offer.trial) || offer.trial < 0 || offer.trial > 365 ||
          (offer !== ai[0] && offer.euroCents !== undefined)) return false;
      const prev = apps.get(offer.appId);
      if (prev && ["scope", "free", "trial", "name"].some(key => offer[key] !== prev[key])) return false;
      apps.set(offer.appId, offer);
      skus.add(offer.sku);
    }
  } else if (!data.freeAllowance) return false;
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
    row && typeof row.appId === "string" && /^[a-z0-9]{52}$/.test(row.appId) &&
    Number.isSafeInteger(row.amount) && row.amount > 0 && row.amount <= 10000000 &&
    ["lagoon", "app", "pearl"].includes(row.scope) && ["once", "year", "month"].includes(row.term));
}

// Group only complete suites that have a single identical annual rate in the active book.
export function suiteRate(book, members) {
  if (!book?.account || !members?.length) return null;
  let rate;
  for (const { appId } of members) {
    const rows = book.offers.filter(o => o.appId === appId);
    if (rows.length !== 1) return null;
    const row = rows[0];
    if (row.scope !== "pearl" || row.term !== "year" || row.trial || row.free < 1 ||
        (rate && (row.amount !== rate.amount || row.free !== rate.free))) return null;
    rate = row;
  }
  return { free: rate.free, amount: rate.amount };
}

export function previewPrice(rows) {
  if (!rows.length) return { title: "Free app license" };
  const { scope, free, trial } = rows[0];
  if (scope === "lagoon") {
    const monthly = rows.filter(r => r.term === "month");
    const choices = monthly.length ? monthly : rows;
    const lowest = choices.reduce((a, b) => a.amount < b.amount ? a : b);
    return { title: "Free plan", terms: "Paid plans from " + priceText(lowest) };
  }
  if (rows[0].euroCents) return { title: free + " free Pearls", scope: "Per extra Pearl",
    terms: "€" + rows[0].euroCents / 100 + " once · " + rows[0].amount / 1000 + " test MLSNA" };
  const title = [free && (free + " free " + (free === 1 ? "Pearl" : "Pearls")),
    trial && (trial + "-day trial")].filter(Boolean).join(" · ");
  return { title, terms: rows.map(row => priceText(row)).join(" or "),
    scope: scope === "app" ? "Whole app" : "Per extra Pearl" };
}
