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
