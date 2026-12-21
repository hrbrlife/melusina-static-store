import React, { useEffect, useState } from "react";

let published;
function load() {
  if (!published) published = fetch("/assets/alpha-mlsna.json", { cache: "no-store" }).then(async r => {
    if (!r.ok) return null;
    const plan = await r.json();
    if (plan.schema !== "alpha-mlsna-1" || plan.network !== "synthetic" || !Array.isArray(plan.offers)) return null;
    return plan;
  }).catch(() => null);
  return published;
}

const format = o => (o.amount / 1000).toLocaleString(undefined, { maximumFractionDigits: 3 }) + " MLSNA " +
  ({ month: "/ month", year: "/ year", once: "once" })[o.term];

export function Price({ app, detail = false }) {
  const [book, setBook] = useState(null);
  useEffect(() => {
    if (!["bazaar.alpha.pbay.lu", "store.alpha.pbay.lu"].includes(location.hostname)) return;
    let active = true;
    load().then(b => { if (active) setBook(b); });
    return () => { active = false; };
  }, []);
  const rows = book?.offers.filter(o => o.appId === app.appId);
  if (!rows?.length) return null;
  const { free, trial, scope } = rows[0];
  const lagoon = scope === "lagoon";
  const label = lagoon ? "Free + 3 plans" :
    [free ? free + " free Pearls" : "", trial ? trial + "-day trial" : "", "Per " +
      (scope === "app" ? "app" : "Pearl")].filter(Boolean).join(" · ");
  if (!detail) return <div style={{ fontSize: 13, lineHeight: 1.5, color: "#75e3ef", marginTop: 6 }}>{label}</div>;
  const plans = [...new Set(rows.map(o => o.name))];
  return <section aria-label="Pricing" style={{ maxWidth: 680, padding: "16px 18px", color: "#dcebf7",
    marginBottom: 20, background: "#142132", border: "1px solid #335368", borderRadius: 12, lineHeight: 1.6 }}>
    <strong>{label}</strong>
    {plans.map(name => <div key={name}>{lagoon ? name + " · " : ""}
      {rows.filter(o => o.name === name).map(format).join(" or ")}</div>)}
    <p style={{ fontSize: 14, marginBottom: 8 }}>Alpha test funds · {book.feeBps / 100}% fee for cards and SOL.
      Installation is free. Purchases and renewals need your confirmation.</p>
    <a target="_blank" rel="noopener noreferrer" style={{ color: "#79eaff", display: "inline-flex",
      minHeight: 44, alignItems: "center", fontWeight: 700 }}
      href={"https://alpha.pbay.lu/account?offer=" + encodeURIComponent(app.appId) + "#services"}>
      Review plans in PEARL BAY ↗
    </a>
  </section>;
}
