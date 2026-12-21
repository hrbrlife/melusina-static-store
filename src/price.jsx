import { priceSummary } from "./price-summary.mjs";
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

export function Price({ app, detail = false }) {
  const [book, setBook] = useState(null);
  useEffect(() => {
    if (!["bazaar.alpha.pbay.lu", "store.alpha.pbay.lu"].includes(location.hostname)) return;
    let active = true;
    load().then(b => { if (active) setBook(b); });
    return () => { active = false; };
  }, []);
  const rows = book?.offers.filter(o => o.appId === app.appId);
  if (!book) return null;
  if (!rows?.length) return detail ?
    <p style={{ color: "#b1d6e0", fontSize: 14 }}>No per-Pearl charge on Alpha.</p> : null;
  const { title, terms, plans, lagoon } = priceSummary(rows, book.feeBps);
  if (!detail) return <div data-price-for={app.appId}
      style={{ fontSize: 13, lineHeight: 1.5, color: "#8de9ef", margin: "4px 0 8px", paddingInline: 10 }}>
    {terms && <div style={{ color: "#bad5df" }}>{terms}</div>}
    {!lagoon && <div><strong>{title}</strong> · {plans[0].base}</div>}
  </div>;
  return <section aria-label="Pricing" style={{ maxWidth: 700, padding: "16px 18px", color: "#dcebf7",
    marginBottom: 20, background: "#142132", border: "1px solid #335368", borderRadius: 12, lineHeight: 1.6 }}>
    <strong style={{ color: "#8de9ef" }}>{title}</strong>
    {terms && <div style={{ fontSize: 14 }}>{terms}</div>}
    {plans.map(plan => <div key={plan.name} style={{ marginTop: 10 }}>
      {lagoon && <strong>{plan.name}</strong>}
      <div style={{ fontWeight: 600 }}>{plan.base}</div>
      {book.feeBps > 0 && <div style={{ color: "#b1c7d9", fontSize: 14 }}>
        Card or SOL including {book.feeBps / 100}% · {plan.card}
      </div>}
    </div>)}
    <p style={{ fontSize: 14, marginBottom: 4 }}>
      {lagoon ? "The plan covers inference across your account. Creating a Pearl is free." :
        rows[0].scope === "app" ? "One licence covers all your Pearls in this app." :
          "Each purchase covers one Pearl."} Installation is free. Alpha uses test funds.
    </p>
    <a target="_blank" rel="noopener noreferrer" style={{ color: "#79eaff", display: "inline-flex",
      minHeight: 44, alignItems: "center", fontWeight: 700 }}
      href={"https://alpha.pbay.lu/account?offer=" + encodeURIComponent(app.appId) + "#services"}>
      Review plans in PEARL BAY ↗
    </a>
  </section>;
}
