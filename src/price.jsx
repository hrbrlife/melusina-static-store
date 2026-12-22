import React, { createContext, useContext, useEffect, useState } from "react";
import { previewPrice, priceSummary, validateBook } from "./price-summary.mjs";
import { ALPHA_SHELL } from "./alpha-install.js";

export const alphaStore = ["https://bazaar.alpha.pbay.lu", "https://store.alpha.pbay.lu"].includes(location.origin);
const Prices = createContext(null);
const billing = ALPHA_SHELL + "/account";
const units = n => (n / 1000).toLocaleString(undefined, { maximumFractionDigits: 3 });

export function PriceBook({ children }) {
  const [book, setBook] = useState(null);
  const [attempt, retry] = useState(0);
  useEffect(() => {
    if (!alphaStore) return;
    let active = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 9000);
    (async () => {
      try {
        const response = await fetch("/assets/alpha-mlsna.json", {
          signal: controller.signal, cache: "no-store", credentials: "omit", redirect: "error",
        });
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (!await validateBook(data)) throw new Error();
        if (active) setBook(data);
      } catch {
        if (active) setBook(false);
      } finally { clearTimeout(timeout); }
    })();
    return () => { active = false; controller.abort(); clearTimeout(timeout); };
  }, [attempt]);
  useEffect(() => {
    if (!alphaStore) return;
    const update = () => { if (!document.hidden) retry(i => i + 1); };
    const timer = setInterval(update, 60000);
    document.addEventListener("visibilitychange", update);
    window.addEventListener("online", update);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", update);
      window.removeEventListener("online", update);
    };
  }, []);
  return <Prices.Provider value={{ book, refresh: () => { setBook(null); retry(i => i + 1); } }}>
    {children}
  </Prices.Provider>;
}

export function BillingLink() {
  return alphaStore && <a className="billing-link" href={billing + "#services"} rel="noopener noreferrer"
      target="_blank">Balance &amp; billing ↗</a>;
}

function PriceState() {
  const { book, refresh } = useContext(Prices);
  return <div role="status" className="price-state">
    {book === null ? "Checking prices…" : <>Prices unavailable
      <button type="button" onClick={refresh}>Retry</button><BillingLink /></>}
  </div>;
}

export function MarketPrices({ apps, onSelect, icon: Icon, filtering }) {
  const { book } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return <PriceState />;
  if (filtering) return <p className="market-note">Free installation · Test MLSNA prices
    {book.feeBps > 0 && <> · Card or SOL adds {book.feeBps / 100}%</>}</p>;
  const paid = new Set([...book.offers, ...(book.resources || [])].map(o => o.appId));
  const featured = apps.filter(a => paid.has(a.appId));
  if (!featured.length) return null;
  return <section className="market-prices" aria-label="Prices and plans">
    <div className="price-heading">
      <h2>Prices &amp; plans</h2>
      <p>Install for free. Pay the listed price in test MLSNA{book.feeBps > 0 && <>
        {" "}or add {book.feeBps / 100}% for card or SOL</>}. No automatic renewals.</p>
    </div>
    <div className="priced-apps">
      {featured.map(app => <button key={app.appId} type="button" onClick={() => onSelect(app.appId)}>
        <Icon app={app} size={42} />
        <span><strong>{app.name}</strong><Price app={app} summary /></span>
        <span aria-hidden="true">›</span>
      </button>)}
    </div>
  </section>;
}

export function Price({ app, detail = false, summary = false }) {
  const { book } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return detail ? <PriceState /> : null;
  const rows = book.offers.filter(o => o.appId === app.appId);
  const resources = book.resources?.filter(r => r.appId === app.appId);
  if (resources?.length) {
    const saved = resources.find(r => r.unit === "byte-day");
    const runtime = resources.filter(r => !r.unit);
    const label = r => r.workload === "browser" ? "Browser" : "Desktop";
    if (!detail) return <span className="price-line has-plans" data-price-for={summary ? undefined : app.appId}>
      <span>Free Pearls · Metered usage</span>
      {runtime.map(r => <span key={r.workload}>{label(r)} · {units(60 * r.amount)} MLSNA/h</span>)}
      {saved && <span>Saved storage · {saved.included / 2 ** 20} MiB free per Pearl</span>}
    </span>;
    return <section aria-label="Pricing" className="app-pricing">
      <div className="price-heading"><h2>Vintage resources</h2><span>Free Pearls · Usage per account</span></div>
      <div className="price-table">{runtime.map(r => <div key={r.workload} className="rate">
        <div><strong>{label(r)}</strong><small>{r.included} minutes included each month</small></div>
        <div><small>Per active minute</small><strong>{units(r.amount)} MLSNA</strong></div>
        <div><small>60 paid minutes</small><strong>{units(60 * r.amount)} MLSNA</strong></div>
      </div>)}
        {saved && <div className="rate">
          <div><strong>Saved storage</strong><small>{saved.included / 2 ** 20} MiB free per Pearl</small></div>
          <div><small>Per extra {saved.block / 2 ** 20} MiB or part</small><strong>{units(saved.amount)} MLSNA/day</strong></div>
          <div><small>Measured at midnight UTC</small><strong>Temporary sessions are free to store</strong></div>
        </div>}
      </div>
      <div className="price-foot">
        <p>Minimal, Wine and Development share the Desktop rate. Shared viewers count once. Startup is free. Spending starts only when you set a limit for a Pearl.
          Only the current save counts, even when closed. Alpha covers usage above your limit. Card or SOL adds {book.feeBps / 100}% when funding your account.</p>
        <a target="_blank" rel="noopener noreferrer" className="market-action"
            href={billing + "?offer=" + encodeURIComponent(app.appId) + "#services"}>Manage resources ↗</a>
      </div>
    </section>;
  }
  const preview = previewPrice(rows);
  if (!detail) return <span className={"price-line" + (rows.length ? " has-plans" : "")}
      data-price-for={summary ? undefined : app.appId}>
    {preview.title && <span>{preview.title}</span>}
    {preview.terms && <span>{preview.scope && <b>{preview.scope} · </b>}{preview.terms}</span>}
  </span>;
  if (!rows.length) return <div className="price-free"><strong>Free Pearls</strong>
    <span>Install and create Pearls at no charge on Alpha.</span><BillingLink /></div>;
  const { title, terms, plans, lagoon } = priceSummary(rows, book.feeBps);
  return <section aria-label="Pricing" className="app-pricing">
    <div className="price-heading">
      <h2>{title}</h2><span>{lagoon ? "Free includes " + units(book.freeAllowance) +
        " MLSNA of inference each month" : terms + (rows[0].euroCents ? " · €2 once per additional Pearl" : "")}</span>
    </div>
    <div className="price-table">
      {plans.map(plan => {
        const offer = rows.find(row => row.name === plan.name);
        return <div className="rate" key={plan.name}>
          {lagoon && <div><strong>{offer.tier}</strong>
            <small>{units(offer.allowance)} MLSNA of inference / month</small></div>}
          <div><small>Pay in MLSNA</small><strong>{plan.base}</strong></div>
          <div><small>Card or SOL{book.feeBps ? " · " + book.feeBps / 100 + "% fee included" : ""}</small>
            <strong>{plan.card}</strong></div>
        </div>;
      })}
    </div>
    <div className="price-foot">
      {rows[0].euroCents && <p>Pearl Bay models are coming soon. Input and output tokens will be priced separately, with discounts from your Pearl Bay subscription. Your own provider bills you directly when you use its key.</p>}
      <p>{lagoon ? "One plan covers your account. Pearls are free." :
        rows[0].scope === "app" ? "One license covers all your Pearls in this app." :
        "One license covers one extra Pearl. Move it to Trash to reuse the slot."}
        {" "}Installation is free. Test funds only. Renew manually.</p>
      <a target="_blank" rel="noopener noreferrer" className="market-action"
          href={billing + "?offer=" + encodeURIComponent(app.appId) + "#services"}>
        {lagoon ? "Compare plans" : "Check my coverage"} ↗
      </a>
    </div>
  </section>;
}
