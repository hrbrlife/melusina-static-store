import PlanComparison, { PlanIcon, customHandle } from "./PlanComparison.jsx";
import React, { createContext, useContext, useEffect, useRef, useState } from "react";
import {
  euros, gigabytes, runtimePrice, suiteRate, previewPrice, priceSummary, validateBook,
} from "./price-summary.mjs";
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

function AlphaTerms({ book }) {
  return <p className="alpha-terms">Alpha · Test MLSNA only.{book.account && " €1 represents 1 test MLSNA."}
    {book.feeBps > 0 && <> Card or SOL adds {book.feeBps / 100}%.</>} No automatic renewals.</p>;
}

function Capacity({ plan }) {
  return <span className="plan-capacity">
    {plan.pearls === null ? "Unlimited" : plan.pearls} <span className="slot-label">Pearl </span>slots
    <span className="capacity-separator"> · </span><span className="storage-size">{gigabytes(plan.storageMB)}</span>
  </span>;
}

function Extras({ account }) {
  const { extraPearls, pearlPrice, extraMB, storagePrice } = account;
  return <p className="account-extras">
    <strong>Extra capacity</strong> · {extraPearls} slots for {euros(pearlPrice)}/month
    {pearlPrice % extraPearls === 0 && <> ({euros(pearlPrice / extraPearls)} per slot)</>} or{" "}
    <span className="storage-size">{gigabytes(extraMB)}</span> for {euros(storagePrice)}/month before discounts.
    {" "}No subscription needed.
  </p>;
}

const licensePlan = account => account.plans.find(p => p.allLicenses).name;

// A local comparison only. The public catalog never reads the visitor's account
// or starts a subscription. All purchases go through the authenticated Shell.
function ComparePlans({ book }) {
  const dialog = useRef(null);
  const [annual, setAnnual] = useState(false);
  const { account } = book;
  return <>
    <button className="compare-plans" type="button" aria-haspopup="dialog"
        onClick={() => dialog.current.showModal()}>Compare plans <span aria-hidden="true">›</span></button>
    <dialog ref={dialog} className="plans-dialog" aria-label="Compare account plans"
        onClick={event => { if (event.target === dialog.current) dialog.current.close(); }}>
      <div>
        <header>
          <h2>Compare account plans</h2>
          <button type="button" aria-label="Close comparison" onClick={() => dialog.current.close()}>×</button>
        </header>
        <div className="plan-content">
          <AlphaTerms book={book} />
          <PlanComparison book={book} annual={annual} onAnnual={setAnnual} />
          <Extras account={account} />
          <p>Renew packs manually each month. Moving a Pearl to Trash frees a slot.
            Files kept for recovery still use storage.</p>
          <p>{licensePlan(account)} covers all app and Pearl licenses, including third-party apps,
            while subscribed. Usage is billed separately. Hosted AI is unavailable.</p>
          <p>Over capacity after a downgrade? You have 14 days to adjust. After that, new Pearls pause. Existing data stays safe.</p>
          <a target="_blank" rel="noopener noreferrer" className="market-action"
              href={billing + "#services"}>Manage plan &amp; capacity ↗</a>
        </div>
      </div>
    </dialog>
  </>;
}

function AccountSummary({ book, plan = book.account.plans[0] }) {
  return <div className="account-summary">
    <p><strong>{plan.name}</strong> · <Capacity plan={plan} /> included.
      {" "}Each active Pearl you own uses one slot.</p>
    <ComparePlans book={book} />
  </div>;
}

function RateText({ rate }) {
  return <>{rate.free} free Pearls per app. Each additional Pearl costs {euros(rate.amount)} per year.</>;
}

export function SuiteTerms({ members }) {
  const { book } = useContext(Prices);
  const rate = suiteRate(book, members);
  return rate ? <p className="suite-rate"><RateText rate={rate} /></p> : null;
}

export function MarketPrices({ apps, onSelect, icon: Icon, filtering, families, suiteIds }) {
  const { book } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return <PriceState />;
  if (filtering) return <div className="market-note">
    {book.account && <AccountSummary book={book} />}
    <AlphaTerms book={book} />
  </div>;
  const paid = new Set([...book.offers, ...(book.resources || [])].map(o => o.appId));
  if (book.account && book.hosted) paid.add(lagoonId);
  const grouped = (families || []).flatMap(family => {
    const ids = suiteIds[family.id];
    const members = ids.map(id => apps.find(app => app.appId === id));
    if (members.some(m => !m)) return [];
    const rate = suiteRate(book, members);
    if (!rate) return [];
    ids.forEach(id => paid.delete(id));
    return [{ name: family.name, rate }];
  });
  const featured = apps.filter(a => paid.has(a.appId));
  return <section className="market-prices" aria-label="Prices and plans">
    <div className="price-heading">
      <h2>Prices &amp; plans</h2>
      <AlphaTerms book={book} />
      {book.account && <ComparePlans book={book} />}
    </div>
    {book.account && <>
      <div className="plan-grid">
        {book.account.plans.map(plan => <div key={plan.id} data-plan={plan.id}>
          <div className="plan-name"><PlanIcon id={plan.id} />{plan.name}</div>
          <p><strong>{euros(plan.month)}</strong>/month</p>
          <Capacity plan={plan} />
          <small>{customHandle(plan) ? "Custom @handle" : "Generated @handle"}</small>
        </div>)}
      </div>
      <Extras account={book.account} />
    </>}
    {(featured.length > 0 || grouped.length > 0) && <>
      <div className="license-heading">
        {book.account && <h3>App licenses &amp; usage</h3>}
        <p>Install for free.{book.account && <> Each Pearl is a workspace that uses one slot.
          {" "}{licensePlan(book.account)} includes all licenses while subscribed. Storage above your allowance, AI inference and compute are separate from licenses.</>}</p>
      </div>
      {grouped.length > 0 && <ul className="suite-rates">
        {grouped.map(({ name, rate }) => <li key={name}><strong>{name}</strong> · <RateText rate={rate} /></li>)}
      </ul>}
      <div className="priced-apps">
        {featured.map(app => <button key={app.appId} type="button" onClick={() => onSelect(app.appId)}>
          <Icon app={app} size={42} />
          <span><strong>{app.name}</strong><Price app={app} summary /></span>
          <span aria-hidden="true">›</span>
        </button>)}
      </div>
    </>}
  </section>;
}

const workloadName = r => r.workload === "browser" ? "Browser" : "Desktop";
const offerLink = app => billing + "?offer=" + encodeURIComponent(app.appId) + "#services";

function VintagePrice({ app, resources, book }) {
  const [tier, setTier] = useState("payg");
  const plan = book.account?.plans.find(p => p.id === tier);
  const saved = resources.find(r => r.unit === "byte-day");
  const runtime = resources.filter(r => !r.unit);
  return <section aria-label="Pricing" className="app-pricing">
    <div className="price-heading">
      <h2>Vintage resources</h2>
      <span>Free app license · Usage per account</span>
      {plan && <label className="preview-tier">Preview rates
        <select value={tier} onChange={event => setTier(event.target.value)}>
          {book.account.plans.map(p => <option key={p.id} value={p.id}>{p.name}
            {p.runtimeBps > 0 && " · " + p.runtimeBps / 100 + "% off"}</option>)}
        </select>
      </label>}
    </div>
    <div className="price-table" aria-live="polite">
      {runtime.map(r => <div key={r.workload} className="rate">
        <div><strong>{workloadName(r)}</strong><small>{r.included} minutes included each month</small></div>
        <div><small>Per started minute</small><strong>{runtimePrice(r.amount, 1, plan?.runtimeBps)} MLSNA</strong></div>
        <div><small>Rate per paid hour</small><strong>{runtimePrice(r.amount, 60, plan?.runtimeBps)} MLSNA</strong></div>
      </div>)}
      {saved && <div className="rate">
        <div><strong>Saved storage</strong><small>{saved.included / 2 ** 20} MiB free per Pearl</small></div>
        <div><small>Per extra {saved.block / 2 ** 20} MiB or part</small><strong>{units(saved.amount)} MLSNA/day</strong></div>
        <div><small>Measured at midnight UTC</small><strong>Temporary sessions are free to store</strong></div>
      </div>}
    </div>
    <div className="price-foot">
      <div>
        {plan && <p><strong>Saved data counts once toward account storage.</strong>
          {" "}The total at each rate rounds up to the next 0.001 MLSNA.</p>}
        <p>Minimal, Wine and Development use the Desktop rate. Shared viewers count once. Startup is free.
          {" "}Approve this Pearl to use included time. Choose included time only or set a limit for extra minutes. Alpha covers usage above the limit.
          {saved && " Only the current save counts, even when closed."}</p>
        <AlphaTerms book={book} />
      </div>
      <a target="_blank" rel="noopener noreferrer" className="market-action"
          href={offerLink(app)}>Manage resources ↗</a>
    </div>
    {book.account && <AccountSummary book={book} plan={plan} />}
  </section>;
}

function HostedPreview({ hosted }) {
  return <details className="token-preview">
    <summary>Hosted AI prices · Preview only</summary>
    <p>Pearl Bay models are unavailable. These estimates are per million tokens before account discounts.
      Your provider bills you directly when you use your own key.</p>
    {hosted.models.map(m => <div key={m.id} className="rate">
      <div><strong>{m.name}</strong></div>
      <div><small>Input</small><strong>{euros(m.inputMicros, 1e6)}</strong></div>
      <div><small>Output</small><strong>{euros(m.outputMicros, 1e6)}</strong></div>
    </div>)}
  </details>;
}

export function Price({ app, detail = false, summary = false }) {
  const { book } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return detail ? <PriceState /> : null;
  const rows = book.offers.filter(o => o.appId === app.appId);
  const resources = book.resources?.filter(r => r.appId === app.appId);
  if (!rows.length && app.appId === "gcm92hhzx20xgtfakp0kpdywmav49m2p9wnq75rv35fez680j9k0") {
    return detail ? <section className="app-pricing"><h2>Pricing undecided</h2>
      <p>No InstaDAO license charge on Alpha. Account limits still apply.</p></section> :
      <span className="price-line">Pricing undecided</span>;
  }
  if (app.appId === lagoonId && book.hosted && book.account) {
    return detail ? <section className="app-pricing" aria-label="Pricing">
      <h2>Free license · Hosted AI billed by usage</h2>
      <p>Every AiLagoon Pearl uses one account slot. Approve access in the Shell to use shared monthly credits.
        Choose included credits only or set a limit for extra spending.</p>
      <p>Local models and personal keys use no account credits. Your provider may charge for use.</p>
      <HostedPreview hosted={book.hosted} />
      <div className="price-foot">
        <p>Hosted AI is unavailable on Alpha.</p>
        <a target="_blank" rel="noopener noreferrer" className="market-action"
            href={offerLink(app)}>AI credits &amp; limits ↗</a>
      </div>
      <AccountSummary book={book} />
    </section> : <span className="price-line has-plans" data-price-for={summary ? undefined : app.appId}>
      <span>Free license</span><span>Hosted AI · Preview only</span></span>;
  }
  const annual = suiteRate(book, [app]);
  if (!detail) {
    const preview = previewPrice(rows);
    const saved = resources?.find(r => r.unit === "byte-day");
    return <span className={"price-line" + (rows.length || resources?.length ? " has-plans" : "")}
        data-price-for={summary ? undefined : app.appId}>
      {resources?.length ? <>
        <span>Free license · Paid usage</span>
        {resources.filter(r => !r.unit).map(r =>
          <span key={r.workload}>{workloadName(r)} · {runtimePrice(r.amount, 60)} MLSNA/h</span>)}
        {saved && <span>Saved storage · {saved.included / 2 ** 20} MiB free per Pearl</span>}
        {book.account && <span>Saves use account storage</span>}
      </> : <>
        {preview.title && <span>{preview.title}</span>}
        {preview.terms && <span>{preview.scope && <b>{preview.scope} · </b>}{annual ? euros(annual.amount) + "/year" : preview.terms}</span>}
      </>}
    </span>;
  }
  if (resources?.length) return <VintagePrice app={app} resources={resources} book={book} />;
  if (!rows.length) return <section className="app-pricing" aria-label="Pricing">
    <div className="price-heading">
      <h2>Free app license</h2>
      <span>Install and use this app without a license fee.</span>
      {!book.account && <BillingLink />}
    </div>
    {book.account && <AccountSummary book={book} />}
  </section>;
  const { title, terms, plans, lagoon } = priceSummary(rows, book.feeBps);
  const ai = rows[0].euroCents;
  return <section aria-label="Pricing" className="app-pricing">
    <div className="price-heading">
      <h2>{title}{annual && " · " + euros(annual.amount) + "/year"}</h2><span>{lagoon ? "Free includes " + units(book.freeAllowance) +
        " MLSNA of inference each month" : terms + (ai ? " · " + euros(ai, 100) + " once per additional Pearl" : "")}</span>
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
      <div>
        <p>{lagoon ? "One plan covers your account. Pearls are free." :
          rows[0].scope === "app" ? "One license covers all your Pearls in this app." :
          "One license covers one extra Pearl. Move it to Trash to reuse the license."}
          {book.account && <> Account slots are separate. {licensePlan(book.account)} includes this license while subscribed.</>}</p>
        <p>Installation is free. Test funds only.{rows.some(r => r.term !== "once") && " Renew manually."}</p>
      </div>
      <a target="_blank" rel="noopener noreferrer" className="market-action" href={offerLink(app)}>
        {lagoon ? "Compare plans" : "Check my coverage"} ↗
      </a>
    </div>
    {ai && book.hosted && <HostedPreview hosted={book.hosted} />}
    {book.account && <AccountSummary book={book} />}
  </section>;
}

export function InstallPrice({ app }) {
  const { book } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return <PriceState />;
  return <div className="install-price">
    <strong>Installation is free</strong>
    <Price app={app} summary />
    {book.account && <p>Each active Pearl you own uses one account slot. Pay-as-you-go includes
      {" "}{book.account.plans[0].pearls} slots and {gigabytes(book.account.plans[0].storageMB)}.</p>}
    {book.hosted && app.appId === lagoonId &&
      <p>Hosted AI is unavailable. Local models and your own provider keys are separate from the Pearl license. Your provider may charge for use.</p>}
    <p>Alpha uses test funds only. Installing this app does not authorize spending.</p>
  </div>;
}

const lagoonId = "v4ywsgcuc6wgqvjre99k9j4js21rxt0hamxd5nsnn8q5vgw93gjh";
