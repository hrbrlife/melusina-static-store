import React, { useState } from "react";
import { euros, gigabytes, storagePackPrice, runtimePrice } from "./price-summary.mjs";
import chart from "./ultra-engraving.svg?inline";
import "./plan-comparison.css";

export const planLabel = p => p.name;
export const customHandle = p => ["pro", "ultra"].includes(p.id);
const paths = {
  "payg": "M2 9q2.5-3 5 0t5 0 5 0 5 0M2 15q2.5-3 5 0t5 0 5 0 5 0",
  "starter": "M2 20q10-8 20 0H2zm8-4q3-4 3-10m0 0q-4-1-8 3m8-3Q9 1 5 4m8 2q2-6 7-3m-7 3q6-2 9 3m-9-3q4 0 4 6M3 13h.2",
  "indie": "M12 2a10 10 0 1 1-0.01 0M17 7l-3 7-7 3 3-7z",
  "pro": "M2 21h20M8 21l2-11h4l2 11M9 10V6h6v4M8 6l4-4 4 4M2 6l3 1M22 6l-3 1M3 11l2-1M21 11l-2-1M10 15h4",
  "ultra": "M4 22V3m0 2c6-5 12 3 17-1v13c-5 4-11-4-17 1m6-4 5-2m-5-1 5 4m-5-7a2.5 2.5 0 1 1 5 0q0 2-2.5 2T10 8zm1.7 0h.1m1.4 0h.1"
};
export function PlanIcon({ id }) {
  return <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[id]} /></svg>;
}

export default function PlanComparison({ book, annual, onAnnual, onExplore }) {
  const { plans, extraMB, pearlPrice, extraPearls } = book.account;
  const [pair, setPair] = useState([0, 1]);
  const change = (side, value) => {
    const next = [...pair];
    if (value === pair[1 - side]) next[1 - side] = pair[side];
    next[side] = value;
    setPair(next);
  };
  const savings = plans.filter(p => p.month).map(p => Math.round(100 * (1 - p.year / (12 * p.month))));
  const common = savings.every(s => s === savings[0]) && savings[0];
  const browser = book.resources.find(r => r.workload === "browser");
  const desktop = book.resources.find(r => r.workload === "desktop");
  const rate = (r, p) => "€" + runtimePrice(r.amount, 60, p.runtimeBps);
  const rows = [
    ["Active Pearls", p => p.pearls ?? "Unlimited"],
    ["Storage", p => gigabytes(p.storageMB)],
    ["Custom @handle", p => customHandle(p) ? "Choose your own" : "Generated"],
    ["Paid app & Pearl licenses", p => p.allLicenses ? <strong className="pc-included">✓ Included</strong> : "Separate"],
    ["Extra " + extraPearls + " slots", p => p.pearls === null ? "Included" : euros(pearlPrice)],
    ["Extra " + gigabytes(extraMB), p => euros(storagePackPrice(book.account, p))],
    ["Vintage browser / h", p => rate(browser, p)],
    ["Vintage desktop / h", p => rate(desktop, p)],
    ["CPU hour · Preview", p => book.account.cpuHour ? euros(book.account.cpuHour * (10000 - p.runtimeBps) / 10000) : "Pending"],
    ["AI credits / month", p => p.aiCredits.toLocaleString("en-GB")],
    ["Hosted AI · Preview", p => p.discountBps ? p.discountBps / 100 + "% off" : "Standard"],
  ];
  const render = (indexes, compact) => <table className={compact ? "pc-pair" : "pc-all"}
      aria-label={annual ? "Account plans with annual payment" : "Account plans with monthly payment"}>
    <thead>
      <tr>
        <th scope="col">{compact ? "Compare" : "Per account"}</th>
        {indexes.map((index, i) => {
          const p = plans[index];
          return <th scope="col" key={i} data-plan={p.id}>
            {compact ? <label><PlanIcon id={p.id} /><select aria-label={i ? "Second plan" : "First plan"} value={index}
                onChange={e => change(i, Number(e.target.value))}>
              {plans.map((option, k) => <option value={k} key={option.id}>{option.id === "payg" ? "Pay as you go" : planLabel(option)}</option>)}
            </select><span aria-hidden="true">Change ⌄</span></label> : <span className="pc-name">
              <PlanIcon id={p.id} />
              {p.name}
            </span>}
          </th>;
        })}
      </tr>
    </thead>
    <tbody>
      <tr className="pc-cost">
        <th scope="row">{annual ? "Per year" : "Per month"}<small>Base price</small></th>
        {indexes.map(k => {
          const p = plans[k];
          return <td key={k} data-plan={p.id}><b>{euros(annual ? p.year : p.month)}</b>
            <small>{!p.month ? "No subscription" : annual ? "Paid annually" : "Paid monthly"}</small>
          </td>;
        })}
      </tr>
      {rows.map(([title, value], i) => <tr key={title} className={i === 4 || i === 6 ? "pc-section" : undefined}>
        <th scope="row">{title}</th>
        {indexes.map(k => <td data-plan={plans[k].id} key={k}>{value(plans[k])}</td>)}
      </tr>)}
    </tbody>
    {onExplore && <tfoot><tr>
      <th scope="row">Estimate cost</th>
      {indexes.map(k => <td key={k} data-plan={plans[k].id}>
        <button type="button" onClick={() => onExplore(plans[k].id)}
            aria-label={"Estimate " + plans[k].name}>Calculate <span aria-hidden="true">↓</span></button>
      </td>)}
    </tr></tfoot>}
  </table>;

  return <section className="pc-compare" aria-label="Compare plan costs">
    <div className="pc-tools">
      <div role="group" aria-label="Billing period">
        <button type="button" aria-pressed={!annual} onClick={() => onAnnual(false)}>Monthly</button>
        <button type="button" aria-pressed={annual} onClick={() => onAnnual(true)}>Annual
          {common > 0 && <span>Save {common}%</span>}
        </button>
      </div>
      <small aria-live="polite">{annual ? "Annual discount applies to the plan." : "Pay for extras as you go."}</small>
    </div>
    <div className="pc-frame" style={{"--pc-chart": "url(\""+chart+"\")"}}>
      {render(plans.map((_, i) => i), false)}
      {render(pair, true)}
    </div>
    <p className="pc-foot"><strong>Vintage</strong> includes {browser.included} remote browser minutes and {desktop.included} remote desktop minutes
      per account each month. Approve each Pearl to use included time. Set a limit for extra time, billed per started minute. CPU time is a preview, with no charge on Alpha. Extra GB, CPU time and hourly usage share one discount. AI credits are shared across approved AiLagoon Pearls. Hosted AI is unavailable.</p>
  </section>;
}
