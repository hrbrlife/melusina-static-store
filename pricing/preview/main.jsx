import React, { useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import PlanComparison, { planLabel } from "../../src/PlanComparison.jsx";
import { euros, storagePackPrice } from "../../src/price-summary.mjs";
import book from "./book.json";
import logo from "./pearl-bay.svg?inline";
import "./site.css";

const { plans, extraPearls, pearlPrice, extraMB } = book.account;
const [browser, desktop] = ["browser", "desktop"].map(k => book.resources.find(r => r.workload === k));
const yearly = book.offers.filter(o => o.scope === "pearl" && o.term === "year");
const short = name => name === "DueProcess Compliance Console" ? "DueProcess" : name;
const packs = (used, included, step) => Math.max(0, Math.ceil((used - included) / step));
const show = n => "€" + (n / 1000).toLocaleString("en-GB", {minimumFractionDigits:2,maximumFractionDigits:3});
const presets = {
  "Pearl 51": [51, 2.5, 0, 0, 0, 0, 1, 0],
  "Three AiLagoons": [51, 2.5, 3, 0, 0, 0, 1, 0],
  "Studio": [400, 85, 6, 8, 600, 300, 1, 25],
  "Large team": [1800, 1000, 15, 14, 3000, 5000, 50, 0],
};
function estimate(plan, annual, values, nonCoin) {
  const [count, gb, ai, perMonth, web, desk, quantity = 1, once = 0] = values;
  const annualApps = yearly.map((o, i) => ({...o, count:values[i+8] || 0}));
  const totalCount = Math.max(count, ai + annualApps.reduce((n,o)=>n+o.count,0));
  const appCost = o => plan.allLicenses ? 0 : Math.max(0, o.count - o.free) * o.amount;
  const yearlyCost = annualApps.reduce((n,o) => n + appCost(o), 0);
  const slots = plan.pearls === null ? 0 : packs(totalCount, plan.pearls, extraPearls);
  const space = packs(Math.round(gb * 1000), plan.storageMB, extraMB);
  const unit = storagePackPrice(book.account, plan);
  const recurring = plan.allLicenses ? 0 : quantity * Math.round(perMonth * 1000);
  const single = plan.allLicenses ? 0 : Math.round(once * 1000);
  const rate = (r, n) => Math.ceil(Math.max(0, n - r.included) * r.amount * (10000 - plan.runtimeBps) / 10000);
  const time = rate(browser, web) + rate(desktop, desk);
  const cpu = Math.ceil((values[8+yearly.length] || 0) * (book.account.cpuHour || 0) * (10000-plan.runtimeBps) / 10000);
  const base = annual ? plan.year : plan.month;
  const surcharge = n => nonCoin ? Math.ceil(n * book.feeBps / 10000) : 0;
  const extra = slots * pearlPrice + space * unit;
  const repeatFee = slots * surcharge(pearlPrice) + space * surcharge(unit) +
    quantity * surcharge(plan.allLicenses ? 0 : Math.round(perMonth * 1000)) + surcharge(time) + surcharge(cpu);
  const fee = surcharge(yearlyCost) + surcharge(base) + surcharge(single) + repeatFee;
  const months = annual ? 12 : 1;
  const lines = [
    [plan.name + (annual ? " · 12 months" : " · 1 month"), base],
    [slots ? slots + " × " + extraPearls + " extra slots" : "Extra slots", months * slots * pearlPrice],
    [space ? space * extraMB / 1000 + " GB of extra storage" : "Extra storage", months * space * unit],
    ...annualApps.filter(o => appCost(o)>0).map(o=>[short(o.name) + " · 1 year", appCost(o)]),
    ...(recurring ? [["Other recurring licenses", months * recurring]] : []),
    ...(single ? [["Other one-time licenses", single]] : []),
    ["Vintage sessions", months * time],
    ...(cpu ? [["CPU time · Preview", months * cpu]] : []),
    ...(nonCoin ? [["Estimated service fee · " + book.feeBps / 100 + "%", fee + (months - 1) * repeatFee]] : []),
  ];
  return { plan, lines, totalCount, total: lines.reduce((s, [, v]) => s + v, 0) };
}

function Pricing() {
  const [annual, setAnnual] = useState(false);
  const [id, setId] = useState("payg");
  const [other, setOther] = useState(false);
  const [usage, setUsage] = useState(presets["Pearl 51"]);
  const calc = useRef(null);
  const all = plans.map(p => estimate(p, annual, usage, other));
  const cheapest = all.reduce((a,b) => a.total <= b.total ? a : b);
  const chosen = all.find(r => r.plan.id === id);
  const explore = key => { setId(key); calc.current.focus({preventScroll:true}); calc.current.scrollIntoView({block:"start"}); };
  const labels = ["Active Pearls", "Storage (GB)", "Of which AiLagoon", "Each license (€/month)", "Browser minutes / month", "Desktop minutes / month", "Other paid licenses", "One-time fees (€)"];
  const set = (index, v) => {
    const next = usage.slice();
    next[index] = Math.min(100000, Math.max(0, Math.round(v * ([1,3,7,8+yearly.length].includes(index) ? 100 : 1)) / ([1,3,7,8+yearly.length].includes(index) ? 100 : 1)));
    if (index === 2 || index >= 8) next[0] = Math.max(next[0],
      next[2] + yearly.reduce((n, o, i) => n + (next[8+i] || 0), 0));
    setUsage(next);
  };
  return <>
    <header>
      <a className="brand" href="#plans"><img src={logo} alt="" /> PEARL BAY <span>🇱🇺</span></a>
      <nav><a href="#plans">Plans</a><a href="#apps">Apps</a><a href="#estimate">Calculator</a><a href="#details">Details</a></nav>
      <span className="preview">Pricing preview</span>
    </header>
    <main>
      <section id="plans">
        <h1>Plans &amp; pricing</h1>
        <p className="lead">Start with 50 Pearls and 2.5 GB free. Add space as you go, or choose a plan.</p>
        <PlanComparison book={book} annual={annual} onAnnual={setAnnual} onExplore={explore}/>
        <div className="tips">
          <div><b>What counts as a Pearl?</b>One workspace, like a document or a chat room. Each active Pearl you own uses one slot. Shared access uses none.</div>
          <div><b>Does a free slot cover the license?</b>Each app has its own free allowance. Ultra includes paid app and per-Pearl licenses while subscribed. Usage stays separate.</div>
          <div><b>How do I pay?</b>Pay in MLSNA at the prices shown. Other methods add {book.feeBps/100}%. Alpha uses test funds only. One test MLSNA represents €1.</div>
        </div>
      </section>
      <section id="apps">
        <h2>App licenses</h2>
        <p className="lead">Per account, per app. Ultra includes paid licenses while you subscribe.</p>
        <div className="list"><table>
          <thead><tr><th>App</th><th>Included Pearls</th><th>Each extra Pearl</th></tr></thead>
          <tbody>
            <tr><th>Bureau Suite</th><td>All</td><td>Free</td></tr>
            <tr><th>Robofolio</th><td>All</td><td>Free</td></tr>
            <tr><th>AiLagoon</th><td>All</td><td>Hosted AI usage only</td></tr>
            {yearly.map(o=><tr key={o.sku}><th>{short(o.name)}</th><td>{o.free}</td>
              <td>{euros(o.amount)} {o.term==="year"?"/ year":"once"}</td></tr>)}
            <tr><th>Vintage</th><td>All</td><td>Pay for usage</td></tr>
            <tr><th>InstaDAO</th><td colSpan="2">Pricing undecided</td></tr>
          </tbody>
        </table></div>
        <p className="info">Free licenses still use account slots. Move a Pearl to Trash to free its slot. A paid annual license can be reused in the same app until it expires. No automatic renewals.</p>
        <h3>Usage is separate on every plan</h3>
        <div className="tips">
          <div><b>Storage</b>All your Pearls share one storage allowance. Additional GB cost less on higher plans. Vintage saves and retained files in Trash count toward storage.</div>
          <div><b>AI inference</b>AI credits are a monthly allowance shared across approved Pearls. They have no cash value. Approve each Pearl in the Shell before it can use credits. Choose credits only or set an extra MLSNA limit. Hosted AI will be priced per token with plan discounts. It’s unavailable on Alpha. Your own provider bills you directly when you use your key.</div>
          <div><b>CPU time</b>One CPU hour means one core working for an hour. Idle time does not count. Exclude Vintage sessions from this estimate. CPU charges are a preview only.</div>
        </div>
      </section>
      <section id="estimate" ref={calc} tabIndex={-1}>
        <h2>Estimate your {annual ? "year" : "first month"}</h2>
        <p className="lead">Compare a subscription with buying just the extras you need.</p>
        <div className="presets">{Object.entries(presets).map(([label, values]) =>
          <button key={label} aria-pressed={usage === values} onClick={() => setUsage(values)}>{label}</button>)}</div>
        <div className="estimate">
          <div className="inputs">
            <label>Plan<select value={id} onChange={e=>setId(e.target.value)}>{plans.map(p=><option key={p.id} value={p.id}>{planLabel(p)}</option>)}</select></label>
            <label>Plan payment<select value={annual?"year":"month"} onChange={e=>setAnnual(e.target.value==="year")}><option value="month">Monthly</option><option value="year">Annual</option></select></label>
            {[0,1,2].map(i=><label key={i}>{labels[i]}<input type="number" step={[1,3,7].includes(i)?0.01:1} min="0" max="100000" value={usage[i] ?? (i===6?1:0)} onFocus={e=>e.target.select()} onChange={e=>set(i,Number(e.target.value))}/></label>)}
            <details className="full counts"><summary>DueProcess, MerMail, Teleport, Jinn &amp; MiniGit · Enter counts</summary>
              <small>These counts are part of your {chosen.totalCount} active Pearls. Your total rises automatically when needed. New annual licenses are due in full.</small>
              {yearly.map((o,i)=><label key={o.sku}>{short(o.name)} · {o.free} free
                <input type="number" step="1" min="0" max="100000" value={usage[8+i] || 0}
                  onFocus={e=>e.target.select()} onChange={e=>set(8+i,Number(e.target.value))}/></label>)}
            </details>
            {[6,3,7,4,5].map(i=><label key={i}>{labels[i]}<input type="number" step={[3,7].includes(i)?0.01:1} min="0" max="100000" value={usage[i] ?? (i===6?1:0)} onFocus={e=>e.target.select()} onChange={e=>set(i,Number(e.target.value))}/></label>)}
            <label className="full">CPU hours / month · Preview<input type="number" step="0.01" min="0" max="100000"
              value={usage[8+yearly.length] ?? 0} onFocus={e=>e.target.select()} onChange={e=>set(8+yearly.length,Number(e.target.value))}/></label>
            <label className="full">Payment method<select value={other?"other":"coin"} onChange={e=>setOther(e.target.value!=="coin")}>
              <option value="coin">MLSNA · Base price</option><option value="other">Card or SOL · +{book.feeBps/100}% estimated</option>
            </select></label>
            {chosen.totalCount > usage[0] && <small className="full" role="status">Your app counts require at least {chosen.totalCount} active Pearls. We used that total.</small>}
            <small className="full">New account estimate. Other fees are optional. Exclude costs already covered by the app counts above.</small>
          </div>
          <div className="invoice" aria-live="polite">
            <span>{annual ? "Estimated annual total" : "Estimated first month"}</span>
            <strong>{show(chosen.total)}</strong>
            {chosen.lines.map(([label, n]) => <div key={label}><span>{label}</span><b>{show(n)}</b></div>)}
            <p>{cheapest.total < chosen.total ? <button onClick={()=>setId(cheapest.plan.id)}>Try {cheapest.plan.name} for {show(cheapest.total)} →</button> : "Lowest total for this example and billing period."}</p>
          </div>
        </div>
        <p className="info">{annual ? "The annual estimate repeats your usage and capacity packs throughout the year. Only the base subscription is discounted." : "Prices include one month of extra capacity."} Packs and licenses are bought separately. Vintage is estimated from monthly use. A limit is required before paid time starts.</p>
      </section>
      <section id="details">
        <h2>What happens next?</h2>
        <details open><summary>My 51st Pearl and my third AiLagoon</summary>
          <p>On Pay-as-you-go, moving a Pearl to Trash frees one slot. Keeping all 51 costs {euros(pearlPrice)} for {extraPearls} more slots for a month. If the new Pearl is your third AiLagoon, there’s no extra license cost. You approve the pack before you pay.</p></details>
        <details><summary>Licenses and AI</summary>
          <p>All AiLagoon Pearls have a free license. Each needs your approval before it can use even the included AI credits. Set a paid limit or choose included credits only. Local AI and personal provider keys use no Pearl Bay AI credits. Your provider may bill you directly. Hosted model rates are a preview.</p>
          {book.offers.filter(o=>!o.euroCents && o.term==="once").map(o=><p key={o.sku}>{o.name} includes {o.free} Pearls and a {o.trial}-day trial. After that, {euros(o.amount)} once or {euros(book.offers.find(r=>r.appId===o.appId&&r.term==="year").amount)} annually {o.scope==="app"?"for the whole app":"per extra Pearl"}.</p>)}</details>
        <details><summary>Can I choose my @handle?</summary><p>Pro and Ultra let you choose an available username. Your display name is editable on every plan. You keep your handle if your plan expires.</p></details>
        <details><summary>Pro or Ultra?</summary><p>Both have unlimited slots. Ultra adds 750 GB, includes paid app and Pearl licenses and raises the usage discount from 10% to 15%. At 1,000 GB, Pro plus extra storage costs €234 a month before licenses. Ultra breaks even against Pro at €565 in licenses that month. For up to 500 Pearls, Indie plus extra storage totals €200 before licenses. The break-even point is €599 against Indie. These examples use monthly base prices and exclude metered sessions. One-time licenses you’ve already bought stay yours.</p></details>
        <details><summary>If I downgrade or a pack expires</summary><p>If your account is over capacity you have 14 days within the old limits. A red coin marks the deadline in Billing. Then new Pearl creation pauses until you have room. Existing data stays in place. Files in Trash still use storage. License terms and usage discounts follow the active plan.</p></details>
        <details><summary>Payments on Alpha</summary><p>Test the MLSNA faucet or a compatible linked wallet. Card checkout through CyberTeller and direct SOL payments are simulated. The account ledger records every payment in MLSNA. Check the fee in your quote before confirming. Nothing on this page charges you or changes your plan.</p></details>
      </section>
    </main>
    <footer>PEARL BAY Luxembourg · Pricing preview <a href="#plans">Back to plans ↑</a></footer>
  </>;
}
createRoot(document.getElementById("root")).render(<Pricing />);
