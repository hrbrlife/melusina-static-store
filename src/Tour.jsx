import React, { useEffect, useRef, useState } from "react";
import scenes from "./tour-scenes.json";
import "./tour.css";

// Captures belong to an app ID, never a package name or a catalog position.
// An incoming catalog cannot choose a URL, a caption, or an install target.
const src = id => "/assets/tours/" + id + ".webp";
const features = {
  bureau: ["Plan your opening week.", "Draft an announcement, check prices in a sheet and turn your targets into a chart.", "diagram"],
  robofolio: ["Make room for your next client.", "Connect your calendar to your booking page. Keep appointments private and show clients only the times you have free.", "robovous"],
  ailagoon: ["Choose where your AI runs.", "Compare models, connect a provider and ask your assistant to check the work you share with it.", "router"],
  toolbox: ["Bring your tools with you.", "Check your home, review a change in Git or open a remote desktop from your browser.", "habitat"],
  coms: ["Turn enquiries into bookings.", "Answer an email, talk in a private room and give customers a booking button in Telegram.", "botmother"],
  compliance: ["Keep a record of each decision.", "Check an application, investigate possible matches and record why you approved a case.", "dueprocess"],
  mipropti: ["Follow a repair from start to finish.", "Track a repair request, coordinate the visit and check the owner’s statement.", "building"],
  hrbock: ["Get your team ready for work.", "Keep staff records, assign jobs and follow the training and safety checks each person needs.", "deploy"],
  keesbuch: ["Keep your accounts up to date.", "Collect receipts, track invoices and share approved accounts with your clients.", "book"],
};
const sequence = ["bureau","ailagoon","toolbox","robofolio","coms","compliance","keesbuch","mipropti","hrbock"];

export function featuredSuites(families) {
  return sequence.flatMap(id => {
    const item = families.find(f => f.id === id);
    if (!item) return [];
    const [title, body, key] = features[id];
    const frame = scenes[item.apps[key]]?.[0];
    return frame ? [{ title, body, image: frame[0], app: item.name, icon: "/icons"+item.icon, family: item }] : [];
  });
}
export function framesFor(apps) {
  return apps.flatMap(app => app.dev ? [] : (scenes[app.appId] || []).map(([image,title,body,context]) =>
    ({ app: app.name, item: app, title, body, image, context })));
}

function Control({ type }) {
  const d = { prev:"m15 5-7 7 7 7", next:"m9 5 7 7-7 7", pause:"M8 5v14M16 5v14",
    play:"M7 4v16l12-8z", zoom:"M9 4H4v5m11-5h5v5M4 15v5h5m6 0h5v-5", close:"m6 6 12 12M6 18 18 6" };
  return <svg viewBox="0 0 24 24" width="21" height="21" fill="none" stroke="currentColor"
      strokeWidth="1.85" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d[type]} /></svg>;
}

export function MarketTour({ slides, label, badge, onExplore, heading = false }) {
  const [index, setIndex] = useState(0);
  const [play, setPlay] = useState(() => !matchMedia("(prefers-reduced-motion: reduce)").matches);
  const [visible, setVisible] = useState(false);
  const [zoom, setZoom] = useState(false);
  const [actual, setActual] = useState(false);
  const [loaded, setLoaded] = useState("");
  const ref = useRef(null), dialog = useRef(null);
  const total = slides.length, at = index % total;
  const frame = slides[at];
  const running = visible && play && total > 1 && !zoom && frame?.image === loaded;
  useEffect(() => {
    if (!ref.current) return;
    let seen = false;
    const visibility = () => setVisible(seen && !document.hidden);
    const observer = new IntersectionObserver(([entry]) => {
      seen = entry.intersectionRatio >= .26;
      visibility();
    }, { threshold: [0, .26] });
    observer.observe(ref.current);
    const mq = matchMedia("(prefers-reduced-motion: reduce)");
    const pauseOnChange = () => { if (mq.matches) setPlay(false); };
    mq.addEventListener("change", pauseOnChange);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      observer.disconnect();
      document.removeEventListener("visibilitychange",visibility);
      mq.removeEventListener("change",pauseOnChange);
    };
  }, [total]);
  useEffect(() => {
    if (!running) return;
    const id = setTimeout(() => setIndex(i => (i + 1) % total), 8000);
    return () => clearTimeout(id);
  }, [index, running, total]);
  if (!frame) return null;
  const go = n => setIndex((n + total) % total);
  const keys = e => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault(); go(at + (e.key === "ArrowRight" ? 1 : -1));
    }
  };
  const nav = total > 1 && <div className="tour-buttons">
    <button type="button" aria-label="Previous slide" onClick={()=>go(at-1)}><Control type="prev"/></button>
    <span>{at+1} / {total}</span>
    <button type="button" aria-label="Next slide" onClick={()=>go(at+1)}><Control type="next"/></button>
  </div>;
  const caption = frame.context || frame.app;
  return <section ref={ref} aria-label={label} aria-roledescription="slideshow" onKeyDown={keys}
      className={"product-tour"+(heading?" featured-tour":"")}>
    <div className="tour-copy">
      <div className="tour-kicker">
        {frame.icon ? <img src={frame.icon} width="44" height="44" alt=""/> : badge?.(frame.item)}
        <span>{frame.app}</span>
      </div>
      <div key={frame.title} className="tour-caption" aria-live={play ? "off":"polite"}>
        <h3>{frame.title}</h3>
        <p>{frame.body}</p>
      </div>
      <div className="tour-tools">
        {onExplore && <button className="tour-explore" type="button" onClick={()=>onExplore(frame.family)}>
          Explore suite <Control type="next"/></button>}
        {total>1 && <button type="button" aria-label={play?"Pause tour":"Play tour"} onClick={()=>setPlay(!play)}>
          <Control type={play?"pause":"play"}/></button>}
        {nav}
      </div>
    </div>
    <button type="button" className="tour-screen" aria-label={"Enlarge screenshot of "+caption}
        onClick={()=>{setZoom(true);dialog.current.showModal()}}>
      <img key={frame.image} className="tour-shot" alt={caption+" — "+frame.title} src={src(frame.image)}
        loading={heading?"eager":"lazy"} onLoad={()=>setLoaded(frame.image)}/>
      {frame.context && <span className="tour-context">{frame.context}</span>}
      <span className="tour-zoom"><Control type="zoom"/></span>
    </button>
    {total>1 && <div className="tour-steps">
      {slides.map((slide,i)=><button type="button" key={i} aria-current={i===at?"step":undefined}
         aria-label={"Show "+slide.app+" · "+slide.title} title={slide.app+" · "+slide.title} onClick={()=>go(i)}>
        <span>{i===at && running && <i key={index}/>}</span></button>)}
    </div>}
    <dialog ref={dialog} onClose={()=>{setZoom(false);setActual(false)}} className="tour-dialog" aria-label={"Screenshot · "+caption}>
      {zoom && <>
        <div><strong>{caption}</strong>{nav}<button type="button" aria-label="Close preview"
          onClick={()=>dialog.current.close()}><Control type="close"/></button></div>
        <div className="tour-scroll" key={frame.image}>
          <button type="button" className={actual?"actual-size":""} aria-pressed={actual}
              aria-label={actual?"Fit screenshot":"View full size"} onClick={()=>setActual(!actual)}>
            <img src={src(frame.image)} alt={caption+" — "+frame.title}/>
          </button>
        </div>
        <p>{frame.title} {frame.body}</p>
      </>}
    </dialog>
  </section>;
}
