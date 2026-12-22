import React, { createContext, useContext, useEffect, useState } from "react";
import { validateBook } from "./price-summary.mjs";
import { appNotice } from "./app-notice.mjs";

export const alphaStore = ["https://bazaar.alpha.pbay.lu", "https://store.alpha.pbay.lu"].includes(location.origin);
const Prices = createContext(null);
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

// Bazaar describes the app. Account prices and individual coverage live in the Shell.
export function AppNotice({ app, detail = false }) {
  const { book, refresh } = useContext(Prices);
  if (!alphaStore) return null;
  if (!book) return detail && book === false ?
    <p className="app-notice">App limits unavailable. <button onClick={refresh}>Retry</button></p> : null;
  const notice = appNotice(book, app.appId);
  return notice ? <span className="app-notice">{notice}</span> : null;
}

export function InstallNotice({ app }) {
  return alphaStore && <div className="install-notice">
    <strong>Installing this app does not authorize spending.</strong>
    <AppNotice app={app} detail />
  </div>;
}
