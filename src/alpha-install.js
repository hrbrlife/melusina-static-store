// The Alpha Store can propose a package only to its own estate.
// The Shell authorizes the account, installation and signed package.
import { canStoreInstall, isVisibleInPublicBazaar } from "./installation-policy.js";

export const ALPHA_SHELL = "https://alpha.pbay.lu";
export const ALPHA_STORE = "https://bazaar.alpha.pbay.lu";

export function alphaInstallUrl(app) {
  if (!canStoreInstall(app) || !isVisibleInPublicBazaar(app)) return null;
  const id = app.packageId;
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id)) return null;
  const canonical = ALPHA_STORE + "/packages/" + id;
  const pkg = app.packageUrl ?? canonical;
  if (pkg !== canonical && pkg !== canonical + ".spk") return null;
  const destination = new URL("/install/" + id, ALPHA_SHELL);
  destination.searchParams.set("url", pkg);
  return destination.href;
}

// The isolated development catalog serves packages on Store. Keep the
// governed install policy and its canonical Bazaar URL unchanged.
export function developmentInstallUrl(app, profile, origin) {
  if (profile !== "melusina-remote-development-v1" ||
      ![ALPHA_STORE, "https://store.alpha.pbay.lu"].includes(origin) ||
      !isVisibleInPublicBazaar(app) || !canStoreInstall(app)) return null;
  const id = app.packageId;
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id)) return null;
  const target = "https://store.alpha.pbay.lu/packages/" + id;
  if (app.packageUrl !== target) return null;
  const url = new URL("/install/" + id, ALPHA_SHELL);
  url.searchParams.set("url", target);
  return url.href;
}
