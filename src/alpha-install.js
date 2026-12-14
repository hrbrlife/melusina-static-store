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
