import { test } from "node:test";
import assert from "node:assert/strict";
import { alphaInstallUrl, ALPHA_SHELL, ALPHA_STORE } from "./alpha-install.js";
import { applyGovernedInstallationPolicy, storeInstallLabel } from "./installation-policy.js";

const packageId = "1a".repeat(16);
const policy = { audience: "workspace", install_mode: "self-service",
  pearl_role: "workspace", client_access: "self-owned", admin_surface: "same-pearl" };
const app = { appId: "example", packageId, installation: policy };

test("only the governed catalog can offer installation", () => {
  for (const map of [null, {}, { example: {} }]) {
    assert.equal(alphaInstallUrl(applyGovernedInstallationPolicy(app, map)), null);
  }
  for (const audience of ["foundation", "operator", "engineering"]) {
    assert.equal(alphaInstallUrl({ ...app, installation: { ...policy, audience } }), null);
  }
  assert.equal(alphaInstallUrl({ ...app, installation: { ...policy, install_mode: "owner-only" } }), null);
});

test("governed self-service and owner provisioning hand off to Alpha", () => {
  for (const [mode, label] of [["self-service", "INSTALL"], ["owner-provisions", "INSTALL AS OWNER"]]) {
    const row = applyGovernedInstallationPolicy(app, { example: { ...policy, install_mode: mode } });
    assert.equal(storeInstallLabel(row), label);
    const link = new URL(alphaInstallUrl(row));
    assert.equal(link.origin, ALPHA_SHELL);
    assert.equal(link.pathname, "/install/" + packageId);
    assert.equal(link.searchParams.get("url"), ALPHA_STORE + "/packages/" + packageId);
  }
});

test("foreign, mismatched and malformed package targets stay closed", () => {
  for (const url of ["https://other.invalid/packages/" + packageId,
    ALPHA_STORE + "/packages/" + "f".repeat(32), ALPHA_STORE + "/packages/" + packageId + "?next=other"]) {
    assert.equal(alphaInstallUrl({ ...app, packageUrl: url }), null);
  }
  for (const id of ["", "../package", null, 0, "F".repeat(32)]) {
    assert.equal(alphaInstallUrl({ ...app, packageId: id }), null);
  }
});

test("Alpha only installs from the canonical Bazaar origin", () => {
  const pkg = "/packages/" + packageId;
  assert.equal(ALPHA_STORE, "https://bazaar.alpha.pbay.lu");
  for (const suffix of ["", ".spk"]) {
    const link = "https://bazaar.alpha.pbay.lu" + pkg + suffix;
    const dest = new URL(alphaInstallUrl({ ...app, packageUrl: link }));
    assert.equal(dest.origin, "https://alpha.pbay.lu");
    assert.equal(dest.searchParams.get("url"), link);
  }
  for (const origin of ["https://store.alpha.pbay.lu", "http://bazaar.alpha.pbay.lu",
    "https://bazaar.alpha.pbay.lu.invalid", "https://alpha.pbay.lu"]) {
    assert.equal(alphaInstallUrl({ ...app, packageUrl: origin + pkg }), null);
  }
});

import { developmentInstallUrl } from "./alpha-install.js";
test("the separate Alpha UI hands only the selected Store package to its fixed Shell", () => {
  const profile = "melusina-remote-development-v1";
  const packageUrl = "https://store.alpha.pbay.lu/packages/" + packageId;
  const row = { ...app, packageUrl };
  const url = new URL(developmentInstallUrl(row, profile, ALPHA_STORE));
  assert.equal(url.origin, ALPHA_SHELL);
  assert.equal(url.searchParams.get("url"), packageUrl);
  for (const bad of [{ ...row, packageId: "x" }, { ...row, packageUrl: packageUrl + "/bad" },
    { ...row, installation: null }, { ...row, packageUrl: packageUrl.replace("store.", "other.") }]) {
    assert.equal(developmentInstallUrl(bad, profile, ALPHA_STORE), null);
  }
  assert.equal(developmentInstallUrl(row, "", ALPHA_STORE), null);
  assert.equal(developmentInstallUrl(row, profile, "https://example.com"), null);
});
