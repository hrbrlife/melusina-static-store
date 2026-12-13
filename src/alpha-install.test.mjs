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
