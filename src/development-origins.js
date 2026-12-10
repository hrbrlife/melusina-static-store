const local = Object.freeze({
  shell: "http://local.sandstorm.io:6090", packages: "http://local.sandstorm.io:6092",
});
const remote = Object.freeze({
  shell: "https://shell.sailsto.com", packages: "https://store.sailsto.com",
});
const remoteStoreOrigins = new Set([remote.packages, "https://bazaar.sailsto.com"]);

// These are fixed destinations for the separate development frontend.
export function developmentOrigins(profile = "melusina-local-development-v1", pageOrigin) {
  if (profile !== "melusina-local-development-v1" &&
      profile !== "melusina-remote-development-v1") {
    throw new Error("unknown-development-frontend-profile");
  }
  // An asset-only rebuild can omit the profile. The two lane hosts must still
  // send browsers to their Shell, even with a locally built asset bundle.
  return profile === "melusina-remote-development-v1" || remoteStoreOrigins.has(pageOrigin)
    ? remote : local;
}
