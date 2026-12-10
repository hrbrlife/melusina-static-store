import { test } from "node:test";
import Assert from "node:assert/strict";
import { developmentOrigins } from "./development-origins.js";

test("local development frontend retains the existing loopback destinations", () => {
  Assert.deepEqual(developmentOrigins(), { shell: "http://local.sandstorm.io:6090",
    packages: "http://local.sandstorm.io:6092" });
});
test("remote development frontend targets exact separate HTTPS services", () => {
  Assert.deepEqual(developmentOrigins("melusina-remote-development-v1"), {
    shell: "https://shell.sailsto.com", packages: "https://store.sailsto.com",
  });
});
test("either published lane alias always resolves to the lane Shell", () => {
  for (const origin of ["https://store.sailsto.com", "https://bazaar.sailsto.com"]) {
    Assert.deepEqual(developmentOrigins(undefined, origin),
        developmentOrigins("melusina-remote-development-v1"));
    Assert.deepEqual(developmentOrigins("melusina-local-development-v1", origin),
        developmentOrigins("melusina-remote-development-v1"));
  }
  for (const origin of ["http://store.sailsto.com", "https://store.sailsto.com:444",
    "https://store.sailsto.com.invalid", "https://example.test?host=store.sailsto.com"]) {
    Assert.deepEqual(developmentOrigins(undefined, origin), developmentOrigins());
  }
});
test("a URL or unknown profile cannot become a frontend destination", () => {
  for (const value of ["https://unrelated.invalid", "production", "", null, {},
    "melusina-remote-development-v1?url=elsewhere"]) {
    Assert.throws(() => developmentOrigins(value), /unknown-development/);
  }
});
