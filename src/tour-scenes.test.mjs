import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { SUITES } from "./bureau-suite.mjs";

const scenes = JSON.parse(readFileSync(new URL("./tour-scenes.json", import.meta.url)));
const media = new URL("../public/assets/tours/", import.meta.url);
const members = new Set(SUITES.flatMap(s=>Object.values(s.apps)));

test("each suite app has a real capture and each standalone tour has multiple steps", () => {
  for (const id of members) assert.ok(scenes[id]?.length, "Missing suite member " + id);
  for (const [id, slides] of Object.entries(scenes)) {
    assert.match(id, /^[a-z0-9]{52}$/);
    if (!members.has(id)) assert.ok(slides.length >= 2, id);
    for (const [slug, heading, body, related] of slides) {
      assert.match(slug, /^[a-z0-9-]+(?:[.][a-z0-9-]+)*$/);
      assert.ok(heading && body && heading.length <= 56);
      if (related) assert.match(related, /.+ · .+/);
    }
  }
});

test("only referenced local WebP captures ship in the tour directory", () => {
  const files = new Set(Object.values(scenes).flat().map(([file])=>file+".webp"));
  assert.deepEqual(new Set(readdirSync(media)), files);
  for (const name of files) {
    const bytes=readFileSync(new URL(name,media));
    assert.equal(bytes.toString("ascii",8,12), "WEBP");
  }
});

test("the Alpha catalog carries every known tour and all the corresponding files", () => {
  const root=process.env.BAZAAR_UI_TEST_DIR;
  if (!root) return;
  const catalog=JSON.parse(readFileSync(root+"/apps/index.json"));
  for (const {appId} of catalog.apps) {
    assert.ok(scenes[appId]?.length, appId);
    for (const [file] of scenes[appId]) {
      assert.deepEqual(readFileSync(root+"/assets/tours/"+file+".webp"), readFileSync(new URL(file+".webp", media)));
    }
  }
});
