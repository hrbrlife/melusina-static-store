import assert from "node:assert/strict";
import { test } from "node:test";
import { displayCategories } from "./display-categories.js";

test("the two published category formats yield one control per category", () => {
  const data = Object.freeze(["office", "Office", "productivity", "Productivity",
    "DeveloperTools", "Developer Tools", "communications", "Communications"]);
  assert.deepEqual(displayCategories(data), ["Office", "Productivity", "Developer Tools", "Communications"]);
});

test("ignore malformed values and preserve unfamiliar labels", () => {
  assert.deepEqual(displayCategories(["All", "  ", 42, null, " US  Tax ", "developer tools"]),
    ["US Tax", "Developer Tools"]);
  assert.deepEqual(displayCategories("Office"), []);
  assert.deepEqual(displayCategories(), []);
});
