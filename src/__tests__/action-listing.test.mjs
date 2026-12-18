// The GitHub Marketplace listing is built from action.yml (name, description, branding) and the README. It is a public
// claim : the description must fit the Marketplace limit (125 characters) and must say « on private repos » and « by
// default » — since 0.13.6 the deep scan is on by default on PUBLIC repos and sends source, so « by default, source never
// leaves your runner » is false there (2026-12-18). It must not say that injection or secrets block : they report.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const action = readFileSync(new URL("../../action.yml", import.meta.url), "utf8");
const readme = readFileSync(new URL("../../README.md", import.meta.url), "utf8");

test("action.yml carries what the Marketplace listing needs", () => {
  assert.match(action, /^name: "slopGrade Firewall"$/m);
  assert.match(action, /^author: "Maxor Global LLC"$/m);
  assert.match(action, /^branding: \{ icon: "shield", color: "green" \}$/m);
});

test("the listing description fits 125 characters, limits the source claim to private repos and names what blocks", () => {
  const description = /^description: "([^"]*)"$/m.exec(action)?.[1];
  assert.equal(description, "Blocks cross-tenant leaks in a pull request; reports injection and secrets. On private repos, no source leaves by default.");
  assert.ok(description.length <= 125, `${description.length} characters`);
});

test("the README's link to the site is attributed to the Marketplace listing", () => {
  assert.ok(readme.includes("https://www.slopgrade.ai/firewall?utm_source=github-marketplace&utm_medium=listing&utm_campaign=launch-v3"));
  assert.doesNotMatch(readme.split("\n").slice(0, 8).join("\n"), /(?<!By default, your )source code and file contents never leave/);
});

test("no public page says without a condition that source stays in the runner", () => {
  const security = readFileSync(new URL("../../SECURITY.md", import.meta.url), "utf8");
  assert.match(action, /^    description: "DEFAULT \\"auto\\": on for PUBLIC repos/m, "the deep scan default moved : review every sentence below");
  for (const [name, text] of [["README.md", readme], ["SECURITY.md", security], ["action.yml", action]]) {
    const flat = text.replace(/\s+/g, " ");
    assert.doesNotMatch(flat, /Your code stays on your runner\.\*\* Only|never leave the machine|your code never leaves \(only|your code still never leaves|requests?\. File contents never leave\.|OIDC token\. File contents never leave\.|source never leaves your runner/, name);
  }
  assert.match(security.replace(/\s+/g, " "), /deep scan sends the source of at most 80 files/);
});
