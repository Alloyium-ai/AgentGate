// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Run from a checkout with the web dependencies and Playwright Chromium installed.
// QA_CHROMIUM=/path/to/chromium node web/qa/pilot-value.mjs
import { chromium } from "playwright";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const browser = await chromium.launch({ executablePath: process.env.QA_CHROMIUM || undefined });
try {
  const context = await browser.newContext({ viewport: { width: 1366, height: 1000 }, offline: true });
  const page = await context.newPage();
  const extra = [],
    errors = [];
  page.on("request", (r) => {
    extra.push(r.url());
  });
  page.on("pageerror", (e) => errors.push(e.message));
  const fill = (id, value) => page.locator("#" + id).fill(String(value));
  const check = async (id, expected) => assert.equal(await page.locator("#" + id).textContent(), expected);
  const fit = async () =>
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.setContent(readFileSync(new URL("../../tools/pilot-value.html", import.meta.url), "utf8"));
  await check("net", "$33,600");
  await check("ceiling", "$33,600");
  await check("hours", "32");
  await check("renew", "$36,000");
  await fill("fee", 24000);
  await check("net", "$9,600");
  await check("renew", "$12,000");
  assert((await page.locator("#threshold").innerText()).includes("440 runs"));
  await fit();

  await page.setViewportSize({ width: 360, height: 800 });
  await fit();

  await fill("runs", 300);
  await check("net", "-$8,400");
  await fill("runs", 0);
  await check("ceiling", "No surplus");
  await fill("rate", 0);
  assert.ok((await page.locator("#threshold").innerText()).includes("zero labor cost"));
  await fill("runs", 0.5);
  assert((await page.locator("#warning").isVisible()) && !(await page.locator("#result").isVisible()));
  await page.locator("#reset").click();
  await check("net", "$33,600");
  await fill("after", 9);
  await check("net", "-$50,400");
  await check("ceiling", "No surplus");
  await fill("after", 5);
  await fill("audit", 40);
  assert.ok((await page.locator("#threshold").innerText()).includes("Audit savings"));
  await fit();
  await page.locator("details summary").click();
  await fit();
  assert.deepEqual(errors, []);
  assert.deepEqual(extra, []);
  console.log(
    "Offline worksheet: pricing, volume, time loss, zero, invalid inputs, reset, desktop/mobile, no external requests PASS",
  );
} finally {
  await browser.close();
}
