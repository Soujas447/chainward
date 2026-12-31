// Runs the whole demonstration once against a deployed copy, in a new demo workspace.
//   node scripts/check-live.mjs https://your-app.example.com [screenshot.png]
import { chromium } from "@playwright/test";
const [base, shot] = process.argv.slice(2);
const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome" });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const problems = [], began = Date.now();
page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
page.on("pageerror", (e) => problems.push(e.message));
const step = (text) => console.log(`${((Date.now() - began) / 1000).toFixed(1)} s  ${text}`);
const button = (name) => page.getByRole("button", { name });
const wait = { timeout: 60_000 };
try {
  await page.goto(base);
  await page.getByRole("button", { name: /demo/i }).first().click();
  await page.getByText("All 7 agents are healthy").waitFor(wait); step("a visitor enters the demo");
  await page.waitForTimeout(1500);
  step(await button("Let an AI attack").count() ? "an AI attacker is offered" : "no AI is offered: none is connected, or it refuses. The scripted attack is the main button");
  await button(/Run attack simulation|Scripted attack/).click();
  await button("Respond").last().waitFor(wait); step("attack detected and traced");
  await page.goto(`${base}/cascade`);
  await button("Handle it for me").click(); await button("Approve and start").click();
  await page.getByText(/Autopilot (finished|handed back)/).waitFor({ timeout: 240_000 }); step(await page.locator("[data-autopilot] p").first().innerText());
  const failed = await page.locator('[data-passed="false"]').count();
  await page.goto(`${base}/evidence?tab=reports&report=RPT-0001`);
  await button("Validate signature").click(); await page.getByText("This report is authentic and unaltered").waitFor(wait); step("report verified");
  await page.goto(`${base}/cascade`); await button("Reinstate agents").click();
  await page.getByLabel("What makes them safe to return?").fill("Live check: runtimes rebuilt");
  await button("Reinstate 4").click(); await page.getByText("Every affected agent has a new identity").first().waitFor(wait); step("agents reinstated");
  if (failed) problems.push(`${failed} tests failed`);
} catch (e) { problems.push(e.message.split("\n")[0]); }
if (shot) await page.screenshot({ path: shot });
await browser.close();
console.log(problems.length ? `PROBLEMS:\n${problems.join("\n")}` : "Everything worked, with no browser errors.");
process.exit(problems.length ? 1 : 0);
