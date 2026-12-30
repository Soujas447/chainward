// Photographs every page in three states and three sizes, and lists measurable design faults.
//   node scripts/ui-audit.mjs http://127.0.0.1:3000 out-folder healthy|attacked|contained
// Each state uses its own demo workspace, so the three can run at the same time.
import { chromium } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
const [base, out, state] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const SIZES = { desk: [1440, 900], tab: [820, 1100], phone: [390, 844] };
const PAGES = { map: "/", respond: "/cascade", evidence: "/evidence", reports: "/evidence?tab=reports", missions: "/missions", agents: "/network", incidents: "/incidents", policies: "/policies", settings: "/settings" };
const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome" });
const faults = {};
const measure = () => {
  const cv = document.createElement("canvas"); cv.width = cv.height = 1; const cx = cv.getContext("2d", { willReadFrequently: true });
  const rgba = (c) => { cx.clearRect(0, 0, 1, 1); cx.fillStyle = c; cx.fillRect(0, 0, 1, 1); const d = cx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (a, b) => [0, 1, 2].map((i) => a[i] * a[3] + b[i] * (1 - a[3]));
  const lum = (c) => { const [r, g, b] = c.map((v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ground = (el) => { const stack = []; for (let e = el; e; e = e.parentElement) { const c = rgba(getComputedStyle(e).backgroundColor); stack.push(c); if (c[3] > 0.99) break; } return stack.reverse().reduce((b, c) => over(c, b), [255, 255, 255]); };
  const seen = (el) => { const r = el.getBoundingClientRect(), s = getComputedStyle(el); return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.opacity !== "0" && !el.closest(".sr-only"); };
  const name = (el) => `${el.tagName.toLowerCase()} "${(el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 45)}"`;
  const found = [], add = (kind, el, note) => found.push(`${kind}: ${name(el)} ${note}`);
  if (document.documentElement.scrollWidth > innerWidth) found.push(`overflow: page is ${document.documentElement.scrollWidth} wide in ${innerWidth}`);
  for (const el of document.querySelectorAll("body *")) {
    if (!seen(el)) continue;
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    if ([...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) {
      const size = parseFloat(s.fontSize), g = ground(el), c = over(rgba(s.color), g), [hi, lo] = [lum(c), lum(g)].sort((a, b) => b - a), ratio = (hi + 0.05) / (lo + 0.05);
      if (ratio < (size >= 24 || (size >= 18.6 && s.fontWeight >= 600) ? 3 : 4.5) && !el.closest(":disabled,[aria-disabled=true]")) add("contrast", el, ratio.toFixed(2));
      if (size < 12) add("small text", el, `${size}px`);
      if (s.textOverflow === "ellipsis" && el.scrollWidth > el.clientWidth + 1) add("cut off", el, "");
      const text = document.createRange(); text.selectNodeContents(el);
      const wide = Math.max(...[...text.getClientRects()].map((q) => q.width)) / size;
      if (el.matches("p,li") && wide > 48) add("long line", el, `about ${Math.round(wide * 2.1)} characters`);
    }
    if (el.matches("button,a[href],select,input,summary") && !el.closest("p,.react-flow__attribution") && (r.height < 24 || r.width < 24)) add("small target", el, `${Math.round(r.width)}x${Math.round(r.height)}`);
  }
  return [...new Set(found)];
};
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
const main = await ctx.newPage();
const errors = []; main.on("pageerror", (e) => errors.push(e.message));
const button = (n) => main.getByRole("button", { name: n }), wait = { timeout: 90_000 };
async function sweep(state) {
  await Promise.all(Object.entries(SIZES).map(async ([size, [width, height]]) => {
    const page = await ctx.newPage(); await page.setViewportSize({ width, height });
    for (const [name, path] of Object.entries(PAGES)) {
      await page.goto(base + path); await page.waitForFunction(() => document.querySelector("main")?.innerText.length > 40 && ![...document.querySelectorAll("[role=status]")].some((e) => e.textContent === "Loading"), null, { timeout: 30_000 }); await page.waitForTimeout(300);
      const h = await page.evaluate(() => { const m = document.querySelector("main"); const bar = document.querySelector("main + nav"); return m.scrollHeight + m.getBoundingClientRect().top + (bar?.offsetHeight ?? 0); });
      faults[`${state} ${name} ${size}`] = await page.evaluate(measure);
      await page.setViewportSize({ width, height: name === "map" && size !== "phone" ? height : Math.min(Math.max(h, height), 2600) }); await page.waitForTimeout(150);
      await page.screenshot({ path: `${out}/${state}-${name}-${size}.png` });
      await page.setViewportSize({ width, height });
    }
    await page.close();
  }));
}
await main.goto(base); await main.getByRole("button", { name: /demo/i }).first().waitFor(wait);
if (state === "healthy") for (const [size, [width, height]] of Object.entries(SIZES)) { await main.setViewportSize({ width, height }); await main.waitForTimeout(300); await main.screenshot({ path: `${out}/entry-${size}.png` }); faults[`entry ${size}`] = await main.evaluate(measure); }
await main.setViewportSize({ width: 1440, height: 900 });
await main.getByRole("button", { name: /demo/i }).first().click(); await main.getByText("All 7 agents are healthy").waitFor(wait);
if (state !== "healthy") { await main.goto(base); await button(/Run attack simulation|Scripted attack/).click(); await button("Respond").last().waitFor(wait); await main.waitForTimeout(500); }
if (state === "contained") {
  await main.goto(`${base}/cascade`); await button("Handle it for me").click(); await button("Approve and start").click();
  await main.getByText(/Autopilot (finished|handed back)/).waitFor({ timeout: 200_000 });
}
await sweep(state);
await browser.close();
const by = {}; for (const [where, list] of Object.entries(faults)) for (const f of list) (by[f] ??= []).push(where);
writeFileSync(`${out}/faults-${state}.txt`, Object.entries(by).sort().map(([f, w]) => `${f}  [${w.length}: ${w.slice(0, 3).join(", ")}]`).join("\n") + `\npage errors: ${errors.join("; ") || "none"}\n`);
