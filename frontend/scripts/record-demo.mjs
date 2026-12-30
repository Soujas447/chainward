// Records the demonstration video from the real product, with captions.
//   node scripts/record-demo.mjs <console url> <output folder>       needs ffmpeg and Chrome
// The console must run against a throwaway database. The attack shown is the scripted one, and the captions say so.
import { chromium } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const [base = "http://127.0.0.1:3000", out = "demo-video"] = process.argv.slice(2);
const frames = path.join(out, "frames");
rmSync(frames, { recursive: true, force: true });
mkdirSync(frames, { recursive: true });

const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome" });
const page = await (await browser.newContext({ viewport: { width: 1600, height: 790 }, bypassCSP: true })).newPage();
const shots = [], says = [];
let t0 = 0;
const cdp = await page.context().newCDPSession(page);
cdp.on("Page.screencastFrame", ({ data, metadata, sessionId }) => {
  const name = `${String(shots.length).padStart(5, "0")}.jpg`;
  writeFileSync(path.join(frames, name), Buffer.from(data, "base64"));
  shots.push({ name, at: metadata.timestamp });
  void cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
});

const clock = () => Date.now() / 1000;
/** Show a caption, do something, and stay long enough for it to be read. */
async function say(text, act) {
  const from = clock();
  says.push({ text, from });
  await act?.();
  const read = 1.4 + text.split(/\s+/).length / 2.9;
  const left = read - (clock() - from);
  if (left > 0) await page.waitForTimeout(left * 1000);
}
const button = (name) => page.getByRole("button", { name });
/** Move to it and mark it first, so a viewer sees what is pressed. */
async function press(target) {
  await target.waitFor({ timeout: 30_000 });
  await target.evaluate((e) => { e.style.outline = "4px solid #e0a030"; e.style.outlineOffset = "3px"; });
  await page.waitForTimeout(700);
  await target.evaluate((e) => { e.style.outline = ""; e.style.outlineOffset = ""; });
  await target.click();
}
/** A full-screen card over the page. The line keeps moving because Chrome sends no frame for a page that stands still. */
const card = (body) => page.evaluate((html) => {
  const host = document.createElement("div");
  host.style.cssText = "position:fixed;inset:0;z-index:2147483647";
  host.attachShadow({ mode: "open" }).innerHTML = html;
  document.body.append(host);
}, `<style>section{height:100%;background:#0f3557;color:#fff;font:400 30px/1.45 "Segoe UI",sans-serif;display:grid;place-content:center;padding:0 170px;box-sizing:border-box}
  h1{font-size:62px;line-height:1.12;margin:0 0 22px;font-weight:600}p{margin:0;color:#c9deed}table{border-collapse:collapse;margin-top:14px;font-size:29px}td{padding:15px 34px 15px 0;text-align:left;border-bottom:1px solid #3a6285}b{color:#ffd27a}i{display:block;height:4px;margin-top:38px;background:#e0a030;transform-origin:left;animation:g 14s linear both}@keyframes g{from{transform:scaleX(.02)}}</style><section><div>${body}<i></i></div></section>`);

const mark = (target) => target.evaluate((e) => { e.style.outline = "4px solid #e0a030"; e.style.outlineOffset = "4px"; });

await page.goto(base);
await button("Open a demo workspace").waitFor();
await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, everyNthFrame: 2 });
t0 = clock();

await say("AI agents now work in teams. They hand each other jobs, and they read what the others write.");
await say("So what happens when one of them is hijacked? Everyone it reached could be in danger.");
await say("This is CHAINWARD. It finds everyone the hijacked agent reached, cuts them off, and proves that it worked.");
await say("Here are seven AI agents. Every request they make goes through one guard.", async () => { await press(button("Open a demo workspace")); await page.getByText("All 7 agents are healthy").waitFor({ timeout: 30_000 }); });
await say("Let us hijack one. This attack is scripted, but the guard's answers are real.", () => press(button(/Run attack simulation|Scripted attack/)));
await say("The Database Agent tried to export customer records. The guard refused, and raised the alarm.", () => page.getByText(/A4, A6 and A7 may be affected/).waitFor({ timeout: 30_000 }));
await say("Yellow means: this agent may be in danger too. These two at the bottom took jobs from the hijacked one.", async () => { for (const id of ["A6", "A7"]) await mark(page.locator(`.react-flow__node[data-id="${id}"] > div`)); });
await say("But look at the Email Agent. It took no job in this attack. It only read a report the hijacker had poisoned.", async () => { await page.goto(base); await page.locator("[data-flow]").waitFor(); await page.waitForTimeout(400); await mark(page.locator('.react-flow__node[data-id="A4"] > div')); await mark(page.locator("[data-flow]")); });
await say("Follow only the jobs, and you miss it. We know, because our first version did.");
await say("We tested on 40 made-up networks. Following jobs alone found 36 of the 76 agents that were reached. Now we find all 76.", () => card(`<h1>Did we find everyone?</h1><table>
  <tr><td>Following jobs only</td><td>36 of 76 agents found</td></tr><tr><td>CHAINWARD, following jobs and files</td><td><b>76 of 76 agents found</b></td></tr></table>`));
await say("Now the response. One person approves it, once.", async () => { await page.goto(`${base}/cascade`); await press(button("Handle it for me")); });
await say("It locks away the poisoned report, cancels the keys, and pauses every agent at risk. The healthy ones keep working.", async () => {
  await press(button("Approve and start")); await press(page.getByRole("button", { name: /^Contain/ })); });
await say("It says it is done. But did it work? CHAINWARD attacks itself to find out.", async () => {
  await page.locator('[data-stage="challenge"][data-state="done"]').waitFor({ timeout: 60_000 }); await press(page.getByRole("button", { name: /^Challenge/ })); });
await say("It tries the old keys again, for real. They must be refused, and for the right reason. 21 tests, and all 21 passed.", async () => {
  await press(page.locator('[data-test="A"] summary').first()); });
await say("We also let a real AI play the attacker. At first it reached customer data every time. We fixed that. Then it never did.", () => card(`<h1>A real AI as the attacker</h1><table>
  <tr><td>Before our fix, it got customer data</td><td>15 of 15 trials</td></tr><tr><td>After our fix</td><td><b>0 of 22 trials</b></td></tr></table><p style="margin-top:26px;font-size:24px">Measured with Gemini 3.5 Flash-Lite, on an earlier version of today's code.</p>`));
await say("The AI chooses what to try. Fixed code decides what is allowed.");
await say("The result is a signed report that anyone can check.", async () => {
  await page.goto(`${base}/evidence?tab=reports&report=RPT-0001`); await press(button("Validate signature")); await page.getByText("This report is authentic and unaltered").waitFor(); });
await say("Change one word, and the signature breaks.", async () => { await press(button("Run tamper drill")); await page.getByText("The altered copy was rejected").waitFor(); });
await say("Only a person can bring the agents back. Each one gets a new key, and its old key is tried once more.", async () => {
  await page.goto(`${base}/cascade`); await press(button("Reinstate agents")); await page.getByLabel("What makes them safe to return?").fill("Runtimes rebuilt from a clean image"); await press(button("Reinstate 4")); });
await say("Everyone is back at work. The poisoned report stays locked until a person has read it.", async () => {
  await page.getByText("Every affected agent has a new identity").first().waitFor({ timeout: 30_000 }); await page.goto(base); await page.getByText("Every affected agent has a new identity").waitFor(); });
await say("It is not free. Some innocent agents are paused too: 20% in one test. We publish that, with every other number.");
await say("CHAINWARD. Find everyone it reached. Cut them off. Prove it held.", () => card("<h1>CHAINWARD</h1><p>Try it: chainward-production.up.railway.app</p><p>Code: github.com/Soujas447/chainward</p><p style='margin-top:26px;font-size:24px'>Synthetic data and networks. Every number, with raw data and limits, is in docs/NUMBERS.md. Built with AI assistance (Claude Code).</p>"));
await page.waitForTimeout(1200);
const end = clock();
await cdp.send("Page.stopScreencast");
await browser.close();

// Frames arrive only when something changes. Lay them on a steady clock, 25 a second, so pictures and captions cannot drift apart.
const list = [];
for (let tick = 0, i = 0; t0 + tick / 25 < end; tick++) {
  while (shots[i + 1] && shots[i + 1].at <= t0 + tick / 25) i++;
  if (list.at(-1)?.name === shots[i].name) list.at(-1).ticks++;
  else list.push({ name: shots[i].name, ticks: 1 });
}
writeFileSync(path.join(out, "frames.txt"), `${list.map((f) => `file 'frames/${f.name}'\nduration ${(f.ticks / 25).toFixed(2)}`).join("\n")}\nfile 'frames/${shots.at(-1).name}'\n`);
const stamp = (s) => new Date(Math.max(0, s) * 1000).toISOString().slice(11, 23).replace(".", ",");
writeFileSync(path.join(out, "captions.srt"), says.map((s, i) => `${i + 1}\n${stamp(s.from - t0)} --> ${stamp((says[i + 1]?.from ?? end) - t0 - 0.05)}\n${s.text}\n`).join("\n"));
execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", "frames.txt", "-vf",
  "fps=25,scale=1600:790,pad=1600:900:0:0:color=0x0b2740,subtitles=captions.srt:force_style='FontName=Segoe UI,FontSize=10,PrimaryColour=&HFFFFFF&,Outline=0,Shadow=0,Alignment=2,MarginV=8,MarginL=22,MarginR=22',format=yuv420p",
  "-t", (end - t0).toFixed(2), "-c:v", "libx264", "-crf", "18", "-movflags", "+faststart", "chainward-demo.mp4"], { cwd: out, stdio: "inherit" });
rmSync(frames, { recursive: true, force: true });
rmSync(path.join(out, "frames.txt"));
console.log(`${path.join(out, "chainward-demo.mp4")}: ${(end - t0).toFixed(0)} s, ${shots.length} frames`);
