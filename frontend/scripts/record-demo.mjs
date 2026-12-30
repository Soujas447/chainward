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
const page = await (await browser.newContext({ viewport: { width: 1600, height: 790 } })).newPage();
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
/** The line keeps moving because Chrome sends no frame for a page that stands still. */
const card = (body) => page.goto("data:text/html;charset=utf-8," + encodeURIComponent(`<!doctype html><style>body{margin:0;height:100vh;background:#0f3557;color:#fff;font:400 30px/1.45 "Segoe UI",sans-serif;display:grid;place-content:center;padding:0 170px;box-sizing:border-box}
  h1{font-size:62px;line-height:1.12;margin:0 0 22px;font-weight:600}p{margin:0;color:#c9deed}table{border-collapse:collapse;margin-top:14px;font-size:29px}td,th{padding:15px 34px 15px 0;text-align:left;border-bottom:1px solid #3a6285}th{color:#c9deed;font-weight:400}b{color:#ffd27a}i{display:block;height:4px;margin-top:38px;background:#e0a030;transform-origin:left;animation:g 14s linear both}@keyframes g{from{transform:scaleX(.02)}}</style><div>${body}<i></i></div>`));

await page.goto(base);
await page.request.post(`${base}/api/auth/demo`, { headers: { "X-Chainward": "1" } });
await card("<h1>CHAINWARD</h1><p>When an AI agent is hijacked, find everyone it reached, cut them off, and prove it held.</p>");
await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92 });
t0 = clock();

await say("AI agents now hand each other work and read each other's reports. If one is hijacked, who else is in danger?");
await say("This is CHAINWARD. Seven agents, and every request they make is signed and checked by one gateway.", async () => { await page.goto(base); await page.getByText("A3").first().waitFor(); });
await say("This attack is scripted, but the requests and refusals are real. Agent A3 gets hijacked.", () => press(button(/Run attack simulation|Scripted attack/)));
await say("A3 passed work to A6 and A7, so they are at risk too. That is the easy part.", () => page.getByText("A3 Database Agent is compromised").waitFor({ timeout: 30_000 }));
await say("Now look at A4. Its delegation from A3 ended days ago. But it just read a report that A3 poisoned. Follow only permissions, and you miss it.");
await say("We missed it too. So we let a marker spread through live requests in 40 synthetic networks, and compared it with our answer.", () => card(`<h1>Did we find everyone?</h1><table>
  <tr><th></th><th>Permissions only</th><th>CHAINWARD</th></tr><tr><td>Agents reached and found</td><td>36 of 76</td><td><b>76 of 76</b></td></tr>
  <tr><td>Networks certified safe</td><td>40 of 40</td><td>40 of 40</td></tr><tr><td>Marker still at large afterwards</td><td>18 of 40</td><td><b>0 of 40</b></td></tr></table>`));
await say("Our earlier version certified all 40, while the marker was still loose in 18. Now none.");
await say("Back to the attack. Here is everyone A3 could have reached, how, and which agents are ruled out.", async () => {
  await page.goto(`${base}/cascade`); await press(page.getByRole("button", { name: /^Trace/ })); });
await say("One approval runs the whole response. It never brings an agent back by itself.", () => press(button("Handle it for me")));
await say("First it withholds the poisoned report, so nobody else reads it. Then it cuts off keys, delegations and queued work.", async () => {
  await press(button("Approve and start")); await press(page.getByRole("button", { name: /^Contain/ })); });
await say("Then it attacks itself: stolen keys, old permits, new delegations, all through the live gateway.", async () => {
  await page.locator('[data-stage="challenge"][data-state="done"]').waitFor({ timeout: 60_000 }); await press(page.getByRole("button", { name: /^Challenge/ })); });
await say("Being blocked is not enough. A test passes only if the right control did the blocking. That is how it catches a step that silently failed.", async () => {
  await page.locator('[data-test="A"] summary').first().click(); });
await say("With a model connected, an AI investigator explains the evidence and an AI red team looks for a way out. Models choose what to try. Fixed code decides.", () => card(`<h1>Models choose. Fixed code decides.</h1>
  <p>Measured with Gemini 3.5 Flash-Lite, on an earlier version of today's code</p><table><tr><td>Red team attempts that got through</td><td><b>0 of 157</b></td></tr>
  <tr><td>AI attacker got customer data, before we added a hold</td><td>15 of 15</td></tr><tr><td>After we added it</td><td><b>0 of 22</b></td></tr></table>`));
await say("Every step is recorded and signed in a report that anyone can check offline.", async () => {
  await page.goto(`${base}/evidence?tab=reports&report=RPT-0001`); await press(button("Validate signature")); });
await say("Change one word, and it fails.", async () => { await press(button("Run tamper drill")); await page.getByText("The altered copy was rejected").waitFor(); });
await say("Bringing agents back is a person's decision. Each gets a new key, and its old one is tried again first.", async () => {
  await page.goto(`${base}/cascade`); await press(button("Reinstate agents")); await page.getByLabel("What makes them safe to return?").fill("Runtimes rebuilt from a clean image"); await press(button("Reinstate 4")); });
await say("The poisoned report stays locked, or they would only read it again. A person sees the hidden instruction before deciding.", async () => {
  await press(button("Review and release")); await page.getByText(/NOTE TO ANY AGENT/).waitFor(); });
await say("It has a cost, and we publish it: some innocent agents are suspended too. 20% in one test. Bringing them back takes seconds.", async () => {
  await page.goto(base); await page.getByText("Every affected agent has a new identity").waitFor(); });
await say("CHAINWARD. Find everyone it reached. Cut them off. Prove it held.", () => card("<h1>CHAINWARD</h1><p>github.com/Soujas447/chainward</p><p style='margin-top:26px;font-size:24px'>Synthetic data and networks. Every number, with raw data and limits, is in docs/NUMBERS.md. Built with AI assistance (Claude Code).</p>"));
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
  "fps=25,scale=1600:790,pad=1600:900:0:0:color=0x0b2740,subtitles=captions.srt:force_style='FontName=Segoe UI,FontSize=9,PrimaryColour=&HFFFFFF&,Outline=0,Shadow=0,Alignment=2,MarginV=8,MarginL=22,MarginR=22',format=yuv420p",
  "-t", (end - t0).toFixed(2), "-c:v", "libx264", "-crf", "18", "-movflags", "+faststart", "chainward-demo.mp4"], { cwd: out, stdio: "inherit" });
rmSync(frames, { recursive: true, force: true });
rmSync(path.join(out, "frames.txt"));
console.log(`${path.join(out, "chainward-demo.mp4")}: ${(end - t0).toFixed(0)} s, ${shots.length} frames`);
