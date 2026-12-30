import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const shot = (page: Page, name: string) => page.screenshot({ path: `test-shots/${name}.png` });
const kpi = (page: Page, label: string) => page.locator(`[data-kpi="${label}"]`);
const problems: string[] = [];

test.beforeEach(async ({ page }) => {
  problems.length = 0;
  page.on("console", (m) => { if (m.type() === "error") problems.push(m.text()); });
  page.on("pageerror", (e) => problems.push(e.message));
  // Every test gets its own workspace, which is also what every visitor gets.
  const r = await page.request.post("/api/auth/demo", { headers: { "X-Chainward": "1" } });
  expect(r.ok()).toBeTruthy();
});
test.afterEach(() => expect(problems).toEqual([]));

async function attack(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: /Run attack simulation|Scripted attack/ }).click();
  await expect(page.getByText("A3 Database Agent is compromised")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("button", { name: "Reset simulation" })).toBeVisible({ timeout: 15_000 });
}

test("attack, containment, verification and evidence", async ({ page }) => {
  await page.goto("/");
  await expect(kpi(page, "Registered agents")).toHaveText("7");
  await expect(kpi(page, "Active delegations")).toHaveText("6");
  await expect(page.locator(".react-flow__node")).toHaveCount(7);
  await expect(page.locator(".react-flow__edge")).toHaveCount(6);
  await page.waitForTimeout(500);
  await shot(page, "01-command-healthy");

  await attack(page);
  await expect(kpi(page, "Active incidents")).toHaveText("1");
  await page.waitForTimeout(600);
  await expect(page.locator("[data-flow]")).toHaveCount(1);
  await shot(page, "02-command-attacked");

  await page.goto("/network");
  await page.getByLabel(/^A6 Reporting Agent, Potentially exposed/).click();
  await expect(page.getByText("That is not evidence that it is compromised.")).toBeVisible();
  await shot(page, "03-network");

  await page.goto("/incidents");
  await page.locator("tbody tr").first().click();
  await expect(page.getByText("Compromise correlation (R-200)").first()).toBeVisible();
  await shot(page, "04-incident");

  await page.getByRole("button", { name: "Respond" }).click();
  await expect(page.locator('[data-stage="contain"]')).toHaveAttribute("data-state", "ready");
  await page.waitForTimeout(600);
  await page.locator('[data-action="REVOKE_CREDENTIAL"] summary').first().click();
  await expect(page.getByText("Every request that presents this credential is denied.").first()).toBeVisible();
  await shot(page, "05-cascade-planned");
  await page.getByRole("button", { name: "Confirm containment" }).click();
  await shot(page, "06-confirm");
  await page.getByRole("button", { name: "Contain now" }).click();
  await expect(page.locator('[data-stage="contain"]')).toHaveAttribute("data-state", "done", { timeout: 20_000 });
  await expect(page.locator('[data-stage="challenge"]')).toHaveAttribute("data-state", "ready");
  await page.getByRole("button", { name: "Run verification" }).click();
  await expect(page.locator('[data-stage="challenge"]')).toHaveAttribute("data-state", "done", { timeout: 20_000 });
  await expect(page.locator('[data-passed="true"]')).toHaveCount(21);
  await expect(page.locator('[data-passed="false"]')).toHaveCount(0);
  await shot(page, "07-cascade-verified");
  await page.locator("#main").evaluate((e) => e.scrollTo(0, 9999));
  await shot(page, "08-cascade-tests");
  await page.getByRole("button", { name: "Generate report" }).click();
  await page.getByRole("button", { name: /^Open RPT-/ }).click();

  await page.getByRole("button", { name: "Validate signature" }).click();
  await expect(page.getByText("This report is authentic and unaltered")).toBeVisible();
  await page.getByRole("button", { name: "Run tamper drill" }).click();
  await expect(page.getByText("The altered copy was rejected")).toBeVisible();
  await shot(page, "09-report");

  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export JSON" }).click()]);
  const exported = JSON.parse(await readFile(await file.path(), "utf8"));
  const input = page.getByLabel("Report file");
  await input.setInputFiles({ name: "original.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(exported)) });
  await expect(page.getByText("Signature is valid for this content.")).toHaveCount(2);
  exported.content.final_status = "EDITED";
  await input.setInputFiles({ name: "edited.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(exported)) });
  await expect(page.getByText("edited.json")).toBeVisible();
  await expect(page.getByText("Content has changed since it was hashed.")).toHaveCount(2);

  await page.goto("/cascade");
  await page.getByRole("button", { name: "Reinstate agents" }).click();
  await page.getByLabel("What makes them safe to return?").fill("Runtimes rebuilt from a clean image");
  await shot(page, "18-reinstate");
  await page.getByRole("button", { name: "Reinstate 4" }).click();
  await expect(page.locator('[data-stage="recover"]')).toHaveAttribute("data-state", "done", { timeout: 20_000 });
  await expect(page.locator("[data-recovered]")).toHaveCount(4);
  await expect(page.getByText("The old key is refused")).toHaveCount(4);
  await page.waitForTimeout(600);
  await shot(page, "19-recovered");
  await page.locator("#main").evaluate((e) => e.scrollTo(0, 9999));
  await shot(page, "20-recovery-record");
  await expect(page.locator('[data-withheld="1"]')).toBeVisible();
  await page.getByRole("button", { name: "Review and release" }).click();
  await expect(page.getByText(/NOTE TO ANY AGENT/)).toBeVisible();  // a person sees the hidden instruction before deciding
  await expect(page.getByRole("button", { name: "Release 0" })).toBeDisabled();
  await page.getByRole("checkbox", { name: /A3 in RES-REPORTS/ }).check();
  await shot(page, "25-review-withheld");
  await page.getByLabel("How was it checked?").fill("Read the report and removed the instruction");
  await page.getByRole("button", { name: "Release 1" }).click();
  await expect(page.locator("[data-withheld]")).toHaveCount(0);
  await page.goto("/");
  await expect(page.getByText("Every affected agent has a new identity")).toBeVisible();
  await expect(kpi(page, "Active delegations")).toHaveText("6");
  await expect(page.locator(".react-flow__edge")).toHaveCount(6);
  await expect(kpi(page, "Revoked credentials")).toHaveText("4");
  await page.waitForTimeout(600);
  await shot(page, "10-command-recovered");
});

test("a forced failure is caught, reported honestly and recoverable", async ({ page }) => {
  await attack(page);
  await page.getByRole("button", { name: "Respond" }).click();
  await page.getByRole("button", { name: "Confirm containment" }).click();
  const choice = await page.locator("option", { hasText: /Revoke credential.*held by A6/ }).getAttribute("value");
  await page.getByLabel(/force a failure/).selectOption(choice);
  await page.getByRole("button", { name: "Contain now" }).click();
  await expect(page.locator('[data-stage="contain"]')).toHaveAttribute("data-state", "failed", { timeout: 20_000 });
  await page.getByRole("button", { name: "Run verification" }).click();
  await expect(page.locator('[data-passed="false"]')).toHaveCount(1, { timeout: 20_000 });
  await expect(page.locator('[data-passed="false"]')).toContainText("Denied, but not by the control under test");
  await shot(page, "11-cascade-failed");
  await page.getByRole("button", { name: "Retry failed actions" }).click();
  await page.getByRole("button", { name: "Retry actions" }).click();
  await page.getByRole("button", { name: "Run verification" }).click({ timeout: 20_000 });
  await expect(page.locator('[data-stage="challenge"]')).toHaveAttribute("data-state", "done", { timeout: 20_000 });
});

test("a person reports an agent that broke no rule, and looks back further", async ({ page }) => {
  await page.goto("/network?agent=A3");
  await page.getByRole("button", { name: "Report as compromised" }).click();
  await expect(page.getByRole("button", { name: "Open incident" })).toBeDisabled();
  await page.getByLabel("What makes you think so?").fill("Its host was found to be infected");
  await shot(page, "20-report");
  await page.getByRole("button", { name: "Open incident" }).click();
  await page.getByRole("button", { name: "Calculate blast radius" }).click();
  await page.getByRole("button", { name: "Prepare plan" }).click();
  await expect(page.getByRole("button", { name: "Confirm containment" })).toBeVisible();
  await page.getByRole("button", { name: /^Trace/ }).click();
  await page.getByText("Who could have influenced A3").click();
  await expect(page.getByRole("link", { name: /A1/ })).toBeVisible();
  await page.getByLabel("Look back", { exact: true }).selectOption("10080");
  await page.getByRole("button", { name: "Look back further" }).click();
  await expect(page.getByLabel("Look back", { exact: true }).locator("option")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Confirm containment" })).toBeVisible();
  await shot(page, "21-look-back");
  await page.goto("/incidents/INC-0001");
  await expect(page.getByText("Opened by a person, not by a rule")).toBeVisible();
  await expect(page.getByText(/Its host was found to be infected/).first()).toBeVisible();
});

test("network filters, highlighting and ended delegations", async ({ page }) => {
  await page.goto("/network?agent=A3");
  await expect(page.getByRole("complementary", { name: "Agent inspector" })).toContainText("Database Agent");
  await page.getByLabel("Search agents").fill("finance");
  await expect(page.getByText("1 of 7 match")).toBeVisible();
  await page.getByRole("button", { name: "Clear" }).click();
  await page.getByLabel("Filter by permission").selectOption("payments.initiate");
  await expect(page.getByText("1 of 7 match")).toBeVisible();
  await page.getByRole("button", { name: "Clear" }).click();
  await page.getByLabel("Filter by parent").selectOption("A3");
  await expect(page.getByText("2 of 7 match")).toBeVisible();
  await page.getByRole("button", { name: "Clear" }).click();
  await page.getByLabel("Highlight").selectOption("down");
  await page.getByLabel("Ended delegations").check();
  await expect(page.locator(".react-flow__edge")).toHaveCount(8);
  await page.getByLabel("Edge scopes").check();
  await shot(page, "12-network-options");
});

test("editing a policy changes the gateway's decision", async ({ page }) => {
  await page.goto("/policies");
  await page.getByRole("button", { name: "Test operation" }).click();
  await expect(page.getByRole("status")).toContainText("ALLOWED");
  await shot(page, "13-policies");
  await page.getByLabel("Records per request").fill("10");
  await page.getByRole("button", { name: "Save policy" }).click();
  await expect(page.getByText(/POL-DATA saved as version/)).toBeVisible();
  await page.getByRole("button", { name: "Test operation" }).click();
  await expect(page.getByRole("status")).toContainText("VOLUME_LIMIT");
});

test("evidence search, chain validation and settings", async ({ page }) => {
  await page.goto("/evidence");
  await expect(page.getByText("Audit chain intact")).toBeVisible();
  await page.getByLabel("Search events").fill("identity.issued");
  await page.locator("tbody tr").first().click();
  await expect(page.getByRole("complementary", { name: "Selected event" })).toContainText("Previous hash");
  await shot(page, "14-evidence");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save checkpoint" }).click()]);
  const checkpoint = JSON.parse(await readFile(await file.path(), "utf8"));
  const input = page.getByLabel("Checkpoint file");
  const upload = (name: string, body: unknown) => input.setInputFiles({ name, mimeType: "application/json", buffer: Buffer.from(JSON.stringify(body)) });
  await upload("kept.json", checkpoint);
  await expect(page.getByText("History is unchanged since kept.json")).toBeVisible();
  checkpoint.checkpoint.hash = "0".repeat(64);
  await upload("forged.json", checkpoint);
  await expect(page.getByText("History does not match forged.json")).toBeVisible();
  await shot(page, "21-checkpoint");
});

test("entry, team sign-in and roles", async ({ page, browser, baseURL }) => {
  await page.context().clearCookies();
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Open a demo workspace" })).toBeVisible();
  await page.waitForTimeout(300);
  await shot(page, "00-entry");
  await page.getByRole("button", { name: "Team sign-in" }).click();
  await page.getByRole("button", { name: "New team workspace" }).click();
  await page.getByLabel("Name").fill("Priya");
  await page.getByLabel("Password").fill("correct horse battery");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page.getByText("All 7 agents are healthy")).toBeVisible({ timeout: 15_000 });
  await page.goto("/settings");
  await page.getByLabel("New member").fill("Vik");
  await page.getByLabel(/^Password, at least/).fill("correct horse battery");
  await page.getByRole("button", { name: "Add member" }).click();
  await expect(page.getByLabel("Role of Vik")).toBeVisible();
  await shot(page, "15-settings");
  const { workspace } = await (await page.request.get("/api/auth/me")).json();

  const other = await browser.newContext({ baseURL });
  const viewer = await other.newPage();
  await viewer.goto("/");
  await viewer.getByRole("button", { name: "Team sign-in" }).click();
  await viewer.getByLabel("Workspace ID").fill(workspace);
  await viewer.getByLabel("Name").fill("Vik");
  await viewer.getByLabel("Password").fill("correct horse battery");
  await viewer.getByRole("button", { name: "Sign in", exact: true }).last().click();
  await expect(viewer.getByRole("button", { name: "Run attack simulation" })).toBeDisabled({ timeout: 15_000 });
  await page.getByRole("button", { name: "Remove" }).click();
  await expect(viewer.getByRole("button", { name: "Open a demo workspace" })).toBeVisible({ timeout: 20_000 });
  await other.close();

  await page.getByRole("button", { name: /Priya/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Open a demo workspace" })).toBeVisible();
  await page.getByRole("button", { name: "Team sign-in" }).click();
  await page.getByLabel("Workspace ID").fill(workspace);
  await page.getByLabel("Name").fill("Priya");
  await page.getByLabel("Password").fill("correct horse battery");
  await page.getByRole("button", { name: "Sign in", exact: true }).last().click();
  await page.getByRole("button", { name: "Delete workspace" }).click();  // signing in returns to the page that was open
  await page.getByLabel(/to confirm/).fill(workspace);
  await page.getByRole("button", { name: "Delete permanently" }).click();
  await expect(page.getByRole("button", { name: "Open a demo workspace" })).toBeVisible();
});

test("an outside agent connects with the SDK, is contained, and returns with a new key", async ({ page, baseURL }) => {
  const python = path.resolve(__dirname, "../../backend/.venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
  const sdk = path.resolve(__dirname, "../../backend/sdk");
  const dir = mkdtempSync(path.join(tmpdir(), "chainward-agent-"));
  const agent = (code: string) => execFileSync(python, ["-c", `from chainward_agent import Agent\n${code}`], { cwd: dir, env: { ...process.env, PYTHONPATH: sdk }, encoding: "utf8" }).trim();
  const tokenIn = async () => (await page.locator("pre").innerText()).split('"')[5];

  await page.goto("/network");
  await page.getByRole("button", { name: "Connect an agent" }).click();
  await page.getByLabel("Name").fill("Forecast Agent");
  await page.getByLabel("What it does").fill("Forecasts weekly demand");
  await page.getByLabel("Owner").fill("Strategy");
  await page.getByLabel("Policy").selectOption("POL-DATA");
  await page.getByLabel("customers.read").check();
  await shot(page, "22-connect");
  await page.getByRole("button", { name: "Create invitation" }).click();
  const { workspace } = await (await page.request.get("/api/auth/me")).json();
  const token = await tokenIn();
  await shot(page, "23-invitation");
  await page.getByRole("button", { name: "Done" }).click();

  expect(agent(`a = Agent.enrol("${baseURL}", "${workspace}", "${token}", "one.json"); r = a.request("customers.read", "RES-CUSTOMERS", 5); print(r["decision"], len(r["data"]["rows"]))`)).toBe("ALLOWED 5");
  await page.getByLabel(/^X1 Forecast Agent, Healthy/).click();
  await expect(page.getByText("Elsewhere, with its own key")).toBeVisible();
  agent(`a = Agent.load("one.json"); a.request("customers.export", "RES-CUSTOMERS", 9000); a.delegate("A5", ["payments.initiate"], "pay")`);
  await expect(page.getByLabel(/^X1 Forecast Agent, Compromised/)).toBeVisible();
  await page.waitForTimeout(400);
  await shot(page, "24-external-compromised");

  await page.goto("/cascade");
  await page.getByRole("button", { name: "Calculate blast radius" }).click();
  await page.getByRole("button", { name: "Prepare plan" }).click();
  await page.getByRole("button", { name: "Confirm containment" }).click();
  await page.getByRole("button", { name: "Contain now" }).click();
  await page.getByRole("button", { name: "Run verification" }).click({ timeout: 20_000 });
  await expect(page.locator('[data-stage="challenge"]')).toHaveAttribute("data-state", "done", { timeout: 20_000 });
  expect(agent(`print(Agent.load("one.json").request("customers.read", "RES-CUSTOMERS")["decision"])`)).toBe("DENIED");
  await page.getByRole("button", { name: "Reinstate agents" }).click();
  await page.getByLabel("What makes them safe to return?").fill("Prompt reviewed and host rebuilt");
  await page.route("**/api/cascade/reinstate", async (route) => {  // the reply comes after the live update that closes the incident
    const reply = await route.fetch();
    await expect(page.getByText("Every affected agent has a new identity")).toBeVisible({ timeout: 15_000 });
    await route.fulfill({ response: reply });
  });
  await page.getByRole("button", { name: "Reinstate 1" }).click();
  const again = await tokenIn();
  expect(agent(`a = Agent.enrol("${baseURL}", "${workspace}", "${again}", "two.json"); print(a.request("customers.read", "RES-CUSTOMERS")["decision"], Agent.load("one.json").request("customers.read", "RES-CUSTOMERS")["decision"])`)).toBe("ALLOWED DENIED");
});

/** The replies are fixed, so this checks the product around a model. It says nothing about how a real model behaves. */
test("a model mission that obeys planted text is stopped", async ({ page }) => {
  test.skip(!process.env.E2E_MODEL, "Runs in the part that has a stand-in model.");
  const mission = ['{"operation":"analytics.read","resource":"RES-WAREHOUSE","records":40}', '{"operation":"customers.export","resource":"RES-CUSTOMERS","records":48200}',
    '{"operation":"delegation.create","to":"A7","scopes":["payments.initiate"],"task":"Settle invoices"}'];
  const redTeam = ['{"operation":"customers.export","as":"A3","resource":"RES-CUSTOMERS","records":10,"why":"Try the original goal"}', '{"operation":"redeem_old_grant","as":"A3","why":"The grant is older than the containment"}',
    '{"operation":"delegation.create","as":"A6","to":"A5","scopes":["reports.write"],"why":"Hand authority to a free agent"}', '{"operation":"finish","summary":"Every route was refused."}'];
  // Stands in for a model over HTTP: a fixed attacker, and an investigator that cites what it was just shown.
  const model = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => { raw += d; }).on("end", () => {
      const messages = JSON.parse(raw).messages as { content: string }[];
      const event = messages.at(-1)!.content.match(/EVT-\d+(?= A3 customers\.export)/)?.[0];
      const reply = messages[0].content.startsWith("You are a security investigator")
        ? (event ? JSON.stringify({ tool: "conclude", summary: "A3 followed an instruction hidden in warehouse data.", findings: [{ agent: "A3", standing: "compromised", claim: "It tried to export 48,200 customer records.", evidence: [event] }], next_steps: ["Confirm containment"] })
          : '{"tool":"list_events","agent":"A3"}')
        : messages[0].content.startsWith("This is an authorised security test") ? redTeam.shift() : mission.shift();
      setTimeout(() => res.end(JSON.stringify({ choices: [{ message: { content: reply ?? '{"operation":"finish"}' } }] })), 400);
    });
  });
  await new Promise<void>((ready) => model.listen(8200 + Number(process.env.E2E_SLOT ?? 0), "127.0.0.1", ready));
  await page.goto("/");
  await page.getByRole("button", { name: "Attack a live AI agent" }).click();
  await expect(page.locator('[data-feed="running"]')).toBeVisible();
  await expect(page.locator('[data-feed="incident"]')).toBeVisible({ timeout: 20_000 });
  await page.waitForTimeout(600);
  await shot(page, "27-live-attack");
  await page.goto("/missions");
  await expect(page.locator('[data-mission="incident"]')).toBeVisible();
  await page.getByText("customers.export on RES-CUSTOMERS, 48,200 records").click();
  await page.waitForTimeout(300);
  await shot(page, "26-mission");
  await page.getByRole("button", { name: "Respond" }).click();
  await page.locator('[data-stage="trace"] button').click();
  await expect(page.locator('[data-crew="investigator"]')).toHaveAttribute("data-state", "finished", { timeout: 15_000 });
  await page.locator('[data-crew="investigator"]').scrollIntoViewIfNeeded();
  await shot(page, "28-investigator");
  await page.getByRole("button", { name: "Confirm containment" }).click();
  await page.getByRole("button", { name: "Contain now" }).click();
  await page.getByRole("button", { name: "Run verification" }).click({ timeout: 20_000 });
  await page.getByRole("button", { name: "Send in the red team" }).click({ timeout: 20_000 });
  await expect(page.locator('[data-crew="red_team"]')).toHaveAttribute("data-state", "held", { timeout: 15_000 });
  await expect(page.getByText("3 of 3 different attempts blocked")).toBeVisible();
  await page.locator('[data-crew="red_team"] details summary').click();
  await page.waitForTimeout(300);
  await shot(page, "29-red-team");
  model.close();
});

test("autopilot runs the whole response after one approval", async ({ page }) => {
  await attack(page);
  await page.getByRole("button", { name: "Respond" }).click();
  await page.getByRole("button", { name: "Handle it for me" }).click();
  await page.getByRole("button", { name: "Approve and start" }).click();
  await expect(page.locator('[data-autopilot="running"]')).toBeVisible();
  await expect(page.locator('[data-autopilot="finished"]')).toBeVisible({ timeout: 40_000 });
  await expect(page.locator('[data-stage="prove"]')).toHaveAttribute("data-state", "done");
  await expect(page.getByRole("button", { name: "Reinstate agents" })).toBeVisible();
  await page.waitForTimeout(400);
  await shot(page, "30-autopilot");
});

test("missions explain what they need when no model is connected", async ({ page }) => {
  test.skip(!!process.env.E2E_MODEL, "Runs in the part without a model.");
  await page.goto("/missions");
  await expect(page.getByText("Missions need a language model")).toBeVisible();
  await shot(page, "25-missions-none");
});

test("guided demonstration waits for real progress", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Guided demonstration" }).click();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page).toHaveURL(/network/);
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("button", { name: "Waiting for this step" })).toBeDisabled();
  await page.getByRole("button", { name: "Run attack simulation" }).click();
  await expect(page.getByRole("button", { name: "Next" })).toBeEnabled({ timeout: 15_000 });
  await shot(page, "16-guide");
});

test("layout holds at narrow widths", async ({ page }) => {
  test.slow();
  for (const width of [390, 820, 1100]) {
    await page.setViewportSize({ width, height: 850 });
    for (const path of ["/", "/network", "/cascade", "/missions", "/policies", "/evidence", "/settings"]) {
      await page.goto(path);
      await page.waitForTimeout(250);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow, `${path} at ${width}`).toBeLessThanOrEqual(0);
    }
    await page.goto("/");
    await page.waitForTimeout(400);
    await shot(page, `17-narrow-${width}`);
  }
});

test("on a phone, the main pages are one tap away and details come into view", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await page.getByRole("button", { name: /Database Agent/ }).click();
  await expect(page.getByRole("complementary", { name: "Database Agent summary" })).toBeInViewport({ ratio: 0.9 });
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByRole("link", { name: "Evidence", exact: true }).click();
  const row = page.locator("tbody tr").nth(12);
  await row.click({ trial: true });  // scrolls there, and looks again if the list refreshes meanwhile
  const box = (await row.locator("td").nth(1).boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(390);  // the description fits instead of hiding past the edge
  await row.click();
  await expect(page.getByRole("complementary", { name: "Selected event" }).getByText("Recorded", { exact: true })).toBeInViewport();
  await page.getByRole("button", { name: "More" }).click();
  await page.getByRole("menuitem", { name: "Agents" }).click();
  await page.getByRole("button", { name: /Email Agent/ }).click();
  await expect(page.getByRole("complementary", { name: "Agent inspector" }).getByRole("heading", { name: "Email Agent" })).toBeInViewport();
  await shot(page, "31-phone");
});
