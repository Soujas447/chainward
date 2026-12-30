import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defineConfig } from "@playwright/test";

const python = path.resolve(__dirname, "../backend/.venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");

// Set E2E_SLOT to run parts of the suite side by side, each with its own servers and database.
const slot = Number(process.env.E2E_SLOT ?? 0);
const web = 3100 + slot, api = 8100 + slot;

// A throwaway database and separate ports, so a test run never touches a demo in progress.
export default defineConfig({
  testDir: "e2e",
  outputDir: `test-results/slot-${slot}`,
  timeout: 120_000,  // the longest test walks the whole product; about 30 s on an idle machine
  workers: 1,
  use: { baseURL: `http://127.0.0.1:${web}`, channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome", viewport: { width: 1440, height: 900 }, trace: "retain-on-failure" },
  webServer: [
    { command: `"${python}" -m chainward`, cwd: path.resolve(__dirname, "../backend"), url: `http://127.0.0.1:${api}/api/health`,
      env: { CHAINWARD_PORT: String(api), CHAINWARD_VAR_DIR: mkdtempSync(path.join(tmpdir(), "chainward-e2e-")), CHAINWARD_STEP_DELAY_MS: "60",
        // Set even when empty, so a test never uses the key in backend/.env.
        CHAINWARD_LLM_URL: "", CHAINWARD_LLM_MODEL: "", CHAINWARD_LLM_API_KEY: "",
        ...(process.env.E2E_MODEL && { CHAINWARD_LLM_URL: `http://127.0.0.1:${8200 + slot}`, CHAINWARD_LLM_MODEL: "stand-in" }) } },
    { command: `npx next start -p ${web} -H 127.0.0.1`, url: `http://127.0.0.1:${web}`, env: { CHAINWARD_API_URL: `http://127.0.0.1:${api}` } },
  ],
});
