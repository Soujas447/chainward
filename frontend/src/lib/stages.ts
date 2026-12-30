import type { Incident } from "./types";

export type StageState = "waiting" | "ready" | "running" | "done" | "failed";
export interface Stage { key: string; name: string; summary: string; state: StageState }

/** Stage status is derived only from what the backend recorded. */
export function stages(i: Incident): Stage[] {
  const a = i.analysis;
  const contained = i.actions_total > 0 && i.actions_succeeded === i.actions_total;
  const report = i.reports[0];
  const back = Object.keys(i.recovery?.agents ?? {}).length;
  const contain: StageState = i.state === "executing" ? "running" : i.actions_failed ? "failed" : contained ? "done" : i.actions_total ? "ready" : "waiting";
  const challenge: StageState = i.state === "verifying" ? "running" : i.state === "verified" || i.state === "recovered" ? "done"
    : i.state === "verification_failed" ? "failed" : i.state === "executed" || i.state === "partial" ? "ready" : "waiting";
  return [
    { key: "trace", name: "Trace", state: a ? "done" : "ready",
      summary: a ? `${a.graph.delegations.length} links, ${a.data_flows?.length ?? 0} through data` : "Delegation graph not analysed" },
    { key: "assess", name: "Assess", state: a ? "done" : "waiting",
      summary: a ? `${a.entities.length - 1} exposed, ${a.resources.length} resources` : "Waiting for trace" },
    { key: "contain", name: "Contain", state: contain,
      summary: i.actions_total ? `${i.actions_succeeded} of ${i.actions_total} actions done` : "No plan yet" },
    { key: "challenge", name: "Challenge", state: challenge,
      summary: i.tests_total ? `${i.tests_passed} of ${i.tests_total} tests passed` : "Tests not run" },
    { key: "prove", name: "Prove",
      state: report ? (report.final_status.endsWith("VERIFIED") ? "done" : "failed") : i.tests_total && challenge !== "running" ? "ready" : "waiting",
      summary: report ? `${report.id} signed` : "No report yet" },
    { key: "recover", name: "Recover", state: i.state === "recovered" ? "done" : i.state === "verified" ? "ready" : "waiting",
      summary: back ? `${back} of ${a?.entities.length} agents reinstated` : "No agent reinstated" },
  ];
}
