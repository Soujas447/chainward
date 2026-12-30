import type { IncidentSummary, Overview } from "./types";

const list = (ids: string[]) => (ids.length < 2 ? ids.join("") : `${ids.slice(0, -1).join(", ")} and ${ids.at(-1)}`);

/** What is happening, in one headline and one sentence. Built only from recorded state. */
export function story(i: IncidentSummary | undefined, o?: Overview): { title: string; body: string; tone: "threat" | "brass" | "calm" } {
  if (!i) {
    if (o && o.posture !== "nominal") return { title: "Something needs attention", body: o.posture_reason, tone: "brass" };
    return { title: `All ${o?.registered_agents ?? ""} agents are healthy`, body: "Each holds only the authority it was given. Select an agent to see what it can do.", tone: "calm" };
  }
  const root = `${i.root_agent_id} ${i.root_agent_name}`;
  const readers = i.exposed.filter((id) => i.data_flows.some((f) => f.reader === id));
  const others = !i.exposed.length ? "No other agent received work or data from it."
    : `${list(i.exposed)} may be affected${readers.length ? `. ${list(readers)} read data written under its influence` : ", because work was passed to them"}.`;
  const failed = i.tests_total - i.tests_passed;
  switch (i.state) {
    case "open": if (!i.exposed.length) return { title: `${root} is compromised`, body: "Next: find out who else it reached. Nothing is contained yet.", tone: "threat" };
    // falls through
    case "planned": return { title: `${root} is compromised`, body: `${others} Nothing is contained yet.`, tone: "threat" };
    case "executing": return { title: "Containing the threat", body: `${i.actions_succeeded} of ${i.actions_total} actions done.`, tone: "brass" };
    case "partial": return { title: "Containment is incomplete", body: i.actions_failed ? `${i.actions_total - i.actions_succeeded} of ${i.actions_total} actions did not finish.` : `More was reached while it ran. ${i.actions_total - i.actions_succeeded} further actions need your approval.`, tone: "threat" };
    case "executed": return { title: "Contained, but not proven yet", body: "Now attack the containment to check that it holds.", tone: "brass" };
    case "verifying": return { title: "Attacking our own containment", body: `${i.tests_passed} of ${i.tests_total} checks passed so far.`, tone: "brass" };
    case "verification_failed": return { title: "The containment did not hold up", body: `${failed ? `${failed} of ${i.tests_total} checks failed.` : "A request got through, or an action is unfinished."} Fix the cause, then test again.`, tone: "threat" };
    case "verified": return { title: "The threat is contained and tested", body: `All ${i.tests_total} checks passed. ${list([i.root_agent_id, ...i.exposed])} stay offline until you bring them back.`, tone: "calm" };
    case "recovered": return { title: "Every affected agent has a new identity", body: `${list([i.root_agent_id, ...i.exposed])} returned to service. Their old identities were tried again and refused.`, tone: "calm" };
  }
}
