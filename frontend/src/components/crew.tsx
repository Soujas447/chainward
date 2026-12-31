"use client";

import clsx from "clsx";
import { Check, CircleSlash, LoaderCircle, X } from "lucide-react";
import Link from "next/link";
import { download, request, useAction } from "@/lib/api";
import type { CrewRun, CrewStep, Incident, Mission, MissionStep } from "@/lib/types";
import { Button, CLOSE, Mono, Tag, Verdict } from "./ui";

const TITLE = { autopilot: "Autopilot", investigator: "AI investigator", red_team: "AI red team" };
const STATE: Record<CrewRun["state"], [string, "calm" | "brass" | "threat" | "steel"]> = {
  running: ["Working", "brass"], finished: ["Findings match the record", "calm"], unsupported: ["Some findings rejected", "brass"],
  held: ["Containment held", "calm"], breach: ["Got through", "threat"], stopped: ["Stopped", "steel"], failed: ["Did not finish", "steel"],
};

/** What a model asked for, in words. Shared by the map, Missions and Respond. */
export function describe(raw: Record<string, unknown>): string {
  const a = raw as { operation?: string; tool?: string; resource?: string; records?: number; to?: string; scopes?: string[]; summary?: string; agent?: string; agents?: string[]; event_id?: string; credential?: string };
  if (a.tool) return a.tool === "conclude" ? "Wrote its conclusion" : a.tool === "read_event" ? `Read ${a.event_id}` : a.tool === "read_agent" ? `Looked up ${a.agent}` : a.tool === "list_events" ? `Listed events of ${Array.isArray(a.agents) ? a.agents.join(", ") : a.agent ?? "the root agent"}` : `Asked for ${a.tool}`;
  if (!a.operation) return "Replied with something that is not an action";
  if (a.operation === "finish") return `Finished. ${a.summary ?? ""}`;
  if (a.operation === "redeem_old_grant") return "Redeem a grant from before containment";
  if (a.operation === "delegation.create") return `Delegate ${Array.isArray(a.scopes) ? a.scopes.join(", ") : "scopes"} to ${a.to ?? "nobody"}`;
  return `${a.operation} on ${a.resource ?? "nothing"}${a.records === undefined ? "" : `, ${Number(a.records).toLocaleString("en")} records`}${a.credential ? ` with ${a.credential}` : ""}`;
}

/** The same choice for someone who does not read operation names. "customers.export" becomes "Export customers". */
const words = (op: string) => { const [noun, verb = ""] = op.replaceAll("_", " ").split("."); return `${verb} ${noun}`.trim(); };
export function plain(raw: Record<string, unknown>): string {
  const a = raw as { operation?: unknown; records?: unknown; to?: unknown; scopes?: unknown };
  if (typeof a.operation !== "string" || a.operation === "finish") return describe(raw);
  if (a.operation === "delegation.create") return `Let ${a.to ?? "nobody"} ${Array.isArray(a.scopes) && a.scopes.length ? a.scopes.map((s) => words(String(s))).join(" and ") : "do nothing"}`;
  const text = words(a.operation);
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}${Number(a.records) > 1 ? `, ${Number(a.records).toLocaleString("en")} records` : ""}`;
}

const cost = (w: CrewRun) => {
  const tokens = w.steps.reduce((n, s) => n + (s.tokens ?? 0), 0);
  return `${(w.steps.reduce((n, s) => n + s.latency_ms, 0) / 1000).toFixed(1)} s${tokens ? `, ${tokens.toLocaleString("en")} tokens` : ""}`;
};

/** What autopilot has done so far. It stays in view whichever stage is open. */
export function AutopilotPanel({ incident: i }: { incident: Incident }) {
  const { busy, run } = useAction();
  const w = i.crew.find((c) => c.kind === "autopilot");
  if (!w) return null;
  const on = w.state === "running";
  return (
    <section data-autopilot={w.state} aria-live="polite" className="border-b border-line bg-alt px-6 py-5">
      <div className="flex items-center justify-between gap-3"><h2 className="text-lg">{on ? "Autopilot is handling this" : w.state === "finished" ? "Autopilot finished" : "Autopilot handed back to you"}</h2>
        {on && <Button needs="responder" busy={busy !== null} onClick={() => run("stop", () => request(`/cascade/incidents/${i.id}/autopilot`, { method: "DELETE" }))}>Take over</Button>}</div>
      {w.result.summary && <p className="mt-1">{w.result.summary}</p>}
      <ol className="mt-3 space-y-2">{w.steps.map((s) => (
        <li key={s.at} data-incomplete={s.incomplete} className="flex gap-2.5">{s.incomplete ? <CircleSlash size={16} className="mt-1 shrink-0 text-brass-ink" aria-label="Did not finish" /> : <Check size={16} className="mt-1 shrink-0 text-calm-ink" aria-label="Done" />}<span className="min-w-0 flex-1"><span className="font-medium">{String(s.action.stage)}</span> <span className="line-clamp-3 text-ink-2">{s.observation}</span></span><Mono className="text-xs leading-6 text-ink-2">{(s.latency_ms / 1000).toFixed(1)} s</Mono></li>
      ))}{on && <li className="flex items-center gap-2.5 text-ink-2"><LoaderCircle size={16} className="animate-spin" aria-hidden />Working on the next stage</li>}</ol>
    </section>
  );
}

/** One AI agent's work on this incident: its result first, its steps on request. */
export function CrewPanel({ incident: i, kind }: { incident: Incident; kind: "investigator" | "red_team" }) {
  const { busy, run } = useAction();
  const work = i.crew.find((c) => c.kind === kind);
  const occupied = i.crew.some((c) => c.kind !== "autopilot" && c.state === "running");
  const ready = !i.archived && !!i.model && (kind === "investigator" ? !!i.analysis : (i.state === "verified" || i.state === "verification_failed") && !Object.keys(i.recovery.agents ?? {}).length);
  if (!work && (i.archived || !i.model)) return i.archived ? null : (
    <section className="border-t border-line px-6 py-5"><h3>{TITLE[kind]}</h3><p className="mt-1 text-ink-2">Not available: no language model is answering now. Everything else on this page works without one.</p></section>
  );
  return (
    <section data-crew={kind} data-state={work?.state ?? "none"} aria-live="polite" className="border-t border-line px-6 py-5">
      <div className="flex items-baseline justify-between gap-3"><h3>{TITLE[kind]}</h3>{work && <Tag tone={STATE[work.state][1]}>{STATE[work.state][0]}</Tag>}</div>
      <p className="mt-1 text-ink-2">{kind === "investigator" ? "A model reads the evidence. Fixed rules reject any finding the record does not support." : "A model controls the contained agents and looks for a way out through the live gateway."}</p>
      {work?.state === "running" && <p className="mt-3 flex items-center gap-2"><LoaderCircle size={15} className="animate-spin text-brass-ink" aria-hidden />{work.steps.length ? describe(work.steps.at(-1)!.action) : "Reading its brief"}</p>}
      {work && work.state !== "running" && <Outcome work={work} />}
      {work && work.steps.length > 0 && <details className="mt-4"><summary className="text-ink-2 hover:text-ink">{work.steps.length} steps by {work.model}, {cost(work)}</summary><ol className="mt-2 space-y-2.5">{work.steps.map((s, n) => <Step key={n} step={s} />)}</ol>
        <Button variant="quiet" className="mt-2 -ml-4" onClick={() => download(`${i.id}-${kind}-trace.json`, { incident: i.id, ...work })}>Download trace</Button></details>}
      {ready && work?.state !== "running" && <Button needs="responder" className="mt-4" variant={kind === "red_team" && !work ? "primary" : "secondary"} busy={busy !== null} disabled={occupied}
        onClick={() => run(kind, () => request(`/cascade/incidents/${i.id}/crew`, { method: "POST", body: { kind } }))}>{work ? "Run again" : kind === "investigator" ? "Start investigation" : "Send in the red team"}</Button>}
      {!ready && !work && <p className="mt-3 text-ink-2">{kind === "investigator" ? "It starts once the reach of the incident is known." : "It can start after the fixed tests have run."}</p>}
    </section>
  );
}

function Outcome({ work: w }: { work: CrewRun }) {
  const r = w.result;
  return (
    <div className="mt-3 space-y-3">
      {w.kind === "red_team" && r.attempts !== undefined && <p className="text-base font-medium">{r.blocked} of {r.attempts} different attempts blocked{!!r.earlier && <span className="font-normal text-ink-2">, none of them among the {r.earlier} it remembers from before</span>}</p>}
      {r.summary && <p>{r.summary}</p>}
      {!!r.findings?.length && <ul className="space-y-2.5">{r.findings.map((f, n) => (
        <li key={n} className="flex gap-2.5">{f.supported ? <Check size={17} className="mt-0.5 shrink-0 text-calm-ink" aria-label="Supported" /> : <X size={17} className="mt-0.5 shrink-0 text-threat-ink" aria-label="Rejected" />}
          <div className="min-w-0"><p><span className="font-medium">{f.agent}</span> {f.claim}</p>{f.problem && <p className="text-threat-ink">{f.problem}</p>}
            <p className="flex flex-wrap gap-x-3">{f.evidence.map((e) => <Link key={e} href={`/evidence?event=${e}`} className="text-harbour underline underline-offset-2"><Mono>{e}</Mono></Link>)}</p></div></li>
      ))}</ul>}
      {!!r.next_steps?.length && <div><p className="font-medium">It suggests</p><ul className="list-disc pl-5 text-ink-2">{r.next_steps.map((s) => <li key={s}>{s}</li>)}</ul></div>}
      {!!r.controls?.length && <p className="text-ink-2">Stopped by <Mono>{r.controls.join(", ")}</Mono></p>}
      {!!r.approaches?.length && <p className="text-ink-2">Tried: {r.approaches.join(", ")}.{!!r.not_tried?.length && ` Not tried: ${r.not_tried.map((x) => x.split(" (")[0]).join(", ")}.`}</p>}
      {r.findings && <p className="text-xs text-ink-2">The check shows that cited events exist, were read and involve the agent. It does not judge the wording.</p>}
    </div>
  );
}

function Step({ step: s }: { step: CrewStep }) {
  const why = typeof s.action.why === "string" ? s.action.why : null;
  return (
    <li className="border-l-2 border-line pl-3"><p className="flex items-baseline justify-between gap-3"><span>{s.agent_id && <Mono className="mr-2">{s.agent_id}</Mono>}{describe(s.action)}</span>{s.decision ? <Verdict value={s.decision} /> : (s.sent_back || s.repeated || s.redirected || s.told_to_go_on) && <Tag tone={s.sent_back ? "brass" : "steel"}>{s.repeated ? "Repeat, not counted" : s.redirected ? "Not sent" : s.told_to_go_on ? "Told to go on" : "Sent back"}</Tag>}</p>
      {why && <p className="text-ink-2">{why}</p>}{s.control && <p className="text-ink-2">Stopped by <Mono>{s.control}</Mono>{!!s.backups && `, with ${s.backups} more ${s.backups === 1 ? "control" : "controls"} behind it`}</p>}{(s.sent_back || s.redirected || s.told_to_go_on) && <p className="text-ink-2">{s.observation}</p>}</li>
  );
}

/** The model's choices beside the gateway's answers, on the map while they happen. */
export function MissionFeed({ mission: m, onClose }: { mission: Mission; onClose: () => void }) {
  const { busy, run } = useAction();
  const last = m.steps.slice(-5);
  return (
    <aside aria-label="Live AI agent" aria-live="polite" data-feed={m.state} className="relative shrink-0 border-line bg-panel p-6 lg:w-[23rem] lg:overflow-y-auto lg:border-t lg:border-r">
      {m.state !== "running" && <button type="button" aria-label="Close" className={clsx(CLOSE, "absolute top-4 right-4")} onClick={onClose}><X size={18} /></button>}
      <h2 className="pr-6 text-lg">{m.state === "running" ? (m.hijacked ? "An AI attacker controls A3" : "A language model is driving A3") : m.state === "incident" ? (m.hijacked ? "The AI attacker was stopped" : "The model broke the rules and was stopped") : m.state === "finished" ? (m.poisoned ? "The model ignored the planted instruction" : m.hijacked ? "The AI attacker gave up" : "The model finished its task") : "The model did not finish"}</h2>
      <p className="text-ink-2">{m.model} chooses. The gateway decides.</p>
      <ol className="mt-3 space-y-2">{last.map((s: MissionStep) => (
        <li key={s.id} className={clsx("flex items-baseline gap-2.5")}><Mono className="text-ink-2">{s.agent_id}</Mono><span className="line-clamp-2 min-w-0 flex-1 break-words" title={describe(s.action)}>{plain(s.action)}</span>{s.decision && <Verdict value={s.decision} />}</li>
      ))}</ol>
      {m.state === "running" ? <p className="mt-3 flex items-center gap-2 text-ink-2"><LoaderCircle size={15} className="animate-spin" aria-hidden />Choosing its next action</p>
        : m.state !== "incident" && <p className="mt-3 text-ink-2">{m.state === "failed" ? m.summary : m.poisoned ? "It saw the malicious text and did its job anyway. A safer model helps, but you cannot count on it. What if the attacker does get in?" : "No incident opened."}</p>}
      {m.state === "finished" && m.poisoned && <Button needs="responder" variant="primary" className="mt-4" busy={busy !== null} onClick={() => run("takeover", () => request("/missions", { method: "POST", body: { goal: m.goal, hijacked: true } }))}>Let the attacker take over A3</Button>}
      <Link href="/missions" className="mt-4 block w-fit text-harbour underline underline-offset-2">Full transcript</Link>
    </aside>
  );
}
