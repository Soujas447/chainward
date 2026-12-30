"use client";

import clsx from "clsx";
import { Check as CheckIcon, X } from "lucide-react";
import { isFresh, sentence, utcFull, utcTime } from "@/lib/format";
import type { AuditEvent, Check, Decision } from "@/lib/types";
import { Fields, Mono, Tag, Verdict } from "./ui";

const SERVICES: Record<string, string> = { cascade: "Containment", autopilot: "Autopilot", investigator: "AI investigator", red_team: "AI red team", "attack-simulator": "Attack script" };
/** Service names in the log are identifiers. People get words; the event itself keeps the original. */
export const actorName = (actor: string) => SERVICES[actor] ?? (/^[a-z]+[-_][a-z_-]+$/.test(actor) ? sentence(actor.replaceAll("-", " ")) : actor);

const CELL = "max-sm:border-0 max-sm:p-0!";
/** A table on a wide screen. On a phone each event is a small card, so the description is never off the edge. */
export function EventTable({ events, selected, onSelect}:
  { events: AuditEvent[]; selected?: string | null; onSelect?: (e: AuditEvent) => void}) {
  return (
    <div className="overflow-x-auto">
      <table className="table max-sm:block">
        <thead className="max-sm:hidden"><tr><th>Time (UTC)</th><th className="w-full">What happened</th><th>Who</th><th>Result</th><th>Event</th></tr></thead>
        <tbody className="max-sm:block">
          {events.map((e) => {
            const serious = e.severity === "warning" || e.severity === "critical";
            return (
              <tr key={e.event_id} className={clsx("max-sm:grid max-sm:grid-cols-[1fr_auto] max-sm:gap-x-4 max-sm:gap-y-0.5 max-sm:border-b max-sm:border-line/60 max-sm:px-6 max-sm:py-3", isFresh(e.timestamp) && "arrive", onSelect && "cursor-pointer hover:bg-raised", selected === e.event_id && "bg-alt")} onClick={() => onSelect?.(e)}>
                <td className={clsx(CELL, "whitespace-nowrap max-sm:order-2")}><Mono className="text-ink-2">{utcTime(e.timestamp)}</Mono></td>
                <td className={clsx(CELL, "min-w-56 max-sm:order-1 max-sm:col-span-2 max-sm:min-w-0")}>{e.description}{serious && " "}{serious && <span className="inline-block"><Tag tone="threat">{sentence(e.severity)}</Tag></span>}</td>
                <td className={clsx(CELL, "whitespace-nowrap text-ink-2 max-sm:order-4")}>{actorName(e.actor)}</td>
                <td className={clsx(CELL, "whitespace-nowrap max-sm:order-3 max-sm:text-right")}>{e.decision ? <Verdict plain={e.origin === "verification"} value={e.decision} /> : <span className="text-ink-2">{sentence(e.result)}</span>}</td>
                <td className={clsx(CELL, "whitespace-nowrap max-sm:order-5 max-sm:text-right")}>{onSelect ? <button type="button" aria-pressed={selected === e.event_id} className="-my-0.5 min-h-7 font-mono text-[0.93em] text-harbour underline-offset-4 hover:underline" onClick={(ev) => { ev.stopPropagation(); onSelect(e); }}>{e.event_id}</button> : <Mono>{e.event_id}</Mono>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function Checks({ checks }: { checks: Check[] }) {
  return (
    <ul className="divide-y divide-line/60">
      {checks.map((c) => (
        <li key={c.control} className="flex gap-2.5 py-2">
          {c.passed ? <CheckIcon size={15} className="mt-0.5 shrink-0 text-calm-ink" aria-label="Passed" /> : <X size={15} className="mt-0.5 shrink-0 text-threat-ink" aria-label="Failed" />}
          <div className="min-w-0"><Mono className={c.passed ? "text-ink-2" : "text-ink"}>{c.control}</Mono><p className={clsx("break-words", c.passed ? "text-ink-2" : "text-ink")}>{c.detail}</p></div>
        </li>
      ))}
    </ul>
  );
}

export function DecisionTrace({ decision }: { decision: Decision }) {
  const failed = decision.checks.filter((c) => !c.passed);
  return (
    <div>
      <p className="flex items-center gap-3"><Verdict value={decision.decision} /><span className="text-ink-2">{failed.length ? `${failed.length} of ${decision.checks.length} controls failed` : `All ${decision.checks.length} controls passed`}</span></p>
      <p className="mt-1.5">{decision.reason}</p>
      {failed.length > 0 && <div className="mt-2"><Checks checks={failed} /></div>}
      <details className="mt-2"><summary className="text-ink-2 hover:text-ink">{decision.checks.length - failed.length} controls passed</summary><Checks checks={decision.checks.filter((c) => c.passed)} /></details>
    </div>
  );
}

export function EventInspector({ event: e }: { event: AuditEvent }) {
  const { authorization, ...rest } = e.details;
  return (
    <div className="space-y-5 p-6">
      <div><Mono className="text-ink-2">{e.event_id}</Mono><h3 className="mt-0.5 text-lg leading-6">{e.description}</h3></div>
      <Fields rows={[
        ["Recorded", <Mono key="t">{utcFull(e.timestamp)}</Mono>], ["Actor", actorName(e.actor)], ["Target", <Mono key="g">{e.target}</Mono>], ["Action", <Mono key="a">{e.action}</Mono>], ["Incident", e.incident_id ? <Mono key="i">{e.incident_id}</Mono> : "None"],
        ["Origin", e.origin === "simulator" ? "Simulator (scripted)" : sentence(e.origin)],
        ["State change", e.previous_state || e.new_state ? <Mono key="s">{e.previous_state ?? "none"} → {e.new_state ?? "none"}</Mono> : "None"],
        ["Result", sentence(e.result)],
      ]} />
      {authorization && <div><h4 className="mb-1.5 font-medium">Authorization decision</h4><DecisionTrace decision={authorization} /></div>}
      {Object.keys(rest).length > 0 && (
        <details><summary className="font-medium">Recorded details</summary>
          <pre className="mt-2 max-h-72 overflow-auto rounded-sm bg-raised p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap text-ink-2">{JSON.stringify(rest, null, 2)}</pre></details>
      )}
      <Fields rows={[["Previous hash", <Mono key="p" className="text-xs break-all text-ink-2">{e.prev_hash}</Mono>], ["Event hash", <Mono key="h" className="text-xs break-all text-ink-2">{e.hash}</Mono>]]} />
    </div>
  );
}
