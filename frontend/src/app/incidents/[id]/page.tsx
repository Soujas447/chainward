"use client";

import clsx from "clsx";
import { useParams, useRouter } from "next/navigation";
import { useState } from "react";
import { Checks, EventInspector } from "@/components/events";
import { Button, Empty, Fields, Loading, Mono, Panel, Since, Tag, toneFill } from "@/components/ui";
import { useApi } from "@/lib/api";
import { eventTone, INCIDENT_STATES, sentence, utcFull, utcTime } from "@/lib/format";
import type { AuditEvent, Incident } from "@/lib/types";

const PHASES: [string, string][] = [
  ["normal", "Normal activity"], ["suspicious", "Suspicious action"], ["detection", "Threat detection"], ["blast-radius", "Blast-radius calculation"],
  ["planning", "Containment planning"], ["revocation", "Credential revocation"], ["suspension", "Suspension and isolation"], ["verification", "Verification"], ["recovery", "Evidence and recovery"],
];

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const { data: i, error, mutate } = useApi<Incident>(`/incidents/${id}`);
  const [picked, pick] = useState<string | null>(null);
  const router = useRouter();
  if (!i) return <Loading error={error} retry={() => mutate()} />;
  const a = i.analysis;
  const selected: AuditEvent | undefined = i.timeline.find((e) => e.event_id === picked) ?? i.timeline.find((e) => e.action === "incident.opened");

  return (
    <div className="space-y-5 p-5 xl:px-8 xl:pt-3 xl:pb-10">
      <div className="flex flex-wrap items-start gap-x-8 gap-y-3">
        <div className="max-w-[72ch]">
          <p className="flex flex-wrap items-center gap-4"><Tag tone="threat">{sentence(i.severity)}</Tag><Tag tone={INCIDENT_STATES[i.state].tone}>{INCIDENT_STATES[i.state].label}</Tag>{i.archived && <span className="text-ink-2">Archived with run {i.run_id}</span>}</p>
          <h2 className="mt-1.5 text-2xl">{i.classification}</h2><p className="mt-1 text-ink-2">{i.explanation}</p>
        </div>
        <Button variant="primary" className="ml-auto" onClick={() => router.push(`/cascade?incident=${i.id}`)}>Respond</Button>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="Scope">
          <Fields rows={[
            ["Root agent", `${i.root_agent_id} ${i.root_agent_name}`], ["Detected", <Mono key="d">{utcFull(i.detected_at)}</Mono>],
            [i.closed_at ? "Time to verified" : "Since detection", i.archived && !i.closed_at ? "Archived before closure" : <Since key="s" iso={i.detected_at} until={i.closed_at} />],
            ["Exposure window", <span key="w"><Mono>{utcFull(i.window_start)}</Mono><span className="block text-ink-2">{i.rule_hits.length ? "Starts at least ten minutes before the first rule match" : "Chosen by the person who reported it"}, because influence may precede detection.</span></span>],
            ["Exposed agents", a ? a.entities.slice(1).map((e) => `${e.agent_id} ${e.name}`).join(", ") : "Not calculated"],
            ["Delegation paths", a ? <ul key="p">{a.entities.flatMap((e) => e.paths).map((p) => <li key={p.edges.join()}><Mono>{p.label}</Mono></li>)}</ul> : "Not calculated"],
            ["Reachable resources", a ? a.resources.map((r) => r.name).join(", ") : "Not calculated"],
            ["Containment", `${i.actions_succeeded} of ${i.actions_total} actions done`],
          ]} />
        </Panel>
        <Panel title="Why this was detected" note={i.rule_hits.length ? "Fixed rules over recorded gateway decisions" : "Opened by a person, not by a rule"} flush>
          <ol className="divide-y divide-line/60">{i.rule_hits.map((h) => (
            <li key={h.event_id} className="px-6 py-3">
              <p className="flex gap-3"><Mono className="text-threat-ink">{h.rule}</Mono><span className="font-medium">{h.name}</span><Mono className="ml-auto text-ink-2">{utcTime(h.timestamp)}</Mono></p>
              <p className="mt-0.5 text-ink-2">{h.logic}</p>
              <details className="mt-1"><summary className="text-ink-2 hover:text-ink">{h.evidence.length} failed controls in {h.trigger_event}</summary><Checks checks={h.evidence} /></details>
            </li>
          ))}</ol>
          {i.rule_hits.length ? <p className="border-t border-line/50 px-6 py-3"><Mono className="text-threat-ink">R-200</Mono> <span className="text-ink-2">Two or more distinct rules matched {i.root_agent_id} within the correlation window, so the incident opened.</span></p> : <p className="px-6 py-4">{i.explanation}</p>}
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_27rem]">
        <Panel title="Timeline" note={`${i.timeline.length} recorded events`} flush>
          <ol>{PHASES.map(([key, label]) => {
            const events = i.timeline.filter((e) => e.phase === key);
            return (
              <li key={key} className="grid gap-x-4 border-b border-line/50 px-6 py-3 last:border-0 sm:grid-cols-[11rem_minmax(0,1fr)]">
                <p className={clsx("py-1", events.length ? "font-medium" : "text-ink-2")}>{label}</p>
                {events.length ? <ul>{events.map((e) => (
                  <li key={e.event_id}><button type="button" aria-pressed={selected?.event_id === e.event_id} onClick={() => pick(e.event_id)}
                    className={clsx("flex w-full items-baseline gap-3 rounded-sm px-2 py-1 text-left hover:bg-raised", selected?.event_id === e.event_id && "bg-alt")}>
                    <Mono className="text-ink-2">{utcTime(e.timestamp)}</Mono><span className={clsx("size-2 shrink-0 rounded-full", toneFill[e.decision === "DENIED" && e.origin === "verification" ? "calm" : eventTone(e)])} aria-hidden /><span className="min-w-0">{e.description}</span>
                  </button></li>
                ))}</ul> : <p className="px-2 py-1 text-ink-2">Not reached</p>}
              </li>
            );
          })}</ol>
        </Panel>
        <aside aria-label="Selected event" className="self-start surface xl:sticky xl:top-5 xl:max-h-[calc(100dvh-7rem)] xl:overflow-y-auto">
          {selected ? <EventInspector event={selected} /> : <Empty title="Select an event" />}
        </aside>
      </div>
    </div>
  );
}
