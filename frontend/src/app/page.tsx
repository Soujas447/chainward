"use client";

import clsx from "clsx";
import { ArrowRight, ChevronDown, Play, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { AttackButton, LiveAttackButton, ResetButton } from "@/components/controls";
import { MissionFeed } from "@/components/crew";
import { EventTable } from "@/components/events";
import { useGuide } from "@/components/guide";
import { Headline } from "@/components/headline";
import { current, Legend, Topology } from "@/components/topology";
import { Button, CLOSE, Loading, Mono, Panel, Scopes, StateTag, Tag } from "@/components/ui";
import { useApi } from "@/lib/api";
import { sentence } from "@/lib/format";
import { story } from "@/lib/story";
import type { Agent, AuditEvent, Delegation, IncidentSummary, MissionPage, Overview } from "@/lib/types";

/** The map is the product. Everything else on this screen is one headline, one next step, and detail on request. */
export default function LiveMap() {
  const { data: o, error, mutate } = useApi<Overview>("/overview");
  const { data: agents } = useApi<Agent[]>("/agents");
  const { data: delegations } = useApi<Delegation[]>("/delegations");
  const { data: incidents } = useApi<IncidentSummary[]>("/incidents");
  const { data: missions } = useApi<MissionPage>("/missions");
  const [hidden, hide] = useState<number | null>(null);
  const [picked, pick] = useState<string | null>(null);
  const details = useRef<HTMLDivElement>(null);
  const router = useRouter();
  const guide = useGuide();
  if (!o || !agents || !delegations || !incidents) return <Loading error={error} retry={() => mutate()} />;

  const incident = incidents.find((i) => !i.archived);
  const agent = agents.find((a) => a.id === picked);
  const mission = missions?.missions.find((m) => m.run_id === o.run_id && m.id !== hidden);
  const live = !!missions?.model && guide.step === null;  // the guided demonstration follows the scripted attack
  const closed = incident?.state === "recovered";

  return (
    <>
      <section aria-label="Live map" className="flex h-full min-h-[36rem] flex-col max-sm:h-auto">
        <Headline story={story(incident, o)}>
          {!incident && guide.step === null && <Button variant="quiet" icon={<Play size={15} />} onClick={guide.start}>Guided demonstration</Button>}
          {o.attack_state === "done" || o.attack_state === "failed" ? <ResetButton variant={closed ? "primary" : "quiet"} /> : !incident && <><AttackButton overview={o} secondary={live} />{live && missions && <LiveAttackButton overview={o} goal={missions.default_goal} />}</>}
          {incident && !closed && <Button variant="primary" className="h-12 px-6 text-base" onClick={() => router.push("/cascade")}>Respond<ArrowRight size={17} /></Button>}
        </Headline>
        <div className="flex min-h-0 flex-1 max-lg:flex-col-reverse">
          {mission && <MissionFeed mission={mission} onClose={() => hide(mission.id)} />}
          <div className="relative min-h-0 min-w-0 flex-1 max-lg:min-h-96 max-sm:min-h-0">
          <Topology agents={agents} delegations={delegations} selected={picked} onSelect={pick} flows={closed ? [] : incident?.data_flows} />
          {agent && <AgentCard agent={agent} onClose={() => pick(null)} />}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 bg-panel px-5 py-3 xl:px-8">
          <Legend states={agents.map((a) => a.state)} ended={current(delegations).some((d) => d.state !== "active")} data={!closed && !!incident?.data_flows.length} />
          <Button variant="quiet" className="-mr-4 ml-auto" onClick={() => details.current?.scrollIntoView({ behavior: "smooth" })}>Figures and activity<ChevronDown size={16} /></Button>
        </div>
      </section>
      <div ref={details}><Details overview={o} agents={agents} /></div>
    </>
  );
}

function AgentCard({ agent: a, onClose }: { agent: Agent; onClose: () => void }) {
  const router = useRouter();
  const can = Object.keys(a.effective_scopes);
  return (
    <aside aria-label={`${a.name} summary`} className="absolute top-4 right-4 z-10 max-h-[calc(100%-2rem)] w-[min(20rem,calc(100%-2rem))] overflow-y-auto rounded-md bg-panel p-5 shadow-lift max-sm:fixed max-sm:inset-x-3 max-sm:top-auto max-sm:bottom-19 max-sm:z-30 max-sm:max-h-[60dvh] max-sm:w-auto xl:right-8">
      <button type="button" aria-label="Close" className={clsx(CLOSE, "absolute top-3 right-3")} onClick={onClose}><X size={18} /></button>
      <Mono className="text-ink-2">{a.id}</Mono><h2 className="pr-6 text-xl">{a.name}</h2><StateTag state={a.state} className="mt-1" />
      <p className="mt-2 text-ink-2">{a.role}</p>
      <h3 className="mt-4 mb-1">Can do now</h3><Scopes values={can} empty="Nothing" />
      <h3 className="mt-4 mb-1">Authority</h3>
      <p className="text-ink-2">{a.parents.length ? `Received from ${a.parents.join(", ")}. ` : "Held directly. "}{a.children.length ? `Passed on to ${a.children.join(", ")}.` : "Passed on to nobody."}</p>
      <Button className="mt-5 w-full" onClick={() => router.push(`/network?agent=${a.id}`)}>Open full record</Button>
    </aside>
  );
}

function Details({ overview: o, agents }: { overview: Overview; agents: Agent[] }) {
  const { data: events } = useApi<{ events: AuditEvent[] }>("/audit/events?limit=8");
  const router = useRouter();
  const figures: [string, number, boolean][] = [
    ["Registered agents", o.registered_agents, false], ["Active incidents", o.active_incidents, true], ["Active delegations", o.active_delegations, false],
    ["Suspended agents", o.suspended_agents, false], ["Revoked credentials", o.revoked_credentials, false], ["Requests blocked", o.decisions.DENIED, true],
  ];
  return (
    <div className="space-y-6 px-5 py-8 xl:px-8">
      <h2 className="text-2xl">Figures and activity</h2>
      <dl aria-label="Key figures" className="grid grid-cols-2 gap-y-6 sm:grid-cols-3 xl:grid-cols-6">
        {figures.map(([label, value, alarm]) => (
          <div key={label} className="flex flex-col-reverse justify-end"><dt className="text-ink-2">{label}</dt>
            <dd data-kpi={label} className={clsx("text-[34px] leading-10 font-semibold tabular-nums", alarm && value > 0 && "text-threat-ink")}>{value}</dd></div>
        ))}
      </dl>
      <Panel title="Recent security events" flush action={<Button variant="quiet" onClick={() => router.push("/evidence")}>All events<ArrowRight size={15} /></Button>}>
        {events ? <EventTable events={events.events} onSelect={(e) => router.push(`/evidence?event=${e.event_id}`)} /> : <Loading />}
      </Panel>
      <Panel title="Protected resources" note="Sandboxed systems holding synthetic data" flush>
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Resource</th><th>Sensitivity</th><th>Agents with access</th><th>Operations executed</th><th>Containment guard</th></tr></thead>
          <tbody>{o.resources.map((r) => (
            <tr key={r.id}><td>{r.name}</td><td>{sentence(r.sensitivity)}</td>
              <td><Mono>{agents.filter((a) => a.state !== "suspended" && a.state !== "revoked" && r.operations.some((op) => a.effective_scopes[op])).map((a) => a.id).join(", ") || "None"}</Mono></td>
              <td><Mono>{r.access_count}</Mono>{r.written > 0 && <span className="text-ink-2"> ({r.written} wrote data)</span>}</td><td>{r.guarded ? <Tag tone="brass">Healthy agents only</Tag> : <span className="text-ink-2">Not applied</span>}</td></tr>
          ))}</tbody>
        </table></div>
      </Panel>
    </div>
  );
}
