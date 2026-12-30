"use client";

import { Search } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useRef, useState } from "react";
import { ConnectAgent, ReinviteButton } from "@/components/invitation";
import { ReportAgent } from "@/components/reporting";
import { current, Legend, Topology, isHistoric } from "@/components/topology";
import { Button, Fields, Loading, Mono, Scopes, StateTag, Tag } from "@/components/ui";
import { useApi } from "@/lib/api";
import { AGENT_STATES, sentence, utcFull } from "@/lib/format";
import { reach } from "@/lib/graph";
import type { Agent, AgentDetail, AgentState, Delegation } from "@/lib/types";

type Mode = "none" | "down" | "up" | "suspicious";

function Network() {
  const { data: agents, error, mutate } = useApi<Agent[]>("/agents");
  const { data: delegations } = useApi<Delegation[]>("/delegations");
  const initial = useSearchParams().get("agent");
  const [selected, select] = useState<string | null>(initial);
  const panel = useRef<HTMLElement>(null);
  // On a small screen the details sit below the map, so go to them.
  const show = (id: string | null) => { select(id); if (id && window.innerWidth < 1024) requestAnimationFrame(() => panel.current?.scrollIntoView({ behavior: "smooth" })); };
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const [scope, setScope] = useState("");
  const [parent, setParent] = useState("");
  const [mode, setMode] = useState<Mode>("none");
  const [labels, setLabels] = useState(false);
  const [history, setHistory] = useState(false);

  const dimmed = useMemo(() => new Set((agents ?? []).filter((a) =>
    !`${a.id} ${a.name} ${a.role} ${a.owner}`.toLowerCase().includes(query.trim().toLowerCase())
    || (state && a.state !== state) || (scope && !a.effective_scopes[scope]) || (parent && !a.parents.includes(parent))).map((a) => a.id)), [agents, query, state, scope, parent]);

  const highlight = useMemo(() => {
    if (!agents || !delegations || mode === "none") return null;
    const live = delegations.filter((d) => !isHistoric(d));
    if (mode === "suspicious") {
      const bad = agents.filter((a) => a.trust_state !== "healthy").map((a) => a.id);
      return new Set(bad);
    }
    return selected ? new Set([selected, ...reach(live, selected, mode)]) : null;
  }, [agents, delegations, mode, selected]);

  if (!agents || !delegations) return <Loading error={error} retry={() => mutate()} />;
  const scopes = [...new Set(agents.flatMap((a) => Object.keys(a.effective_scopes)))].sort();
  const filtered = query || state || scope || parent;
  const matches = agents.length - dimmed.size;

  return (
    <div className="flex h-[calc(100%-7.25rem)] min-h-[34rem] flex-col max-lg:h-auto">
      <div className="flex flex-wrap items-center gap-2 px-5 pt-1 pb-4 xl:px-8">
        <label className="relative w-44 max-sm:w-full"><span className="sr-only">Search agents</span><Search size={15} className="absolute top-3 left-3 text-ink-3" />
          <input className="field pl-9" placeholder="Search agents" value={query} onChange={(e) => setQuery(e.target.value)} /></label>
        <Choose label="Filter by state" value={state} onChange={setState} any="Any state" options={(Object.keys(AGENT_STATES) as AgentState[]).map((s) => [s, AGENT_STATES[s].label])} />
        <Choose label="Filter by permission" value={scope} onChange={setScope} any="Any permission" options={scopes.map((s) => [s, s])} />
        <Choose label="Filter by parent" value={parent} onChange={setParent} any="Any parent" options={agents.filter((a) => a.children.length).map((a) => [a.id, `Under ${a.id}`])} />
        <Choose label="Highlight" value={mode === "none" ? "" : mode} onChange={(v) => setMode((v || "none") as Mode)} any="No highlight"
          options={[["down", "Descendants of selected"], ["up", "Ancestors of selected"], ["suspicious", "Suspicious paths"]]} />
        {filtered && <><span role="status" className="px-1 text-ink-2">{matches} of {agents.length} match</span><Button variant="quiet" onClick={() => { setQuery(""); setState(""); setScope(""); setParent(""); }}>Clear</Button></>}
        <div className="ml-auto flex flex-wrap gap-4 max-lg:ml-0 max-sm:hidden">
          <Toggle label="Edge scopes" on={labels} set={setLabels} /><Toggle label="Ended delegations" on={history} set={setHistory} />
        </div>
      </div>
      <div className="flex min-h-0 flex-1 gap-5 px-5 pb-6 max-lg:flex-col xl:px-8">
        <div className="relative min-h-72 min-w-0 flex-1 overflow-clip surface max-lg:h-[28rem] max-lg:flex-none max-sm:h-auto max-sm:min-h-0">
          <Topology agents={agents} delegations={delegations} selected={selected} onSelect={show} dimmed={dimmed} highlight={highlight} labels={labels} history={history} wheel />
          <div className="absolute bottom-3 left-5 max-w-[calc(100%-6rem)] max-sm:static max-sm:max-w-none max-sm:px-4 max-sm:py-3"><Legend states={agents.map((a) => a.state)} ended={(history ? delegations : current(delegations)).some((d) => d.state !== "active")} /></div>
          {(mode === "down" || mode === "up") && !selected && <p className="absolute top-3 left-5 text-brass-ink">Select an agent to highlight its {mode === "down" ? "descendants" : "ancestors"}.</p>}
          {mode === "suspicious" && !highlight?.size && <p className="absolute top-3 left-5 text-ink-2">No agent is under suspicion.</p>}
        </div>
        <aside ref={panel} aria-label="Agent inspector" className="scroll-mt-4 w-full shrink-0 overflow-y-auto surface lg:w-[24rem]">
          {selected ? <Inspector id={selected} onSelect={select} /> : <div className="p-6"><p className="font-medium">Select an agent</p><p className="mt-1 text-ink-2">Its identity, authority, delegation history and policy violations appear here.</p>
            <p className="mt-6 border-t border-line pt-5 font-medium">Bring your own</p><p className="mt-1 mb-3 text-ink-2">Connect an agent that runs elsewhere. It keeps its own key and answers to the same gateway.</p><ConnectAgent /></div>}
        </aside>
      </div>
    </div>
  );
}

function Choose({ label, value, onChange, any, options }: { label: string; value: string; onChange: (v: string) => void; any: string; options: [string, string][] }) {
  return <select aria-label={label} className="field w-auto max-w-[9.75rem] max-sm:w-[calc(50%-0.25rem)] max-sm:max-w-none" value={value} onChange={(e) => onChange(e.target.value)}><option value="">{any}</option>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>;
}
function Toggle({ label, on, set }: { label: string; on: boolean; set: (v: boolean) => void }) {
  return <label className="flex cursor-pointer items-center gap-2"><input type="checkbox" className="size-4 accent-harbour" checked={on} onChange={(e) => set(e.target.checked)} />{label}</label>;
}

function Inspector({ id, onSelect }: { id: string; onSelect: (id: string) => void }) {
  const { data: a, error } = useApi<AgentDetail>(`/agents/${id}`);
  if (!a || a.id !== id) return <Loading error={error} />;
  const links = (ids: string[]) => ids.length ? <span className="flex gap-3">{ids.map((x) => <button key={x} type="button" className="font-mono text-harbour underline underline-offset-4" onClick={() => onSelect(x)}>{x}</button>)}</span> : <span className="text-ink-2">None</span>;
  const inherited = Object.entries(a.effective_scopes).filter(([, s]) => !s.includes("direct"));
  return (
    <div className="space-y-6 p-6">
      <div><Mono className="text-ink-2">{a.id}</Mono><h2 className="text-xl">{a.name}</h2><p className="text-ink-2">{a.role}</p><StateTag state={a.state} className="mt-2" />
        {a.state === "exposed" && <p className="mt-1 text-ink-2">It received work from a compromised agent, or read data one wrote. That is not evidence that it is compromised.</p>}</div>
      {a.kind === "external" && (a.state === "revoked" || a.state === "suspended") && <ReinviteButton id={a.id} />}
      {a.trust_state !== "compromised" && a.status === "active" && <ReportAgent key={a.id} id={a.id} name={a.name} />}
      <Section title="Identity"><Fields rows={[
        ["Owner", a.owner], ["Runs", a.kind === "external" ? "Elsewhere, with its own key" : "Here, simulated"],
        ...(a.reinstated_at ? [["Reinstated", <Mono key="r">{utcFull(a.reinstated_at)}</Mono>] as [string, React.ReactNode]] : []), ["Fingerprint", <Mono key="f" className="text-xs break-all">{a.fingerprint}</Mono>], ["Identity", sentence(a.identity_status)], ["Trust status", sentence(a.trust_state)],
        ["Credential", a.credential ? <span key="c" className="flex gap-3"><Mono>{a.credential.id}</Mono><Tag tone={a.credential.status === "active" ? "calm" : "threat"}>{sentence(a.credential.status)}</Tag></span> : "None"],
        ["Credential expires", a.credential ? <Mono key="e">{utcFull(a.credential.expires_at)}</Mono> : "None"],
        ["Authorization epoch", <Mono key="p">{a.auth_epoch}</Mono>], ["Last activity", a.last_activity ? <Mono key="l">{utcFull(a.last_activity)}</Mono> : "None"],
      ]} /></Section>
      <Section title="Authority"><Fields rows={[
        ["Policy", <Mono key="p">{a.policy_id}</Mono>], ["Parents", links(a.parents)], ["Children", links(a.children)],
        ["Held directly", <Scopes key="d" values={a.permissions} />],
        ["Through delegation", inherited.length ? <span key="i" className="flex flex-col gap-1">{inherited.map(([s, src]) => <span key={s}><Mono>{s}</Mono> <Mono className="text-xs text-ink-2">{src.join(", ")}</Mono></span>)}</span> : <span className="text-ink-2">None</span>],
      ]} /></Section>
      <Section title="Delegation history">
        {!a.delegation_history.length && <p className="text-ink-2">No delegation to or from this agent.</p>}
        <ul className="divide-y divide-line/60">{a.delegation_history.map((d) => (
          <li key={d.id} className="py-2"><span className="flex justify-between gap-2"><Mono>{d.parent_id} → {d.child_id}</Mono><Tag tone={d.state === "active" ? "calm" : d.state === "revoked" ? "threat" : "steel"}>{sentence(d.state)}</Tag></span>
            <span className="block">{d.task}</span><Mono className="block text-xs text-ink-2">{d.scopes.join(", ")}</Mono><Mono className="block text-xs text-ink-2">{utcFull(d.created_at)} to {utcFull(d.revoked_at ?? d.expires_at)}</Mono></li>
        ))}</ul>
      </Section>
      <Section title={`Policy violations (${a.violations})`}>
        {a.recent_violations.length ? <ul className="divide-y divide-line/60">{a.recent_violations.map((e) => (
          <li key={e.event_id} className="py-2"><Mono className="text-xs text-ink-2">{e.event_id}</Mono><span className="block">{e.description}</span><span className="block text-ink-2">{e.details.authorization?.reason}</span></li>
        ))}</ul> : <p className="text-ink-2">The gateway has not denied any request from this agent.</p>}
      </Section>
    </div>
  );
}
const Section = ({ title, children }: { title: string; children: React.ReactNode }) => <section><h3 className="mb-2.5 text-base">{title}</h3>{children}</section>;

export default function Page() { return <Suspense fallback={<Loading />}><Network /></Suspense>; }
