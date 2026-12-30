"use client";

import clsx from "clsx";
import { useState } from "react";
import { DecisionTrace } from "@/components/events";
import { Button, Loading, Mono, Panel } from "@/components/ui";
import { request, useAction, useApi } from "@/lib/api";
import { AGENT_STATES } from "@/lib/format";
import type { Agent, AgentState, Decision, Policy, Resource } from "@/lib/types";

export default function Policies() {
  const { data: policies, error, mutate } = useApi<Policy[]>("/policies");
  const { data: resources } = useApi<Resource[]>("/resources");
  const { data: agents } = useApi<Agent[]>("/agents");
  const [id, setId] = useState("POL-DATA");
  if (!policies || !resources || !agents) return <Loading error={error} retry={() => mutate()} />;
  const policy = policies.find((p) => p.id === id) ?? policies[0];
  return (
    <div className="grid items-start gap-5 p-5 lg:grid-cols-[15rem_minmax(0,1fr)] xl:grid-cols-[15rem_minmax(0,1fr)_23rem] xl:px-8 xl:pt-3 xl:pb-10">
      <nav aria-label="Policies" className="surface p-2"><ul className="space-y-1">{policies.map((p) => (
        <li key={p.id}><button type="button" aria-pressed={p.id === policy.id} onClick={() => setId(p.id)} className={clsx("block w-full rounded-sm px-4 py-3 text-left", p.id === policy.id ? "bg-alt" : "hover:bg-raised")}>
          <span className="block font-medium">{p.name}</span><Mono className="text-xs text-ink-2">{p.id}</Mono><span className="block text-xs text-ink-2">Applies to {p.agents.join(", ")}</span></button></li>
      ))}</ul></nav>
      <div className="min-w-0"><Editor key={`${policy.id}.${policy.version}`} policy={policy} resources={resources} /></div>
      <div className="min-w-0 lg:col-span-2 xl:sticky xl:top-3 xl:col-span-1"><TestBench agents={agents} resources={resources} /></div>
    </div>
  );
}

const LIMITS: [keyof Policy & ("max_records" | "max_children" | "max_depth" | "max_delegation_hours" | "credential_ttl_hours"), string, number, number][] = [
  ["max_records", "Records per request", 0, 1_000_000], ["max_children", "Active children", 0, 50], ["max_depth", "Delegation depth", 1, 10],
  ["max_delegation_hours", "Delegation lifetime (h)", 1, 720], ["credential_ttl_hours", "Credential lifetime (h)", 1, 720],
];

function Editor({ policy, resources }: { policy: Policy; resources: Resource[] }) {
  const [draft, setDraft] = useState(policy);
  const { busy, run } = useAction();
  const set = (patch: Partial<Policy>) => setDraft((d) => ({ ...d, ...patch }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(policy);
  const ops = resources.flatMap((r) => r.operations.map((o) => ({ op: o, resource: r })));
  const toggle = (list: string[], v: string, on: boolean) => (on ? [...list, v] : list.filter((x) => x !== v));
  const save = () => {
    const { id, updated_at: _updated, agents: _agents, ...body } = draft;
    return run("save", () => request<Policy>(`/policies/${id}`, { method: "PUT", body }), (p) => `${p.id} saved as version ${p.version}. It applies to the next request.`);
  };
  return (
    <Panel title={policy.name} note={<><Mono>{policy.id}</Mono> version {policy.version}</>} action={<>
      <Button variant="quiet" disabled={!dirty} onClick={() => setDraft(policy)}>Discard</Button><Button needs="admin" variant="primary" disabled={!dirty} busy={busy === "save"} onClick={save}>Save policy</Button></>}>
      <div className="space-y-6">
        <label className="block"><span className="mb-1 block font-medium">Purpose</span><textarea className="field h-16 py-2" maxLength={500} value={draft.description} onChange={(e) => set({ description: e.target.value })} /></label>
        <fieldset><legend className="mb-1 font-medium">Permissions</legend><p className="mb-2 text-ink-2">A deny always wins. Unset means not allowed.</p>
          <table className="w-full"><tbody>{ops.map(({ op, resource }) => {
            const value = draft.denied_permissions.includes(op) ? "deny" : draft.allowed_permissions.includes(op) ? "allow" : "unset";
            return <tr key={op} className="border-t border-line/60"><td className="py-1.5"><Mono>{op}</Mono><span className="ml-3 text-xs text-ink-2">{resource.name}</span></td>
              <td className="py-1.5 text-right"><select aria-label={`${op} permission`} value={value} className={clsx("field h-8.5 w-28 py-0", value === "allow" && "text-calm-ink", value === "deny" && "text-threat-ink")} onChange={(e) => set({
                allowed_permissions: toggle(draft.allowed_permissions.filter((x) => x !== op), op, e.target.value === "allow"),
                denied_permissions: toggle(draft.denied_permissions.filter((x) => x !== op), op, e.target.value === "deny") })}>
                <option value="allow">Allow</option><option value="deny">Deny</option><option value="unset">Unset</option></select></td></tr>;
          })}</tbody></table></fieldset>
        <fieldset><legend className="mb-2 font-medium">Resources in scope</legend><div className="grid gap-2 sm:grid-cols-2">{resources.map((r) => (
          <Box key={r.id} label={r.name} checked={draft.resource_scopes.includes(r.id)} onChange={(on) => set({ resource_scopes: toggle(draft.resource_scopes, r.id, on) })} />))}</div></fieldset>
        <fieldset><legend className="mb-2 font-medium">Limits</legend><div className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-3">{LIMITS.map(([k, label, min, max]) => (
          <label key={k}><span className="mb-1 block text-ink-2">{label}</span><input type="number" min={min} max={max} className="field font-mono" value={Number.isNaN(draft[k]) ? "" : draft[k]} onChange={(e) => set({ [k]: e.target.valueAsNumber })} /></label>))}</div>
          <p className="mt-2 text-xs text-ink-2">Credential lifetime applies when credentials are next issued.</p></fieldset>
        <fieldset><legend className="mb-2 font-medium">Delegation, trust and suspension</legend><div className="space-y-2">
          <Box label="May delegate to other agents" checked={draft.may_delegate} onChange={(v) => set({ may_delegate: v })} />
          {(["suspicious", "exposed", "compromised"] as AgentState[]).map((s) => <Box key={s} label={`Block agents assessed as ${AGENT_STATES[s].label.toLowerCase()}`} checked={draft.blocked_trust_states.includes(s)} onChange={(on) => set({ blocked_trust_states: toggle(draft.blocked_trust_states, s, on) })} />)}
          <Box label="Suspend an agent automatically when it meets the compromise rule" checked={draft.auto_suspend_on_compromise} onChange={(v) => set({ auto_suspend_on_compromise: v })} />
        </div><p className="mt-2 max-w-[70ch] text-xs text-ink-2">These are off by default, so stopping an agent stays an operator decision. Resetting the simulation restores the defaults.</p></fieldset>
      </div>
    </Panel>
  );
}

const Box = ({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) =>
  <label className="flex cursor-pointer items-center gap-2.5"><input type="checkbox" className="size-4 shrink-0 accent-harbour" checked={checked} onChange={(e) => onChange(e.target.checked)} />{label}</label>;

function TestBench({ agents, resources }: { agents: Agent[]; resources: Resource[] }) {
  const [agent, setAgent] = useState("A3");
  const [op, setOp] = useState("customers.read");
  const [records, setRecords] = useState(100);
  const [child, setChild] = useState("A5");
  const [scope, setScope] = useState("analytics.read");
  const [result, setResult] = useState<Decision | null>(null);
  const { busy, run } = useAction();
  const delegate = op === "delegation.create";
  const resource = resources.find((r) => r.operations.includes(op));
  const ops = resources.flatMap((r) => r.operations);
  const change = <T,>(fn: (v: T) => void) => (v: T) => { fn(v); setResult(null); };
  const test = async () => {
    const r = await run("test", () => request<Decision>("/policies/test", { method: "POST", body: { agent_id: agent, operation: op, resource_id: delegate ? null : resource?.id, records: delegate ? 0 : records || 0, child_id: delegate ? child : null, scopes: delegate ? [scope] : [] } }));
    if (r) setResult(r);
  };
  const Pick = ({ label, value, on, options }: { label: string; value: string; on: (v: string) => void; options: [string, string][] }) =>
    <label className="block"><span className="mb-1 block text-ink-2">{label}</span><select className="field" value={value} onChange={(e) => on(e.target.value)}>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></label>;
  const names = agents.map((a): [string, string] => [a.id, `${a.id} ${a.name}`]);
  return (
    <Panel title="Test an operation" note="Dry run">
      <p className="mb-3 text-ink-2">Uses the gateway&apos;s own decision function against live state. Nothing is executed or recorded.</p>
      <div className="grid gap-3 sm:max-xl:grid-cols-2">
        {Pick({ label: "Agent", value: agent, on: change(setAgent), options: names })}
        {Pick({ label: "Operation", value: op, on: change(setOp), options: [...ops, "delegation.create"].map((o) => [o, o]) })}
        {delegate ? <>{Pick({ label: "Delegate to", value: child, on: change(setChild), options: names })}{Pick({ label: "Scope", value: scope, on: change(setScope), options: ops.map((o) => [o, o]) })}</>
          : <><label className="block"><span className="mb-1 block text-ink-2">Records</span><input type="number" min={0} className="field font-mono" value={Number.isNaN(records) ? "" : records} onChange={(e) => change(setRecords)(e.target.valueAsNumber)} /></label>
            <div><span className="mb-1 block text-ink-2">Resource</span><p>{resource?.name}</p></div></>}
      </div>
      <Button variant="primary" className="mt-4" busy={busy === "test"} onClick={test}>Test operation</Button>
      {result && <div role="status" className="mt-5 border-t border-line pt-4">
        <p className="mb-2 text-ink-2">Policy <Mono className="text-ink">{result.policy_id}</Mono> version {result.policy_version}. {result.deciding_control ? <>Decided by <Mono className="text-ink">{result.deciding_control}</Mono>.</> : "No control objected."}</p>
        <DecisionTrace decision={result} /></div>}
    </Panel>
  );
}
