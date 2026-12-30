"use client";

import { Check, X } from "lucide-react";
import { useState } from "react";
import { request, useAction, useApi } from "@/lib/api";
import { utcFull } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Incident, WithheldRow } from "@/lib/types";
import { Button, Empty, Loading, Modal, Mono, Verdict } from "./ui";

/** The tokens are handed up at once: this button can disappear, because closing the incident is live news, before its own reply has arrived. */
export function ReinstateButton({ incident: i, primary, onTokens }: { incident: Incident; primary: boolean; onTokens: (tokens: Record<string, string>) => void }) {
  const back = Object.keys(i.recovery.agents ?? {});
  const waiting = (i.analysis?.entities ?? []).filter((e) => !back.includes(e.agent_id));
  const [open, setOpen] = useState(false);
  const [chosen, choose] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [reissue, setReissue] = useState(true);
  const { busy, run } = useAction();
  const submit = async () => {
    const r = await run("reinstate", () => request<{ incident: Incident; invitations: Record<string, string> }>("/cascade/reinstate",
      { method: "POST", body: { incident_id: i.id, agents: chosen, reason, reissue_delegations: reissue } }),
    (x) => (x.incident.state === "recovered" ? `${i.id} is closed. Every affected agent has a new identity.` : `${chosen.join(", ")} reinstated with new identities`));
    if (r) { setOpen(false); setReason(""); onTokens(r.invitations); }
  };
  return (
    <>
      <Button needs="admin" variant={primary ? "primary" : "secondary"} onClick={() => { choose(waiting.map((e) => e.agent_id)); setOpen(true); }}>Reinstate agents</Button>
      <Modal open={open} onOpenChange={setOpen} title="Return agents to service?"
        description="Each agent gets a new key and credential. Its old key, credential and earlier grant are then tried through the live gateway. If any of them still works, the reinstatement is undone."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" busy={busy === "reinstate"} disabled={!chosen.length || reason.trim().length < 10} onClick={submit}>Reinstate {chosen.length || ""}</Button></>}>
        <fieldset className="mt-4 space-y-1.5"><legend className="mb-1.5 text-base">Agents</legend>{waiting.map((e) => (
          <label key={e.agent_id} className="flex items-center gap-2.5"><input type="checkbox" className="size-4 accent-harbour" checked={chosen.includes(e.agent_id)}
            onChange={(x) => choose((c) => (x.target.checked ? [...c, e.agent_id] : c.filter((a) => a !== e.agent_id)))} /><Mono>{e.agent_id}</Mono>{e.name}<span className="text-ink-2">{e.relation === "root" ? "was compromised" : "was exposed"}</span></label>
        ))}</fieldset>
        <label className="mt-4 block"><span className="mb-1 block">What makes them safe to return?</span><textarea className="field h-20 py-2" maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="For example: runtime rebuilt from a clean image and prompts reviewed" /></label>
        <p className="mt-1 text-ink-2">Recorded in the audit log and in the signed report. At least 10 characters.</p>
        <label className="mt-3 flex items-center gap-2.5"><input type="checkbox" className="size-4 accent-harbour" checked={reissue} onChange={(e) => setReissue(e.target.checked)} />Ask delegators to sign the ended delegations again</label>
      </Modal>
    </>
  );
}

export function RecoveryRecord({ incident: i }: { incident: Incident }) {
  const agents = Object.entries(i.recovery.agents ?? {});
  const delegations = Object.values(i.recovery.delegations ?? {});
  const held = (i.state === "verified" || i.state === "recovered") && !i.archived && i.withheld_records > 0 && <Withheld incident={i} />;
  if (!agents.length) return <><Empty title="No agent has been reinstated">{i.state === "verified" ? "Containment is proven. An administrator can now return agents to service with new identities." : "Available once containment is verified."}</Empty>{held && <div className="px-6 pb-8">{held}</div>}</>;
  return (
    <div className="space-y-8 px-6 pt-1 pb-8">
      {held}
      {agents.map(([id, r]) => (
        <section key={id} data-recovered={id} aria-label={`Recovery of ${id}`}>
          <h3 className="text-base"><Mono>{id}</Mono> {r.invited ? "was invited to enrol again" : "returned to service"}</h3>
          <p className="text-ink-2">{r.reason}. {r.by}, {utcFull(r.at)}</p>
          {r.invited && <p className="mt-1">It runs elsewhere, so it stays revoked until it proves possession of a new key.</p>}
          <ul className="mt-2 space-y-1.5">{r.tests.map((t) => (
            <li key={t.event_id} className="flex gap-2">{t.passed ? <Check size={15} className="mt-0.5 shrink-0 text-calm-ink" aria-label="Passed" /> : <X size={15} className="mt-0.5 shrink-0 text-threat-ink" aria-label="Failed" />}
              <span className="min-w-0 flex-1">{t.name}<span className="block text-ink-2">{t.detail}</span></span><Verdict plain value={t.actual} /></li>
          ))}</ul>
        </section>
      ))}
      {delegations.length > 0 && <section aria-label="Delegations signed again"><h3 className="text-base">Delegations signed again</h3>
        <ul className="mt-2 space-y-1.5">{delegations.map((d) => <li key={d.label} className="flex justify-between gap-4"><Mono>{d.label}</Mono>{d.new_id ? <Mono className="text-calm-ink">{d.new_id}</Mono> : <span className="text-ink-2">{d.reason}</span>}</li>)}</ul></section>}
    </div>
  );
}

/** What affected agents wrote stays unreadable until a person has looked at it, so a returning agent is not infected again. */
function Withheld({ incident: i }: { incident: Incident }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [ticked, tick] = useState<number[]>([]);
  const { can } = useSession();
  const { data: rows, error } = useApi<WithheldRow[]>(open && can("responder") ? `/cascade/incidents/${i.id}/withheld` : null);
  const { busy, run } = useAction();
  const n = i.withheld_records, what = `${n} record${n === 1 ? "" : "s"}`;
  const chosen = (rows ?? []).filter((r) => ticked.includes(r.id)).map((r) => r.id);
  const submit = async () => { if (await run("release", () => request<Incident>("/cascade/release-data", { method: "POST", body: { incident_id: i.id, reason, records: chosen } }), () => `${chosen.length} record${chosen.length === 1 ? "" : "s"} can be read again`)) { setOpen(false); setReason(""); tick([]); } };
  return (
    <section aria-label="Withheld data" data-withheld={n} className="rounded-md bg-brass-pale px-5 py-4">
      <h3 className="text-base">{what} withheld</h3>
      <p className="mt-1 text-ink-2">Written by affected agents while they could have been influenced. No agent can read {n === 1 ? "it" : "them"}, including the ones that return.</p>
      <Button needs="admin" className="mt-3" onClick={() => setOpen(true)}>Review and release</Button>
      <Modal open={open} onOpenChange={setOpen} title="Review withheld data" description="Tick a record once you have read it and judged it safe. Agents can read what you release, and a hidden instruction in it could then take effect."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" busy={busy === "release"} disabled={reason.trim().length < 10 || !chosen.length} onClick={submit}>Release {chosen.length}</Button></>}>
        {rows ? <ul className="mt-4 divide-y divide-line border-y border-line">{rows.map((r) => (
          <li key={r.id} className="py-3"><label className="flex items-start gap-3"><input type="checkbox" className="mt-1 size-4 accent-harbour" checked={ticked.includes(r.id)} onChange={(e) => tick((k) => (e.target.checked ? [...k, r.id] : k.filter((x) => x !== r.id)))} />
            <span className="min-w-0 flex-1"><span className="block">{r.written_by} in {r.resource_id}, <Mono>{utcFull(r.written_at)}</Mono></span>
              {Object.entries(r.content).map(([k, v]) => <span key={k} className="mt-1 block break-words whitespace-pre-wrap text-ink-2">{k}: {typeof v === "string" ? v : JSON.stringify(v)}</span>)}
              {!Object.keys(r.content).length && <span className="mt-1 block text-ink-2">No text, only a record that it was written.</span>}</span></label></li>
        ))}</ul> : <Loading error={error} />}
        {rows && rows.length < n && <p className="mt-2 text-ink-2">Showing the first {rows.length} of {n}.</p>}
        <label className="mt-4 block"><span className="mb-1 block">How was it checked?</span><textarea className="field h-20 py-2" maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <p className="mt-1 text-ink-2">Recorded in the audit log. At least 10 characters.</p>
      </Modal>
    </section>
  );
}
