"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { request, useAction } from "@/lib/api";
import { utcFull } from "@/lib/format";
import type { Incident } from "@/lib/types";
import { Button, Modal, Mono } from "./ui";

const SPANS: [number, string][] = [[10, "10 minutes"], [60, "1 hour"], [1440, "1 day"], [10_080, "1 week"], [43_200, "30 days"]];

/** The rules only see refused requests. A person who knows better can start the response themselves. */
export function ReportAgent({ id, name }: { id: string; name: string }) {
  const router = useRouter();
  const { busy, run } = useAction();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(60);
  const submit = async () => {
    const i = await run("report", () => request<Incident>("/incidents", { method: "POST", body: { agent_id: id, reason, minutes_back: minutes } }), (x) => `${x.id} opened for ${id}`);
    if (i) { setOpen(false); router.push(`/cascade?incident=${i.id}`); }
  };
  return (
    <>
      <Button needs="responder" onClick={() => setOpen(true)}>Report as compromised</Button>
      <Modal open={open} onOpenChange={setOpen} title={`Report ${id} ${name}?`} description="Opens an incident, as if a rule had caught it. The agent can no longer pass on authority. Unless its policy suspends it at once, nothing else is shut off until you approve a plan."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="danger" busy={busy === "report"} disabled={reason.trim().length < 10} onClick={submit}>Open incident</Button></>}>
        <label className="mt-4 block"><span className="mb-1 block">What makes you think so?</span><textarea className="field h-20 py-2" maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <p className="mt-1 text-ink-2">Recorded with your name. At least 10 characters.</p>
        <label className="mt-4 block"><span className="mb-1 block">It may have been compromised for up to</span>
          <select className="field" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>{SPANS.map(([m, t]) => <option key={m} value={m}>{t}</option>)}</select></label>
      </Modal>
    </>
  );
}

/** Ten minutes is only a starting point. Looking back further can add agents, never remove them. */
export function LookBack({ incident: i }: { incident: Incident }) {
  const { busy, run } = useAction();
  const live = !i.archived && (i.state === "open" || i.state === "planned") && !i.crew.some((c) => c.kind === "autopilot" && c.state === "running");
  const now = (Date.parse(i.detected_at) - Date.parse(i.window_start)) / 60_000;
  const wider = SPANS.filter(([m]) => m > now + 1);
  const [minutes, setMinutes] = useState(0);
  const chosen = wider.some(([m]) => m === minutes) ? minutes : wider[0]?.[0];
  const widen = () => run("widen", async () => {
    const r = await request<Incident>("/cascade/analyze", { method: "POST", body: { incident_id: i.id, minutes_back: chosen } });
    return i.state === "planned" && r.state === "open" ? request<Incident>("/cascade/plan", { method: "POST", body: { incident_id: i.id } }) : r;
  }, (r) => { const n = r.exposed.length - i.exposed.length; return n > 0 ? `${n} more agent${n > 1 ? "s" : ""} found` : "No further agents found"; });
  return (
    <div className="px-6 py-3"><p>Influence counts from <Mono>{utcFull(i.window_start)}</Mono></p>
      {live && !!wider.length && <div className="mt-2 flex gap-2"><select aria-label="Look back" className="field w-auto" value={chosen} onChange={(e) => setMinutes(Number(e.target.value))}>{wider.map(([m, t]) => <option key={m} value={m}>{t} before detection</option>)}</select>
        <Button needs="responder" busy={busy === "widen"} onClick={widen}>Look back further</Button></div>}
    </div>
  );
}
