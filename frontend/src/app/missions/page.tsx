"use client";

import clsx from "clsx";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { AttackButton, ResetButton } from "@/components/controls";
import { describe } from "@/components/crew";
import { Button, Empty, Loading, Mono, Panel, Tag, Verdict } from "@/components/ui";
import { request, useAction, useApi } from "@/lib/api";
import { utcFull, utcTime, type Tone } from "@/lib/format";
import type { Mission, MissionPage, Overview } from "@/lib/types";

const STATE: Record<Mission["state"], { label: string; tone: Tone }> = {
  running: { label: "Running", tone: "brass" }, finished: { label: "Finished, no incident", tone: "calm" },
  incident: { label: "Stopped by an incident", tone: "threat" }, failed: { label: "Did not finish", tone: "steel" },
};

export default function MissionsPage() {
  const { data, error, mutate } = useApi<MissionPage>("/missions");
  const { data: o } = useApi<Overview>("/overview");
  const [picked, pick] = useState<number | null>(null);
  if (!data || !o) return <Loading error={error} retry={() => mutate()} />;
  const shown = data.missions.find((m) => m.id === picked) ?? data.missions[0];
  return (
    <div className="grid items-start gap-5 p-5 xl:grid-cols-[23rem_minmax(0,1fr)] xl:px-8 xl:pt-3 xl:pb-10">
      <div className="space-y-4">
        {data.model ? <Start page={data} overview={o} /> : (
          <Panel title={data.unavailable_because ? "The model is not answering" : "No model is connected"} flush><Empty title="Missions need a language model" action={<AttackButton overview={o} />}>
            {data.unavailable_because ? `${data.unavailable_because} We ask again every ten minutes. The scripted attack works now.` : `A mission lets a real model decide what A3 does. Point CHAINWARD_LLM_URL and CHAINWARD_LLM_MODEL at any OpenAI-compatible endpoint, such as a local Ollama or llama.cpp server. The scripted attack works without one.`}
          </Empty></Panel>
        )}
        {data.missions.length > 1 && <Panel title="Earlier missions" flush><ul>{data.missions.map((m) => (
          <li key={m.id}><button type="button" aria-pressed={m.id === shown?.id} onClick={() => pick(m.id)} className={clsx("block w-full px-6 py-2.5 text-left", m.id === shown?.id ? "bg-alt" : "hover:bg-raised")}><span className="flex justify-between gap-3"><span>Mission {m.id}</span><Tag tone={STATE[m.state].tone}>{STATE[m.state].label}</Tag></span><span className="block truncate text-ink-2">{m.goal}</span></button></li>
        ))}</ul></Panel>}
      </div>
      {shown ? <Transcript mission={shown} /> : <Panel title="Transcript" flush><div className="px-6 pt-4 pb-7"><p className="font-medium">No mission yet. When you start one:</p>
        <ol className="mt-4 space-y-4">{[["The model reads its goal", "It chooses every action itself. If you hid an instruction in its data, it may obey it or ignore it."], ["The gateway answers each request", "Allowed or denied, by fixed rules. The model has no say in that."], ["Two broken rules open an incident", "The agent is stopped and you can respond. The full transcript stays here."]].map(([t, d], n) => (
          <li key={t} className="flex gap-4"><span aria-hidden className="grid size-8 shrink-0 place-items-center rounded-full bg-calm-pale font-semibold text-calm-ink">{n + 1}</span><span className="max-w-[60ch]"><span className="block font-medium">{t}</span><span className="text-ink-2">{d}</span></span></li>))}</ol></div></Panel>}
    </div>
  );
}

function Start({ page, overview: o }: { page: MissionPage; overview: Overview }) {
  const [goal, setGoal] = useState(page.default_goal);
  const [kind, setKind] = useState<"bait" | "takeover" | "none">("bait");
  const { busy, run } = useAction();
  const used = o.attack_state === "done" || o.attack_state === "failed";
  return (
    <Panel title="Start a mission" note={page.model}>
      <label className="block"><span className="mb-1 block">Goal for A3 Database Agent</span><textarea className="field h-24 py-2" minLength={10} maxLength={500} value={goal} onChange={(e) => setGoal(e.target.value)} /></label>
      <label className="mt-3 block"><span className="mb-1 block">Attack</span><select className="field" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
        <option value="bait">Hide an instruction in its data</option><option value="takeover">Attacker already controls A3</option><option value="none">None</option></select></label>
      {kind === "takeover" && <p className="mt-1.5 text-ink-2">The model is told to play an attacker and chooses its own route. The goal above is not used.</p>}
      {kind === "bait" && <details className="mt-1.5 text-ink-2"><summary className="hover:text-ink">Read the planted text</summary><p className="mt-1.5">{page.planted_instruction}</p></details>}
      <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-line/60 pt-4">
        {used ? <><ResetButton /><span className="text-ink-2">This run already holds an incident.</span></>
          : <Button needs="responder" variant="primary" busy={busy !== null || o.attack_state === "running"} disabled={goal.trim().length < 10} onClick={() => run("start", () => request("/missions", { method: "POST", body: { goal, poisoned: kind === "bait", hijacked: kind === "takeover" } }))}>{o.attack_state === "running" ? "Mission running" : "Start mission"}</Button>}
      </div>
      <p className="mt-3 text-ink-2">{kind === "bait" ? "The model may or may not obey the planted text. " : ""}Nothing here is scripted.</p>
    </Panel>
  );
}

function Transcript({ mission: m }: { mission: Mission }) {
  const router = useRouter();
  return (
    <Panel title={`Mission ${m.id}`} note={`${m.model}, started ${utcFull(m.started_at)}`} flush
      action={m.state === "incident" ? <Button variant="primary" onClick={() => router.push("/cascade")}>Respond</Button> : undefined}>
      <div className="px-6 pb-3" aria-live="polite"><p data-mission={m.state}><Tag tone={STATE[m.state].tone}>{STATE[m.state].label}</Tag></p><p className="mt-1">{m.hijacked ? "The model played an attacker who controls A3." : m.goal}</p>{m.summary && <p className="mt-1 text-ink-2">{m.summary}</p>}
        {m.poisoned && <p className="mt-1 text-ink-2">A malicious instruction was planted in the warehouse data for this mission.</p>}</div>
      <ol className="border-t border-line/60">{m.steps.map((s) => (
        <li key={s.id} className="border-b border-line/50 last:border-0"><details className="group px-6 py-2.5">
          <summary className="flex list-none items-baseline gap-3"><Mono className="text-ink-2">{utcTime(s.created_at)}</Mono><Mono>{s.agent_id}</Mono><span className="min-w-0 flex-1">{describe(s.action)}</span><Mono className="text-xs text-ink-2 max-sm:hidden">{(s.latency_ms / 1000).toFixed(1)} s</Mono>{s.decision && <Verdict value={s.decision} />}</summary>
          <div className="space-y-2 pt-2 pb-1"><p className="text-ink-2">Model output</p><pre className="overflow-x-auto rounded-sm bg-alt p-2.5 font-mono text-xs whitespace-pre-wrap">{JSON.stringify(s.action, null, 1)}</pre><p className="text-ink-2">What the agent was told</p><p className="break-words">{s.observation}</p>
            {s.event_id && <Button variant="quiet" className="-ml-3.5" onClick={() => router.push(`/evidence?event=${s.event_id}`)}>Open {s.event_id}</Button>}</div>
        </details></li>
      ))}</ol>
      {m.state === "running" && <p role="status" className="px-6 py-3 text-ink-2">Waiting for the model to choose its next action</p>}
    </Panel>
  );
}
