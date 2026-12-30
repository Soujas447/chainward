"use client";

import clsx from "clsx";
import { ArrowLeft, Ban, Check, ChevronRight, CircleDashed, LoaderCircle, X } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState, type ReactNode } from "react";
import { AttackButton } from "@/components/controls";
import { AutopilotPanel, CrewPanel } from "@/components/crew";
import { EventInspector } from "@/components/events";
import { Headline } from "@/components/headline";
import { Invitation } from "@/components/invitation";
import { LookBack } from "@/components/reporting";
import { RecoveryRecord, ReinstateButton } from "@/components/recovery";
import { Topology, type GraphAgent } from "@/components/topology";
import { Button, Empty, Loading, Modal, Mono, Panel, Scopes, Tag, Tip, Verdict, toneText } from "@/components/ui";
import { request, useAction, useApi } from "@/lib/api";
import { isFresh, passedAs, sentence, utcFull, utcTime } from "@/lib/format";
import { story } from "@/lib/story";
import { stages, type StageState } from "@/lib/stages";
import type { Action, Agent, Delegation, Incident, IncidentSummary, Overview, ReportSummary } from "@/lib/types";

function Page() {
  const wanted = useSearchParams().get("incident");
  const { data: list, error, mutate } = useApi<IncidentSummary[]>("/incidents");
  const { data: overview } = useApi<Overview>("/overview");
  if (!list || !overview) return <Loading error={error} retry={() => mutate()} />;
  const id = wanted ?? list.find((i) => !i.archived)?.id;
  if (!id) return (
    <div className="p-5 xl:p-8"><Panel title="Trace, assess, contain, challenge, prove" flush>
      <Empty title="There is no incident to work on" action={<AttackButton overview={overview} />}>
        CASCADE follows delegated authority out from a compromised agent, prepares a containment plan, then attacks its own containment through the live gateway before signing a report. Run the attack simulation to begin.
      </Empty></Panel></div>
  );
  return <Workspace key={id} id={id} />;
}

type View = "trace" | "assess" | "contain" | "challenge" | "prove" | "recover";
/** The step that matters now. The operator can look at any other, until the incident moves on. */
function focus(i: Incident): View {
  if (i.state === "open") return i.analysis ? "assess" : "trace";
  if (i.state === "planned" || i.state === "executing" || i.state === "partial") return "contain";
  if (i.state === "recovered") return "recover";
  return i.state === "verified" && i.reports.length ? "prove" : "challenge";
}
const ABOUT: Record<View, [string, string]> = {
  trace: ["Who could it have reached?", "Follows influence out from the compromised agent: down delegations that were live at the time, and through data it wrote that others then read."],
  assess: ["What could they touch?", "Permissions, credentials and data within reach of the affected agents."],
  contain: ["What we will shut off", "Open a line to see each action and why it is needed."],
  challenge: ["Attack our own containment", "Signed requests go through the live gateway. A denial only counts if the control under test caused it."],
  prove: ["Signed evidence", "A report anyone can check offline. Changing one word breaks the signature."],
  recover: ["Bring agents back", "Old identities are tried again before any agent returns."],
};

function Workspace({ id }: { id: string }) {
  const { data: i, error, mutate } = useApi<Incident>(`/cascade/incidents/${id}`);
  const { data: agents } = useApi<Agent[]>("/agents");
  const { data: delegations } = useApi<Delegation[]>("/delegations");
  const [picked, pick] = useState<string | null>(null);
  const [choice, choose] = useState<{ during: View; view: View } | null>(null);
  const [event, setEvent] = useState<string | null>(null);
  if (!i || !agents || !delegations) return <Loading error={error} retry={() => mutate()} />;
  const a = i.analysis;
  const now = focus(i);
  const view = choice?.during === now ? choice.view : now;
  const chosen = i.timeline.find((e) => e.event_id === event);

  // An archived incident shows its own recorded graph, never the current run's agents.
  const nodes: GraphAgent[] = i.archived && a
    ? a.graph.agents.map((g) => ({ id: g.id, name: g.name, state: g.identity_status === "revoked" ? "revoked" : g.status === "suspended" ? "suspended" : g.trust_state } as GraphAgent)) : agents;
  const edges = i.archived && a ? a.graph.delegations : delegations;

  return (
    <div className="flex min-h-full flex-col xl:h-full xl:min-h-[42rem]">
      <StageRail incident={i} view={view} onView={(v) => { choose({ during: now, view: v }); setEvent(null); }} />
      <div className="flex min-h-0 flex-1 max-xl:flex-col">
        <div className="relative min-w-0 flex-1 max-xl:h-[26rem] max-xl:flex-none max-sm:h-auto"><Topology agents={nodes} delegations={edges} selected={picked} onSelect={pick} exposedEdges={new Set(a?.exposed_edges)} flows={i.state === "recovered" ? [] : a?.data_flows} />
          {i.archived && <p className="absolute top-4 left-5 rounded-sm bg-panel px-3 py-1.5">Map as recorded at the time</p>}</div>
        <section aria-label={ABOUT[view][0]} tabIndex={0} key={view + (event ?? "")} className="shrink-0 bg-panel xl:w-[28rem] xl:overflow-y-auto">
          {!chosen && <AutopilotPanel incident={i} />}
          {chosen ? <><div className="px-6 pt-5"><Button variant="quiet" className="-ml-4" icon={<ArrowLeft size={15} />} onClick={() => setEvent(null)}>Back</Button></div><EventInspector event={chosen} /></> : <>
            <div className="px-6 pt-6 pb-4"><h2 className="text-[22px] leading-7">{ABOUT[view][0]}</h2><p className="mt-1 text-ink-2">{ABOUT[view][1]}</p></div>
            {view === "trace" ? (a ? <>{(i.model || i.crew.length > 0) && <CrewPanel incident={i} kind="investigator" />}<div className="border-t border-line"><Reached incident={i} focus={picked} /></div></> : <Empty title="Not calculated yet" />)
              : view === "assess" ? (a ? <Touched incident={i} /> : <Empty title="Not calculated yet" />)
              : view === "contain" ? (i.actions.length ? <><Plan actions={i.actions} /><Activity incident={i} onSelect={setEvent} /></> : <Empty title="No plan yet">Prepare a plan once the reach of the incident is known.</Empty>)
              : view === "challenge" ? (i.results.length ? <>{i.model && <CrewPanel incident={i} kind="red_team" />}<Results incident={i} onSelect={setEvent} />{!i.model && <CrewPanel incident={i} kind="red_team" />}</> : <Planned incident={i} />)
              : view === "prove" ? <Proof incident={i} /> : <RecoveryRecord incident={i} />}</>}
        </section>
      </div>
    </div>
  );
}

function Proof({ incident: i }: { incident: Incident }) {
  if (!i.reports.length) return <Empty title="No report yet">Generate one after the containment has been tested.</Empty>;
  return <ul className="divide-y divide-line border-y border-line">{i.reports.map((r) => (
    <li key={r.id}><Link href={`/evidence?tab=reports&report=${r.id}`} className="block px-6 py-4 hover:bg-raised"><span className="flex justify-between gap-3"><Mono>{r.id}</Mono><Tag tone={r.final_status.endsWith("VERIFIED") ? "calm" : "threat"}>{sentence(r.final_status)}</Tag></span><span className="text-ink-2">{utcFull(r.generated_at)}</span></Link></li>
  ))}</ul>;
}

const STAGE_ICON: Record<StageState, ReactNode> = {
  waiting: null, ready: <span className="size-3 rounded-full bg-brass" />, running: <LoaderCircle size={16} className="animate-spin" />, done: <Check size={17} strokeWidth={2.5} />, failed: <X size={17} strokeWidth={3} />,
};
const STAGE_BOX: Record<StageState, string> = {
  waiting: "border-2 border-line", ready: "bg-brass-pale", running: "bg-brass-pale text-brass-ink", done: "bg-harbour text-enamel", failed: "bg-threat text-enamel",
};
const STAGE_WORD: Record<StageState, string> = { waiting: "waiting", ready: "ready", running: "running", done: "complete", failed: "failed" };

function StageRail({ incident: i, view, onView }: { incident: Incident; view: View; onView: (v: View) => void }) {
  const { busy, run } = useAction();
  const [confirming, setConfirming] = useState(false);
  const [handing, setHanding] = useState(false);
  const [tokens, setTokens] = useState<Record<string, string>>({});  // shown once, so kept where nothing unmounts it
  const piloted = i.crew.some((c) => c.kind === "autopilot" && c.state === "running");
  const pilot = <Button needs="responder" key="auto" variant="primary" busy={busy === "autopilot"} onClick={() => setHanding(true)}>Handle it for me</Button>;
  const [fail, setFail] = useState("");
  const router = useRouter();
  const post = (path: string, body?: unknown) => request<Incident>(path, { method: "POST", body: body ?? { incident_id: i.id } });
  const unfinished = i.actions.filter((x) => x.status !== "succeeded");
  const report = i.reports[0];
  // A report covers what had happened by then, so one from before the latest tests or reinstatement does not count.
  const latest = Math.max(0, ...i.results.map((r) => Date.parse(r.executed_at)), ...Object.values(i.recovery.agents ?? {}).map((r) => Date.parse(r.at)));
  const reportCurrent = !!report && latest > 0 && Date.parse(report.generated_at) > latest;

  const execute = () => {
    setConfirming(false);
    void run("execute", () => post("/cascade/execute", { incident_id: i.id, confirmation: i.id, fail_actions: fail ? [fail] : [] }));
    setFail("");
  };
  const verify = <Button needs="responder" key="v" variant="primary" busy={busy === "verify"} onClick={() => run("verify", () => post("/cascade/verify"))}>Run verification</Button>;
  const added = i.actions_failed === 0;  // nothing failed: the plan grew, because an agent was reached while it ran
  const retry = <Button needs="responder" key="r" variant="danger" busy={busy === "execute"} onClick={() => setConfirming(true)}>{added ? "Contain them too" : "Retry failed actions"}</Button>;
  const prove = <Button needs="responder" key="p" variant={i.state === "verified" || i.state === "recovered" ? "primary" : "secondary"} busy={busy === "report"} onClick={() => run("report", () => request<ReportSummary>(`/cascade/incidents/${i.id}/report`, { method: "POST" }), (r) => `${r.id} generated and signed`)}>Generate report</Button>;
  const openReport = <Button key="e" variant={i.state === "verified" ? "secondary" : "primary"} onClick={() => router.push(`/evidence?tab=reports&report=${report?.id}`)}>Open {report?.id}</Button>;

  const next: ReactNode = i.archived ? (report ? openReport : null) : piloted ? null : {
    open: i.analysis
      ? <Button needs="responder" variant="primary" busy={busy === "plan"} onClick={() => run("plan", () => post("/cascade/plan"))}>Prepare plan</Button>
      : <Button needs="responder" variant="primary" busy={busy === "analyze"} onClick={() => run("analyze", () => post("/cascade/analyze"))}>Calculate blast radius</Button>,
    planned: <>
      <Tip text="Recalculate from live state and prepare the plan again"><Button needs="responder" variant="quiet" busy={busy === "refresh"} onClick={() => run("refresh", async () => { await post("/cascade/analyze"); return post("/cascade/plan"); }, () => "Blast radius and plan refreshed")}>Recalculate</Button></Tip>
      <Button needs="responder" busy={busy === "execute"} onClick={() => setConfirming(true)}>Confirm containment</Button>{pilot}</>,
    executing: <Button busy>Containment running</Button>, verifying: <Button busy>Verification running</Button>,
    executed: verify, partial: <>{i.results.length > 0 && !reportCurrent && prove}{verify}{retry}</>,
    verification_failed: <>{reportCurrent ? openReport : prove}{unfinished.length ? retry : verify}</>,
    verified: <>{reportCurrent ? openReport : prove}<ReinstateButton incident={i} primary={reportCurrent} onTokens={setTokens} /></>,
    recovered: reportCurrent ? openReport : prove,
  }[i.state];

  return (
    <div>
      <Headline story={story(i)} label={<><Mono>{i.id}</Mono>{i.archived && ", archived and read-only"}</>}>{next}</Headline>
      <ol aria-label="CASCADE stages" className="grid grid-cols-6 border-y border-line bg-panel max-lg:grid-cols-3 max-sm:grid-cols-2">
        {stages(i).map((s) => (
          <li key={s.key} data-stage={s.key} data-state={s.state} className="min-w-0">
            <button type="button" aria-pressed={view === s.key} onClick={() => onView(s.key as View)} className={clsx("flex h-full w-full items-center gap-3 border-b-3 px-4 py-3 text-left transition-colors xl:first:pl-8", view === s.key ? "border-harbour bg-alt" : "border-transparent hover:bg-raised")}>
              <span aria-hidden className={clsx("grid size-8 shrink-0 place-items-center rounded-full", STAGE_BOX[s.state])}>{STAGE_ICON[s.state]}</span>
              <span className="min-w-0"><span className={clsx("block text-base leading-5 font-semibold", s.state === "waiting" && "text-ink-2")}>{s.name}<span className="sr-only">: {STAGE_WORD[s.state]}</span></span><span className="block text-[13px] leading-4.5 text-ink-2">{s.summary}</span></span>
            </button>
          </li>
        ))}
      </ol>

      {Object.entries(tokens).slice(0, 1).map(([id, token]) => <Invitation key={id} agentId={id} token={token} onClose={() => setTokens(({ [id]: _, ...rest }) => rest)} />)}
      <Modal open={handing} onOpenChange={setHanding} title={`Let autopilot handle ${i.id}?`}
        description="You approve the whole response once. It stops and calls you if anything is not as expected, and you can take over at any time."
        footer={<><Button variant="quiet" onClick={() => setHanding(false)}>Cancel</Button><Button variant="primary" onClick={() => { setHanding(false); void run("autopilot", () => request(`/cascade/incidents/${i.id}/autopilot`, { method: "POST", body: { confirmation: i.id } })); }}>Approve and start</Button></>}>
        <ol className="mt-4 list-decimal space-y-1.5 pl-5"><li>Run {unfinished.length} containment actions. Affected agents stop working.</li><li>Attack the containment with fixed tests.</li>{i.model && <li>Send in the AI red team, briefed by the AI investigator.</li>}<li>Sign the report.</li></ol>
        <p className="mt-4 text-ink-2">It never brings an agent back. That stays your decision.</p>
      </Modal>
      <Modal open={confirming} onOpenChange={setConfirming} title={unfinished.length < i.actions.length ? added ? "Contain the agents found late?" : "Retry the unfinished actions?" : `Contain ${i.id}?`}
        description={`This runs ${unfinished.length} actions through the control plane. Affected agents stop working until an administrator reinstates them.`}
        footer={<><Button variant="quiet" onClick={() => setConfirming(false)}>Cancel</Button><Button variant="danger" onClick={execute}>{unfinished.length < i.actions.length && !added ? "Retry actions" : "Contain now"}</Button></>}>
        <ul className="mt-4 grid grid-cols-[auto_auto_minmax(0,1fr)] gap-x-3 gap-y-1.5">{Object.entries(Object.groupBy(unfinished, (x) => x.kind)).map(([kind, items]) => (
          <li key={kind} className="contents"><Mono className="text-right">{items!.length}</Mono><span>{sentence(kind)}</span><span className="text-ink-2">{items!.map((x) => x.target_label.split(" held")[0]).join(", ")}</span></li>
        ))}</ul>
        <label className="mt-5 block border-t border-line pt-4"><span className="font-medium">Simulation control: force a failure</span><span className="mt-0.5 mb-2 block text-ink-2">Makes one action fail, to show how incomplete containment is caught.</span>
          <select className="field" value={fail} onChange={(e) => setFail(e.target.value)}><option value="">No forced failure</option>{unfinished.map((x) => <option key={x.id} value={x.id}>{sentence(x.kind)}: {x.target_label}</option>)}</select></label>
      </Modal>
    </div>
  );
}

/** Defined at module level: inside a parent component it would remount on every refresh and close what the operator opened. */
function Row({ title, count, open, children }: { title: string; count?: number; open?: boolean; children: ReactNode }) {
  return (
    <details open={open} className="group border-b border-line/50 px-6 py-2 last:border-0">
      <summary className="flex min-h-8 list-none items-center gap-2 font-medium"><ChevronRight size={15} className="text-ink-2 transition-transform group-open:rotate-90" aria-hidden />{title}{count !== undefined && <Mono className="ml-auto text-ink-2">{count}</Mono>}</summary>
      <div className="pt-2 pb-1.5 pl-[1.45rem]">{children}</div>
    </details>
  );
}

function Reached({ incident: i, focus }: { incident: Incident; focus: string | null }) {
  const a = i.analysis!;
  return (
    <div>
      <LookBack incident={i} />
      <Row open title="Affected agents" count={a.entities.length}>
        <ul className="space-y-2.5">{a.entities.map((e) => (
          <li key={e.agent_id} className={clsx("rounded-sm", e.agent_id === focus && "bg-brass-pale outline-4 outline-brass-pale")}>
            <p className="flex justify-between gap-2"><span className="font-medium">{e.agent_id} {e.name}</span><span className={clsx("shrink-0", e.relation === "root" ? toneText.threat : toneText.brass)}>{e.relation === "root" ? "Compromised" : e.relation === "data" ? "Exposed, through data" : `Exposed, ${e.relation}`}</span></p>
            <p className="text-ink-2">{e.reason}</p>
            {e.paths.map((p) => <Mono key={p.edges.join()} className="mr-3 text-ink-2">{p.label}</Mono>)}
          </li>
        ))}</ul>
        {a.paths_truncated && <p className="mt-2 text-ink-2">Only the first 200 paths are listed. Every exposed agent is included.</p>}
      </Row>
      {!!a.influenced_by?.length && <Row title={`Who could have influenced ${a.root}`} count={a.influenced_by.length}>
        <p className="mb-1.5 text-ink-2">The flagged agent may not be where this began. These are not contained unless they are also listed above.</p>
        <ul className="space-y-1.5">{a.influenced_by.map((x) => <li key={x.agent_id}><Link className="underline underline-offset-4" href={`/network?agent=${x.agent_id}`}>{x.agent_id} {x.name}</Link><span className="block text-ink-2">{x.reason}</span></li>)}</ul></Row>}
      <Row title="Ruled out" count={a.unaffected.length}>
        <ul className="space-y-1.5">{a.excluded_edges.map((x) => <li key={x.id}><Mono>{x.label}</Mono><span className="block text-ink-2">{x.reason}</span></li>)}
          {a.unaffected.filter((u) => !a.excluded_edges.some((x) => x.label.endsWith(u.agent_id))).map((u) => <li key={u.agent_id}>{u.agent_id} {u.name}<span className="block text-ink-2">{u.reason}</span></li>)}</ul>
      </Row>
    </div>
  );
}

function Touched({ incident: i }: { incident: Incident }) {
  const a = i.analysis!;
  const none = <p className="text-ink-2">None</p>;
  const open = i.actions_succeeded ? null : a.open_paths;
  return (
    <div>
      <Row title="Inherited permissions" count={a.entities.slice(1).reduce((n, e) => n + e.inherited_from_root.length, 0)}>
        {a.entities.slice(1).map((e) => <div key={e.agent_id} className="flex gap-3 py-0.5"><Mono className="w-7 shrink-0 text-ink-2">{e.agent_id}</Mono><Scopes values={e.inherited_from_root} /></div>)}
      </Row>
      <Row title="Affected credentials" count={a.entities.filter((e) => e.credential_id).length}><Scopes values={a.entities.flatMap((e) => e.credential_id ?? [])} /></Row>
      <Row open title="Reachable resources" count={a.resources.length}>
        <ul className="space-y-1">{a.resources.map((r) => <li key={r.id} className="flex flex-wrap justify-between gap-x-3"><span>{r.name}{r.sensitivity === "restricted" && <span className="text-threat-ink"> restricted</span>}</span><Mono className="text-ink-2">{Object.keys(r.reachable_by).join(", ")}{r.shared_with.length > 0 && ` / shared with ${r.shared_with.join(", ")}`}</Mono></li>)}</ul>
      </Row>
      {!!a.suspect_data?.length && <Row open title="Data written under influence" count={a.suspect_data.reduce((n, x) => n + x.records, 0)}>
        <ul className="space-y-1">{a.suspect_data.map((x) => <li key={x.resource_id} className="flex justify-between gap-3"><span>{x.name}</span><Mono className="text-ink-2">{x.records} by {x.written_by.join(", ")}</Mono></li>)}</ul>
        <p className="mt-1 text-ink-2">A hidden instruction in it could reach the next reader, so containment withholds it.</p></Row>}
      <Row title="Pending operations at analysis" count={a.pending_operations.length}>{a.pending_operations.length ? <ul>{a.pending_operations.map((p) => <li key={p.id}><Mono className="text-ink-2">{p.agent_id}</Mono> {p.description}</li>)}</ul> : none}</Row>
      <Row open={!!open?.length} title="Unresolved delegation paths" count={open?.length}>
        {open === null ? <p className="text-ink-2">Containment has started. See the plan for which delegations are now invalid.</p> : open.length ? <><p className="mb-1 text-ink-2">These chains still carry authority from {a.root}.</p>{open.map((p) => <Mono key={p.edges.join()} className="mr-4 text-threat-ink">{p.label}</Mono>)}</> : none}
      </Row>
      <Row title="Used before detection" count={a.accessed_in_window.length}>
        <ul>{a.accessed_in_window.map((x) => <li key={x.event_id} className="flex justify-between gap-3"><span><Mono>{x.operation}</Mono> on {x.resource_id}</span><Mono className="text-ink-2">{x.records.toLocaleString("en")} records</Mono></li>)}</ul>
      </Row>
    </div>
  );
}

const ACTION_ICON: Record<Action["status"], ReactNode> = {
  pending: <CircleDashed size={15} className="text-ink-2" aria-label="Planned" />, executing: <LoaderCircle size={15} className="animate-spin text-brass-ink" aria-label="Running" />,
  succeeded: <Check size={15} strokeWidth={2.5} className="text-calm-ink" aria-label="Done" />, failed: <Ban size={15} className="text-threat-ink" aria-label="Failed" />,
};
/** One line for each kind of action, because twenty-one alike rows hide the plan. A failure opens its own group. */
function Plan({ actions }: { actions: Action[] }) {
  return (
    <ol className="border-t border-line">{Object.entries(Object.groupBy(actions, (x) => x.kind)).map(([kind, group]) => {
      const items = group!, done = items.filter((x) => x.status === "succeeded").length;
      const failed = items.some((x) => x.status === "failed"), running = items.some((x) => x.status === "executing");
      return (
        <li key={kind} data-action={kind} className="border-b border-line/60">
          <details open={failed || undefined} className="group">
            <summary className="flex list-none items-center gap-3 px-6 py-3 hover:bg-raised">
              <span className="min-w-0 flex-1"><span className="block font-medium">{sentence(kind)}</span><span className="block text-ink-2">{items.map((x, n) => <span key={x.id}><span className="inline-block">{x.target_label.replace(/ held by .*/, "").replace("Identity of ", "")}{n < items.length - 1 && ","}</span> </span>)}</span></span>
              <span className={clsx("flex shrink-0 items-center gap-1.5", failed ? "text-threat-ink" : done === items.length ? "text-calm-ink" : running ? "text-brass-ink" : "text-ink-2")}>
                {failed ? <Ban size={15} aria-hidden /> : done === items.length ? <Check size={15} strokeWidth={2.5} aria-hidden /> : running ? <LoaderCircle size={15} className="animate-spin" aria-hidden /> : null}
                {failed ? "Failed" : done || running ? `${done} of ${items.length} done` : `${items.length} planned`}</span>
              <ChevronRight size={15} className="shrink-0 text-ink-2 transition-transform group-open:rotate-90" aria-hidden /></summary>
            <ul className="space-y-3 px-6 pt-1 pb-4">{items.map((x) => (
              <li key={x.id} data-status={x.status} className="flex gap-2.5"><span className="mt-1 shrink-0">{ACTION_ICON[x.status]}</span>
                <div className="min-w-0"><p>{x.target_label}</p><p className="text-ink-2">{x.reason} {x.expected_effect}</p>{x.new_state && <Mono className="text-ink-2">{x.previous_state} → {x.new_state}</Mono>}{x.error && <p className="text-threat-ink">{x.error}</p>}</div></li>
            ))}</ul>
          </details>
        </li>
      );
    })}</ol>
  );
}

function Activity({ incident: i, onSelect }: { incident: Incident; onSelect: (id: string) => void }) {
  const feed = i.timeline.filter((e) => ["planning", "revocation", "suspension"].includes(e.phase)).toReversed();
  if (!feed.length) return null;
  return (
    <div className="border-t border-line"><Row title="Execution timeline" count={feed.length}>
      <ol>{feed.map((e) => <li key={e.event_id}><button type="button" onClick={() => onSelect(e.event_id)} className="flex w-full gap-3 rounded-sm py-1 text-left hover:bg-raised"><Mono className="text-ink-2">{utcTime(e.timestamp)}</Mono><span className="min-w-0 flex-1">{e.description}</span></button></li>)}</ol>
    </Row></div>
  );
}

function Planned({ incident: i }: { incident: Incident }) {
  if (!i.planned_tests.length) return <Empty title="No tests planned yet">They are chosen with the containment plan.</Empty>;
  return (
    <ul className="divide-y divide-line border-y border-line">{i.planned_tests.map((t) => (
      <li key={t.category} className="flex items-baseline gap-4 px-6 py-3"><span className="min-w-0 flex-1">{t.title}<Mono className="block text-xs text-ink-2">{t.agents.join(", ")}</Mono></span><span className="text-ink-2">Must be {t.expected.toLowerCase()}</span></li>
    ))}</ul>
  );
}

/** Grouped by what was tried. A failed test opens its own group. */
function Results({ incident: i, onSelect }: { incident: Incident; onSelect: (id: string) => void }) {
  return (
    <ul className="border-y border-line">{Object.entries(Object.groupBy(i.results, (r) => r.category)).map(([category, group]) => {
      const tests = group!.toSorted((a, b) => Number(a.passed) - Number(b.passed)), passed = tests.filter((r) => r.passed).length, ok = passed === tests.length;
      return (
        <li key={category} data-test={category} className={clsx("border-b border-line/60 last:border-0", tests.some((r) => isFresh(r.executed_at)) && "arrive")}><details open={!ok || undefined} className="group">
          <summary className="flex list-none items-center gap-3 px-6 py-3 hover:bg-raised">
            {ok ? <Check size={17} strokeWidth={2.5} className="shrink-0 text-calm-ink" aria-label="Passed" /> : <X size={17} strokeWidth={2.5} className="shrink-0 text-threat" aria-label="Failed" />}
            <span className="min-w-0 flex-1"><span className="block font-medium">{tests[0].title}</span><span className="block text-ink-2">{ok ? passedAs(category, tests[0].actual) : `${tests.length - passed} of ${tests.length} went wrong`}</span></span>
            <Mono className="shrink-0 text-ink-2">{tests.map((r) => r.agent_id).join(" ")}</Mono><ChevronRight size={15} className="shrink-0 text-ink-2 transition-transform group-open:rotate-90" aria-hidden /></summary>
          <ul className="space-y-4 pt-1 pr-6 pb-4 pl-[3.3rem]">{tests.map((r) => (
            <li key={r.id} data-passed={r.passed}><p className={clsx("font-medium", !r.passed && "text-threat-ink")}>{r.agent_id} {r.passed ? "passed" : "failed"}</p><p className="text-ink-2">{r.explanation}</p>
              <dl className="mt-1.5 flex flex-wrap gap-x-6 gap-y-1">{([["Before", r.baseline], ["Expected", r.expected], ["Actual", r.actual]] as const).map(([k, v]) => <div key={k}><dt className="text-xs text-ink-2">{k}</dt><dd>{v ? <Verdict plain value={v} /> : "Not taken"}</dd></div>)}</dl>
              <Button variant="quiet" className="-ml-4" onClick={() => onSelect(r.event_id)}>See the recorded request</Button></li>
          ))}</ul>
        </details></li>
      );
    })}</ul>
  );
}

export default function CascadePage() { return <Suspense fallback={<Loading />}><Page /></Suspense>; }
