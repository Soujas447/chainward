"use client";

import clsx from "clsx";
import { Check, Download, FileUp, Search, ShieldCheck, Stamp, X } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useDeferredValue, useRef, useState } from "react";
import { EventInspector, EventTable } from "@/components/events";
import { Button, Empty, Fields, Loading, Mono, Panel, Tabs, Tag } from "@/components/ui";
import { download, request, useAction, useApi } from "@/lib/api";
import { passedAs, sentence, utcFull } from "@/lib/format";
import type { AuditEvent, DocumentCheck, IncidentSummary, Integrity, ReportSummary } from "@/lib/types";

function Vault() {
  const params = useSearchParams();
  const router = useRouter();
  const tab = params.get("tab") === "reports" ? "reports" : "events";
  const { data: chain, error, mutate, isValidating } = useApi<Integrity>("/audit/integrity");
  return (
    <div className="space-y-5 p-5 xl:px-8 xl:pt-3 xl:pb-10">
      <section aria-label="Chain integrity" className={clsx("surface px-6 py-5", chain?.valid === false && "outline-3 outline-threat")}>
        {!chain ? <Loading error={error} /> : <div className="flex flex-wrap items-center gap-x-10 gap-y-4">
          <span aria-hidden className={clsx("grid size-11 shrink-0 place-items-center rounded-full text-enamel max-sm:hidden", chain.valid ? "bg-harbour" : "bg-threat")}>{chain.valid ? <Check size={22} strokeWidth={2.5} /> : <X size={22} strokeWidth={2.5} />}</span>
          <div className="min-w-60 flex-1 sm:-ml-5"><p className={clsx("text-lg leading-6 font-semibold", !chain.valid && "text-threat-ink")}>{chain.valid ? "Audit chain intact" : `Audit chain broken${chain.broken_at ? ` at event ${chain.broken_at}` : ""}`}</p><p className="mt-0.5 text-ink-2">{chain.reason}</p></div>
          <dl className="flex flex-wrap gap-x-8 gap-y-2">{([["Events checked", <Mono key="n">{chain.events_checked}</Mono>], ["Signature", <Tag key="s" tone={chain.head_signature_valid ? "calm" : "threat"}>{chain.head_signature_valid ? "Valid" : "Invalid"}</Tag>], ["Latest hash", <Mono key="h">{chain.head_hash.slice(0, 12)}</Mono>]] as const).map(([k, v]) => <div key={k}><dt className="text-xs text-ink-2">{k}</dt><dd>{v}</dd></div>)}</dl>
          <Button icon={<ShieldCheck size={15} />} busy={isValidating} onClick={() => mutate()}>Validate chain</Button></div>}
        <Checkpoints />
      </section>
      <Tabs label="Evidence type" value={tab} onChange={(t) => router.replace(`/evidence?tab=${t}`)} items={[["events", "Event history"], ["reports", "Recovery reports"]]} />
      {tab === "events" ? <Events initial={params.get("event")} /> : <Reports initial={params.get("report")} />}
    </div>
  );
}

/** A checkpoint kept outside this system exposes a log that was rewritten and signed again with the real key. */
function Checkpoints() {
  const { busy, run } = useAction();
  const file = useRef<HTMLInputElement>(null);
  const [result, setResult] = useState<{ name: string; check: DocumentCheck } | null>(null);
  const compare = async (f: File) => {
    const check = await run("compare", async () => {
      let body: unknown;
      try { body = JSON.parse(await f.text()); } catch { throw new Error(`${f.name} is not valid JSON.`); }
      return request<DocumentCheck>("/audit/checkpoint/verify", { method: "POST", body });
    });
    if (check) setResult({ name: f.name, check });
  };
  return (
    <div className="mt-5 border-t border-line/70 pt-4">
      <div className="flex flex-wrap items-center gap-x-8 gap-y-3">
        <div className="min-w-60 flex-1"><p className="font-medium">Keep a checkpoint somewhere else</p><p className="max-w-[70ch] text-ink-2">It proves later that nothing was rewritten, even by someone who holds the signing key.</p></div>
        <input ref={file} type="file" accept="application/json,.json" className="sr-only" tabIndex={-1} aria-label="Checkpoint file" onChange={(e) => { const f = e.target.files?.[0]; if (f) void compare(f); e.target.value = ""; }} />
        <div className="flex flex-wrap gap-2"><Button icon={<Stamp size={15} />} busy={busy === "save"} onClick={() => run("save", async () => { const c = await request<{ checkpoint: { seq: number } }>("/audit/checkpoint"); download(`chainward-checkpoint-${c.checkpoint.seq}.json`, c); return c; }, (c) => `Checkpoint saved at event ${c.checkpoint.seq}`)}>Save checkpoint</Button>
          <Button icon={<FileUp size={15} />} busy={busy === "compare"} onClick={() => file.current?.click()}>Compare with one</Button></div>
      </div>
      {result && <div role="status" className="mt-4 border-t border-line/60 pt-3"><p className={clsx("mb-2 font-medium", result.check.valid ? "text-calm-ink" : "text-threat-ink")}>{result.check.valid ? `History is unchanged since ${result.name}` : `History does not match ${result.name}`}</p><CheckList result={result.check} /></div>}
    </div>
  );
}

function Events({ initial }: { initial: string | null }) {
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [incident, setIncident] = useState("");
  const [limit, setLimit] = useState(50);
  const [picked, setPicked] = useState<AuditEvent | null>(null);
  const panel = useRef<HTMLElement>(null);
  // Below the wide layout the details sit above the list, so go to them.
  const pick = (e: AuditEvent) => { setPicked(e); if (window.innerWidth < 1280) requestAnimationFrame(() => panel.current?.scrollIntoView({ behavior: "smooth" })); };
  const query = new URLSearchParams({ q: useDeferredValue(q.trim()), limit: String(limit), ...(severity && { severity }), ...(incident && { incident_id: incident }) });
  const { data, error, mutate } = useApi<{ total: number; events: AuditEvent[] }>(`/audit/events?${query}`);
  const { data: linked } = useApi<{ events: AuditEvent[] }>(initial ? `/audit/events?q=${encodeURIComponent(initial)}&limit=1` : null);
  const { data: incidents } = useApi<IncidentSummary[]>("/incidents");
  if (!data) return <Loading error={error} retry={() => mutate()} />;
  const asked = picked ?? linked?.events[0] ?? null;
  const shown = asked ?? data.events[0] ?? null;  // never an empty panel on a wide screen
  return (
    <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_27rem]">
      <Panel title="Event history" note={`${data.total} matching events across all runs`} flush>
        <div className="flex flex-wrap gap-2 px-6 pt-1 pb-4">
          <label className="relative min-w-52 flex-1"><span className="sr-only">Search events</span><Search size={15} className="absolute top-3 left-3 text-ink-3" /><input className="field pl-9" maxLength={100} placeholder="Search events" value={q} onChange={(e) => { setQ(e.target.value); setLimit(50); }} /></label>
          <select aria-label="Filter by severity" className="field w-auto" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">Any severity</option>{["info", "notice", "warning", "critical"].map((s) => <option key={s} value={s}>{sentence(s)}</option>)}</select>
          <select aria-label="Filter by incident" className="field w-auto" value={incident} onChange={(e) => setIncident(e.target.value)}><option value="">Any incident</option>{incidents?.map((i) => <option key={i.id}>{i.id}</option>)}</select>
          <Button icon={<Download size={15} />} disabled={!data.events.length} onClick={() => download("chainward-events.json", data.events)}>Export {data.events.length} events</Button>
        </div>
        {data.events.length ? <EventTable events={data.events} selected={shown?.event_id} onSelect={pick} /> : <Empty title="No events match">Try fewer filters or another search term.</Empty>}
        {data.events.length < data.total && limit < 200 && <div className="border-t border-line p-3"><Button onClick={() => setLimit((n) => Math.min(200, n + 50))}>Show more</Button></div>}
        {data.total > 200 && limit >= 200 && <p className="border-t border-line p-3 text-ink-2">Showing the newest 200. Narrow the search to see older events.</p>}
      </Panel>
      <aside ref={panel} aria-label="Selected event" className={clsx("scroll-mt-4 surface max-xl:order-first", !asked && "max-xl:hidden", "xl:sticky xl:top-5 xl:max-h-[calc(100dvh-7rem)] xl:overflow-y-auto")}>{shown ? <EventInspector event={shown} /> : <Empty title="Select an event">Its state change, authorization decision and hashes appear here.</Empty>}</aside>
    </div>
  );
}

interface ReportDocument {
  content: { generated_by: string; environment: string; incident: { id: string; root_agent: string; classification: string }; final_status: string; integrity_statement: string; remaining_risks: string[]; event_chain: unknown[];
    affected_identities: { agent_id: string; relation: string; status: string; identity_status: string }[]; containment: { planned: number; succeeded: unknown[]; failed: { id: string; label: string; error: string | null }[] };
    verification: { passed: number; total: number; round: number; results: { id: string; category: string; title: string; target: string; expected: string; actual: string; outcome: string }[] } };
  integrity: { algorithm: string; content_sha256: string; signature: string; key_fingerprint: string };
}

function Reports({ initial }: { initial: string | null }) {
  const { data: reports, error, mutate } = useApi<ReportSummary[]>("/reports");
  const [picked, pick] = useState<string | null>(initial);
  const [uploaded, setUploaded] = useState<{ name: string; check: DocumentCheck } | null>(null);
  const { busy, run } = useAction();
  const file = useRef<HTMLInputElement>(null);
  if (!reports) return <Loading error={error} retry={() => mutate()} />;
  const id = picked ?? reports[0]?.id;
  const upload = async (f: File) => {
    const check = await run("upload", async () => {
      let body: unknown;
      try { body = JSON.parse(await f.text()); } catch { throw new Error(`${f.name} is not valid JSON.`); }
      return request<DocumentCheck>("/reports/verify", { method: "POST", body });
    });
    if (check) setUploaded({ name: f.name, check });
  };
  return (
    <div className="grid items-start gap-5 xl:grid-cols-[21rem_minmax(0,1fr)]">
      <Panel title="Recovery reports" flush>
        {reports.length ? <ul>{reports.map((r) => <li key={r.id}><button type="button" aria-pressed={r.id === id} onClick={() => pick(r.id)} className={clsx("block w-full border-b border-line/60 px-6 py-3 text-left", r.id === id ? "bg-alt" : "hover:bg-raised")}>
          <span className="flex justify-between"><Mono>{r.id}</Mono><Mono className="text-ink-2">{r.incident_id}</Mono></span><Tag tone={r.final_status.endsWith("VERIFIED") ? "calm" : "threat"}>{sentence(r.final_status)}</Tag><Mono className="block text-xs text-ink-2">{utcFull(r.generated_at)}</Mono></button></li>)}</ul>
          : <Empty title="No reports yet">Generate one from Respond after the containment has been tested.</Empty>}
        <div className="p-6"><p className="font-medium">Check an exported file</p><p className="mt-0.5 mb-3 text-ink-2">Validates a report against this control plane&apos;s signing key.</p>
          <input ref={file} type="file" accept="application/json,.json" className="sr-only" tabIndex={-1} aria-label="Report file" onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); e.target.value = ""; }} />
          <Button icon={<FileUp size={15} />} busy={busy === "upload"} onClick={() => file.current?.click()}>Choose file</Button>
          {uploaded && <div role="status" className="mt-4"><p className="mb-1 truncate">{uploaded.name}</p><CheckList result={uploaded.check} /></div>}</div>
      </Panel>
      {id ? <ReportView key={id} id={id} /> : <Panel title="Report" flush><Empty title="Nothing to show yet">A signed report records the original graph, the plan, every action, every test and the risks that remain.</Empty></Panel>}
    </div>
  );
}

function CheckList({ result }: { result: DocumentCheck }) {
  return <ul className="space-y-1.5">{result.checks.map((c) => <li key={c.name} className="flex gap-2">{c.passed ? <Check size={15} className="mt-0.5 shrink-0 text-calm-ink" aria-label="Passed" /> : <X size={15} className="mt-0.5 shrink-0 text-threat-ink" aria-label="Failed" />}<span><span className="font-medium">{c.name}.</span> <span className="text-ink-2">{c.detail}</span></span></li>)}</ul>;
}

function ReportView({ id }: { id: string }) {
  const { data: doc, error } = useApi<ReportDocument>(`/reports/${id}`);
  const [check, setCheck] = useState<DocumentCheck | null>(null);
  const [drill, setDrill] = useState<{ change: string; result: DocumentCheck } | null>(null);
  const { busy, run } = useAction();
  if (!doc) return <Loading error={error} />;
  const { content: c, integrity } = doc;
  const good = c.final_status.endsWith("VERIFIED");
  return (
    <Panel title={id} note={`${c.incident.id}, generated by ${c.generated_by}`} action={<Button icon={<Download size={15} />} onClick={() => download(`${id}.json`, doc)}>Export JSON</Button>}>
      <div className="space-y-6">
        <div><p className={clsx("text-2xl font-semibold", good ? "text-calm-ink" : "text-threat-ink")}>{sentence(c.final_status)}</p><p className="max-w-[75ch] text-ink-2">{c.incident.classification}. {c.environment}.</p></div>
        <div className="grid gap-6 lg:grid-cols-2">
          <Fields rows={[["Root agent", c.incident.root_agent], ["Affected identities", <ul key="i">{c.affected_identities.map((a) => <li key={a.agent_id}><Mono>{a.agent_id}</Mono> {a.relation}, {a.identity_status === "revoked" ? "revoked" : a.status}</li>)}</ul>],
            ["Actions", `${c.containment.succeeded.length} of ${c.containment.planned} succeeded`], ["Verification", `${c.verification.passed} of ${c.verification.total} passed, round ${c.verification.round}`], ["Events included", c.event_chain.length]]} />
          <div><h3 className="mb-1.5 font-medium">Remaining risks</h3><ul className="list-disc space-y-1.5 pl-4 text-ink-2 marker:text-brass-ink">{c.remaining_risks.map((r) => <li key={r}>{r}</li>)}</ul></div>
        </div>
        <div className="border-t border-line pt-5">
          <div className="flex flex-wrap gap-2"><Button variant="primary" icon={<ShieldCheck size={15} />} busy={busy === "check"} onClick={async () => { const r = await run("check", () => request<DocumentCheck>(`/reports/${id}/verify`)); if (r) setCheck(r); }}>Validate signature</Button>
            <Button busy={busy === "drill"} onClick={async () => { const r = await run("drill", () => request<{ change: string; result: DocumentCheck }>(`/reports/${id}/tamper-drill`)); if (r) setDrill(r); }}>Run tamper drill</Button></div>
          {(check || drill) && <div className="mt-4 grid gap-6 lg:grid-cols-2" aria-live="polite">
            {check && <div data-check="report"><p className={clsx("mb-2 font-medium", check.valid ? "text-calm-ink" : "text-threat-ink")}>{check.valid ? "This report is authentic and unaltered" : "This report failed validation"}</p><CheckList result={check} /></div>}
            {drill && <div data-check="drill"><p className="mb-1 font-medium">{drill.result.valid ? "The altered copy was not detected" : "The altered copy was rejected"}</p><p className="mb-2 text-ink-2">{drill.change} The stored report is untouched.</p><CheckList result={drill.result} /></div>}
          </div>}
        </div>
        <div className="border-t border-line pt-5"><h3 className="text-lg">How the containment was attacked</h3>
          <ul className="mt-2 divide-y divide-line/60">{Object.values(Object.groupBy(c.verification.results, (r) => r.category)).map((group) => {
            const tests = group!, bad = tests.filter((r) => r.outcome !== "PASS");
            return (
              <li key={tests[0].category} className="flex flex-wrap items-baseline gap-x-5 gap-y-1 py-2.5"><span className="min-w-56 flex-1">{tests[0].title}</span><Mono className="text-ink-2">{tests.map((r) => r.target).join(" ")}</Mono>
                <span className={clsx("w-52", bad.length ? "text-threat-ink" : "text-calm-ink")}>{bad.length ? `${bad.map((r) => `${r.target}: ${r.actual.toLowerCase()}`).join(", ")}; must be ${tests[0].expected.toLowerCase()}` : passedAs(tests[0].category, tests[0].actual)}</span></li>
            );
          })}</ul></div>
        <details className="border-t border-line pt-4"><summary className="py-1 font-medium">Signature and what it proves</summary>
          <p className="mt-2 max-w-[75ch] text-ink-2">{c.integrity_statement}</p>
          <Fields className="mt-4" rows={[["Algorithm", integrity.algorithm], ["Signing key", <Mono key="k" className="text-xs break-all">{integrity.key_fingerprint}</Mono>], ["Content SHA-256", <Mono key="h" className="text-xs break-all">{integrity.content_sha256}</Mono>], ["Signature", <Mono key="s" className="text-xs break-all">{integrity.signature}</Mono>]]} />
        </details>
      </div>
    </Panel>
  );
}

export default function Page() { return <Suspense fallback={<Loading />}><Vault /></Suspense>; }
