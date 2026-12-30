"use client";

import { Copy } from "lucide-react";
import { useState } from "react";
import { mutate as refresh } from "swr";
import { toast } from "sonner";
import { ResetButton } from "@/components/controls";
import { Button, Fields, Loading, Modal, Mono, Panel } from "@/components/ui";
import { request, useAction, useApi } from "@/lib/api";
import { sentence } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Member, Overview, Role, Settings } from "@/lib/types";

const REAL: [string, string][] = [
  ["Agent identity", "Ed25519 key pairs. Every request is signed for one workspace and checked against the registered key."],
  ["Revocation", "Credential, identity, suspension and epoch state are read from the database on every request. Nothing is cached."],
  ["Authorization", "One evaluation function serves live traffic, the policy tester and every adversarial test."],
  ["Detection", "Fixed rules over gateway decisions. No language model takes part in any security decision."],
  ["Recovery", "Agents return with new keys. The old key, credential and grant are tried again before the change is committed."],
  ["Evidence", "SHA-256 hash chain with a signed head, signed reports, and checkpoints that expose a rewritten log."],
  ["External agents", "They enrol with a key they generate themselves. The control plane cannot sign as them."],
];
const SIMULATED: [string, string][] = [
  ["Agents A1 to A7", "This system runs them and holds their keys, encrypted. Their work is scripted unless a mission lets a model decide."],
  ["Resources", "A sandbox of synthetic rows. Reads and writes are real; no actual customers, payments or mail exist."],
  ["The scripted attack", "A fixed sequence of requests. The gateway decides each one; the script cannot set the outcome."],
  ["Earlier delegations", "Fixture records with creation times before the run started."],
];

export default function SettingsPage() {
  const { data: s, error, mutate } = useApi<Settings>("/settings");
  const { data: o } = useApi<Overview>("/overview");
  const { me } = useSession();
  if (!s || !o || !me) return <Loading error={error} retry={() => mutate()} />;
  return (
    <div className="grid items-start gap-5 p-5 xl:grid-cols-2 xl:px-8 xl:pt-3 xl:pb-10">
      <div className="space-y-5">
        <Panel title="Your session">
          <Fields rows={[["Signed in as", me.username], ["Role", `${sentence(me.role)}. ${me.roles[me.role]}`], ["Workspace", <Copyable key="w" label="workspace ID" value={me.workspace} />],
            ["Kept until", me.workspace_kind === "demo" ? `Deleted after ${me.demo_idle_hours} hours without use` : "An administrator deletes it"]]} />
          <DeleteWorkspace id={me.workspace} />
        </Panel>
        <Panel title="What is real"><Fields rows={REAL} /></Panel>
      </div>
      <div className="space-y-5">
      <Panel title="Control plane">
        <Fields rows={[["Environment", s.environment], ["Database", s.database], ["Mission model", s.model ?? "Not connected"], ["Current run", <Mono key="r">{o.run_id}</Mono>],
          ["Signing key", <Copyable key="k" label="public key" value={s.public_key} />],
          ["Fingerprint", <Mono key="f" className="text-xs break-all">{s.key_fingerprint}</Mono>], ["Grant lifetime", `${s.grant_ttl_seconds / 60} minutes`], ["Correlation window", `${s.correlation_window_minutes} minutes`],
          ["Step interval", `${s.step_delay_ms} ms between containment actions and tests, so they can be followed. Set with CHAINWARD_STEP_DELAY_MS.`]]} />
        <div className="mt-4 border-t border-line pt-4"><ResetButton /></div>
      </Panel>
      <Panel title="What is simulated"><Fields rows={SIMULATED} /></Panel>
      </div>
      <Members demo={me.workspace_kind === "demo"} />
      <Panel title="Detection rules" flush>
        <table className="table"><tbody>{Object.entries(s.rules).map(([k, v]) => <tr key={k}><td className="whitespace-nowrap"><Mono>{k}</Mono></td><td>{v.name}<span className="block text-ink-2">{v.logic}</span></td></tr>)}</tbody></table>
      </Panel>
      <Panel className="xl:col-span-2" title={`${Object.keys(s.controls).length} gateway controls`} note="Every one that applies is checked on every request">
        <dl className="grid gap-x-12 gap-y-3.5 md:grid-cols-2 xl:grid-cols-3">{Object.entries(s.controls).map(([k, v]) => <div key={k}><dt>{v}</dt><dd><Mono className="text-xs text-ink-2">{k}</Mono></dd></div>)}</dl>
      </Panel>
    </div>
  );
}

function Copyable({ value, label }: { value: string; label: string }) {
  return <span className="flex items-start gap-2"><Mono className="break-all">{value}</Mono><button type="button" aria-label={`Copy ${label}`} className="-my-1 grid size-8 shrink-0 place-items-center rounded-sm text-ink-2 hover:bg-alt hover:text-ink" onClick={() => navigator.clipboard.writeText(value).then(() => toast(`Copied the ${label}`), () => toast.error("Copying was blocked by the browser"))}><Copy size={15} /></button></span>;
}

function DeleteWorkspace({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const { busy, run } = useAction();
  const remove = () => run("delete", async () => { await request("/workspace/delete", { method: "POST", body: { confirmation: typed } }); await refresh("/auth/me"); });
  return (
    <div className="mt-4 border-t border-line pt-4">
      <Button needs="admin" onClick={() => { setTyped(""); setOpen(true); }}>Delete workspace</Button>
      <Modal open={open} onOpenChange={setOpen} title="Delete this workspace?" description="Every member is signed out. Its agents, incidents, audit log and signed reports are erased and cannot be recovered. Export any report you need first."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="danger" busy={busy !== null} disabled={typed.trim() !== id} onClick={remove}>Delete permanently</Button></>}>
        <label className="mt-4 block"><span className="mb-1 block">Type <Mono>{id}</Mono> to confirm</span><input className="field font-mono" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} /></label>
      </Modal>
    </div>
  );
}

const ROLES: Role[] = ["viewer", "responder", "admin"];
function Members({ demo }: { demo: boolean }) {
  const { data } = useApi<Member[]>("/members");
  const { me, can } = useSession();
  const { busy, run } = useAction();
  const [form, setForm] = useState({ username: "", password: "", role: "viewer" as Role });
  const change = (m: Member, body: Partial<Member>, done: string) => run(`m${m.id}`, () => request(`/members/${m.id}`, { method: "PATCH", body }), () => done);
  return (
    <Panel title="Members" note={demo ? "Add one to try another role in a second browser" : undefined}>
      <ul className="space-y-2">{data?.map((m) => (
        <li key={m.id} className="flex items-center gap-3"><span className="min-w-0 flex-1 truncate">{m.username}{!m.active && <span className="text-ink-2"> removed</span>}</span>
          {can("admin") && m.username !== me?.username && m.active ? <>
            <select aria-label={`Role of ${m.username}`} className="field w-auto" value={m.role} disabled={busy !== null} onChange={(e) => change(m, { role: e.target.value as Role }, `${m.username} is now ${e.target.value}`)}>{ROLES.map((r) => <option key={r} value={r}>{sentence(r)}</option>)}</select>
            <Button variant="quiet" busy={busy === `m${m.id}`} onClick={() => change(m, { active: false }, `${m.username} was signed out and removed`)}>Remove</Button></>
            : <span className="text-ink-2">{sentence(m.role)}</span>}</li>
      ))}</ul>
      {can("admin") && <form className="mt-4 grid gap-3 border-t border-line/60 pt-4 sm:grid-cols-2" onSubmit={async (e) => {
        e.preventDefault();
        if (await run("add", () => request<Member>("/members", { method: "POST", body: form }), (m) => `${m.username} added as ${m.role}`)) setForm({ username: "", password: "", role: "viewer" });
      }}>
        <label><span className="mb-1 block">New member</span><input className="field" required minLength={3} maxLength={40} autoComplete="off" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></label>
        <label><span className="mb-1 block">Role</span><select className="field" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>{ROLES.map((r) => <option key={r} value={r}>{sentence(r)}</option>)}</select></label>
        <label><span className="mb-1 block">Password, at least 10 characters</span><input className="field" required type="password" minLength={10} maxLength={200} autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
        <Button type="submit" busy={busy === "add"} className="self-end justify-self-start">Add member</Button>
      </form>}
    </Panel>
  );
}
