"use client";

import { Copy, Download, Plug } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { request, useAction, useApi } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { Policy, Resource } from "@/lib/types";
import { Button, Modal, Mono } from "./ui";

/** Shows a one-time token. Closing it is final, because the server keeps only a hash. */
export function Invitation({ agentId, token, permission, onClose }: { agentId: string; token: string; permission?: string; onClose: () => void }) {
  const { data: resources } = useApi<Resource[]>("/resources");
  const target = resources?.find((r) => permission && r.operations.includes(permission));
  const { me } = useSession();
  const code = `from chainward_agent import Agent

agent = Agent.enrol("${typeof window === "undefined" ? "" : window.location.origin}", "${me?.workspace}",
                    "${token}",
                    key_file="${agentId}.json")
${target ? `print(agent.request("${permission}", "${target.id}", records=3))` : "print(agent.id)"}`;
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} title={`Connect ${agentId}`}
      description="Run this where your agent runs, with the SDK file beside it. The agent creates its own key and keeps it. The token works once, for one hour, and is not shown again."
      footer={<><a href="/api/sdk/chainward_agent.py" download className="mr-auto flex items-center gap-2 text-brass-ink underline underline-offset-4"><Download size={15} />SDK file</a><a href="/api/sdk/chainward_mcp.py" download className="flex items-center gap-2 text-brass-ink underline underline-offset-4">MCP adapter</a><Button icon={<Copy size={15} />} onClick={() => navigator.clipboard.writeText(code).then(() => toast("Copied"), () => toast.error("Copying was blocked by the browser"))}>Copy code</Button><Button variant="primary" onClick={onClose}>Done</Button></>}>
      <pre tabIndex={0} className="mt-4 overflow-x-auto rounded-sm bg-alt p-3 font-mono text-xs leading-5">{code}</pre>
    </Modal>
  );
}

export function ConnectAgent() {
  const { data: policies } = useApi<Policy[]>("/policies");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", role: "", owner: "", policy_id: "POL-RES" });
  const [permissions, setPermissions] = useState<string[]>(["web.search"]);
  const [issued, setIssued] = useState<{ agent_id: string; token: string } | null>(null);
  const { busy, run } = useAction();
  const policy = policies?.find((p) => p.id === form.policy_id);
  const text = (key: "name" | "role" | "owner", label: string, placeholder: string) => (
    <label className="block"><span className="mb-1 block">{label}</span><input className="field" maxLength={key === "role" ? 160 : 60} placeholder={placeholder} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} /></label>
  );
  const submit = async () => {
    const r = await run("invite", () => request<{ agent_id: string; token: string }>("/enrolments", { method: "POST", body: { ...form, permissions } }));
    if (r) { setOpen(false); setIssued(r); setForm({ name: "", role: "", owner: "", policy_id: "POL-RES" }); }
  };
  return (
    <>
      <Button needs="admin" icon={<Plug size={15} />} onClick={() => setOpen(true)}>Connect an agent</Button>
      <Modal open={open} onOpenChange={setOpen} title="Connect your own agent"
        description="An agent running anywhere can work through this gateway. It is bound by the policy you choose and is contained like any other."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" busy={busy === "invite"} disabled={form.name.trim().length < 3 || form.role.trim().length < 3 || form.owner.trim().length < 2} onClick={submit}>Create invitation</Button></>}>
        <div className="mt-4 space-y-3">
          {text("name", "Name", "Forecast Agent")}{text("role", "What it does", "Forecasts weekly demand")}{text("owner", "Owner", "Strategy")}
          <label className="block"><span className="mb-1 block">Policy</span><select className="field" value={form.policy_id} onChange={(e) => { setForm({ ...form, policy_id: e.target.value }); setPermissions([]); }}>{policies?.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.id})</option>)}</select></label>
          <fieldset><legend className="mb-1 text-sm">Permissions it holds directly</legend><div className="flex flex-wrap gap-x-5 gap-y-1.5">{policy?.allowed_permissions.map((x) => (
            <label key={x} className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-harbour" checked={permissions.includes(x)} onChange={(e) => setPermissions((c) => (e.target.checked ? [...c, x] : c.filter((y) => y !== x)))} /><Mono>{x}</Mono></label>))}</div></fieldset>
        </div>
      </Modal>
      {issued && <Invitation agentId={issued.agent_id} token={issued.token} permission={permissions[0]} onClose={() => setIssued(null)} />}
    </>
  );
}

export function ReinviteButton({ id }: { id: string }) {
  const { busy, run } = useAction();
  const [token, setToken] = useState<string | null>(null);
  return (
    <>
      <Button needs="admin" busy={busy !== null} onClick={async () => { const r = await run("again", () => request<{ token: string }>(`/agents/${id}/reinvite`, { method: "POST" })); if (r) setToken(r.token); }}>Invite to enrol again</Button>
      {token && <Invitation agentId={id} token={token} onClose={() => setToken(null)} />}
    </>
  );
}
