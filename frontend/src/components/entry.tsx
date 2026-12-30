"use client";

import { ArrowRight } from "lucide-react";
import { useState, type FormEvent } from "react";
import { request, useAction } from "@/lib/api";
import type { Me } from "@/lib/types";
import { Logo } from "./logo";
import { Button, Tabs } from "./ui";

/** The first screen. One obvious way in, and a picture of the idea. Team sign-in stays one click away. */
export function Entry() {
  const { busy, run } = useAction();
  const [mode, setMode] = useState<"in" | "new" | null>(null);
  const enter = (name: string, path: string, body?: unknown) => run(name, () => request<Me>(path, { method: "POST", body }));
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    void enter("form", mode === "in" ? "/auth/login" : "/auth/workspaces", f);
  };
  return (
    <main className="sea flex h-full flex-col overflow-y-auto px-6 sm:px-10">
      <header className="mx-auto flex w-full max-w-6xl shrink-0 items-center justify-between gap-4 py-6">
        <p className="flex items-center gap-2.5 text-[17px] font-semibold tracking-[0.04em]"><Logo />CHAINWARD</p>
        <Button variant="quiet" className="-mr-4 hover:bg-panel/50!" onClick={() => setMode(mode ? null : "in")}>{mode ? "Back" : "Team sign-in"}</Button>
      </header>
      <div className="mx-auto my-auto grid w-full max-w-6xl items-center gap-x-16 gap-y-10 pt-4 pb-16 lg:grid-cols-[minmax(0,1fr)_30rem]">
        <div>
          <h1 className="max-w-[17ch] text-[52px] leading-[1.1] tracking-[-0.02em] max-sm:text-[38px] text-balance">When one agent turns, cut the chain and prove it held.</h1>
          <p className="mt-5 max-w-[46ch] text-lg leading-7 text-ink-2">AI agents hand their authority to other agents. When one is hijacked, CHAINWARD finds everyone it reached, shuts them off, then attacks its own work to prove it held.</p>
          <div className="mt-8"><Button variant="primary" className="h-13 px-7 text-[17px]" busy={busy === "demo"} onClick={() => enter("demo", "/auth/demo")}>Open a demo workspace{busy !== "demo" && <ArrowRight size={18} />}</Button></div>
          <p className="mt-3 max-w-[46ch] text-ink-2">No account needed. The workspace is yours alone and is deleted after a day without use.</p>
        </div>
        {mode === null ? <Picture /> : (
          <section aria-label="Team workspace" className="surface p-7 shadow-lift">
            <Tabs label="Team workspace" value={mode} onChange={setMode} items={[["in", "Sign in"], ["new", "New team workspace"]]} />
            <form key={mode} onSubmit={submit} className="mt-5 space-y-3.5">
              {mode === "in" && <Field label="Workspace ID" name="workspace" autoComplete="organization" autoFocus />}
              <Field label="Name" name="username" autoComplete="username" minLength={3} maxLength={40} />
              <Field label="Password" name="password" type="password" minLength={mode === "new" ? 10 : undefined} maxLength={200} autoComplete={mode === "in" ? "current-password" : "new-password"} />
              {mode === "new" && <p className="text-ink-2">At least 10 characters. You become its administrator and can add members.</p>}
              <Button type="submit" className="w-full" busy={busy === "form"}>{mode === "in" ? "Sign in" : "Create workspace"}</Button>
            </form>
          </section>
        )}
      </div>
    </main>
  );
}

/** The idea in one drawing, in the same marks the live map uses: a hijacked agent, the ones below it, and the links cut around them. */
function Picture() {
  const card = (x: number, y: number, name: string, state: string, kind: "ok" | "bad" | "off") => (
    <g transform={`translate(${x} ${y})`}>
      <rect width="164" height="62" rx="14" strokeWidth="2" strokeDasharray={kind === "off" ? "6 5" : undefined} className={kind === "bad" ? "fill-threat stroke-threat" : kind === "off" ? "fill-alt stroke-steel" : "fill-panel stroke-calm"} />
      <text x="16" y="27" className={`text-[16px] font-semibold ${kind === "bad" ? "fill-enamel" : "fill-ink"}`}>{name}</text>
      <text x="16" y="47" className={`text-[13.5px] ${kind === "bad" ? "fill-enamel" : kind === "off" ? "fill-ink-2" : "fill-calm-ink"}`}>{state}</text>
    </g>
  );
  const cut = (x: number, y: number) => <g className="stroke-threat"><circle cx={x} cy={y} r="7" strokeWidth="3.5" className="fill-enamel" /><path d={`M${x - 3} ${y + 3}L${x + 15} ${y - 15}`} strokeWidth="3" strokeLinecap="round" /></g>;
  return (
    <svg viewBox="0 0 480 400" role="img" aria-label="Example: a hijacked database agent and the two agents below it are cut off, while the others keep working." className="w-full max-sm:-mx-2 max-sm:w-[calc(100%+1rem)]" fill="none">
      <path d="M240 72V104M240 104H396Q410 104 410 118V148" strokeWidth="3" className="stroke-calm" /><circle cx="410" cy="128" r="6" strokeWidth="3" className="fill-enamel stroke-calm" />
      <path d="M240 104H136Q122 104 122 118V160M122 222V262M122 262H96Q82 262 82 276V310M122 262H252Q266 262 266 276V310" strokeWidth="2.5" strokeDasharray="6 5" className="stroke-steel" />
      {[10, 20].map((n, i) => <rect key={n} x={40 - n} y={162 - n} width={164 + 2 * n} height={62 + 2 * n} rx={14 + n} strokeWidth="2" className="ripple stroke-threat" style={{ animationDelay: `${i * 450}ms`, strokeOpacity: 1 - i * 0.4 }} />)}
      {card(158, 10, "Orchestrator", "Healthy", "ok")}{card(312, 150, "Research", "Still working", "ok")}
      {card(40, 162, "Database", "Hijacked", "bad")}{card(4, 312, "Reporting", "Cut off", "off")}{card(186, 312, "Payments", "Cut off", "off")}
      {cut(122, 128)}{cut(82, 286)}{cut(266, 286)}
    </svg>
  );
}

function Field({ label, ...rest }: { label: string } & React.InputHTMLAttributes<HTMLInputElement>) {
  return <label className="block"><span className="mb-1 block">{label}</span><input className="field" required {...rest} /></label>;
}
