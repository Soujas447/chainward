"use client";

import { ArrowRight } from "lucide-react";
import { useState, type FormEvent } from "react";
import { request, useAction } from "@/lib/api";
import type { Me } from "@/lib/types";
import { Logo } from "./logo";
import { Button, Tabs } from "./ui";

/** The first screen. One obvious way in; signing in and creating a workspace stay secondary. */
export function Entry() {
  const { busy, run } = useAction();
  const [mode, setMode] = useState<"in" | "new">("in");
  const enter = (name: string, path: string, body?: unknown) => run(name, () => request<Me>(path, { method: "POST", body }));
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    void enter("form", mode === "in" ? "/auth/login" : "/auth/workspaces", f);
  };
  return (
    <main className="sea flex h-full items-center overflow-y-auto px-6 py-10">
      <div className="mx-auto grid w-full max-w-5xl items-center gap-x-20 gap-y-10 lg:grid-cols-[minmax(0,1fr)_23rem]">
        <div>
          <p className="flex items-center gap-2.5 text-[17px] font-semibold tracking-[0.04em]"><Logo />CHAINWARD</p>
          <h1 className="mt-6 max-w-[17ch] text-[44px] leading-[1.14] max-sm:text-4xl text-balance">When one agent turns, cut the chain and prove it held.</h1>
          <p className="mt-5 max-w-[52ch] text-base text-ink-2">AI agents pass authority to other agents. CHAINWARD checks every request they make, finds everyone a compromised agent could have reached, contains them, then attacks its own containment before signing the evidence.</p>
          <div className="mt-8"><Button variant="primary" className="h-12 px-6 text-base" busy={busy === "demo"} onClick={() => enter("demo", "/auth/demo")}>Open a demo workspace{busy !== "demo" && <ArrowRight size={16} />}</Button></div>
          <p className="mt-3 text-ink-2">No account needed. The workspace is yours alone and is deleted after a day without use.</p>
        </div>
        <section aria-label="Team workspace" className="surface p-6 shadow-lift">
          <Tabs label="Team workspace" value={mode} onChange={setMode} items={[["in", "Sign in"], ["new", "New team workspace"]]} />
          <form key={mode} onSubmit={submit} className="mt-4 space-y-3">
            {mode === "in" && <Field label="Workspace ID" name="workspace" autoComplete="organization" />}
            <Field label="Name" name="username" autoComplete="username" minLength={3} maxLength={40} />
            <Field label="Password" name="password" type="password" minLength={mode === "new" ? 10 : undefined} maxLength={200} autoComplete={mode === "in" ? "current-password" : "new-password"} />
            {mode === "new" && <p className="text-ink-2">At least 10 characters. You become its administrator and can add members.</p>}
            <Button type="submit" busy={busy === "form"}>{mode === "in" ? "Sign in" : "Create workspace"}</Button>
          </form>
        </section>
      </div>
    </main>
  );
}

function Field({ label, ...rest }: { label: string } & React.InputHTMLAttributes<HTMLInputElement>) {
  return <label className="block"><span className="mb-1 block">{label}</span><input className="field" required {...rest} /></label>;
}
