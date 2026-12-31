"use client";

import { BrainCircuit, Crosshair, RotateCcw } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { request, useAction } from "@/lib/api";
import type { Incident, Overview } from "@/lib/types";
import { Button, Modal } from "./ui";

export function AttackButton({ overview, secondary }: { overview: Overview; secondary?: boolean }) {
  const { busy, run } = useAction();
  const running = overview.attack_state === "running" || busy !== null;
  return (
    <Button needs="responder" variant={secondary ? "quiet" : "primary"} busy={running && !secondary} disabled={overview.attack_state !== "idle"} icon={<Crosshair size={15} />}
      onClick={() => run("attack", () => request<Incident>("/simulation/attack", { method: "POST" }), (i) => `${i.id} opened on ${i.root_agent_id}`)}>
      {secondary ? "Scripted attack" : running ? "Attack running" : "Run attack simulation"}
    </Button>
  );
}

/** The attacker is already inside: a real model plays them and picks its own route. Missions also offers the milder test, a hidden instruction. */
export function LiveAttackButton({ overview, goal }: { overview: Overview; goal: string }) {
  const { busy, run } = useAction();
  const running = overview.attack_state === "running" || busy !== null;
  return (
    <Button needs="responder" variant="primary" busy={running} disabled={overview.attack_state !== "idle"} icon={<BrainCircuit size={16} />}
      onClick={() => run("mission", () => request("/missions", { method: "POST", body: { goal, hijacked: true } }))}>{running ? "AI attacker working" : "Let an AI attack"}</Button>
  );
}

export function ResetButton({ variant }: { variant?: "primary" | "secondary" | "quiet" }) {
  const [open, setOpen] = useState(false);
  const { busy, run } = useAction();
  const router = useRouter();
  const reset = async () => {
    const done = await run("reset", () => request<Overview>("/simulation/reset", { method: "POST" }), (o) => `Run ${o.run_id} started with seven healthy agents`);
    setOpen(false);
    if (done) router.push("/");
  };
  return (
    <>
      <Button needs="responder" variant={variant} icon={<RotateCcw size={15} />} onClick={() => setOpen(true)}>Reset simulation</Button>
      <Modal open={open} onOpenChange={setOpen} title="Reset the simulation?"
        description="All seven agents receive new keys and credentials, and policies return to their defaults. The current incident is archived. Audit events and signed reports are kept. Agents you connected keep their own keys and standing."
        footer={<><Button variant="quiet" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" busy={busy === "reset"} onClick={reset}>Reset simulation</Button></>} />
    </>
  );
}
