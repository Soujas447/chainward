"use client";

import { ArrowLeft, ArrowRight, Check, X } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useApi } from "@/lib/api";
import type { Incident, IncidentSummary, Overview } from "@/lib/types";
import { Button } from "./ui";

interface Facts { path: string; overview?: Overview; incident?: Incident }
interface Step { title: string; body: string; where: (f: Facts) => string; done?: (f: Facts) => boolean }

const cascade = (f: Facts) => (f.incident ? `/cascade?incident=${f.incident.id}` : "/cascade");
const steps: Step[] = [
  { title: "Seven healthy agents", body: "The live map shows seven agents and the six delegations between them. Nothing is wrong yet.", where: () => "/" },
  { title: "The chain of authority", body: "A1 delegates to four agents. A3 delegates onward to A6 and A7. Select A3 to see what it passes on.", where: () => "/network" },
  { title: "Run the attack", body: "Use Run attack simulation. A3 publishes a report with a hidden instruction, which A4 reads. Then A3 tries to export customer data and hand payment authority to A7. The gateway denies both, and the detection rules open an incident.",
    where: () => "/", done: (f) => f.overview?.attack_state === "done" },
  { title: "Compromised is not the same as exposed", body: "A3 met the correlation rule. A6 and A7 received its work. A4 received nothing from it, but read a report it wrote. All three are only potentially exposed.", where: () => "/network" },
  { title: "Read the incident", body: "Each timeline entry opens the recorded event, including which controls failed and which rule matched.", where: (f) => (f.incident ? `/incidents/${f.incident.id}` : "/incidents") },
  { title: "Trace and assess", body: "The Trace and Assess steps show who was within reach, through which path, and what they could touch.", where: cascade },
  { title: "Confirm containment", body: "Review the plan, then use Confirm containment. Each action reports its own result.", where: cascade,
    done: (f) => !!f.incident && f.incident.actions_total > 0 && f.incident.actions_succeeded === f.incident.actions_total },
  { title: "Challenge it", body: "Use Run verification. A denial only passes if the control under test caused it. Healthy agents must still be allowed.", where: cascade,
    done: (f) => f.incident?.state === "verified" || f.incident?.state === "recovered" },
  { title: "Prove it", body: "Use Generate report to sign the plan, results and remaining risks.", where: cascade, done: (f) => !!f.incident?.reports.length },
  { title: "Bring them back", body: "Use Reinstate agents. Each returns with a new key, and the old key, credential and grant are tried again and must fail.", where: cascade,
    done: (f) => f.incident?.state === "recovered" },
  { title: "Check the evidence", body: "In Reports, validate the signature, then run the tamper drill to see an altered copy rejected.", where: () => "/evidence?tab=reports" },
];

const Context = createContext<{ step: number | null; start: () => void }>({ step: null, start: () => {} });
export const useGuide = () => useContext(Context);

export function GuideProvider({ children }: { children: ReactNode }) {
  const [step, set] = useState<number | null>(null);
  const router = useRouter();
  const path = usePathname();
  const { data: overview } = useApi<Overview>(step === null ? null : "/overview");
  const { data: incidents } = useApi<IncidentSummary[]>(step === null ? null : "/incidents");
  const live = incidents?.find((i) => !i.archived);
  const { data: incident } = useApi<Incident>(step !== null && live ? `/incidents/${live.id}` : null);
  const facts: Facts = { path, overview, incident: live ? incident : undefined };

  useEffect(() => { const saved = sessionStorage.getItem("chainward.guide"); if (saved) set(Number(saved)); }, []);
  const go = (n: number | null) => {
    set(n);
    if (n === null) return sessionStorage.removeItem("chainward.guide");
    sessionStorage.setItem("chainward.guide", String(n));
    router.push(steps[n].where(facts));
  };
  const current = step === null ? null : steps[step];
  const done = current?.done ? current.done(facts) : true;

  return (
    <Context.Provider value={{ step, start: () => go(0) }}>
      <div className="flex min-h-0 flex-1 flex-col">
        <div className="min-h-0 flex-1">{children}</div>
        {current && step !== null && (
          <aside aria-label="Guided demonstration" className="flex mx-3 mb-3 shrink-0 flex-wrap items-center gap-x-5 gap-y-2 rounded-md bg-brass-pale px-6 py-3.5 shadow-soft">
            <Mark n={step + 1} done={!!current.done && done} />
            <div className="min-w-64 flex-1" aria-live="polite"><p className="font-medium">{current.title}</p><p className="text-ink-2">{current.body}</p></div>
            <div className="flex items-center gap-2">
              <Button variant="quiet" icon={<ArrowLeft size={15} />} disabled={step === 0} onClick={() => go(step - 1)}>Back</Button>
              {step < steps.length - 1
                ? <Button variant={done ? "primary" : "secondary"} disabled={!done} onClick={() => go(step + 1)}>{done ? "Next" : "Waiting for this step"}{done && <ArrowRight size={15} />}</Button>
                : <Button variant="primary" onClick={() => go(null)}>Finish</Button>}
              <Button variant="quiet" aria-label="Close guided demonstration" onClick={() => go(null)}><X size={16} /></Button>
            </div>
          </aside>
        )}
      </div>
    </Context.Provider>
  );
}

function Mark({ n, done }: { n: number; done: boolean }) {
  return <span className="flex w-24 items-center whitespace-nowrap gap-1.5 font-medium text-brass-ink">{n} of {steps.length}{done && <Check size={14} className="text-calm-ink" aria-label="Done" />}</span>;
}
