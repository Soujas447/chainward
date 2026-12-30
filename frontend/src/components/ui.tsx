"use client";

import clsx from "clsx";
import { AlertTriangle, Ban, Check, CircleDot, CirclePause, LoaderCircle, ShieldAlert, X } from "lucide-react";
import { Dialog as D, Tooltip as T } from "radix-ui";
import { useEffect, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { AGENT_STATES, duration, type Tone } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { AgentState, Role } from "@/lib/types";

export const toneText: Record<Tone, string> = { threat: "text-threat-ink", calm: "text-calm-ink", brass: "text-brass-ink", steel: "text-ink-2" };
export const toneFill: Record<Tone, string> = { threat: "bg-threat", calm: "bg-calm", brass: "bg-brass", steel: "bg-steel" };

/** Every close cross, at a size a thumb can hit. */
export const CLOSE = "grid size-9 shrink-0 place-items-center rounded-sm text-ink-2 hover:bg-alt hover:text-ink";

/** A pale wash of the tone, for areas. Solid tones are kept for small marks. */
export const toneWash: Record<Tone, string> = { threat: "bg-threat-pale", calm: "bg-calm-pale", brass: "bg-brass-pale", steel: "bg-alt" };

export function Button({ variant = "secondary", busy, icon, children, className, disabled, needs, title, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "danger" | "quiet"; busy?: boolean; icon?: ReactNode; needs?: Role }) {
  const { can } = useSession();
  const refused = !!needs && !can(needs);
  return (
    <button type="button" disabled={disabled || busy || refused} title={refused ? `Needs the ${needs} role` : title} aria-busy={busy || undefined} className={clsx(
      "inline-flex h-10 shrink-0 items-center justify-center gap-2 rounded-sm px-4 font-medium whitespace-nowrap transition-colors disabled:opacity-45",
      variant === "primary" && "bg-harbour text-enamel hover:not-disabled:bg-harbour-deep",
      variant === "danger" && "bg-threat text-enamel hover:not-disabled:bg-threat-deep",
      variant === "secondary" && "border border-steel/50 bg-panel text-ink hover:not-disabled:bg-alt",
      variant === "quiet" && "text-harbour hover:not-disabled:bg-alt hover:not-disabled:text-harbour-deep", className)} {...rest}>
      {busy ? <LoaderCircle size={15} className="animate-spin" /> : icon}{children}
    </button>
  );
}

/** A ruled region of the page. Panels sit side by side and never nest. */
export function Panel({ title, note, action, children, className, flush }:
  { title: string; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; flush?: boolean }) {
  return (
    <section aria-label={title} className={clsx("flex min-w-0 flex-col overflow-clip surface", className)}>
      <header className="flex min-h-14 shrink-0 flex-wrap items-center gap-x-3 px-6 pt-3 pb-1">
        <h2 className="text-lg">{title}</h2>
        {note && <span className="min-w-0 text-[13px] text-ink-2">{note}</span>}
        {action && <div className="ml-auto flex shrink-0 items-center gap-1.5">{action}</div>}
      </header>
      <div className={clsx("min-h-0 flex-1", !flush && "px-6 pt-2 pb-6")}>{children}</div>
    </section>
  );
}

const ICONS: Record<AgentState, typeof Check> = {
  healthy: Check, suspicious: AlertTriangle, exposed: CircleDot, compromised: ShieldAlert, suspended: CirclePause, revoked: Ban,
};
export function StateTag({ state, className, bare }: { state: AgentState; className?: string; bare?: boolean }) {
  const Icon = ICONS[state];
  const { label, tone } = AGENT_STATES[state];
  return <span className={clsx("inline-flex items-center gap-1.5 whitespace-nowrap", !bare && toneText[tone], className)}><Icon size={13} aria-hidden />{label}</span>;
}

export function Tag({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={clsx("inline-flex items-center gap-1.5 whitespace-nowrap", toneText[tone])}>
      <span className={clsx("size-2 rounded-full", toneFill[tone])} aria-hidden />{children}
    </span>
  );
}

/** `plain` is for tests, where a denial is usually the good outcome and must not look like a problem. */
export function Verdict({ value, plain }: { value: string; plain?: boolean }) {
  return <span className={clsx("font-mono text-xs", !plain && (value === "ALLOWED" ? "text-calm-ink" : "text-threat-ink"))}>{value}</span>;
}

export const Mono = ({ children, className }: { children: ReactNode; className?: string }) =>
  <span className={clsx("font-mono text-[0.93em]", className)}>{children}</span>;

export function Fields({ rows, className }: { rows: [string, ReactNode][]; className?: string }) {
  return (
    <dl className={clsx("grid grid-cols-[8.5rem_minmax(0,1fr)] gap-x-3 gap-y-2.5 max-sm:grid-cols-[7rem_minmax(0,1fr)]", className)}>
      {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-ink-2">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}
    </dl>
  );
}

export function Scopes({ values, empty = "None" }: { values: string[]; empty?: string }) {
  if (!values.length) return <span className="text-ink-2">{empty}</span>;
  return <span className="flex flex-wrap gap-x-3 gap-y-1">{values.map((v) => <Mono key={v}>{v}</Mono>)}</span>;
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-1.5 px-6 pt-5 pb-6">
      <p className="font-medium">{title}</p>
      {children && <p className="max-w-[60ch] text-ink-2">{children}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

/** Loading and failure for a request, so no screen ever shows invented zeros. */
export function Loading({ error, retry }: { error?: Error; retry?: () => void }) {
  if (error) return (
    <div role="alert" className="flex flex-col items-start gap-2 p-5">
      <p className="flex items-center gap-2 font-medium text-threat-ink"><AlertTriangle size={15} />Could not load this view</p>
      <p className="text-ink-2">{error.message}</p>
      {retry && <Button onClick={retry}>Try again</Button>}
    </div>
  );
  return <p role="status" className="flex items-center gap-2 p-5 text-ink-2"><LoaderCircle size={15} className="animate-spin" />Loading</p>;
}

export function Tip({ text, children }: { text: ReactNode; children: ReactNode }) {
  return (
    <T.Root>
      <T.Trigger asChild>{children}</T.Trigger>
      <T.Portal>
        <T.Content sideOffset={6} collisionPadding={10} className="z-50 max-w-72 rounded-sm bg-panel px-3 py-2 text-xs text-ink shadow-lift">{text}</T.Content>
      </T.Portal>
    </T.Root>
  );
}

export function Modal({ open, onOpenChange, title, description, children, footer }:
  { open: boolean; onOpenChange: (open: boolean) => void; title: string; description: ReactNode; children?: ReactNode; footer: ReactNode }) {
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-ink/25 backdrop-blur-[2px]" />
        <D.Content className="fixed top-1/2 left-1/2 z-50 flex max-h-[88vh] w-[min(34rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 flex-col rounded-md bg-panel shadow-lift">
          <div className="flex items-start gap-4 px-6 pt-6">
            <D.Title className="flex-1 text-xl">{title}</D.Title>
            <D.Close aria-label="Close" className={CLOSE}><X size={18} /></D.Close>
          </div>
          <div className="overflow-y-auto px-6 pt-2 pb-6">
            <D.Description asChild><div className="text-ink-2">{description}</div></D.Description>
            {children}
          </div>
          <div className="flex justify-end flex-wrap gap-2 border-t border-line px-6 py-4">{footer}</div>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

export function useNow(interval = 1000) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), interval);
    return () => clearInterval(t);
  }, [interval]);
  return now;
}

export function Since({ iso, until }: { iso: string; until?: string | null }) {
  const now = useNow();
  const end = until ? Date.parse(until) : now;
  return <Mono>{end === null ? "" : duration(end - Date.parse(iso))}</Mono>;
}

export function Tabs<K extends string>({ value, onChange, items, label }: { value: K; onChange: (k: K) => void; items: [K, string][]; label: string }) {
  return (
    <div role="group" aria-label={label} className="flex w-fit max-w-full flex-wrap gap-1 rounded-[13px] bg-line/55 p-1">
      {items.map(([k, text]) => (
        <button key={k} type="button" aria-pressed={k === value} onClick={() => onChange(k)}
          className={clsx("h-8.5 rounded-sm px-3.5 font-medium transition-colors", k === value ? "bg-panel text-ink shadow-soft" : "text-ink-2 hover:text-ink")}>
          {text}
        </button>
      ))}
    </div>
  );
}
