"use client";

import clsx from "clsx";
import { Archive, Bot, ChevronDown, Ellipsis, FileSliders, LogOut, Network, Play, Settings2, ShieldAlert, Unlink2, UserRound, Waypoints } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { DropdownMenu as M, Tooltip as T } from "radix-ui";
import { useEffect, type ReactNode } from "react";
import { Toaster } from "sonner";
import { mutate } from "swr";
import { request, useAction, useApi, useLiveUpdates } from "@/lib/api";
import { sentence } from "@/lib/format";
import { SessionContext, useSession } from "@/lib/session";
import type { Health, Me, Overview } from "@/lib/types";
import { Entry } from "./entry";
import { GuideProvider, useGuide } from "./guide";
import { Logo } from "./logo";
import { Loading } from "./ui";

const MAIN = [
  { href: "/", label: "Live map", icon: Waypoints }, { href: "/cascade", label: "Respond", icon: Unlink2 },
  { href: "/evidence", label: "Evidence", icon: Archive }, { href: "/missions", label: "Missions", icon: Bot },
];
const MORE = [
  { href: "/network", label: "Agents", icon: Network }, { href: "/incidents", label: "Incidents", icon: ShieldAlert },
  { href: "/policies", label: "Policies", icon: FileSliders }, { href: "/settings", label: "Settings", icon: Settings2 },
];
/** One sentence under each title, for someone who arrives without the background. */
const ABOUT: Record<string, string> = {
  "/evidence": "Everything that happened, in a signed log that shows if anyone changed it.",
  "/missions": "Give a real language model control of an agent, attack it, and watch what the gateway lets it do.",
  "/network": "Who the agents are, what each may do, and who gave it that authority.",
  "/incidents": "Every time an agent was caught or reported, and how it ended.",
  "/policies": "What each kind of agent may do. The gateway reads these rules on every request.",
  "/settings": "Your workspace, its members, and exactly what is real and what is simulated.",
};
const ITEM = "flex cursor-pointer items-center gap-2.5 rounded-sm px-3 py-2.5 outline-none data-highlighted:bg-alt";

function Frame({ children }: { children: ReactNode }) {
  const path = usePathname();
  const connected = useLiveUpdates();
  const { data: health, error } = useApi<Health>("/health");
  const { data: overview } = useApi<Overview>("/overview");
  const { me } = useSession();
  const { run } = useAction();
  const leave = () => run("leave", async () => { await request("/auth/logout", { method: "POST" }); await mutate(() => true, undefined, { revalidate: false }); await mutate("/auth/me"); });
  const guide = useGuide();
  const page = [...MAIN, ...MORE].find((n) => (n.href === "/" ? path === "/" : path.startsWith(n.href)));
  const detail = path.split("/")[2];
  const extra = MORE.find((n) => n === page);
  const live = overview?.active_incidents ?? 0;
  const name = detail ?? page?.label ?? "Not found";
  useEffect(() => { document.title = `${live ? `(${live}) ` : ""}${name} · CHAINWARD`; }, [live, name]);
  // These two pages open with their own headline.
  const titled = page?.href !== "/" && page?.href !== "/cascade";

  return (
    <div className="flex h-full flex-col">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-brass focus:p-2 focus:text-ink">Skip to content</a>
      <header className="flex h-16 shrink-0 items-center gap-2 bg-night px-4 text-enamel xl:px-8">
        <Link href="/" className="mr-6 flex items-center gap-2.5 text-[17px] font-semibold tracking-[0.04em] max-lg:mr-auto"><Logo />CHAINWARD</Link>
        <nav aria-label="Main" className="flex items-center gap-1 max-lg:hidden">
          {MAIN.map(({ href, label }) => (
            <Link key={href} href={href} aria-current={page?.href === href ? "page" : undefined} className={clsx("flex h-10 items-center gap-2 rounded-sm px-4 font-medium transition-colors", page?.href === href ? "bg-enamel text-ink" : "text-enamel/85 hover:bg-enamel/12 hover:text-enamel")}>
              {label}{href === "/cascade" && live > 0 && <span className="grid h-5 min-w-5 place-items-center rounded-full bg-threat px-1.5 text-xs font-semibold text-enamel">{live}<span className="sr-only"> active incidents</span></span>}
            </Link>
          ))}
          <Menu label={extra?.label ?? "More"} on={!!extra}>{MORE.map((n) => <NavItem key={n.href} {...n} />)}</Menu>
        </nav>
        <div className="ml-auto flex items-center gap-4 whitespace-nowrap max-lg:ml-0">
          {error ? <span role="status" className="rounded-full bg-threat px-3 py-1 text-xs font-medium">Control plane offline</span>
            : !connected ? <span className="text-xs text-brass-pale max-sm:hidden">Reconnecting</span>
            : health && health.status !== "ok" ? <span role="status" className="rounded-full bg-threat px-3 py-1 text-xs font-medium">Degraded</span>
            : <Link href="/settings" className="rounded-full border border-enamel/40 px-3 py-1 text-xs hover:bg-enamel/12 max-sm:hidden">{health?.environment}</Link>}
          <Menu label={<><UserRound size={16} aria-hidden /><span className="max-w-32 truncate max-md:sr-only">{me?.username}</span></>}>
            <p className="px-3 pt-1.5 pb-1 text-xs text-ink-2">{sentence(me?.role ?? "")}</p>
            <M.Item onSelect={guide.start} className={ITEM}><Play size={16} className="text-ink-2" />Start guided demonstration</M.Item>
            <M.Item onSelect={leave} className={ITEM}><LogOut size={16} className="text-ink-2" />Sign out</M.Item>
          </Menu>
        </div>
      </header>
      <main id="main" className="min-h-0 flex-1 overflow-y-auto">
        {titled && <div className="px-5 pt-7 pb-4 xl:px-8">
          {detail && page && <nav aria-label="Breadcrumb"><Link href={page.href} className="text-ink-2 hover:text-ink">{page.label}</Link></nav>}
          <h1 className="text-[32px] leading-10">{detail ?? (page?.label === "Evidence" ? "Evidence vault" : page?.label) ?? "Not found"}</h1>{!detail && page && <p className="mt-0.5 text-base text-ink-2">{ABOUT[page.href]}</p>}</div>}
        {children}
      </main>
      <nav aria-label="Main" className="grid shrink-0 grid-cols-5 border-t border-line bg-panel pb-[env(safe-area-inset-bottom)] lg:hidden">
        {MAIN.map(({ href, label, icon: Icon }) => (
          <Link key={href} href={href} aria-current={page?.href === href ? "page" : undefined} className={clsx(TAB, page?.href === href ? "bg-alt font-medium text-harbour" : "text-ink-2")}>
            <Icon size={20} aria-hidden />{label}{href === "/cascade" && live > 0 && <span className="absolute top-1.5 left-1/2 ml-2 grid h-4.5 min-w-4.5 place-items-center rounded-full bg-threat px-1 text-xs leading-none font-semibold text-enamel">{live}<span className="sr-only"> active incidents</span></span>}
          </Link>
        ))}
        <M.Root><M.Trigger className={clsx(TAB, extra ? "bg-alt font-medium text-harbour" : "text-ink-2")}><Ellipsis size={20} aria-hidden />{extra?.label ?? "More"}</M.Trigger>
          <M.Portal><M.Content align="end" sideOffset={8} className={SHEET}>{MORE.map((n) => <NavItem key={n.href} {...n} />)}</M.Content></M.Portal></M.Root>
      </nav>
    </div>
  );
}

const TAB = "relative flex h-15 flex-col items-center justify-center gap-0.5 text-[13px]";
const SHEET = "z-50 min-w-60 rounded-[14px] bg-panel p-1.5 shadow-lift";
function Menu({ label, on, children }: { label: ReactNode; on?: boolean; children: ReactNode }) {
  return (
    <M.Root>
      <M.Trigger className={clsx("flex h-10 items-center gap-2 rounded-sm px-4 font-medium transition-colors", on ? "bg-enamel text-ink" : "text-enamel/85 hover:bg-enamel/12 hover:text-enamel")}>{label}<ChevronDown size={15} aria-hidden /></M.Trigger>
      <M.Portal><M.Content align="end" sideOffset={8} className={SHEET}>{children}</M.Content></M.Portal>
    </M.Root>
  );
}
const NavItem = ({ href, label, icon: Icon }: (typeof MAIN)[number]) =>
  <M.Item asChild className={ITEM}><Link href={href}><Icon size={16} className="text-ink-2" aria-hidden />{label}</Link></M.Item>;

function Gate({ children }: { children: ReactNode }) {
  const { data: me, error, mutate: again } = useApi<Me | null>("/auth/me");
  if (me === undefined) return <Loading error={error} retry={() => again()} />;
  if (!me) return <Entry />;
  // The key drops all page state when the workspace changes.
  return <SessionContext value={me}><GuideProvider key={me.workspace}><Frame>{children}</Frame></GuideProvider></SessionContext>;
}

export function Shell({ children }: { children: ReactNode }) {
  return (
    <T.Provider delayDuration={250}>
      <div className="flex h-dvh flex-col"><Gate>{children}</Gate></div>
      <Toaster position="bottom-right" offset={{ bottom: 120, right: 64 }} theme="light" toastOptions={{ style: { background: "var(--color-panel)", border: "0", boxShadow: "var(--shadow-lift)", color: "var(--color-ink)", borderRadius: 14, fontSize: 14, fontFamily: "var(--font-sans)" } }} />
    </T.Provider>
  );
}
