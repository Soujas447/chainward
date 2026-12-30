"use client";

import "@xyflow/react/dist/style.css";
import {
  BaseEdge, Controls, EdgeLabelRenderer, getBezierPath, getSmoothStepPath, Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow, type Edge, type EdgeProps, type Node, type NodeProps,
} from "@xyflow/react";
import clsx from "clsx";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { AGENT_STATES } from "@/lib/format";
import { layout } from "@/lib/graph";
import type { AgentState, DataFlow, Delegation } from "@/lib/types";
import { StateTag } from "./ui";

export interface GraphAgent { id: string; name: string; state: AgentState; last_activity?: string | null }
type AgentNode = Node<{ agent: GraphAgent; dim: boolean; picked: boolean }, "agent">;

/** Only a confirmed compromise is filled solid, so it is the first thing the eye finds. */
const PLATE: Record<AgentState, string> = {
  healthy: "border-calm bg-panel", suspicious: "border-brass bg-brass-pale", exposed: "border-brass border-dashed bg-brass-pale",
  compromised: "border-threat bg-threat text-enamel", suspended: "border-steel border-dashed bg-alt", revoked: "border-threat/60 bg-threat-pale",
};

/** Rings spread from a confirmed compromise. Every other agent has one quiet shoreline. */
const RINGS = ["-inset-3 rounded-[24px] border-threat", "-inset-7 rounded-[38px] border-threat/60", "-inset-12 rounded-[56px] border-threat/35"];

function AgentCard({ data: { agent, dim, picked } }: NodeProps<AgentNode>) {
  const solid = agent.state === "compromised";
  // Highlight once when the backend records activity or a state change, never on first paint.
  const mark = `${agent.last_activity}${agent.state}`;
  const last = useRef(mark);
  const [pulse, setPulse] = useState(0);
  useEffect(() => { if (last.current !== mark) { last.current = mark; setPulse((n) => n + 1); } }, [mark]);
  return (
    <div key={pulse} className={clsx(pulse > 0 && "acted",
      "relative w-56 rounded-[14px] border-2 px-3.5 py-2.5 text-left shadow-soft transition-colors", PLATE[agent.state],
      picked && "outline-3 outline-offset-3 outline-ink", dim && "opacity-35")}>
      {solid ? RINGS.map((r, n) => <span key={r} aria-hidden className={clsx("ripple pointer-events-none absolute border-2", r)} style={{ animationDelay: `${n * 450}ms` }} />)
        : <span aria-hidden className="pointer-events-none absolute -inset-2.5 rounded-[22px] border-[1.5px] border-enamel/70" />}
      <Handle type="target" position={Position.Top} />
      <Handle type="target" id="below" position={Position.Bottom} />
      <span className="flex items-baseline gap-2"><span className={clsx("font-mono text-[13px]", !solid && "text-ink-2")}>{agent.id}</span><span className="truncate text-base leading-5 font-semibold">{agent.name}</span></span>
      <StateTag state={agent.state} bare={solid} className="mt-1 text-[13px]" />
      <Handle type="source" position={Position.Bottom} />
    </div>
  );
}
const nodeTypes = { agent: AgentCard };

type Link = Edge<{ lines: string[]; faint: boolean; open: boolean; color: string }, "link" | "flow">;
/**
 * A delegation drawn as a circuit. The ring is its breaker: closed while authority flows,
 * with a raised arm once the delegation has expired or been revoked.
 * It sits by the child because sibling circuits share a trunk and would overlap at the midpoint.
 */
function LinkEdge(p: EdgeProps<Link>) {
  const [path] = getSmoothStepPath({ ...p, borderRadius: 16 });
  const { lines, faint, open, color } = p.data!;
  const [dx, dy] = p.targetPosition === Position.Bottom ? [0, 32] : [0, -32];
  const shift = p.targetPosition === Position.Bottom ? "translate(11px, -50%)" : "translate(11px, calc(-100% + 15px))";
  const x = p.targetX + dx, y = p.targetY + dy;
  return (
    <>
      <BaseEdge path={path} style={p.style} markerEnd={p.markerEnd} />
      <g opacity={faint ? 0.25 : 1} data-breaker={open ? "open" : "closed"}>
        <circle cx={x} cy={y} r={open ? 6 : 5} fill="var(--color-enamel)" stroke={color} strokeWidth={3} />
        {open && <path d={`M${x - 3} ${y + 3}L${x + 11} ${y - 12}`} stroke={color} strokeWidth={2} strokeLinecap="round" />}
      </g>
      {lines.length > 0 && <EdgeLabelRenderer>
        <div className={clsx("pointer-events-none absolute bg-mimic px-0.5 font-mono text-[11px] leading-[13px] text-ink-2", faint && "opacity-35")}
          style={{ transform: `translate(${x}px, ${y}px) ${shift}` }}>{lines.map((l) => <div key={l}>{l}</div>)}</div>
      </EdgeLabelRenderer>}
    </>
  );
}
/** Influence that went through data: one agent wrote it, another read it. No authority passed, so there is no breaker. */
function FlowEdge(p: EdgeProps<Link>) {
  // Between neighbours it hangs just below both cards, clear of the delegations further down.
  const side = Math.sign(p.targetX - p.sourceX) * 80, from = p.sourceX + side, to = p.targetX - side, low = p.sourceY + 36;
  const [path, x, y] = p.sourceY === p.targetY ? [`M${from} ${p.sourceY}C${from} ${low} ${to} ${low} ${to} ${p.targetY + 3}`, (from + to) / 2, p.sourceY + 27] : getBezierPath(p);
  return (
    <>
      <BaseEdge path={path} style={p.style} markerEnd={p.markerEnd} />
      <EdgeLabelRenderer><div data-flow className={clsx("pointer-events-none absolute rounded-sm bg-brass-pale px-2 py-0.5 text-center text-xs text-ink", p.data!.faint && "opacity-35")}
        style={{ transform: `translate(-50%, -50%) translate(${x}px, ${y}px)` }}>{p.data!.lines[0]}</div></EdgeLabelRenderer>
    </>
  );
}
const edgeTypes = { link: LinkEdge, flow: FlowEdge };

const FIT = { padding: "36px", maxZoom: 1.15 } as const;
const BAD = new Set<AgentState>(["compromised", "suspicious", "revoked"]);

function Canvas({ agents, delegations, selected, onSelect, highlight, dimmed, labels, history, exposedEdges, flows, interactive = true, wheel = false }: TopologyProps) {
  const flow = useReactFlow();
  const ids = agents.map((a) => a.id).join();
  const positions = useMemo(() => layout(agents.map((a) => a.id), delegations),
    // Positions depend on which agents and links exist, not on their state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [ids, delegations.map((d) => d.id).join()]);
  const byId = Object.fromEntries(agents.map((a) => [a.id, a]));
  const faded = (id: string) => (highlight ? !highlight.has(id) : false) || !!dimmed?.has(id);

  const nodes: AgentNode[] = agents.map((agent) => ({
    id: agent.id, type: "agent", position: positions[agent.id], draggable: false, connectable: false, selectable: !!onSelect, focusable: !!onSelect,
    ariaLabel: `${agent.id} ${agent.name}, ${AGENT_STATES[agent.state].label}`,
    data: { agent, dim: faded(agent.id), picked: selected === agent.id },
  }));
  const edges: Link[] = (history ? delegations : current(delegations)).map((d) => {
    const historic = isHistoric(d), ended = d.state !== "active";
    const hot = !historic && (exposedEdges ? exposedEdges.has(d.id) : BAD.has(byId[d.parent_id]?.state));
    const sameRow = positions[d.parent_id]?.y === positions[d.child_id]?.y;
    const stroke = hot ? "var(--color-threat)" : ended ? "var(--color-steel)" : "var(--color-calm)";
    const faint = faded(d.parent_id) || faded(d.child_id);
    return {
      id: d.id, source: d.parent_id, target: d.child_id, targetHandle: sameRow ? "below" : undefined, type: "link", focusable: false, selectable: false,
      style: { stroke, strokeWidth: ended ? 2 : 3, strokeDasharray: ended ? "6 5" : undefined, strokeOpacity: faint ? 0.2 : 1 },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 13, height: 13, markerUnits: "userSpaceOnUse" },
      data: { lines: [...(labels ? d.scopes : []), ...(labels && ended ? [d.state] : [])], faint, open: ended, color: stroke },
    };
  });

  for (const f of flows ?? []) if (byId[f.writer] && byId[f.reader]) {
    const faint = faded(f.writer) || faded(f.reader);
    edges.push({
      id: f.id, source: f.writer, target: f.reader, targetHandle: "below", type: "flow", focusable: false, selectable: false,
      style: { stroke: "var(--color-brass)", strokeWidth: 3, strokeDasharray: "2 7", strokeLinecap: "round", strokeOpacity: faint ? 0.2 : 1 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "var(--color-brass)", width: 13, height: 13, markerUnits: "userSpaceOnUse" },
      data: { lines: ["Read its data"], faint, open: false, color: "var(--color-brass)" },
    });
  }

  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(() => void flow.fitView(FIT));
    observer.observe(box.current);
    return () => observer.disconnect();
  }, [flow, ids]);

  return (
    <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} fitView fitViewOptions={FIT} minZoom={0.3} maxZoom={1.8}
      nodesDraggable={false} nodesConnectable={false} deleteKeyCode={null} zoomOnScroll={wheel} preventScrolling={wheel} panOnDrag={interactive}
      zoomOnDoubleClick={false} ref={box}
      onNodeClick={(_, n) => onSelect?.(n.id)} onPaneClick={() => onSelect?.(null)}>
      {interactive && <Controls showInteractive={false} position="bottom-right" />}
    </ReactFlow>
  );
}

/** Ended before this run began, so it is background rather than something containment did. */
export const isHistoric = (d: Delegation) =>
  d.state === "expired" || (d.state === "revoked" && Date.parse(d.expires_at) < Date.now());

/** What to draw by default: not background, and not an ended delegation that has since been signed again. */
export function current(delegations: Delegation[]) {
  const live = new Set(delegations.filter((d) => d.state === "active").map((d) => `${d.parent_id} ${d.child_id}`));
  return delegations.filter((d) => d.state === "active" || (!isHistoric(d) && !live.has(`${d.parent_id} ${d.child_id}`)));
}

export interface TopologyProps {
  agents: GraphAgent[]; delegations: Delegation[]; selected?: string | null; onSelect?: (id: string | null) => void;
  highlight?: Set<string> | null; dimmed?: Set<string>; labels?: boolean; history?: boolean; exposedEdges?: Set<string>; flows?: DataFlow[]; interactive?: boolean; wheel?: boolean;
}
const NARROW = "(max-width: 639px)";
const watch = (done: () => void) => { const m = window.matchMedia(NARROW); m.addEventListener("change", done); return () => m.removeEventListener("change", done); };

/** On a phone the map would shrink until nobody could read it, so the same agents become a list, indented by who gave them authority. */
function AgentList({ agents, delegations, selected, onSelect, flows }: TopologyProps) {
  const live = current(delegations);
  const depth = (id: string, seen: string[] = []): number => Math.max(0, ...live.filter((d) => d.child_id === id && !seen.includes(d.parent_id)).map((d) => 1 + depth(d.parent_id, [...seen, id])));
  return (
    <ul className="h-full space-y-2.5 overflow-y-auto p-4">{agents.map((a) => {
      const from = [...new Set(live.filter((d) => d.child_id === a.id && d.state === "active").map((d) => d.parent_id))];
      const read = [...new Set((flows ?? []).filter((f) => f.reader === a.id).map((f) => f.writer))];
      return <li key={a.id} style={{ paddingLeft: Math.min(depth(a.id), 3) * 18 }}><button type="button" aria-pressed={selected === a.id} onClick={() => onSelect?.(a.id)} className={clsx("block w-full rounded-[14px] border-2 px-3.5 py-2.5 text-left", PLATE[a.state], selected === a.id && "outline-3 outline-offset-2 outline-ink")}>
        <span className="flex items-baseline gap-2"><span className="font-mono text-[13px]">{a.id}</span><span className="text-base font-semibold">{a.name}</span></span>
        <span className="flex flex-wrap items-center justify-between gap-x-3"><StateTag state={a.state} bare={a.state === "compromised"} />{from.length > 0 && <span className={clsx("text-xs", a.state !== "compromised" && "text-ink-2")}>Authority from {from.join(", ")}</span>}{read.length > 0 && <span className="text-xs text-ink-2">Read data from {read.join(", ")}</span>}</span></button></li>;
    })}</ul>
  );
}

export function Topology(props: TopologyProps) {
  const narrow = useSyncExternalStore(watch, () => window.matchMedia(NARROW).matches, () => false);
  if (narrow) return <div data-topology className="sea h-full min-h-0 w-full"><AgentList {...props} /></div>;
  return (
    <div data-topology className="sea h-full min-h-0 w-full" onKeyDown={(e) => {
      const id = (e.target as HTMLElement).closest(".react-flow__node")?.getAttribute("data-id");
      if (id && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); props.onSelect?.(id); }
    }}>
      <ReactFlowProvider><Canvas {...props} /></ReactFlowProvider>
    </div>
  );
}

/** Lists only what is on screen. */
export function Legend({ states, ended, data }: { states: AgentState[]; ended: boolean; data?: boolean }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
      {(Object.keys(AGENT_STATES) as AgentState[]).filter((s) => states.includes(s)).map((s) => <StateTag key={s} state={s} />)}
      <span className="flex items-center gap-1.5"><svg width="10" height="10" aria-hidden><circle cx="5" cy="5" r="3.5" fill="var(--color-enamel)" stroke="var(--color-calm)" strokeWidth="2.5" /></svg>Delegation live</span>
      {ended && <span className="flex items-center gap-1.5"><svg width="16" height="14" aria-hidden><circle cx="6" cy="8" r="4.5" fill="var(--color-enamel)" stroke="var(--color-steel)" strokeWidth="1.75" /><path d="M2 12 13 1" stroke="var(--color-steel)" strokeWidth="2" strokeLinecap="round" /></svg>Delegation ended</span>}
      {data && <span className="flex items-center gap-1.5"><svg width="22" height="6" aria-hidden><path d="M2 3H20" stroke="var(--color-brass)" strokeWidth="3" strokeDasharray="1 6" strokeLinecap="round" /></svg>Read its data</span>}
    </div>
  );
}
