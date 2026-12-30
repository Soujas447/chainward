import type { Delegation } from "./types";

type Link = Pick<Delegation, "parent_id" | "child_id">;

/** Every agent reachable from `start`, following delegations down or up. */
export function reach(edges: Link[], start: string, direction: "down" | "up"): Set<string> {
  const seen = new Set<string>();
  const queue = [start];
  while (queue.length) {
    const at = queue.shift()!;
    for (const e of edges) {
      const [from, to] = direction === "down" ? [e.parent_id, e.child_id] : [e.child_id, e.parent_id];
      if (from === at && to !== start && !seen.has(to)) { seen.add(to); queue.push(to); }
    }
  }
  return seen;
}

export const COLUMN = 252;
export const ROW = 168;

/**
 * Layered layout. Uses every recorded edge, live or not, so nodes keep their place when
 * containment removes delegations and the operator can compare before and after.
 */
export function layout(ids: string[], edges: Link[]): Record<string, { x: number; y: number }> {
  const children = new Set(edges.map((e) => e.child_id));
  const level: Record<string, number> = {};
  let frontier = ids.filter((id) => !children.has(id));
  if (!frontier.length) frontier = ids.slice(0, 1);
  for (let depth = 0; frontier.length; depth++) {
    for (const id of frontier) level[id] = depth;
    frontier = [...new Set(edges.filter((e) => frontier.includes(e.parent_id) && level[e.child_id] === undefined).map((e) => e.child_id))];
  }
  for (const id of ids) level[id] ??= 0;

  const position: Record<string, { x: number; y: number }> = {};
  for (let depth = 0; depth <= Math.max(0, ...Object.values(level)); depth++) {
    const row = ids.filter((id) => level[id] === depth).map((id) => {
      const above = edges.filter((e) => e.child_id === id && level[e.parent_id] === depth - 1).map((e) => position[e.parent_id].x);
      return { id, want: above.length ? above.reduce((a, b) => a + b, 0) / above.length : 0 };
    }).sort((a, b) => a.want - b.want || a.id.localeCompare(b.id));
    // Centre each run of siblings under its parent, then push right only where runs would collide.
    let cursor = -Infinity;
    for (let i = 0; i < row.length;) {
      let j = i;
      while (j < row.length && row[j].want === row[i].want) j++;
      const start = Math.max(cursor, row[i].want - ((j - i - 1) * COLUMN) / 2);
      for (let k = i; k < j; k++) position[row[k].id] = { x: start + (k - i) * COLUMN, y: depth * ROW };
      cursor = start + (j - i) * COLUMN;
      i = j;
    }
  }
  return position;
}
