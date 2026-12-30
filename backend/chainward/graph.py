"""Time-aware analysis of how influence spreads. Pure functions: no database, no side effects.

It can travel two ways: down a delegation, and through data that one agent wrote and another read.
"""
import heapq
from collections import deque
from dataclasses import dataclass
from datetime import datetime

import networkx as nx

MAX_PATHS = 200        # paths listed for people to read; never limits who counts as exposed
MAX_PATH_LENGTH = 32


@dataclass(frozen=True)
class Edge:
    id: str
    parent: str
    child: str
    scopes: frozenset[str]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    @property
    def ended_at(self) -> datetime:
        return min(self.expires_at, self.revoked_at) if self.revoked_at else self.expires_at

    def live_at(self, t: datetime) -> bool:
        return self.created_at <= t < self.ended_at

    def carry(self, t: datetime) -> datetime | None:
        """When influence that reached the parent at t arrives at the child, or None if it cannot."""
        start = max(t, self.created_at)
        return start if start < self.ended_at else None


@dataclass(frozen=True)
class Flow:
    """One agent (child) read rows that another (parent) wrote. No authority passes, but instructions hidden in the rows can."""
    id: str                                # the audit event of the read
    parent: str
    child: str
    resource: str
    written_at: datetime                   # the newest of the rows that were read
    read_at: datetime
    scopes: frozenset[str] = frozenset()

    def live_at(self, t: datetime) -> bool:
        return False                       # it happened once; there is nothing left to revoke

    def carry(self, t: datetime) -> datetime | None:
        return self.read_at if t <= self.written_at else None


@dataclass
class Exposure:
    exposed_at: dict[str, datetime]        # agent -> earliest moment it could have been influenced
    depth: dict[str, int]                  # agent -> fewest hops from the root
    edges: list[Edge | Flow]               # delegations and reads able to carry influence
    excluded: list[tuple[Edge | Flow, str]]  # those leaving an affected agent that could not
    paths: list[list[Edge]]                # time-respecting simple paths from the root, at least one per agent
    truncated: bool                        # True when more paths exist than are listed
    inherited: dict[str, set[str]]         # agent -> scopes traceable back to the root


def _arrivals(edges: list[Edge | Flow], root: str, window_start: datetime, at: datetime) -> tuple[dict[str, datetime], dict[str, Edge | Flow]]:
    """Earliest-arrival search: when influence could first reach each agent, and over which edge. O(E log E)."""
    out: dict[str, list[Edge | Flow]] = {}
    for e in edges:
        out.setdefault(e.parent, []).append(e)
    arrival, via = {root: window_start}, {}
    heap = [(window_start, root)]
    while heap:
        t, agent = heapq.heappop(heap)
        if t > arrival[agent]:
            continue
        for e in out.get(agent, []):
            start = e.carry(t)
            if start is not None and start <= at and (e.child not in arrival or start < arrival[e.child]):
                arrival[e.child], via[e.child] = start, e
                heapq.heappush(heap, (start, e.child))
    return arrival, via


def exposure(edges: list[Edge | Flow], root: str, window_start: datetime, at: datetime) -> Exposure:
    """Time-aware reachability from the root.

    Influence can cross an edge only while the edge is alive AND after it has reached the parent.
    A path whose first hop starts after its second hop ended is therefore not a path at all,
    which plain descendant traversal gets wrong. Data carries influence only if it was written after
    the writer was reached; the reader is reached at the moment of reading.
    """
    arrival, via = _arrivals(edges, root, window_start, at)
    usable, excluded = [], []
    for e in edges:
        if e.parent not in arrival:
            continue
        reached = arrival[e.parent]
        if (start := e.carry(reached)) is not None and start <= at:
            usable.append(e)
        elif isinstance(e, Flow):
            excluded.append((e, f"{e.child} read data from {e.parent} in {e.resource}, but it was written before {e.parent} could have been influenced."))
        elif e.created_at > at:
            excluded.append((e, "Created after the time of analysis."))
        elif e.revoked_at and e.revoked_at <= e.expires_at:
            excluded.append((e, f"Revoked {e.revoked_at:%d %b %Y %H:%M} UTC, before {e.parent} could have been influenced."))
        else:
            excluded.append((e, f"Expired {e.expires_at:%d %b %Y %H:%M} UTC, before {e.parent} could have been influenced."))

    # Reading the same agent's data again reaches nobody new, so keep the earliest read of each kind.
    first: dict[tuple, Flow] = {}
    for f in sorted((e for e in usable if isinstance(e, Flow)), key=lambda f: f.read_at):
        first.setdefault((f.parent, f.child, f.resource), f)
    usable = [e for e in usable if isinstance(e, Edge)] + list(first.values())

    g = nx.MultiDiGraph()
    g.add_node(root)
    g.add_edges_from((e.parent, e.child) for e in usable)
    depth = dict(nx.single_source_shortest_path_length(g, root))

    # A scope is inherited exactly where it arrives over edges that all carry it.
    inherited: dict[str, set[str]] = {a: set() for a in arrival if a != root}
    for scope in set().union(*(e.scopes for e in usable)) if usable else ():
        for agent in _arrivals([e for e in usable if scope in e.scopes], root, window_start, at)[0]:
            if agent != root:
                inherited[agent].add(scope)

    paths, truncated = _paths(usable, root, window_start)
    listed = {p[-1].child for p in paths}
    for agent in arrival:
        if agent != root and agent not in listed:
            trail = [via[agent]]
            while trail[0].parent != root:
                trail.insert(0, via[trail[0].parent])
            paths.append(trail)
    return Exposure(arrival, depth, usable, excluded, paths, truncated, inherited)


def _paths(usable: list[Edge], root: str, window_start: datetime) -> tuple[list[list[Edge]], bool]:
    """Breadth-first listing of simple, time-respecting paths, bounded because their number can be exponential."""
    by_parent: dict[str, list[Edge]] = {}
    for e in usable:
        by_parent.setdefault(e.parent, []).append(e)
    paths: list[list[Edge]] = []
    queue: deque[tuple[datetime, list[Edge]]] = deque([(window_start, [])])
    while queue:
        t, trail = queue.popleft()
        seen = {root, *(e.child for e in trail)}
        for e in by_parent.get(trail[-1].child if trail else root, []):
            start = e.carry(t)
            if e.child in seen or start is None:
                continue
            if len(paths) >= MAX_PATHS or len(trail) >= MAX_PATH_LENGTH:
                return paths, True
            step = [*trail, e]
            paths.append(step)
            queue.append((start, step))
    return paths, False


def live_depth(edges: list[Edge], agent: str, at: datetime) -> int:
    """Longest live chain that ends at `agent` (0 for an agent nobody delegates to)."""
    g = nx.DiGraph()
    g.add_node(agent)
    g.add_edges_from((e.parent, e.child) for e in edges if e.live_at(at))
    g = g.subgraph(nx.ancestors(g, agent) | {agent})
    # The gateway refuses delegation to an ancestor, so this is acyclic. If that ever failed, report the most restrictive depth.
    return nx.dag_longest_path_length(g) if nx.is_directed_acyclic_graph(g) else len(g)


def live_holders(edges: list[Edge], direct: dict[str, set[str]], enabled: set[str], at: datetime) -> dict[str, dict[str, list[str]]]:
    """agent -> scope -> sources ("direct" or delegation IDs).

    Spreads each scope outward from agents that hold it directly, across live edges that carry it and
    leave an enabled agent. Two agents delegating to each other therefore cannot keep a scope alive.
    """
    out: dict[str, list[Edge]] = {}
    for e in edges:
        if e.live_at(at) and e.parent in enabled:
            out.setdefault(e.parent, []).append(e)
    held = {a: {s: ["direct"] for s in scopes} for a, scopes in direct.items()}
    queue = deque((a, s) for a, scopes in direct.items() for s in scopes)
    while queue:
        agent, scope = queue.popleft()
        for e in out.get(agent, []):
            if scope in e.scopes:
                target = held.setdefault(e.child, {})
                if scope not in target:
                    queue.append((e.child, scope))
                target.setdefault(scope, []).append(e.id)
    return held


def live_ancestors(edges: list[Edge], agent: str, at: datetime) -> set[str]:
    g = nx.DiGraph()
    g.add_node(agent)
    g.add_edges_from((e.parent, e.child) for e in edges if e.live_at(at))
    return nx.ancestors(g, agent)
