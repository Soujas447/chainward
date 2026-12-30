from datetime import datetime, timedelta, timezone

from chainward.graph import Edge, Flow, exposure, live_depth, live_holders

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def h(n):
    return T0 + timedelta(hours=n)


def edge(id, parent, child, start=-10, end=10, revoked=None, scopes=("s",)):
    return Edge(id, parent, child, frozenset(scopes), h(start), h(end), None if revoked is None else h(revoked))


def run(*edges, at=1):
    return exposure(list(edges), "R", T0, h(at))


def test_direct_and_multi_hop_descendants():
    x = run(edge("1", "R", "B"), edge("2", "B", "C"), edge("3", "C", "D"))
    assert x.depth == {"R": 0, "B": 1, "C": 2, "D": 3}


def test_ancestors_and_siblings_are_not_exposed():
    assert set(run(edge("1", "TOP", "R"), edge("2", "TOP", "SIB"), edge("3", "R", "B")).exposed_at) == {"R", "B"}


def test_multiple_paths_to_a_shared_descendant():
    x = run(edge("1", "R", "B"), edge("2", "R", "C"), edge("3", "B", "D"), edge("4", "C", "D"))
    assert sorted([e.id for e in p] for p in x.paths if p[-1].child == "D") == [["1", "3"], ["2", "4"]]
    assert x.depth["D"] == 2


def test_parallel_edges_between_the_same_agents_are_separate_paths():
    x = run(edge("1", "R", "B", scopes=("a",)), edge("2", "R", "B", scopes=("b",)))
    assert len(x.paths) == 2 and x.inherited["B"] == {"a", "b"}


def test_edge_expired_before_the_window_is_excluded_with_a_reason():
    x = run(edge("1", "R", "B", end=-1))
    assert "B" not in x.exposed_at and "Expired" in x.excluded[0][1]


def test_edge_revoked_before_the_window_is_excluded_with_a_reason():
    x = run(edge("1", "R", "B", revoked=-1))
    assert "B" not in x.exposed_at and "Revoked" in x.excluded[0][1]


def test_edge_revoked_inside_the_window_still_exposes():
    assert "B" in run(edge("1", "R", "B", revoked=0.5)).exposed_at


def test_paths_must_respect_time_order():
    # B stopped delegating to C at 1h, but the root only reached B at 2h.
    x = run(edge("1", "R", "B", start=2), edge("2", "B", "C", end=1), at=5)
    assert set(x.exposed_at) == {"R", "B"}


def test_later_but_open_route_is_used_when_the_early_one_is_closed():
    x = run(edge("1", "R", "C", start=3), edge("2", "R", "B"), edge("3", "B", "C", start=2), at=5)
    assert x.exposed_at["C"] == h(2)


def test_cycles_terminate():
    x = run(edge("1", "R", "B"), edge("2", "B", "C"), edge("3", "C", "B"), edge("4", "C", "R"))
    assert set(x.exposed_at) == {"R", "B", "C"}


def test_inherited_permissions_narrow_along_the_chain():
    x = run(edge("1", "R", "B", scopes=("a", "b")), edge("2", "B", "C", scopes=("b", "z")))
    assert x.inherited == {"B": {"a", "b"}, "C": {"b"}}


def test_live_depth_ignores_ended_edges():
    edges = [edge("1", "R", "B"), edge("2", "B", "C"), edge("3", "X", "R", end=-1)]
    assert live_depth(edges, "C", T0) == 2


def test_dense_graph_never_under_reports_exposure():
    # 8 layers of 4 agents, fully connected: 4^8 paths. Listing is capped; exposure and scopes must not be.
    layers = [["R"], *[[f"L{d}N{i}" for i in range(4)] for d in range(8)]]
    edges = [edge(f"{p}-{c}", p, c, scopes=("a", "b") if c.endswith("0") else ("a",))
             for up, down in zip(layers, layers[1:]) for p in up for c in down]
    x = run(*edges)
    everyone = {a for layer in layers[1:] for a in layer}
    assert set(x.exposed_at) == everyone | {"R"} and x.truncated
    assert {p[-1].child for p in x.paths} == everyone
    assert x.inherited["L7N0"] == {"a", "b"} and x.inherited["L7N1"] == {"a"}
    assert live_depth(edges, "L7N0", T0) == 8


def test_long_chain_does_not_exhaust_the_stack():
    x = run(*[edge(str(i), "R" if i == 0 else f"N{i}", f"N{i + 1}") for i in range(3000)])
    assert len(x.exposed_at) == 3001 and x.depth["N3000"] == 3000 and x.inherited["N3000"] == {"s"}


def test_mutual_delegation_cannot_keep_a_scope_alive():
    loop = [edge("1", "R", "B"), edge("2", "B", "C"), edge("3", "C", "B")]
    everyone = {"R", "B", "C"}
    assert "s" in live_holders(loop, {"R": {"s"}}, everyone, T0)["C"]
    assert live_holders(loop, {"R": {"s"}}, everyone - {"R"}, T0) == {"R": {"s": ["direct"]}}


# ------------------------------------------------------------------ influence through data

def flow(id, writer, reader, written, read, resource="DB"):
    return Flow(id, writer, reader, resource, h(written), h(read))


def test_reading_what_an_affected_agent_wrote_exposes_the_reader():
    x = run(flow("1", "R", "B", .1, .2))
    assert x.exposed_at["B"] == h(.2) and x.paths[0][0].resource == "DB" and x.inherited["B"] == set()


def test_data_written_before_the_writer_was_reached_is_harmless():
    x = run(edge("1", "R", "B", start=.5), flow("2", "B", "C", .4, .9), flow("3", "R", "D", -.1, .9))
    assert set(x.exposed_at) == {"R", "B"} and {f.id for f, _ in x.excluded} == {"2", "3"}


def test_influence_alternates_between_delegations_and_data():
    x = run(flow("1", "R", "B", .1, .2), edge("2", "B", "C", start=.3), flow("3", "C", "D", .4, .5))
    assert set(x.exposed_at) == {"R", "B", "C", "D"} and x.depth["D"] == 3


def test_a_delegation_that_ended_before_the_reading_does_not_carry_it():
    assert "C" not in run(flow("1", "R", "B", .1, .6), edge("2", "B", "C", end=.5)).exposed_at


def test_an_earlier_harmless_read_does_not_hide_a_later_one():
    assert run(flow("1", "R", "B", -.5, -.4), flow("2", "R", "B", .1, .3), flow("3", "R", "B", .1, .9)).exposed_at["B"] == h(.3)
