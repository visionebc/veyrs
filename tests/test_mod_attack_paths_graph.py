"""Attack-graph algorithms (pure): Dijkstra, Yen's k-shortest, chokepoints, Brandes."""
from __future__ import annotations

import itertools
import math
import random

from veyrs.features.attack_paths.graph import (
    Graph, brandes_betweenness, chokepoints, k_shortest_paths, path_counts, shortest_path, weakest,
)


def _g(edges, nodes=None):  # noqa: ANN001, ANN202
    g = Graph()
    for n in nodes or sorted({x for e in edges for x in e[:2]}):
        g.add_node(n, label=n)
    for src, dst, p, *rest in edges:
        g.add_edge(src, dst, rest[0] if rest else "exploits", p=p, confidence="confirmed")
    return g


def _all_simple_paths(g, s, t, max_hops):  # noqa: ANN001, ANN202
    out = []

    def walk(node, nodes, edges):  # noqa: ANN001, ANN202
        if node == t:
            out.append((list(nodes), list(edges)))
            return
        if len(edges) >= max_hops:
            return
        for e in g.traversable_out(node):
            if e.dst not in nodes:
                walk(e.dst, nodes + [e.dst], edges + [e.id])

    walk(s, [s], [])
    return sorted((sum(g.edges[e].weight for e in edges), nodes) for nodes, edges in out)


def test_shortest_path_is_the_most_likely_one():
    g = _g([("s", "a", 0.9), ("a", "t", 0.9), ("s", "t", 0.5), ("s", "b", 1.0), ("b", "t", 0.1)])
    p = shortest_path(g, "s", "t")
    assert p.nodes == ["s", "a", "t"] and math.isclose(p.probability, 0.81, rel_tol=1e-9)
    assert shortest_path(g, "s", "t", max_hops=1).nodes == ["s", "t"]
    assert shortest_path(g, "t", "s") is None
    assert shortest_path(g, "s", "t", banned_nodes={"a"}).nodes == ["s", "t"]


def test_hop_bound_is_exact_even_when_the_long_way_is_cheaper():
    # s->x->y->z->t is far more likely, but 4 hops; s->t direct is 1 hop.
    g = _g([("s", "x", 1.0), ("x", "y", 1.0), ("y", "z", 1.0), ("z", "t", 1.0), ("s", "t", 0.01),
            ("s", "y", 0.5)])
    assert shortest_path(g, "s", "t", max_hops=4).nodes == ["s", "x", "y", "z", "t"]
    assert shortest_path(g, "s", "t", max_hops=3).nodes == ["s", "y", "z", "t"]
    assert shortest_path(g, "s", "t", max_hops=2).nodes == ["s", "t"]


def test_yen_matches_brute_force_on_random_graphs():
    rng = random.Random(7)
    for trial in range(25):
        nodes = [f"n{i}" for i in range(8)]
        edges = [(a, b, round(rng.uniform(0.05, 1.0), 3)) for a, b in itertools.permutations(nodes, 2)
                 if rng.random() < 0.3]
        g = _g(edges, nodes)
        expected = _all_simple_paths(g, "n0", "n7", 6)
        got = k_shortest_paths(g, "n0", "n7", 4, max_hops=6)
        assert [round(p.cost, 9) for p in got] == [round(c, 9) for c, _ in expected[:4]], trial
        for p in got:
            assert len(set(p.nodes)) == len(p.nodes)        # loopless
            assert p.nodes[0] == "n0" and p.nodes[-1] == "n7"


def test_non_traversable_edges_are_never_walked():
    g = _g([("s", "a", 1.0)])
    g.add_node("t")
    g.add_edge("a", "t", "depends_on", p=1.0, confidence="confirmed", traversable=False)
    assert shortest_path(g, "s", "t") is None


def test_parallel_evidence_merges_into_the_most_likely_edge():
    g = Graph()
    g.add_node("a")
    g.add_node("b")
    e1 = g.add_edge("a", "b", "exploits", p=0.2, confidence="inferred", evidence=[{"id": 1}])
    e2 = g.add_edge("a", "b", "exploits", p=0.9, confidence="observed", evidence=[{"id": 2}])
    assert e1 is e2 and len(g.edges) == 1
    assert (e1.p, e1.confidence, len(e1.evidence)) == (0.9, "observed", 2)
    assert g.add_edge("a", "a", "exploits", p=1, confidence="confirmed") is None


def test_chokepoints_and_path_counts():
    g = _g([("s", "gw", 1.0), ("gw", "x", 0.9), ("gw", "y", 0.8), ("x", "t", 0.9), ("y", "t", 0.9),
            ("s", "t", 0.01)])
    paths = k_shortest_paths(g, "s", "t", 3)
    counts, _ = path_counts(paths)
    assert counts["gw"] == 2 and "s" not in counts and "t" not in counts
    top = chokepoints(paths, exclude={"s"}, min_share=0.5)
    assert top[0]["node"] == "gw" and top[0]["share"] == round(2 / 3, 3)


def test_brandes_on_a_known_graph():
    g = _g([("a", "b", 1.0), ("b", "c", 1.0)])
    bc = brandes_betweenness(g)
    assert bc["b"] == 0.5 and bc["a"] == 0.0 and bc["c"] == 0.0


def test_weakest_confidence():
    assert weakest(["confirmed", "observed", "inferred"]) == "inferred"
    assert weakest(["confirmed"]) == "confirmed" and weakest([]) == "unknown"
