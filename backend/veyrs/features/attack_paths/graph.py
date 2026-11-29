"""Graph algorithms of the attack-path engine. Pure Python, no I/O, no database.

* `Graph`: directed multigraph; each edge has an id, a probability of success
  `p` (0, 1] and a confidence (confirmed / observed / inferred / unknown).
* Edge weight = -ln(p * confidence factor), so the shortest path is the most
  likely one and path probability = exp(-length).
* `shortest_path`: Dijkstra with a hop bound and banned nodes/edges.
* `k_shortest_paths`: Yen's algorithm (loopless), bounded by k and max_hops.
* `path_counts` / `chokepoints`: how often each node/edge occurs on a set of
  paths (betweenness restricted to the paths that matter: those to crown jewels).
* `brandes_betweenness`: classic node betweenness on the traversable graph
  (unweighted), reported as context next to the path-restricted figure.
"""
from __future__ import annotations

import dataclasses
import heapq
import itertools
import math
from collections import defaultdict, deque
from typing import Any, Iterable

CONFIDENCE_FACTOR = {"confirmed": 1.0, "observed": 0.9, "inferred": 0.7, "unknown": 0.5}
CONFIDENCE_RANK = {"confirmed": 3, "observed": 2, "inferred": 1, "unknown": 0}


def weakest(confidences: Iterable[str]) -> str:
    values = list(confidences)
    if not values:
        return "unknown"
    return min(values, key=lambda c: CONFIDENCE_RANK.get(c, 0))


@dataclasses.dataclass
class Edge:
    id: str
    src: str
    dst: str
    kind: str
    p: float
    confidence: str
    traversable: bool = True
    evidence: list = dataclasses.field(default_factory=list)
    data: dict = dataclasses.field(default_factory=dict)

    @property
    def weight(self) -> float:
        prob = max(1e-6, min(1.0, self.p)) * CONFIDENCE_FACTOR.get(self.confidence, 0.5)
        return -math.log(prob)


@dataclasses.dataclass
class Path:
    nodes: list[str]
    edges: list[str]
    cost: float

    @property
    def probability(self) -> float:
        return math.exp(-self.cost)


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, Edge] = {}
        self.out: dict[str, list[str]] = defaultdict(list)
        self._index: dict[tuple[str, str, str], str] = {}
        self._ids = itertools.count(1)

    def add_node(self, node_id: str, **attrs: Any) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].update({k: v for k, v in attrs.items() if v is not None})
        else:
            self.nodes[node_id] = dict(attrs)

    def add_edge(self, src: str, dst: str, kind: str, *, p: float, confidence: str,
                 traversable: bool = True, evidence: list | None = None,
                 data: dict | None = None) -> Edge | None:
        if src == dst or src not in self.nodes or dst not in self.nodes:
            return None
        # One edge per (src, dst, kind): keep the most likely, merge evidence.
        known = self._index.get((src, dst, kind))
        if known is not None:
            existing = self.edges[known]
            better = (p * CONFIDENCE_FACTOR.get(confidence, 0.5)
                      > existing.p * CONFIDENCE_FACTOR.get(existing.confidence, 0.5))
            if better:
                existing.p, existing.confidence = p, confidence
            existing.evidence = (existing.evidence + list(evidence or []))[:50]
            existing.traversable = existing.traversable or traversable
            return existing
        edge = Edge(id=f"e{next(self._ids)}", src=src, dst=dst, kind=kind, p=p,
                    confidence=confidence, traversable=traversable,
                    evidence=list(evidence or [])[:50], data=dict(data or {}))
        self.edges[edge.id] = edge
        self.out[src].append(edge.id)
        self._index[(src, dst, kind)] = edge.id
        return edge

    def traversable_out(self, node: str) -> list[Edge]:
        return [self.edges[e] for e in self.out.get(node, ()) if self.edges[e].traversable]


def shortest_path(graph: Graph, source: str, target: str, *, max_hops: int = 10,
                  banned_nodes: set[str] | frozenset[str] = frozenset(),
                  banned_edges: set[str] | frozenset[str] = frozenset()) -> Path | None:
    """Dijkstra on -ln(p). State = (node, hops) so the hop bound is exact."""
    if source in banned_nodes or source not in graph.nodes or target not in graph.nodes:
        return None
    best: dict[tuple[str, int], float] = {(source, 0): 0.0}
    heap: list[tuple[float, int, str, int]] = [(0.0, 0, source, 0)]
    prev: dict[tuple[str, int], tuple[tuple[str, int], str]] = {}
    counter = itertools.count()
    while heap:
        cost, _, node, hops = heapq.heappop(heap)
        if node == target:
            nodes, edges, state = [node], [], (node, hops)
            while state in prev:
                state, eid = prev[state]
                edges.append(eid)
                nodes.append(state[0])
            return Path(nodes=nodes[::-1], edges=edges[::-1], cost=cost)
        if cost > best.get((node, hops), math.inf) or hops >= max_hops:
            continue
        for edge in graph.traversable_out(node):
            if edge.id in banned_edges or edge.dst in banned_nodes:
                continue
            ncost = cost + edge.weight
            state = (edge.dst, hops + 1)
            if ncost < best.get(state, math.inf) - 1e-12:
                # Prune: a cheaper arrival with fewer hops already exists.
                if any(best.get((edge.dst, h), math.inf) <= ncost for h in range(hops + 1)):
                    continue
                best[state] = ncost
                prev[state] = ((node, hops), edge.id)
                heapq.heappush(heap, (ncost, next(counter), edge.dst, hops + 1))
    return None


def k_shortest_paths(graph: Graph, source: str, target: str, k: int = 3, *,
                     max_hops: int = 10, max_candidates: int = 200) -> list[Path]:
    """Yen's algorithm: the k most likely loopless paths, best first."""
    first = shortest_path(graph, source, target, max_hops=max_hops)
    if first is None:
        return []
    found: list[Path] = [first]
    candidates: list[tuple[float, int, Path]] = []
    seen = {tuple(first.edges)}
    counter = itertools.count()
    while len(found) < k:
        last = found[-1]
        for i in range(len(last.nodes) - 1):
            spur = last.nodes[i]
            root_nodes, root_edges = last.nodes[: i + 1], last.edges[:i]
            banned_edges = {p.edges[i] for p in found
                            if p.nodes[: i + 1] == root_nodes and len(p.edges) > i}
            banned_nodes = set(root_nodes[:-1])
            tail = shortest_path(graph, spur, target, max_hops=max_hops - i,
                                 banned_nodes=banned_nodes, banned_edges=banned_edges)
            if tail is None:
                continue
            edges = root_edges + tail.edges
            if tuple(edges) in seen:
                continue
            seen.add(tuple(edges))
            cost = sum(graph.edges[e].weight for e in edges)
            heapq.heappush(candidates, (cost, next(counter),
                                        Path(nodes=root_nodes[:-1] + tail.nodes, edges=edges,
                                             cost=cost)))
            if len(seen) > max_candidates:
                break
        if not candidates:
            break
        found.append(heapq.heappop(candidates)[2])
    return found


def path_counts(paths: Iterable[Path], *, exclude: set[str] | None = None
                ) -> tuple[dict[str, int], dict[str, int]]:
    nodes: dict[str, int] = defaultdict(int)
    edges: dict[str, int] = defaultdict(int)
    for path in paths:
        for n in set(path.nodes[1:-1]):
            if not exclude or n not in exclude:
                nodes[n] += 1
        for e in set(path.edges):
            edges[e] += 1
    return dict(nodes), dict(edges)


def chokepoints(paths: list[Path], *, exclude: set[str] | None = None, min_share: float = 0.25,
                limit: int = 20) -> list[dict]:
    """Nodes that sit on a large share of the paths (single points of compromise)."""
    if not paths:
        return []
    counts, _ = path_counts(paths, exclude=exclude)
    total = len(paths)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"node": n, "paths": c, "share": round(c / total, 3)}
            for n, c in ranked if c / total >= min_share][:limit]


def brandes_betweenness(graph: Graph, *, traversable_only: bool = True) -> dict[str, float]:
    """Unweighted node betweenness (Brandes 2001), normalised to [0, 1]."""
    nodes = list(graph.nodes)
    score = dict.fromkeys(nodes, 0.0)
    for s in nodes:
        stack: list[str] = []
        pred: dict[str, list[str]] = defaultdict(list)
        sigma = dict.fromkeys(nodes, 0.0)
        sigma[s] = 1.0
        dist = dict.fromkeys(nodes, -1)
        dist[s] = 0
        queue = deque([s])
        while queue:
            v = queue.popleft()
            stack.append(v)
            outs = graph.traversable_out(v) if traversable_only else \
                [graph.edges[e] for e in graph.out.get(v, ())]
            for edge in outs:
                w = edge.dst
                if dist[w] < 0:
                    dist[w] = dist[v] + 1
                    queue.append(w)
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)
        delta = dict.fromkeys(nodes, 0.0)
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w]:
                    delta[v] += sigma[v] / sigma[w] * (1 + delta[w])
            if w != s:
                score[w] += delta[w]
    n = len(nodes)
    norm = (n - 1) * (n - 2) if n > 2 else 1
    return {k: v / norm for k, v in score.items()}
