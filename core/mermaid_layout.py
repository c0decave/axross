"""A layered (Sugiyama) layout of a mermaid Graph - deterministic, bounded, no Qt.

``layout(graph, sizes, label_sizes, deadline)`` places the nodes and the
subgraph boxes and routes every link. A subgraph is laid out on its own (inside
out) and is then one box of its parent's layout; a link between two scopes is
routed in the lowest scope holding both ends and joined to the real nodes
after. Steps of one scope: cycles broken (the back links reversed), longest-path
ranks, dummy nodes on long links, barycenter sweeps with adjacent swaps against
crossings, then positions by averaging neighbours with an order-keeping
projection (pool adjacent violators). Link texts stand at the middle of their own curve (aside only
for another text), the gap between two ranks made room for them. Every loop checks *deadline*.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from core.mermaid_parse import Unsupported

NODE_SEP = 44.0
RANK_SEP = 46.0
PAD = 14.0
TITLE = 24.0
MAX_DUMMIES = 4000
FLOW = {"TB": (0, 1), "BT": (0, -1), "LR": (1, 0), "RL": (-1, 0)}


class TooSlow(Unsupported):
    pass


def deadline(seconds: float) -> float:
    """The time (time.monotonic) *seconds* from now - what layout() takes as its deadline."""
    return time.monotonic() + seconds


def _check(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise TooSlow("the layout takes too long")


@dataclass
class Result:
    """One scope's layout, in its own coordinates (top left 0,0)."""
    width: float = 0.0
    height: float = 0.0
    nodes: dict = field(default_factory=dict)  # id -> (cx, cy)
    clusters: dict = field(default_factory=dict)  # id -> (x, y, w, h)
    routes: dict = field(default_factory=dict)  # edge index -> dict(points, low, high, reversed, flow, label)
    loops: dict = field(default_factory=dict)  # edge index -> (cx, cy, w, h)

    def shift(self, dx: float, dy: float) -> None:
        self.nodes = {k: (x + dx, y + dy) for k, (x, y) in self.nodes.items()}
        self.clusters = {k: (x + dx, y + dy, w, h) for k, (x, y, w, h) in self.clusters.items()}
        self.loops = {k: (x + dx, y + dy, w, h) for k, (x, y, w, h) in self.loops.items()}
        for route in self.routes.values():
            route["points"] = [(x + dx, y + dy) for x, y in route["points"]]
            if route.get("label"):
                lx, ly, lw, lh = route["label"]
                route["label"] = (lx + dx, ly + dy, lw, lh)


def layout(graph, sizes: dict, label_sizes: dict, title_sizes: dict, deadline: float) -> Result:
    """*sizes*: node id -> (w, h); *label_sizes*: edge index -> (w, h); *title_sizes*: cluster id -> (w, h)."""
    chains = {}  # edge index -> (ancestor chain of src, of dst)
    for i, e in enumerate(graph.edges):
        chains[i] = (_chain(graph, e.src), _chain(graph, e.dst))
    outside = _linked_outside(graph, chains)
    scope_edges: dict = {}
    for i, (a, b) in chains.items():
        k = 0
        while k < len(a) and k < len(b) and a[k] == b[k]:
            k += 1
        if a == b:  # (a link to itself)
            scope_edges.setdefault(a[-2] if len(a) > 1 else None, []).append((i, a[-1], a[-1]))
            continue
        if k >= len(a) or k >= len(b):  # (one end holds the other: not drawn)
            continue
        scope_edges.setdefault(a[k - 1] if k else None, []).append((i, a[k], b[k]))
    ctx = _Context(graph, sizes, label_sizes, title_sizes, deadline, scope_edges, outside)
    return ctx.scope(None, graph.direction)


def _chain(graph, ident: str) -> list:
    """The scopes from the top to *ident* (``[None, outer, inner, ident]``... the top is the None scope,
    so a node of the top level is ``[ident]`` after it: [None-less]). Entries are ids; the top scope is not listed."""
    out = [ident]
    cur = (graph.nodes.get(ident) or graph.clusters[ident]).parent
    while cur is not None:
        out.append(cur)
        cur = graph.clusters[cur].parent
    return out[::-1]


def _linked_outside(graph, chains: dict) -> set:
    found = set()
    for a, b in chains.values():
        k = 0
        while k < len(a) and k < len(b) and a[k] == b[k]:
            k += 1
        for part in (a[k:-1], b[k:-1]):  # (the clusters one end is in, the other end is not)
            found.update(part)
    return found


class _Context:
    def __init__(self, graph, sizes, label_sizes, title_sizes, deadline, scope_edges, outside):
        self.g, self.sizes, self.labels, self.titles = graph, sizes, label_sizes, title_sizes
        self.deadline, self.scope_edges, self.outside = deadline, scope_edges, outside

    def scope(self, scope_id, direction: str) -> Result:
        g = self.g
        items = g.clusters[scope_id].items if scope_id else g.root
        boxes, subs = {}, {}
        for ident in items:
            if ident in g.clusters:
                cluster = g.clusters[ident]
                inner_dir = direction
                if cluster.direction and ident not in self.outside:
                    inner_dir = cluster.direction
                sub = self.scope(ident, inner_dir)
                tw, th = self.titles.get(ident, (0.0, 0.0))
                head = TITLE if cluster.title else 0.0
                w = max(sub.width + 2 * PAD, tw + 2 * PAD, 40.0)
                h = sub.height + 2 * PAD + head
                subs[ident] = (sub, (w - sub.width) / 2, PAD + head)
                boxes[ident] = (w, h)
            else:
                boxes[ident] = self.sizes[ident]
        edges = [(i, a, b) for i, a, b in self.scope_edges.get(scope_id, ())]
        res = _layered(items, boxes, edges, self.labels, direction, self.deadline,
                       [self.g.edges[i].line == "invisible" for i, _, _ in edges])
        for ident, (sub, ox, oy) in subs.items():
            cx, cy = res.nodes.pop(ident)
            w, h = boxes[ident]
            x, y = cx - w / 2, cy - h / 2
            sub.shift(x + ox, y + oy)
            res.nodes.update(sub.nodes)
            res.clusters.update(sub.clusters)
            res.routes.update(sub.routes)
            res.loops.update(sub.loops)
            res.clusters[ident] = (x, y, w, h)
        return res


def _layered(items, boxes, edges, labels, direction, deadline, invisible) -> Result:
    swap = direction in ("LR", "RL")
    n = len(items)
    index = {ident: i for i, ident in enumerate(items)}
    size = [(boxes[i][1], boxes[i][0]) if swap else boxes[i] for i in items]  # (extent across, extent along rank)
    res = Result()
    if n == 0:
        return res
    simple, loops, widened = [], [], set()
    for k, (i, a, b) in enumerate(edges):
        if a == b:
            loops.append((i, a))
            if a not in widened:
                widened.add(a)
                size[index[a]] = (size[index[a]][0] + 56.0, size[index[a]][1])
        else:
            simple.append((k, index[a], index[b]))
    # cycles: the links that close one (found by a depth-first walk in the order written) are reversed
    out = [[] for _ in range(n)]
    for k, u, v in simple:
        out[u].append(v)
    state, back = [0] * n, set()
    for root in range(n):
        if state[root]:
            continue
        stack = [(root, iter(out[root]))]
        state[root] = 1
        while stack:
            _check(deadline)
            u, it = stack[-1]
            for v in it:
                if state[v] == 1:
                    back.add((u, v))
                elif state[v] == 0:
                    state[v] = 1
                    stack.append((v, iter(out[v])))
                    break
            else:
                state[u] = 2
                stack.pop()
    oriented = []  # (k, low, high, reversed)
    for k, u, v in simple:
        oriented.append((k, v, u, True) if (u, v) in back else (k, u, v, False))
    # ranks: longest path, then the sources pulled down to their nearest target
    preds = [[] for _ in range(n)]
    succs = [[] for _ in range(n)]
    for k, lo, hi, rev in oriented:
        if hi not in succs[lo]:
            succs[lo].append(hi)
            preds[hi].append(lo)
    rank = [0] * n
    indeg = [len(p) for p in preds]
    queue = [i for i in range(n) if indeg[i] == 0]
    for u in queue:
        for v in succs[u]:
            rank[v] = max(rank[v], rank[u] + 1)
            indeg[v] -= 1
            if indeg[v] == 0:
                queue.append(v)
    for u in range(n):
        if not preds[u] and succs[u]:
            rank[u] = max(rank[u], min(rank[v] for v in succs[u]) - 1)
    # layered graph with dummies
    layer_of = rank[:]
    nodes_w = [s[0] for s in size]
    nodes_t = [s[1] for s in size]
    chains = {}
    dummies = 0
    for k, lo, hi, rev in oriented:
        path = [lo]
        for r in range(rank[lo] + 1, rank[hi]):
            dummies += 1
            if dummies > MAX_DUMMIES:
                raise Unsupported("the links are too long to lay out (too complex)")
            layer_of.append(r)
            nodes_w.append(8.0)
            nodes_t.append(0.0)
            path.append(len(layer_of) - 1)
        path.append(hi)
        chains[k] = path
    total = len(layer_of)
    real = n
    depth = max(layer_of) + 1
    layers = [[] for _ in range(depth)]
    up = [[] for _ in range(total)]
    down = [[] for _ in range(total)]
    weight = {}
    for path in chains.values():
        for a, b in zip(path, path[1:]):
            down[a].append(b)
            up[b].append(a)
            weight[(a, b)] = 1 + (a >= real) + (b >= real)
    seen = [False] * total
    def visit(root):
        stack = [root]
        while stack:
            u = stack.pop()
            if seen[u]:
                continue
            seen[u] = True
            layers[layer_of[u]].append(u)
            stack.extend(reversed(down[u]))
    for u in range(n):
        if not up[u]:
            visit(u)
    for u in range(total):
        visit(u)
    _order(layers, up, down, deadline)
    xs = _coordinates(layers, up, down, nodes_w, weight, real, deadline)
    # the ranks along the other axis: thickness of a rank, the gaps made room for the link texts
    thick = [max([nodes_t[u] for u in layer] or [0.0]) for layer in layers]
    gap_labels: dict = {}
    for k, lo, hi, rev in oriented:
        label = labels.get(edges[k][0])
        if label and not invisible[k]:
            g = rank[lo] + (rank[hi] - rank[lo] - 1) // 2
            path = chains[k]
            a, b = path[g - rank[lo]], path[g - rank[lo] + 1]
            gap_labels.setdefault(g, []).append((k, (xs[a] + xs[b]) / 2, label if not swap else (label[1], label[0])))
    gap_size = []
    for g in range(depth - 1):
        found = gap_labels.get(g, ())
        gap_size.append(RANK_SEP + (max(t[2][1] for t in found) + 8 if found else 0.0))
    placed: dict = {}  # gap -> label boxes (across, along, width, height) already set
    ys, y = [], 0.0
    for r in range(depth):
        ys.append(y + thick[r] / 2)
        y += thick[r] + (gap_size[r] if r < depth - 1 else 0.0)
    span_y = y
    min_x = min(xs[u] - nodes_w[u] / 2 for u in range(real))
    max_x = max(xs[u] + nodes_w[u] / 2 for u in range(real))
    for u in range(real, total):
        min_x, max_x = min(min_x, xs[u]), max(max_x, xs[u])
    group_count: dict = {}
    for k, lo, hi, rev in oriented:
        group_count.setdefault((min(lo, hi), max(lo, hi)), []).append(k)
    for u in range(real):
        res.nodes[items[u]] = (xs[u] - min_x, ys[layer_of[u]])
    # routes (in the rank frame: (across, along)), then turned to the page's
    for k, lo, hi, rev in oriented:
        path = chains[k]
        shift = 0.0
        same = group_count[(min(lo, hi), max(lo, hi))]
        if len(same) > 1:
            shift = (same.index(k) - (len(same) - 1) / 2) * 14.0
            limit = min(nodes_w[lo], nodes_w[hi]) / 2 - 8
            shift = max(-limit, min(limit, shift)) if limit > 0 else 0.0
        pts = []
        for j, u in enumerate(path):
            x = xs[u] - min_x
            if u < real:
                half = nodes_t[u] / 2
                pts.append((x + shift, ys[layer_of[u]] + (half if j == 0 else -half)))
            else:
                pts.append((x, ys[layer_of[u]]))
        label_box = None
        label = labels.get(edges[k][0])
        if label and not invisible[k]:
            g = rank[lo] + (rank[hi] - rank[lo] - 1) // 2
            j = g - rank[lo]
            (x0, y0), (x1, y1) = pts[j], pts[j + 1]
            lw, lt = label if not swap else (label[1], label[0])
            for t in (0.5, 0.38, 0.62, 0.28, 0.72):  # (the midpoint of its own curve; aside it only for another label)
                lx, ly = _at(x0, y0, x1, y1, t)
                if not any(abs(lx - px) < (lw + pw) / 2 and abs(ly - py) < (lt + pt) / 2
                           for px, py, pw, pt in placed.get(g, ())):
                    break
            placed.setdefault(g, []).append((lx, ly, lw, lt))
            label_box = (lx, ly, lw, lt)
        edge = {"points": pts, "low": items[lo] if lo < real else None, "high": items[hi],
                "reversed": rev, "label": label_box, "index": edges[k][0]}
        res.routes[edges[k][0]] = edge
    for i, ident in loops:
        cx, cy = res.nodes[ident]
        w, h = boxes[ident]
        res.loops[i] = (cx, cy, w, h)
    # to the page: swap and flip
    width, height = (max_x - min_x), span_y
    if swap:
        width, height = height, width
    for ident in list(res.nodes):
        res.nodes[ident] = _page_point(res.nodes[ident], direction, width, height, swap)
    for route in res.routes.values():
        route["points"] = [_page_point(p, direction, width, height, swap) for p in route["points"]]
        route["flow"] = FLOW[direction]
        if route["label"]:
            lx, ly, lw, lt = route["label"]
            px, py = _page_point((lx, ly), direction, width, height, swap)
            route["label"] = (px, py) + ((lw, lt) if not swap else (lt, lw))
    # (the loops need room at the right: counted by the caller's boxes - drawn beside the node)
    res.width, res.height = width, height
    return res


def _page_point(p, direction, width, height, swap):
    x, y = p  # (across, along)
    if direction == "TB":
        return (x, y)
    if direction == "BT":
        return (x, height - y)
    if direction == "LR":
        return (y, x)
    return (width - y, x)


def _at(x0, y0, x1, y1, t):
    """The point at *t* of the S-curve (control points at the middle of the rank axis) from (x0, y0) to (x1, y1)."""
    k = 3 * t * t - 2 * t ** 3
    return x0 + (x1 - x0) * k, y0 + (y1 - y0) * k


# -- crossings --

def _crossings(upper: list, lower_pos: dict, down) -> int:
    pairs = []
    for i, u in enumerate(upper):
        for v in down[u]:
            pairs.append((i, lower_pos[v]))
    pairs.sort()
    values = [b for _, b in pairs]
    return _inversions(values)


def _inversions(values: list) -> int:
    if len(values) < 2:
        return 0
    size = max(values) + 2
    tree = [0] * (size + 1)
    count = 0
    for seen, v in enumerate(values):
        i, below = v + 1, 0
        while i > 0:
            below += tree[i]
            i -= i & -i
        count += seen - below
        i = v + 1
        while i <= size:
            tree[i] += 1
            i += i & -i
    return count


def _total(layers, down) -> int:
    total = 0
    for r in range(len(layers) - 1):
        total += _crossings(layers[r], {u: i for i, u in enumerate(layers[r + 1])}, down)
    return total


def _order(layers, up, down, deadline) -> None:
    best = [list(layer) for layer in layers]
    best_score = _total(layers, down)
    for it in range(24):
        _check(deadline)
        if best_score == 0:
            break
        downward = it % 2 == 0
        rng = range(1, len(layers)) if downward else range(len(layers) - 2, -1, -1)
        for r in rng:
            ref = layers[r - 1] if downward else layers[r + 1]
            pos = {u: i for i, u in enumerate(ref)}
            nb = up if downward else down
            cur = {u: i for i, u in enumerate(layers[r])}
            def key(u):
                near = [pos[v] for v in nb[u] if v in pos]
                return (sum(near) / len(near) if near else cur[u], cur[u])
            layers[r] = sorted(layers[r], key=key)
        score = _total(layers, down)
        if score < best_score:
            best, best_score = [list(layer) for layer in layers], score
    layers[:] = [list(layer) for layer in best]
    pos = {u: i for layer in layers for i, u in enumerate(layer)}
    for _ in range(4):  # adjacent swaps: two neighbours trade places when that crosses fewer links
        changed = False
        for layer in layers:
            _check(deadline)
            for i in range(len(layer) - 1):
                u, v = layer[i], layer[i + 1]
                keep = swap = 0
                for nb in (up, down):
                    for a in nb[u]:
                        for b in nb[v]:
                            if pos[a] > pos[b]:
                                keep += 1
                            elif pos[a] < pos[b]:
                                swap += 1
                if swap < keep:
                    layer[i], layer[i + 1] = v, u
                    pos[u], pos[v] = i + 1, i
                    changed = True
        if not changed:
            break


# -- positions --

def _pava(values: list) -> list:
    blocks: list = []
    for v in values:
        blocks.append([v, 1])
        while len(blocks) > 1 and blocks[-2][0] / blocks[-2][1] >= blocks[-1][0] / blocks[-1][1]:
            s, c = blocks.pop()
            blocks[-1][0] += s
            blocks[-1][1] += c
    out: list = []
    for s, c in blocks:
        out.extend([s / c] * c)
    return out


def _coordinates(layers, up, down, width, weight, real, deadline) -> list:
    total = len(width)
    xs = [0.0] * total

    def gap(u, v):
        return (width[u] + width[v]) / 2 + (NODE_SEP if u < real and v < real else 18.0 if u >= real and v >= real
                                              else 28.0)
    for layer in layers:
        x = 0.0
        for i, u in enumerate(layer):
            if i:
                x += gap(layer[i - 1], u)
            xs[u] = x
    widest = max((xs[layer[-1]] for layer in layers if layer), default=0.0)
    for layer in layers:
        if layer:
            shift = (widest - xs[layer[-1]]) / 2
            for u in layer:
                xs[u] += shift

    def project(layer, desired):
        offs, acc = [], 0.0
        for i, u in enumerate(layer):
            if i:
                acc += gap(layer[i - 1], u)
            offs.append(acc)
        fit = _pava([d - o for d, o in zip(desired, offs)])
        for u, f, o in zip(layer, fit, offs):
            xs[u] = f + o

    def pull(layer, nb_of, both=False):
        desired = []
        for u in layer:
            near = [(v, weight.get((v, u), weight.get((u, v), 1))) for v in (up[u] + down[u] if both else nb_of[u])]
            w = sum(c for _, c in near)
            desired.append(sum(xs[v] * c for v, c in near) / w if w else xs[u])
        project(layer, desired)

    for it in range(14):
        _check(deadline)
        if it % 2 == 0:
            for layer in layers[1:]:
                pull(layer, up)
        else:
            for layer in reversed(layers[:-1]):
                pull(layer, down)
    for _ in range(2):
        for layer in layers:
            pull(layer, up, both=True)
    return xs
