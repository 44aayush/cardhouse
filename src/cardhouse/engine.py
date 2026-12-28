"""Evaluation engine for cardhouse: fixpoints, verdicts, blame, circles, and load."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import date

from cardhouse.model import AtLeast, Exc, Expr, Ref, Register, holds, refs

Pair = tuple[str, str]

VERDICT_ORDER: dict[str, int] = {
    "void": 0,
    "circular": 1,
    "chained": 2,
    "accepted": 3,
    "solid": 4,
}


@dataclass(frozen=True)
class Reason:
    """Explanation for why a referenced control pair is not direct."""

    pair: Pair
    kind: str
    detail: str = ""


@dataclass(frozen=True)
class ExcVerdict:
    """Verdict for an open exception across its scoped assets."""

    id: str
    verdict: str
    by_asset: dict[str, str]
    reasons: dict[str, tuple[Reason, ...]]


@dataclass(frozen=True)
class ObjVerdict:
    """Verdict for a protection objective on a single asset."""

    objective: str
    asset: str
    verdict: str
    on_paper: bool
    missing: tuple[Reason, ...]


@dataclass(frozen=True)
class Blame:
    """Root-cause breaking sets and minimal repair sets for a lost objective."""

    baseline_lost: bool
    breaking: tuple[tuple[str, ...], ...]
    repair: tuple[tuple[str, ...], ...]
    truncated: bool
    joint: bool


@dataclass(frozen=True)
class Load:
    """Blast radius and exception load placed on a control."""

    control: str
    leaning: tuple[str, ...]
    exceptions_hit: tuple[str, ...]
    objectives_hit: tuple[tuple[str, str], ...]
    objectives_hit_without_exceptions: tuple[tuple[str, str], ...]


def is_open(exc: Exc, d: date, as_of: date, assume_lapse: bool = False) -> bool:
    """Return True if exception exc is open on date d relative to as_of."""
    if d < exc.approved:
        return False
    if exc.closed is not None and exc.closed <= d:
        return False
    if exc.expires is None or d <= exc.expires:
        return True
    if assume_lapse:
        return True
    return exc.expires < as_of and (exc.closed is None or exc.closed > as_of)


class State:
    """Evaluated register state at a given date d."""

    def __init__(
        self,
        register: Register,
        d: date,
        as_of: date | None = None,
        assume_lapse: bool = False,
        *,
        only: frozenset[str] | None = None,
        failed: frozenset[Pair] = frozenset(),
    ) -> None:
        self.register = register
        self.d = d
        self.as_of = d if as_of is None else as_of
        self.assume_lapse = assume_lapse
        self.failed = failed

        base_open = [
            exc
            for exc in register.exceptions.values()
            if is_open(exc, d, self.as_of, assume_lapse)
        ]
        self.open: list[Exc] = (
            base_open if only is None else [exc for exc in base_open if exc.id in only]
        )

        # Determine in-place status and build pair universe.
        in_place_set: set[Pair] = set()
        pair_set: set[Pair] = set()

        for ctrl in register.controls.values():
            ctrl_in_force = (
                ctrl.status == "in_force"
                and (ctrl.start is None or ctrl.start <= d)
                and (ctrl.until is None or d < ctrl.until)
            )
            for asset_id in ctrl.applies_to:
                pair = (ctrl.id, asset_id)
                pair_set.add(pair)
                if ctrl_in_force and pair not in failed:
                    in_place_set.add(pair)

        for obj in register.objectives.values():
            obj_refs = tuple(refs(obj.requires))
            for ref in obj_refs:
                if ref.asset is not None:
                    pair_set.add((ref.control, ref.asset))
                else:
                    ctrl = register.controls.get(ref.control)
                    applies = ctrl.applies_to if ctrl is not None else frozenset()
                    for asset_id in obj.assets:
                        if asset_id not in applies:
                            pair_set.add((ref.control, asset_id))

        for exc in register.exceptions.values():
            if exc.compensated_by is None:
                continue
            for ref in refs(exc.compensated_by):
                if ref.asset is not None:
                    pair_set.add((ref.control, ref.asset))
                else:
                    ctrl = register.controls.get(ref.control)
                    applies = ctrl.applies_to if ctrl is not None else frozenset()
                    for asset_id in exc.scope:
                        if asset_id not in applies:
                            pair_set.add((ref.control, asset_id))

        waivers_mut: dict[Pair, list[Exc]] = {}
        for exc in base_open:
            in_only = only is None or exc.id in only
            for ctrl_id in exc.waives:
                ctrl = register.controls[ctrl_id]
                applies = ctrl.applies_to
                for asset_id in exc.scope:
                    if asset_id not in applies:
                        continue
                    pair = (ctrl_id, asset_id)
                    # For pairs not in place, waivers are kept regardless of `only`.
                    if pair in in_place_set and not in_only:
                        continue
                    waivers_mut.setdefault(pair, []).append(exc)

        self._in_place = in_place_set
        self._waivers: dict[Pair, tuple[Exc, ...]] = {
            p: tuple(es) for p, es in waivers_mut.items()
        }

        if not self._waivers:
            self._effective = set(in_place_set)
            self._on_paper = set(in_place_set)
            return

        pairs_list = list(pair_set)
        pair_to_id = {p: i for i, p in enumerate(pairs_list)}
        num_pairs = len(pairs_list)

        # Threshold encoding for nodes 0..num_pairs-1:
        #   0  = unwaived constant (value = pair in in_place_set)
        #  -1  = waived by at least one uncompensated exception (constant False)
        #  >0  = waived by compensated exceptions (AND threshold = number of waivers)
        thresholds: list[int] = [0] * num_pairs
        num_inputs: list[int] = [0] * num_pairs
        dependants: list[list[int]] = [[] for _ in range(num_pairs)]
        expr_cache: dict[tuple[int, str], int] = {}

        def _compile_expr(expr: Expr, asset_id: str) -> int:
            if isinstance(expr, Ref):
                target = (expr.control, expr.asset if expr.asset is not None else asset_id)
                return pair_to_id[target]

            key = (id(expr), asset_id)
            cached = expr_cache.get(key)
            if cached is not None:
                return cached

            # Iterative post-order compilation of nested AtLeast nodes.
            stack: list[tuple[str, AtLeast, str, list[int]]] = [("enter", expr, asset_id, [])]
            result_id = -1
            while stack:
                op, node, a_id, child_ids = stack.pop()
                ckey = (id(node), a_id)
                if ckey in expr_cache:
                    nid = expr_cache[ckey]
                elif op == "enter":
                    stack.append(("build", node, a_id, []))
                    for item in reversed(node.items):
                        if isinstance(item, AtLeast):
                            stack.append(("enter", item, a_id, []))
                    continue
                else:
                    resolved_children: list[int] = []
                    for item in node.items:
                        if isinstance(item, Ref):
                            resolved_children.append(
                                pair_to_id[(item.control, item.asset if item.asset is not None else a_id)]
                            )
                        else:
                            resolved_children.append(expr_cache[(id(item), a_id)])
                    nid = len(thresholds)
                    thresholds.append(node.n)
                    num_inputs.append(len(resolved_children))
                    dependants.append([])
                    for cid in resolved_children:
                        dependants[cid].append(nid)
                    expr_cache[ckey] = nid

                if not stack:
                    result_id = nid
            return result_id

        for pair, w_excs in self._waivers.items():
            pid = pair_to_id[pair]
            if any(e.compensated_by is None for e in w_excs):
                thresholds[pid] = -1
                continue
            thresholds[pid] = len(w_excs)
            num_inputs[pid] = len(w_excs)
            asset_id = pair[1]
            for exc in w_excs:
                assert exc.compensated_by is not None
                root_id = _compile_expr(exc.compensated_by, asset_id)
                dependants[root_id].append(pid)

        num_nodes = len(thresholds)

        # Least fixpoint -> effective
        eff_vals = [False] * num_nodes
        eff_counts = [0] * num_nodes
        q: deque[int] = deque()
        for pid, pair in enumerate(pairs_list):
            if thresholds[pid] == 0 and pair in in_place_set:
                eff_vals[pid] = True
                q.append(pid)

        while q:
            v = q.popleft()
            for u in dependants[v]:
                eff_counts[u] += 1
                if not eff_vals[u] and eff_counts[u] >= thresholds[u]:
                    eff_vals[u] = True
                    q.append(u)

        # Greatest fixpoint -> on_paper
        onp_vals = [True] * num_nodes
        onp_counts = list(num_inputs)
        q.clear()
        for pid, pair in enumerate(pairs_list):
            th = thresholds[pid]
            if th == -1 or (th == 0 and pair not in in_place_set):
                onp_vals[pid] = False
                q.append(pid)

        while q:
            v = q.popleft()
            for u in dependants[v]:
                onp_counts[u] -= 1
                if onp_vals[u] and onp_counts[u] < thresholds[u]:
                    onp_vals[u] = False
                    q.append(u)

        self._effective = {pairs_list[i] for i in range(num_pairs) if eff_vals[i]}
        self._on_paper = {pairs_list[i] for i in range(num_pairs) if onp_vals[i]}

    def in_place(self, p: Pair) -> bool:
        """Return True if pair p is in place at this state's date."""
        return p in self._in_place

    def waivers(self, p: Pair) -> tuple[Exc, ...]:
        """Return open exceptions waiving pair p in this state."""
        return self._waivers.get(p, ())

    def direct(self, p: Pair) -> bool:
        """Return True if pair p is in place and not waived."""
        return p in self._in_place and p not in self._waivers

    def effective(self, p: Pair) -> bool:
        """Return True if pair p holds under the least fixpoint."""
        return p in self._effective

    def on_paper(self, p: Pair) -> bool:
        """Return True if pair p holds under the greatest fixpoint."""
        return p in self._on_paper


def _reason_for_pair(state: State, pair: Pair) -> Reason:
    ctrl_id, asset_id = pair
    ctrl = state.register.controls.get(ctrl_id)
    if ctrl is None or asset_id not in ctrl.applies_to:
        return Reason(pair=pair, kind="not_applied", detail="")
    if pair in state.failed or ctrl.status == "failed":
        return Reason(pair=pair, kind="failed", detail="")
    if ctrl.status == "planned":
        return Reason(pair=pair, kind="planned", detail="")
    if ctrl.start is not None and state.d < ctrl.start:
        return Reason(pair=pair, kind="not_started", detail=ctrl.start.isoformat())
    if ctrl.until is not None and state.d >= ctrl.until:
        return Reason(pair=pair, kind="retired", detail=ctrl.until.isoformat())
    waiver_ids = ",".join(exc.id for exc in state.waivers(pair))
    return Reason(pair=pair, kind="waived", detail=waiver_ids)


def _unique_ref_pairs(expr: Expr, asset_id: str) -> list[Pair]:
    seen: set[Pair] = set()
    ordered: list[Pair] = []
    for ref in refs(expr):
        pair = (ref.control, ref.asset if ref.asset is not None else asset_id)
        if pair not in seen:
            seen.add(pair)
            ordered.append(pair)
    return ordered


def _covered_assets(register: Register, exc: Exc) -> list[str]:
    """Assets in scope where at least one waived control actually applies."""
    return [a for a in exc.scope if any(a in register.controls[c].applies_to for c in exc.waives)]


def exception_verdict(state: State, exc: Exc) -> ExcVerdict:
    """Compute per-asset and overall verdict and reasons for an exception."""
    by_asset: dict[str, str] = {}
    reasons: dict[str, tuple[Reason, ...]] = {}

    if exc.compensated_by is None:
        for asset_id in _covered_assets(state.register, exc):
            by_asset[asset_id] = "accepted"
        return ExcVerdict(id=exc.id, verdict="accepted", by_asset=by_asset, reasons=reasons)

    comp = exc.compensated_by
    for asset_id in _covered_assets(state.register, exc):
        if holds(comp, asset_id, state.direct):
            by_asset[asset_id] = "solid"
            continue
        if holds(comp, asset_id, state.effective):
            by_asset[asset_id] = "chained"
        elif holds(comp, asset_id, state.on_paper):
            by_asset[asset_id] = "circular"
        else:
            by_asset[asset_id] = "void"

        asset_reasons = tuple(
            _reason_for_pair(state, pair)
            for pair in _unique_ref_pairs(comp, asset_id)
            if not state.direct(pair)
        )
        reasons[asset_id] = asset_reasons

    worst = min(by_asset.values(), key=lambda v: VERDICT_ORDER[v])
    return ExcVerdict(id=exc.id, verdict=worst, by_asset=by_asset, reasons=reasons)


def objective_verdicts(state: State) -> list[ObjVerdict]:
    """Compute verdicts for every (objective, asset) pair in the register."""
    out: list[ObjVerdict] = []
    for obj in state.register.objectives.values():
        for asset_id in obj.assets:
            onp = holds(obj.requires, asset_id, state.on_paper)
            if holds(obj.requires, asset_id, state.direct):
                out.append(
                    ObjVerdict(
                        objective=obj.id,
                        asset=asset_id,
                        verdict="held",
                        on_paper=onp,
                        missing=(),
                    )
                )
            elif holds(obj.requires, asset_id, state.effective):
                out.append(
                    ObjVerdict(
                        objective=obj.id,
                        asset=asset_id,
                        verdict="leaning",
                        on_paper=onp,
                        missing=(),
                    )
                )
            else:
                missing = tuple(
                    _reason_for_pair(state, pair)
                    for pair in _unique_ref_pairs(obj.requires, asset_id)
                    if not state.effective(pair)
                )
                out.append(
                    ObjVerdict(
                        objective=obj.id,
                        asset=asset_id,
                        verdict="lost",
                        on_paper=onp,
                        missing=missing,
                    )
                )
    return out


class _ConeEvaluator:
    """Fast least-fixpoint evaluator restricted to an objective's cone of influence."""

    def __init__(self, register: Register, obj_id: str, asset_id: str, base: State) -> None:
        obj = register.objectives[obj_id]
        self.obj_expr = obj.requires
        self.asset_id = asset_id

        cone_pairs: list[Pair] = []
        cone_set: set[Pair] = set()
        q: deque[Pair] = deque()

        for ref in refs(obj.requires):
            pair = (ref.control, ref.asset if ref.asset is not None else asset_id)
            if pair not in cone_set:
                cone_set.add(pair)
                cone_pairs.append(pair)
                q.append(pair)

        candidate_excs: set[str] = set()
        waivers_by_pair: dict[Pair, tuple[Exc, ...]] = {}
        while q:
            pair = q.popleft()
            ws = base.waivers(pair)
            if ws:
                waivers_by_pair[pair] = ws
                if base.in_place(pair):
                    for exc in ws:
                        candidate_excs.add(exc.id)
                for exc in ws:
                    if exc.compensated_by is not None:
                        for ref in refs(exc.compensated_by):
                            np = (ref.control, ref.asset if ref.asset is not None else pair[1])
                            if np not in cone_set:
                                cone_set.add(np)
                                cone_pairs.append(np)
                                q.append(np)

        self.candidates = tuple(sorted(candidate_excs))
        self.pair_to_id = {p: i for i, p in enumerate(cone_pairs)}
        self.num_pairs = len(cone_pairs)
        self.in_place_flags = [base.in_place(p) for p in cone_pairs]

        # Pre-compile waivers per pair id.
        # Each entry: (pid, is_in_place, tuple_of_(exc_id, comp_root_or_None))
        self.waived_specs: list[tuple[int, bool, tuple[tuple[str, int | None], ...]]] = []

        self.gate_thresholds: list[int] = []
        self.gate_children: list[tuple[int, ...]] = []
        expr_cache: dict[tuple[int, str], int] = {}

        def _compile(expr: Expr, a_id: str) -> int:
            if isinstance(expr, Ref):
                return self.pair_to_id[(expr.control, expr.asset if expr.asset is not None else a_id)]
            key = (id(expr), a_id)
            if key in expr_cache:
                return expr_cache[key]
            stack: list[tuple[str, AtLeast, str]] = [("enter", expr, a_id)]
            last = -1
            while stack:
                op, node, cur_a = stack.pop()
                ckey = (id(node), cur_a)
                if ckey in expr_cache:
                    last = expr_cache[ckey]
                elif op == "enter":
                    stack.append(("build", node, cur_a))
                    for item in reversed(node.items):
                        if isinstance(item, AtLeast):
                            stack.append(("enter", item, cur_a))
                    continue
                else:
                    cids = tuple(
                        self.pair_to_id[(it.control, it.asset if it.asset is not None else cur_a)]
                        if isinstance(it, Ref)
                        else expr_cache[(id(it), cur_a)]
                        for it in node.items
                    )
                    nid = self.num_pairs + len(self.gate_thresholds)
                    self.gate_thresholds.append(node.n)
                    self.gate_children.append(cids)
                    expr_cache[ckey] = nid
                    last = nid
            return last

        for pair, ws in waivers_by_pair.items():
            pid = self.pair_to_id[pair]
            compiled = tuple(
                (exc.id, None if exc.compensated_by is None else _compile(exc.compensated_by, pair[1]))
                for exc in ws
            )
            self.waived_specs.append((pid, self.in_place_flags[pid], compiled))

        self.obj_root = _compile(obj.requires, asset_id)

        # Build static edges for AtLeast gates.
        self.total_nodes = self.num_pairs + len(self.gate_thresholds)
        self.base_dependants: list[list[int]] = [[] for _ in range(self.total_nodes)]
        for idx, children in enumerate(self.gate_children):
            gid = self.num_pairs + idx
            for cid in children:
                self.base_dependants[cid].append(gid)

    def holds_for(self, selected: frozenset[str]) -> bool:
        """Evaluate f(selected) on the cone subgraph."""
        total = self.total_nodes
        thresholds = [0] * self.num_pairs + self.gate_thresholds
        dependants = [list(adj) for adj in self.base_dependants]
        vals = [False] * total
        counts = [0] * total
        q: deque[int] = deque()

        waived_pids: set[int] = set()
        for pid, is_ip, specs in self.waived_specs:
            active_roots: list[int | None] = []
            for exc_id, root in specs:
                if not is_ip or exc_id in selected:
                    active_roots.append(root)
            if not active_roots:
                continue
            waived_pids.add(pid)
            if any(r is None for r in active_roots):
                thresholds[pid] = -1
            else:
                thresholds[pid] = len(active_roots)
                for r in active_roots:
                    assert r is not None
                    dependants[r].append(pid)

        for pid in range(self.num_pairs):
            if pid not in waived_pids and self.in_place_flags[pid]:
                vals[pid] = True
                q.append(pid)

        while q:
            v = q.popleft()
            if v == self.obj_root:
                return True
            for u in dependants[v]:
                counts[u] += 1
                if not vals[u] and counts[u] >= thresholds[u]:
                    vals[u] = True
                    q.append(u)

        return vals[self.obj_root]


def _find_next_mhs(
    breaking: list[frozenset[str]],
    repairs_set: set[frozenset[str]],
) -> frozenset[str] | None:
    """Find one minimal hitting set of breaking not in repairs_set, or None."""
    # Iterative DFS over (uncovered_choice_list, index, current, forbidden)
    # Use small recursion-free stack of frames.
    def _is_minimal_prefix(cur: frozenset[str]) -> bool:
        for elem in cur:
            uniquely_hits = False
            for b in breaking:
                if elem in b and len(b & cur) == 1:
                    uniquely_hits = True
                    break
            if not uniquely_hits:
                return False
        return True

    # Frame: [candidates_tuple, idx, current_frozenset, forbidden_frozenset]
    stack: list[tuple[tuple[str, ...], int, frozenset[str], frozenset[str]]] = []

    def _push_next(cur: frozenset[str], forb: frozenset[str]) -> frozenset[str] | None:
        while True:
            for r in repairs_set:
                if r <= cur:
                    return None
            if not _is_minimal_prefix(cur):
                return None
            uncovered = [b for b in breaking if not (b & cur)]
            if not uncovered:
                if cur in repairs_set:
                    return None
                return cur
            smallest = min(uncovered, key=len)
            cands = tuple(sorted(smallest - forb))
            if not cands:
                return None
            if len(cands) == 1:
                cur = cur | {cands[0]}
                continue
            stack.append((cands, 0, cur, forb))
            return None

    res = _push_next(frozenset(), frozenset())
    if res is not None:
        return res

    while stack:
        cands, idx, cur, forb = stack.pop()
        if idx >= len(cands):
            continue
        chosen = cands[idx]
        if idx + 1 < len(cands):
            stack.append((cands, idx + 1, cur, forb | {chosen}))
        res = _push_next(cur | {chosen}, forb)
        if res is not None:
            return res

    return None


def blame(
    register: Register,
    objective_id: str,
    asset: str,
    d: date,
    as_of: date | None = None,
    assume_lapse: bool = False,
    cap: int = 50,
) -> Blame:
    """Find minimal breaking sets and minimal repair sets for a lost (objective, asset)."""
    if objective_id not in register.objectives:
        raise KeyError(f"unknown objective {objective_id!r}")
    obj = register.objectives[objective_id]
    if asset not in obj.assets:
        raise ValueError(f"objective {objective_id!r} does not apply to asset {asset!r}")

    base = State(register, d, as_of, assume_lapse)
    if holds(obj.requires, asset, base.effective):
        return Blame(
            baseline_lost=False,
            breaking=(),
            repair=(),
            truncated=False,
            joint=False,
        )

    cone = _ConeEvaluator(register, objective_id, asset, base)
    if not cone.holds_for(frozenset()):
        return Blame(
            baseline_lost=True,
            breaking=(),
            repair=(),
            truncated=False,
            joint=False,
        )

    all_excs = frozenset(cone.candidates)
    breaking: list[frozenset[str]] = []
    repairs: list[frozenset[str]] = []
    repairs_set: set[frozenset[str]] = set()
    truncated = False

    def _shrink(subset: frozenset[str]) -> frozenset[str]:
        cur = set(subset)
        for eid in sorted(subset):
            cur.remove(eid)
            if cone.holds_for(frozenset(cur)):
                cur.add(eid)
        return frozenset(cur)

    # Seed all size-1 breaking sets first so `joint` is accurate even under cap.
    for eid in cone.candidates:
        if not cone.holds_for(frozenset((eid,))):
            if len(breaking) >= cap:
                truncated = True
                break
            breaking.append(frozenset((eid,)))

    if not truncated and not breaking:
        if cap <= 0:
            truncated = True
        else:
            breaking.append(_shrink(all_excs))

    while not truncated:
        hitting = _find_next_mhs(breaking, repairs_set)
        if hitting is None:
            break
        remaining = all_excs - hitting
        if cone.holds_for(remaining):
            if len(repairs) >= cap:
                truncated = True
                break
            repairs.append(hitting)
            repairs_set.add(hitting)
        else:
            if len(breaking) >= cap:
                truncated = True
                break
            breaking.append(_shrink(remaining))

    sorted_breaking = tuple(
        sorted((tuple(sorted(b)) for b in breaking), key=lambda t: (len(t), t))
    )
    sorted_repairs = tuple(
        sorted((tuple(sorted(r)) for r in repairs), key=lambda t: (len(t), t))
    )
    joint = len(sorted_breaking) > 0 and all(len(b) >= 2 for b in sorted_breaking)
    return Blame(
        baseline_lost=False,
        breaking=sorted_breaking,
        repair=sorted_repairs,
        truncated=truncated,
        joint=joint,
    )


def circles(state: State) -> list[tuple[str, ...]]:
    """Find groups of exceptions vouching for each other in circular dependencies."""
    # Vertices: pairs that are on_paper but not effective.
    nodes: list[Pair] = [
        pair
        for pair in state._on_paper  # noqa: SLF001
        if not state.effective(pair)
    ]
    if not nodes:
        return []

    node_set = set(nodes)
    adj: dict[Pair, list[Pair]] = {p: [] for p in nodes}
    circular_waivers: dict[Pair, tuple[str, ...]] = {}

    for pair in nodes:
        asset_id = pair[1]
        circ_ids: list[str] = []
        seen_neighbors: set[Pair] = set()
        for exc in state.waivers(pair):
            if exc.compensated_by is None:
                continue
            if holds(exc.compensated_by, asset_id, state.effective):
                continue
            circ_ids.append(exc.id)
            for ref in refs(exc.compensated_by):
                q = (ref.control, ref.asset if ref.asset is not None else asset_id)
                if q in node_set and q not in seen_neighbors:
                    seen_neighbors.add(q)
                    adj[pair].append(q)
        circular_waivers[pair] = tuple(circ_ids)

    # Iterative Tarjan's SCC algorithm.
    index_counter = 0
    indices: dict[Pair, int] = {}
    lowlink: dict[Pair, int] = {}
    on_stack: set[Pair] = set()
    scc_stack: list[Pair] = []
    sccs: list[list[Pair]] = []

    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[Pair, int]] = [(start, 0)]
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        scc_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            neighbors = adj[v]
            if ni < len(neighbors):
                call_stack[-1] = (v, ni + 1)
                w = neighbors[ni]
                if w not in indices:
                    indices[w] = index_counter
                    lowlink[w] = index_counter
                    index_counter += 1
                    scc_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[Pair] = []
                    while True:
                        w = scc_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(comp)

    unique_groups: set[tuple[str, ...]] = set()
    for comp in sccs:
        if len(comp) == 1:
            only_node = comp[0]
            if only_node not in adj[only_node]:
                continue
        ids: set[str] = set()
        for p in comp:
            ids.update(circular_waivers[p])
        if ids:
            unique_groups.add(tuple(sorted(ids)))

    return sorted(unique_groups)


def load_on_controls(
    register: Register,
    d: date,
    as_of: date | None = None,
    assume_lapse: bool = False,
) -> list[Load]:
    """Measure blast radius and exception load placed on each control."""
    actual_as_of = d if as_of is None else as_of
    base = State(register, d, actual_as_of, assume_lapse)
    base_exc = {exc.id: exception_verdict(base, exc).verdict for exc in base.open}
    base_obj = {
        (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(base)
    }

    no_exc_reg = Register(
        assets=register.assets,
        controls=register.controls,
        objectives=register.objectives,
        exceptions={},
    )
    no_exc_base = State(no_exc_reg, d, actual_as_of, assume_lapse)
    no_exc_base_obj = {
        (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(no_exc_base)
    }

    # Pre-index open exceptions mentioning each control.
    leaning_by_ctrl: dict[str, list[str]] = {cid: [] for cid in register.controls}
    for exc in base.open:
        if exc.compensated_by is None:
            continue
        mentioned = {ref.control for ref in refs(exc.compensated_by)}
        for cid in mentioned:
            if cid in leaning_by_ctrl:
                leaning_by_ctrl[cid].append(exc.id)

    results: list[Load] = []
    for ctrl_id, ctrl in register.controls.items():
        fail_pairs = frozenset(
            (ctrl_id, asset_id)
            for asset_id in ctrl.applies_to
            if base.direct((ctrl_id, asset_id))
        )
        if not fail_pairs:
            continue

        sim = State(register, d, actual_as_of, assume_lapse, failed=fail_pairs)
        excs_hit = tuple(
            exc.id
            for exc in base.open
            if base_exc[exc.id] not in ("void", "circular")
            and exception_verdict(sim, exc).verdict in ("void", "circular")
        )
        objs_hit = tuple(
            (ov.objective, ov.asset)
            for ov in objective_verdicts(sim)
            if base_obj[(ov.objective, ov.asset)] != "lost" and ov.verdict == "lost"
        )

        no_exc_sim = State(no_exc_reg, d, actual_as_of, assume_lapse, failed=fail_pairs)
        objs_hit_without = tuple(
            (ov.objective, ov.asset)
            for ov in objective_verdicts(no_exc_sim)
            if no_exc_base_obj[(ov.objective, ov.asset)] != "lost" and ov.verdict == "lost"
        )

        if not excs_hit and not objs_hit and not objs_hit_without:
            continue

        results.append(
            Load(
                control=ctrl_id,
                leaning=tuple(leaning_by_ctrl[ctrl_id]),
                exceptions_hit=excs_hit,
                objectives_hit=objs_hit,
                objectives_hit_without_exceptions=objs_hit_without,
            )
        )

    results.sort(
        key=lambda item: (
            -(len(item.objectives_hit) - len(item.objectives_hit_without_exceptions)),
            -len(item.exceptions_hit),
            item.control,
        )
    )
    return results
