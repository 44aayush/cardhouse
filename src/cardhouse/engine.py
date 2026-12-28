"""Evaluation engine for cardhouse: fixpoints, verdicts, blame, circles, and load."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import date
from typing import Any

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
    needs_fix: tuple[tuple[str, tuple[Reason, ...]], ...] = ()


@dataclass(frozen=True)
class Support:
    """Direct controls standing behind a leaning objective and double-counting status."""

    standing: tuple[Pair, ...]
    double_counted: tuple[Pair, ...]
    certain: bool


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
    if exc.closed is not None:
        return d < exc.closed
    if exc.expires is None or d <= exc.expires:
        return True
    if assume_lapse:
        return True
    return exc.expires < as_of


def _compile_pid_expr(expr: Expr, asset_id: str, pair_to_id: dict[Pair, int]) -> Any:
    if isinstance(expr, Ref):
        return pair_to_id[(expr.control, expr.asset if expr.asset is not None else asset_id)]
    work: list[tuple[str, Any]] = [("visit", expr)]
    results: list[Any] = []
    while work:
        op, payload = work.pop()
        if op == "build":
            n, count = payload
            items = tuple(results[-count:])
            del results[-count:]
            results.append((n, items))
        elif isinstance(payload, Ref):
            results.append(
                pair_to_id[(payload.control, payload.asset if payload.asset is not None else asset_id)]
            )
        else:
            work.append(("build", (payload.n, len(payload.items))))
            for child in reversed(payload.items):
                work.append(("visit", child))
    return results[0]


def _eval_compiled(node: Any, arr: list[bool]) -> bool:
    if isinstance(node, int):
        return arr[node]
    stack: list[list[Any]] = [[node, 0, 0]]
    while stack:
        frame = stack[-1]
        n, items = frame[0]
        idx: int = frame[1]
        cnt: int = frame[2]
        if cnt >= n:
            stack.pop()
            if not stack:
                return True
            stack[-1][2] += 1
            continue
        if cnt + (len(items) - idx) < n:
            stack.pop()
            if not stack:
                return False
            continue
        child = items[idx]
        frame[1] = idx + 1
        if isinstance(child, int):
            if arr[child]:
                frame[2] = cnt + 1
        else:
            stack.append([child, 0, 0])
    return False


class _RegisterCache:
    """Precomputed pair universe and compiled expressions for a Register."""

    def __init__(self, register: Register) -> None:
        pair_set: set[Pair] = set()
        for ctrl in register.controls.values():
            for asset_id in ctrl.applies_to:
                pair_set.add((ctrl.id, asset_id))

        obj_ref_ctrls: dict[str, frozenset[str]] = {}
        for obj in register.objectives.values():
            obj_refs = tuple(refs(obj.requires))
            obj_ref_ctrls[obj.id] = frozenset(r.control for r in obj_refs)
            for ref in obj_refs:
                if ref.asset is not None:
                    pair_set.add((ref.control, ref.asset))
                else:
                    ctrl = register.controls.get(ref.control)
                    applies = ctrl.applies_to if ctrl is not None else frozenset()
                    for asset_id in obj.assets:
                        if asset_id not in applies:
                            pair_set.add((ref.control, asset_id))

        exc_ref_ctrls: dict[str, frozenset[str]] = {}
        for exc in register.exceptions.values():
            if exc.compensated_by is None:
                exc_ref_ctrls[exc.id] = frozenset()
                continue
            comp_refs = tuple(refs(exc.compensated_by))
            exc_ref_ctrls[exc.id] = frozenset(r.control for r in comp_refs)
            for ref in comp_refs:
                if ref.asset is not None:
                    pair_set.add((ref.control, ref.asset))
                else:
                    ctrl = register.controls.get(ref.control)
                    applies = ctrl.applies_to if ctrl is not None else frozenset()
                    for asset_id in exc.scope:
                        if asset_id not in applies:
                            pair_set.add((ref.control, asset_id))

        self.pairs_list: tuple[Pair, ...] = tuple(pair_set)
        self.pair_to_id: dict[Pair, int] = {p: i for i, p in enumerate(self.pairs_list)}
        self.num_pairs: int = len(self.pairs_list)

        self.ctrl_entries: tuple[tuple[str, str, date | None, date | None, tuple[int, ...]], ...] = tuple(
            (
                ctrl.id,
                ctrl.status,
                ctrl.start,
                ctrl.until,
                tuple(self.pair_to_id[(ctrl.id, a)] for a in ctrl.applies_to),
            )
            for ctrl in register.controls.values()
        )

        self.exc_covered_assets: dict[str, tuple[str, ...]] = {}
        self.exc_waived_pids: dict[str, tuple[int, ...]] = {}
        for exc in register.exceptions.values():
            self.exc_covered_assets[exc.id] = tuple(
                a for a in exc.scope if any(a in register.controls[c].applies_to for c in exc.waives)
            )
            self.exc_waived_pids[exc.id] = tuple(
                self.pair_to_id[(c, a)]
                for c in exc.waives
                for a in exc.scope
                if a in register.controls[c].applies_to
            )

        self.obj_compiled: tuple[tuple[str, str, Any], ...] = tuple(
            (obj.id, asset_id, _compile_pid_expr(obj.requires, asset_id, self.pair_to_id))
            for obj in register.objectives.values()
            for asset_id in obj.assets
        )
        self.obj_by_key: dict[tuple[str, str], Any] = {
            (obj_id, asset_id): node for obj_id, asset_id, node in self.obj_compiled
        }
        self.obj_ref_ctrls: dict[str, frozenset[str]] = obj_ref_ctrls
        self.exc_ref_ctrls: dict[str, frozenset[str]] = exc_ref_ctrls

        referenced: set[str] = set()
        for cs in obj_ref_ctrls.values():
            referenced.update(cs)
        for cs in exc_ref_ctrls.values():
            referenced.update(cs)
        self.referenced_controls: frozenset[str] = frozenset(referenced)
        self._exc_comp_cache: dict[tuple[str, str], Any] = {}

    def get_exc_comp_compiled(self, exc: Exc, asset_id: str) -> Any:
        key = (exc.id, asset_id)
        node = self._exc_comp_cache.get(key)
        if node is None:
            assert exc.compensated_by is not None
            node = _compile_pid_expr(exc.compensated_by, asset_id, self.pair_to_id)
            self._exc_comp_cache[key] = node
        return node


def _get_register_cache(register: Register) -> _RegisterCache:
    cached = getattr(register, "_engine_cache", None)
    if cached is not None:
        return cached
    cache = _RegisterCache(register)
    object.__setattr__(register, "_engine_cache", cache)
    return cache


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

        cache = _get_register_cache(register)
        self._cache = cache
        num_pairs = cache.num_pairs
        pair_to_id = cache.pair_to_id

        base_open = [
            exc
            for exc in register.exceptions.values()
            if is_open(exc, d, self.as_of, assume_lapse)
        ]
        self.open: list[Exc] = (
            base_open if only is None else [exc for exc in base_open if exc.id in only]
        )

        in_place_arr = [False] * num_pairs
        for _cid, status, start, until, pids in cache.ctrl_entries:
            if (
                status == "in_force"
                and (start is None or start <= d)
                and (until is None or d < until)
            ):
                for pid in pids:
                    in_place_arr[pid] = True

        if failed:
            for pair in failed:
                pid = pair_to_id.get(pair)
                if pid is not None:
                    in_place_arr[pid] = False

        waivers_mut: dict[int, list[Exc]] = {}
        if only is None:
            for exc in base_open:
                for pid in cache.exc_waived_pids[exc.id]:
                    waivers_mut.setdefault(pid, []).append(exc)
        else:
            base_covered_pids: set[int] = set()
            for exc in base_open:
                in_only = exc.id in only
                for pid in cache.exc_waived_pids[exc.id]:
                    base_covered_pids.add(pid)
                    if in_only:
                        waivers_mut.setdefault(pid, []).append(exc)
            # Closing an exception confirms the controls it sets aside back in place.
            for pid in base_covered_pids:
                if pid not in waivers_mut:
                    in_place_arr[pid] = True

        self._in_place_arr = in_place_arr
        self._waivers_by_pid: dict[int, tuple[Exc, ...]] = {
            pid: tuple(es) for pid, es in waivers_mut.items()
        }

        if not self._waivers_by_pid:
            self._dir_arr = in_place_arr
            self._eff_arr = in_place_arr
            self._onp_arr = in_place_arr
            return

        dir_arr = in_place_arr.copy()
        for pid in self._waivers_by_pid:
            dir_arr[pid] = False
        self._dir_arr = dir_arr

        # Threshold encoding for nodes 0..num_pairs-1:
        #   0  = unwaived constant (value = in_place_arr[pid])
        #  -1  = waived by at least one uncompensated exception (constant False)
        #  >0  = waived by compensated exceptions (AND threshold = number of waivers)
        thresholds: list[int] = [0] * num_pairs
        num_inputs: list[int] = [0] * num_pairs
        dependants: list[list[int]] = [[] for _ in range(num_pairs)]
        expr_cache: dict[tuple[int, str], int] = {}

        def _compile_expr(expr: Expr, asset_id: str) -> int:
            if isinstance(expr, Ref):
                return pair_to_id[(expr.control, expr.asset if expr.asset is not None else asset_id)]

            key = (id(expr), asset_id)
            cached = expr_cache.get(key)
            if cached is not None:
                return cached

            stack: list[tuple[str, AtLeast, str]] = [("enter", expr, asset_id)]
            result_id = -1
            while stack:
                op, node, a_id = stack.pop()
                ckey = (id(node), a_id)
                if ckey in expr_cache:
                    nid = expr_cache[ckey]
                elif op == "enter":
                    stack.append(("build", node, a_id))
                    for item in reversed(node.items):
                        if isinstance(item, AtLeast):
                            stack.append(("enter", item, a_id))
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

        pairs_list = cache.pairs_list
        for pid, w_excs in self._waivers_by_pid.items():
            if any(e.compensated_by is None for e in w_excs):
                thresholds[pid] = -1
                continue
            thresholds[pid] = len(w_excs)
            num_inputs[pid] = len(w_excs)
            asset_id = pairs_list[pid][1]
            for exc in w_excs:
                assert exc.compensated_by is not None
                root_id = _compile_expr(exc.compensated_by, asset_id)
                dependants[root_id].append(pid)

        num_nodes = len(thresholds)

        # Least fixpoint -> effective
        eff_vals = [False] * num_nodes
        eff_counts = [0] * num_nodes
        q: deque[int] = deque()
        for pid in range(num_pairs):
            if thresholds[pid] == 0 and in_place_arr[pid]:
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
        for pid in range(num_pairs):
            th = thresholds[pid]
            if th == -1 or (th == 0 and not in_place_arr[pid]):
                onp_vals[pid] = False
                q.append(pid)

        while q:
            v = q.popleft()
            for u in dependants[v]:
                onp_counts[u] -= 1
                if onp_vals[u] and onp_counts[u] < thresholds[u]:
                    onp_vals[u] = False
                    q.append(u)

        self._eff_arr = eff_vals[:num_pairs]
        self._onp_arr = onp_vals[:num_pairs]

    def in_place(self, p: Pair) -> bool:
        """Return True if pair p is in place at this state's date."""
        pid = self._cache.pair_to_id.get(p)
        return pid is not None and self._in_place_arr[pid]

    def waivers(self, p: Pair) -> tuple[Exc, ...]:
        """Return open exceptions waiving pair p in this state."""
        pid = self._cache.pair_to_id.get(p)
        if pid is None:
            return ()
        return self._waivers_by_pid.get(pid, ())

    def direct(self, p: Pair) -> bool:
        """Return True if pair p is in place and not waived."""
        pid = self._cache.pair_to_id.get(p)
        return pid is not None and self._dir_arr[pid]

    def effective(self, p: Pair) -> bool:
        """Return True if pair p holds under the least fixpoint."""
        pid = self._cache.pair_to_id.get(p)
        return pid is not None and self._eff_arr[pid]

    def on_paper(self, p: Pair) -> bool:
        """Return True if pair p holds under the greatest fixpoint."""
        pid = self._cache.pair_to_id.get(p)
        return pid is not None and self._onp_arr[pid]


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
    cache = state._cache
    covered = cache.exc_covered_assets[exc.id]

    if exc.compensated_by is None:
        for asset_id in covered:
            by_asset[asset_id] = "accepted"
        return ExcVerdict(id=exc.id, verdict="accepted", by_asset=by_asset, reasons=reasons)

    comp = exc.compensated_by
    dir_arr = state._dir_arr
    eff_arr = state._eff_arr
    onp_arr = state._onp_arr
    for asset_id in covered:
        node = cache.get_exc_comp_compiled(exc, asset_id)
        if _eval_compiled(node, dir_arr):
            by_asset[asset_id] = "solid"
            continue
        if _eval_compiled(node, eff_arr):
            by_asset[asset_id] = "chained"
        elif _eval_compiled(node, onp_arr):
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


def _exception_verdicts_by_asset(
    state: State,
) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """Fast per-asset and overall exception verdicts without constructing Reason objects."""
    cache = state._cache
    dir_arr = state._dir_arr
    eff_arr = state._eff_arr
    onp_arr = state._onp_arr
    by_asset: dict[tuple[str, str], str] = {}
    overall: dict[str, str] = {}
    for exc in state.open:
        covered = cache.exc_covered_assets[exc.id]
        if exc.compensated_by is None:
            for asset_id in covered:
                by_asset[(exc.id, asset_id)] = "accepted"
            overall[exc.id] = "accepted"
        else:
            worst_rank = 99
            worst_v = "solid"
            for asset_id in covered:
                node = cache.get_exc_comp_compiled(exc, asset_id)
                if _eval_compiled(node, dir_arr):
                    v = "solid"
                elif _eval_compiled(node, eff_arr):
                    v = "chained"
                elif _eval_compiled(node, onp_arr):
                    v = "circular"
                else:
                    v = "void"
                by_asset[(exc.id, asset_id)] = v
                rk = VERDICT_ORDER[v]
                if rk < worst_rank:
                    worst_rank = rk
                    worst_v = v
            overall[exc.id] = worst_v
    return by_asset, overall


def objective_verdicts(state: State) -> list[ObjVerdict]:
    """Compute verdicts for every (objective, asset) pair in the register."""
    cache = state._cache
    dir_arr = state._dir_arr
    eff_arr = state._eff_arr
    onp_arr = state._onp_arr
    objs = state.register.objectives
    out: list[ObjVerdict] = []
    for obj_id, asset_id, node in cache.obj_compiled:
        onp = _eval_compiled(node, onp_arr)
        if _eval_compiled(node, dir_arr):
            out.append(
                ObjVerdict(
                    objective=obj_id,
                    asset=asset_id,
                    verdict="held",
                    on_paper=onp,
                    missing=(),
                )
            )
        elif _eval_compiled(node, eff_arr):
            out.append(
                ObjVerdict(
                    objective=obj_id,
                    asset=asset_id,
                    verdict="leaning",
                    on_paper=onp,
                    missing=(),
                )
            )
        else:
            missing = tuple(
                _reason_for_pair(state, pair)
                for pair in _unique_ref_pairs(objs[obj_id].requires, asset_id)
                if not state.effective(pair)
            )
            out.append(
                ObjVerdict(
                    objective=obj_id,
                    asset=asset_id,
                    verdict="lost",
                    on_paper=onp,
                    missing=missing,
                )
            )
    return out


def _objective_verdict_codes(state: State) -> dict[tuple[str, str], str]:
    """Fast (objective, asset) -> verdict string mapping without Reason/ObjVerdict objects."""
    cache = state._cache
    dir_arr = state._dir_arr
    eff_arr = state._eff_arr
    out: dict[tuple[str, str], str] = {}
    for obj_id, asset_id, node in cache.obj_compiled:
        if _eval_compiled(node, dir_arr):
            out[(obj_id, asset_id)] = "held"
        elif _eval_compiled(node, eff_arr):
            out[(obj_id, asset_id)] = "leaning"
        else:
            out[(obj_id, asset_id)] = "lost"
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
                for exc in ws:
                    candidate_excs.add(exc.id)
                    if exc.compensated_by is not None:
                        for ref in refs(exc.compensated_by):
                            np = (ref.control, ref.asset if ref.asset is not None else pair[1])
                            if np not in cone_set:
                                cone_set.add(np)
                                cone_pairs.append(np)
                                q.append(np)

        self.waivers_by_pair = waivers_by_pair
        self.candidates = tuple(sorted(candidate_excs))
        self.pair_to_id = {p: i for i, p in enumerate(cone_pairs)}
        self.num_pairs = len(cone_pairs)
        self.in_place_flags = [base.in_place(p) for p in cone_pairs]

        # Pre-compile waivers per pair id.
        # Each entry: (pid, tuple_of_(exc_id, comp_root_or_None))
        self.waived_specs: list[tuple[int, tuple[tuple[str, int | None], ...]]] = []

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
            self.waived_specs.append((pid, compiled))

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
        closed_in_place_pids: set[int] = set()
        for pid, specs in self.waived_specs:
            active_roots: list[int | None] = []
            for exc_id, root in specs:
                if exc_id in selected:
                    active_roots.append(root)
            if not active_roots:
                closed_in_place_pids.add(pid)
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
            if pid not in waived_pids and (self.in_place_flags[pid] or pid in closed_in_place_pids):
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
    state: State | None = None,
) -> Blame:
    """Find minimal breaking sets and minimal repair sets for a lost (objective, asset)."""
    if objective_id not in register.objectives:
        raise KeyError(f"unknown objective {objective_id!r}")
    obj = register.objectives[objective_id]
    if asset not in obj.assets:
        raise ValueError(f"objective {objective_id!r} does not apply to asset {asset!r}")

    base = state if state is not None else State(register, d, as_of, assume_lapse)
    obj_node = base._cache.obj_by_key[(objective_id, asset)]
    if _eval_compiled(obj_node, base._eff_arr):
        return Blame(
            baseline_lost=False,
            breaking=(),
            repair=(),
            truncated=False,
            joint=False,
            needs_fix=(),
        )

    cone = _ConeEvaluator(register, objective_id, asset, base)
    if not cone.holds_for(frozenset()):
        return Blame(
            baseline_lost=True,
            breaking=(),
            repair=(),
            truncated=False,
            joint=False,
            needs_fix=(),
        )

    all_excs = frozenset(cone.candidates)
    breaking: list[frozenset[str]] = []
    repairs: list[frozenset[str]] = []
    repairs_set: set[frozenset[str]] = set()

    def _shrink(subset: frozenset[str]) -> frozenset[str]:
        cur = set(subset)
        for eid in sorted(subset):
            cur.remove(eid)
            if cone.holds_for(frozenset(cur)):
                cur.add(eid)
        return frozenset(cur)

    # Collect all singleton breakers first regardless of cap (they belong to every repair set).
    for eid in cone.candidates:
        if not cone.holds_for(frozenset((eid,))):
            breaking.append(frozenset((eid,)))

    truncated = len(breaking) > cap
    if not breaking:
        if cap <= 0:
            truncated = True
        else:
            breaking.append(_shrink(all_excs))

    stop_search = cap <= 0
    while not stop_search:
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

    all_sorted_breaking = sorted(
        (tuple(sorted(b)) for b in breaking), key=lambda t: (len(t), t)
    )
    sorted_breaking = tuple(all_sorted_breaking[:cap] if cap > 0 else ())
    sorted_repairs = tuple(
        sorted((tuple(sorted(r)) for r in repairs), key=lambda t: (len(t), t))
    )
    joint = len(all_sorted_breaking) > 0 and all(len(b) >= 2 for b in all_sorted_breaking)

    repair_exc_ids = sorted({eid for grp in sorted_repairs for eid in grp})
    needs_fix_list: list[tuple[str, tuple[Reason, ...]]] = []
    if repair_exc_ids:
        exc_bad_pairs: dict[str, list[Pair]] = {}
        for pair, ws in cone.waivers_by_pair.items():
            if not base.in_place(pair):
                for exc in ws:
                    exc_bad_pairs.setdefault(exc.id, []).append(pair)
        for eid in repair_exc_ids:
            bad_pairs = exc_bad_pairs.get(eid)
            if bad_pairs:
                reasons = tuple(_reason_for_pair(base, p) for p in sorted(set(bad_pairs)))
                needs_fix_list.append((eid, reasons))

    return Blame(
        baseline_lost=False,
        breaking=sorted_breaking,
        repair=sorted_repairs,
        truncated=truncated,
        joint=joint,
        needs_fix=tuple(needs_fix_list),
    )


def support(state: State, objective_id: str, asset: str) -> Support:
    """Compute direct standing controls and double counting for an objective on an asset."""
    if objective_id not in state.register.objectives:
        raise KeyError(f"unknown objective {objective_id!r}")
    obj = state.register.objectives[objective_id]
    if asset not in obj.assets:
        raise ValueError(f"objective {objective_id!r} does not apply to asset {asset!r}")

    req_pairs = _unique_ref_pairs(obj.requires, asset)
    req_direct_set: set[Pair] = {p for p in req_pairs if state.direct(p)}

    standing_list: list[Pair] = []
    standing_seen: set[Pair] = set()
    for p in req_pairs:
        if p in req_direct_set and p not in standing_seen:
            standing_seen.add(p)
            standing_list.append(p)

    visited_waived: set[Pair] = set()
    q: deque[Pair] = deque()
    for p in req_pairs:
        if state.waivers(p) and state.effective(p) and p not in visited_waived:
            visited_waived.add(p)
            q.append(p)

    comp_direct_set: set[Pair] = set()
    cone_waived: dict[Pair, tuple[Exc, ...]] = {}
    cone_pairs_all: set[Pair] = set(req_pairs)

    while q:
        pair = q.popleft()
        ws = state.waivers(pair)
        cone_waived[pair] = ws
        for exc in ws:
            if exc.compensated_by is None:
                continue
            for np in _unique_ref_pairs(exc.compensated_by, pair[1]):
                cone_pairs_all.add(np)
                if state.direct(np):
                    comp_direct_set.add(np)
                    if np not in standing_seen:
                        standing_seen.add(np)
                        standing_list.append(np)
                elif state.waivers(np) and state.effective(np) and np not in visited_waived:
                    visited_waived.add(np)
                    q.append(np)

    standing = tuple(standing_list)
    if holds(obj.requires, asset, state.direct) or not holds(obj.requires, asset, state.effective):
        return Support(standing=standing, double_counted=(), certain=True)

    shared = tuple(p for p in standing_list if p in req_direct_set and p in comp_direct_set)
    if not shared:
        return Support(standing=standing, double_counted=(), certain=True)

    cone_direct = {p for p in cone_pairs_all if state.direct(p)}

    def _split_works(x_req: set[Pair], x_comp: set[Pair]) -> bool:
        comp_truth = cone_direct - x_req
        changed = True
        while changed:
            changed = False
            for wp, ws in cone_waived.items():
                if wp in comp_truth:
                    continue
                if all(
                    exc.compensated_by is not None
                    and holds(exc.compensated_by, wp[1], comp_truth.__contains__)
                    for exc in ws
                ):
                    comp_truth.add(wp)
                    changed = True

        def _req_pred(p: Pair) -> bool:
            if p in cone_waived:
                return p in comp_truth
            if state.direct(p):
                return p not in x_comp
            return False

        return holds(obj.requires, asset, _req_pred)

    shared_set = set(shared)
    if len(shared) <= 10:
        n_shared = len(shared)
        for mask in range(1 << n_shared):
            x_req = {shared[i] for i in range(n_shared) if (mask >> i) & 1}
            if _split_works(x_req, shared_set - x_req):
                return Support(standing=standing, double_counted=(), certain=True)
        return Support(standing=standing, double_counted=shared, certain=True)

    if _split_works(shared_set, set()):
        return Support(standing=standing, double_counted=(), certain=True)
    return Support(standing=standing, double_counted=shared, certain=False)


def circles(state: State) -> list[tuple[str, ...]]:
    """Find groups of exceptions vouching for each other in circular dependencies."""
    cache = state._cache
    nodes: list[Pair] = [
        pair
        for pid, pair in enumerate(cache.pairs_list)
        if state._onp_arr[pid] and not state._eff_arr[pid]
    ]
    if not nodes:
        return []

    node_set = set(nodes)
    adj: dict[Pair, list[Pair]] = {p: [] for p in nodes}

    for pair in nodes:
        asset_id = pair[1]
        seen_neighbors: set[Pair] = set()
        for exc in state.waivers(pair):
            if exc.compensated_by is None:
                continue
            if holds(exc.compensated_by, asset_id, state.effective):
                continue
            for ref in refs(exc.compensated_by):
                q = (ref.control, ref.asset if ref.asset is not None else asset_id)
                if q in node_set and q not in seen_neighbors:
                    seen_neighbors.add(q)
                    adj[pair].append(q)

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
        comp_set = set(comp)
        ids: set[str] = set()
        for p in comp:
            asset_id = p[1]
            for exc in state.waivers(p):
                if exc.compensated_by is None:
                    continue
                if holds(exc.compensated_by, asset_id, state.effective):
                    continue
                for ref in refs(exc.compensated_by):
                    q = (ref.control, ref.asset if ref.asset is not None else asset_id)
                    if q in comp_set:
                        ids.add(exc.id)
                        break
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
    cache = base._cache
    _, base_exc = _exception_verdicts_by_asset(base)
    base_obj = _objective_verdict_codes(base)

    not_bad_excs = [
        exc
        for exc in base.open
        if exc.compensated_by is not None and base_exc[exc.id] not in ("void", "circular")
    ]
    non_lost_objs = [
        (obj_id, asset_id, node)
        for obj_id, asset_id, node in cache.obj_compiled
        if base_obj[(obj_id, asset_id)] != "lost"
    ]

    no_exc_in_place = base._in_place_arr
    no_exc_objs_by_ctrl: dict[str, list[tuple[str, str, Any]]] = {
        cid: [] for cid in register.controls
    }
    for obj_id, asset_id, node in cache.obj_compiled:
        if _eval_compiled(node, no_exc_in_place):
            for cid in cache.obj_ref_ctrls[obj_id]:
                if cid in no_exc_objs_by_ctrl:
                    no_exc_objs_by_ctrl[cid].append((obj_id, asset_id, node))

    # Pre-index open exceptions mentioning each control.
    leaning_by_ctrl: dict[str, list[str]] = {cid: [] for cid in register.controls}
    for exc in base.open:
        if exc.compensated_by is None:
            continue
        for cid in cache.exc_ref_ctrls[exc.id]:
            if cid in leaning_by_ctrl:
                leaning_by_ctrl[cid].append(exc.id)

    results: list[Load] = []
    for ctrl_id, ctrl in register.controls.items():
        if ctrl_id not in cache.referenced_controls:
            continue
        fail_pairs = frozenset(
            (ctrl_id, asset_id)
            for asset_id in ctrl.applies_to
            if base.direct((ctrl_id, asset_id))
        )
        if not fail_pairs:
            continue

        sim = State(register, d, actual_as_of, assume_lapse, failed=fail_pairs)
        sim_eff = sim._eff_arr
        excs_hit = tuple(
            exc.id
            for exc in not_bad_excs
            if any(
                not _eval_compiled(cache.get_exc_comp_compiled(exc, asset_id), sim_eff)
                for asset_id in cache.exc_covered_assets[exc.id]
            )
        )
        objs_hit = tuple(
            (obj_id, asset_id)
            for obj_id, asset_id, node in non_lost_objs
            if not _eval_compiled(node, sim_eff)
        )

        cand_no_exc = no_exc_objs_by_ctrl[ctrl_id]
        if cand_no_exc:
            sim_no_exc_arr = no_exc_in_place.copy()
            for p in fail_pairs:
                sim_no_exc_arr[cache.pair_to_id[p]] = False
            objs_hit_without = tuple(
                (obj_id, asset_id)
                for obj_id, asset_id, node in cand_no_exc
                if not _eval_compiled(node, sim_no_exc_arr)
            )
        else:
            objs_hit_without = ()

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
