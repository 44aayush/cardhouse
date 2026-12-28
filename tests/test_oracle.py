from datetime import date, timedelta
import random

from cardhouse.engine import (
    VERDICT_ORDER,
    State,
    blame,
    exception_verdict,
    objective_verdicts,
    support,
)
from cardhouse.model import Ref, parse


def _oracle_is_open(exc, d: date, as_of: date, assume_lapse: bool) -> bool:
    if d < exc.approved:
        return False
    if exc.closed is not None:
        return d < exc.closed
    if exc.expires is None or d <= exc.expires:
        return True
    if assume_lapse:
        return True
    return exc.expires < as_of


def _oracle_eval(expr, asset: str, truth: set[tuple[str, str]]) -> bool:
    if isinstance(expr, Ref):
        return (expr.control, expr.asset if expr.asset is not None else asset) in truth
    return sum(1 for item in expr.items if _oracle_eval(item, asset, truth)) >= expr.n


def _oracle_in_place(reg, pair: tuple[str, str], d: date, failed: frozenset[tuple[str, str]]) -> bool:
    if pair in failed:
        return False
    c_id, a_id = pair
    ctrl = reg.controls.get(c_id)
    if ctrl is None or a_id not in ctrl.applies_to:
        return False
    if ctrl.status != "in_force":
        return False
    if ctrl.start is not None and d < ctrl.start:
        return False
    if ctrl.until is not None and d >= ctrl.until:
        return False
    return True


def _oracle_fixpoints(
    reg,
    d: date,
    as_of: date,
    assume_lapse: bool,
    only: set[str] | None,
    failed: frozenset[tuple[str, str]],
):
    pairs = sorted(
        {(c.id, a) for c in reg.controls.values() for a in reg.assets}
    )
    open_excs = [e for e in reg.exceptions.values() if _oracle_is_open(e, d, as_of, assume_lapse)]
    in_place_map = {p: _oracle_in_place(reg, p, d, failed) for p in pairs}
    eff_in_place = dict(in_place_map)

    waivers_map: dict[tuple[str, str], list] = {}
    for p in pairs:
        c_id, a_id = p
        if a_id not in reg.controls[c_id].applies_to:
            continue
        base_ws = [e for e in open_excs if c_id in e.waives and a_id in e.scope]
        if not base_ws:
            continue
        if only is None:
            waivers_map[p] = base_ws
        else:
            sel_ws = [e for e in base_ws if e.id in only]
            if sel_ws:
                waivers_map[p] = sel_ws
            else:
                eff_in_place[p] = True

    direct_set = {p for p in pairs if eff_in_place[p] and p not in waivers_map}

    # Enumerate all 2**len(pairs) subsets and collect all fixpoints.
    n = len(pairs)
    fixpoints: list[set[tuple[str, str]]] = []
    for mask in range(1 << n):
        cand = {pairs[i] for i in range(n) if (mask >> i) & 1}
        is_fp = True
        for p in pairs:
            ws = waivers_map.get(p)
            if ws:
                expected = all(
                    e.compensated_by is not None and _oracle_eval(e.compensated_by, p[1], cand)
                    for e in ws
                )
            else:
                expected = eff_in_place[p]
            if (p in cand) != expected:
                is_fp = False
                break
        if is_fp:
            fixpoints.append(cand)

    assert fixpoints
    lfp = min(fixpoints, key=len)
    gfp = max(fixpoints, key=len)
    # Verify uniqueness of least and greatest fixpoints.
    for fp in fixpoints:
        assert lfp <= fp <= gfp

    return direct_set, lfp, gfp, open_excs, pairs, waivers_map


def _oracle_blame(reg, obj_id: str, asset: str, d: date, as_of: date, assume_lapse: bool, failed):
    obj = reg.objectives[obj_id]
    _, base_lfp, _, open_excs, _, _ = _oracle_fixpoints(reg, d, as_of, assume_lapse, None, failed)
    if _oracle_eval(obj.requires, asset, base_lfp):
        return False, (), (), False

    all_ids = [e.id for e in open_excs]

    def f(subset: set[str]) -> bool:
        _, lfp, _, _, _, _ = _oracle_fixpoints(reg, d, as_of, assume_lapse, subset, failed)
        return _oracle_eval(obj.requires, asset, lfp)

    if not f(set()):
        return True, (), (), False

    m = len(all_ids)
    all_set = set(all_ids)
    all_false: list[frozenset[str]] = []
    all_repairs_raw: list[frozenset[str]] = []

    for mask in range(1 << m):
        sub = {all_ids[i] for i in range(m) if (mask >> i) & 1}
        if not f(sub):
            all_false.append(frozenset(sub))
        if f(all_set - sub):
            all_repairs_raw.append(frozenset(sub))

    breaking = sorted(
        (
            tuple(sorted(s))
            for s in all_false
            if not any(other < s for other in all_false)
        ),
        key=lambda t: (len(t), t),
    )
    repair = sorted(
        (
            tuple(sorted(r))
            for r in all_repairs_raw
            if not any(other < r for other in all_repairs_raw)
        ),
        key=lambda t: (len(t), t),
    )
    joint = len(breaking) > 0 and all(len(b) >= 2 for b in breaking)
    return False, tuple(breaking), tuple(repair), joint


def _oracle_expr_pairs(expr, asset: str) -> set[tuple[str, str]]:
    if isinstance(expr, Ref):
        return {(expr.control, expr.asset if expr.asset is not None else asset)}
    out: set[tuple[str, str]] = set()
    for it in expr.items:
        out |= _oracle_expr_pairs(it, asset)
    return out


def _oracle_support(reg, obj_id: str, asset: str, o_direct, o_lfp, waivers_map):
    obj = reg.objectives[obj_id]
    req_pairs = _oracle_expr_pairs(obj.requires, asset)
    req_direct = {p for p in req_pairs if p in o_direct}

    visited_waived: set[tuple[str, str]] = set()
    queue = [p for p in req_pairs if p in waivers_map and p in o_lfp]
    visited_waived.update(queue)

    comp_direct: set[tuple[str, str]] = set()
    cone_pairs = set(req_pairs)
    while queue:
        wp = queue.pop(0)
        for exc in waivers_map[wp]:
            if exc.compensated_by is None:
                continue
            for np in _oracle_expr_pairs(exc.compensated_by, wp[1]):
                cone_pairs.add(np)
                if np in o_direct:
                    comp_direct.add(np)
                elif np in waivers_map and np in o_lfp and np not in visited_waived:
                    visited_waived.add(np)
                    queue.append(np)

    standing = req_direct | comp_direct
    is_leaning = _oracle_eval(obj.requires, asset, o_lfp) and not _oracle_eval(
        obj.requires, asset, o_direct
    )
    if not is_leaning:
        return standing, set()

    shared = sorted(req_direct & comp_direct)
    if not shared:
        return standing, set()

    cone_direct = {p for p in cone_pairs if p in o_direct}
    n_shared = len(shared)
    for mask in range(1 << n_shared):
        x_req = {shared[i] for i in range(n_shared) if (mask >> i) & 1}
        x_comp = set(shared) - x_req
        comp_truth = cone_direct - x_req
        changed = True
        while changed:
            changed = False
            for wp in visited_waived:
                if wp in comp_truth:
                    continue
                if all(
                    e.compensated_by is not None and _oracle_eval(e.compensated_by, wp[1], comp_truth)
                    for e in waivers_map[wp]
                ):
                    comp_truth.add(wp)
                    changed = True
        req_truth = (comp_truth & visited_waived) | (o_direct - x_comp)
        if _oracle_eval(obj.requires, asset, req_truth):
            return standing, set()

    return standing, set(shared)


def _rand_leaf(rng: random.Random, controls: list[str], assets: list[str]) -> str:
    c = rng.choice(controls)
    if rng.random() < 0.35:
        return f"{c}@{rng.choice(assets)}"
    return c


def _leaf_pairs(leaf: str, eval_assets: list[str]) -> set[tuple[str, str]]:
    if "@" in leaf:
        c, a = leaf.split("@", 1)
        return {(c, a)}
    return {(leaf, a) for a in eval_assets}


def _rand_expr(
    rng: random.Random,
    controls: list[str],
    assets: list[str],
    eval_assets: list[str],
    depth: int = 0,
):
    if depth >= 2 or rng.random() < 0.45:
        return _rand_leaf(rng, controls, assets)
    kind = rng.choice(["all", "any", "at_least"])
    k = rng.randint(1, 3)
    items = []
    seen_pairs: set[tuple[str, str]] = set()
    for _ in range(k):
        if depth + 1 >= 2 or rng.random() < 0.55:
            placed = False
            for _attempt in range(10):
                leaf = _rand_leaf(rng, controls, assets)
                lp = _leaf_pairs(leaf, eval_assets)
                if not (lp & seen_pairs):
                    seen_pairs |= lp
                    items.append(leaf)
                    placed = True
                    break
            if not placed:
                continue
        else:
            child = _rand_expr(rng, controls, assets, eval_assets, depth + 1)
            if isinstance(child, str):
                lp = _leaf_pairs(child, eval_assets)
                if not (lp & seen_pairs):
                    seen_pairs |= lp
                    items.append(child)
            else:
                items.append(child)
    if not items:
        return _rand_leaf(rng, controls, assets)
    if kind == "all":
        return {"all": items}
    if kind == "any":
        return {"any": items}
    return {"at_least": rng.randint(1, len(items)), "of": items}


def test_oracle_350_random_registers():
    rng = random.Random(20261228)
    as_of = date(2026, 6, 15)

    for trial in range(350):
        n_assets = rng.randint(1, 2)
        n_ctrls = rng.randint(1, 4)
        n_excs = rng.randint(0, 5)
        asset_ids = [f"a{i}" for i in range(n_assets)]
        ctrl_ids = [f"C{i}" for i in range(n_ctrls)]

        controls = []
        for cid in ctrl_ids:
            applies = rng.sample(asset_ids, rng.randint(1, n_assets))
            status = rng.choice(["in_force", "in_force", "in_force", "failed", "planned"])
            c_dict: dict = {"id": cid, "applies_to": applies, "status": status}
            start_d = None
            if rng.random() < 0.2:
                start_d = as_of + timedelta(days=rng.randint(-5, 5))
                c_dict["from"] = start_d.isoformat()
            if rng.random() < 0.2:
                base_for_until = start_d if start_d is not None else as_of
                until_d = base_for_until + timedelta(days=rng.randint(1, 8))
                c_dict["until"] = until_d.isoformat()
            controls.append(c_dict)

        c_applies_map = {c["id"]: set(c["applies_to"]) for c in controls}

        objectives = [
            {
                "id": "O0",
                "applies_to": [asset_ids[0]],
                "requires": _rand_expr(rng, ctrl_ids, asset_ids, [asset_ids[0]]),
            }
        ]

        exceptions = []
        for idx in range(n_excs):
            anchor_ctrl = rng.choice(ctrl_ids)
            anchor_asset = rng.choice(sorted(c_applies_map[anchor_ctrl]))
            applicable = [cid for cid in ctrl_ids if anchor_asset in c_applies_map[cid]]
            waives = rng.sample(applicable, rng.randint(1, min(2, len(applicable))))
            scope = [anchor_asset]
            for aid in asset_ids:
                if aid != anchor_asset and rng.random() < 0.5:
                    scope.append(aid)
            eval_assets = [
                aid for aid in scope if any(aid in c_applies_map[cid] for cid in waives)
            ]
            approved = as_of + timedelta(days=rng.randint(-10, 2))
            e_dict: dict = {
                "id": f"E{idx}",
                "waives": waives,
                "scope": scope,
                "approved": approved.isoformat(),
            }
            if rng.random() < 0.8:
                e_dict["compensated_by"] = _rand_expr(rng, ctrl_ids, asset_ids, eval_assets)
            if rng.random() < 0.3:
                e_dict["expires"] = (approved + timedelta(days=rng.randint(0, 15))).isoformat()
            if rng.random() < 0.15:
                e_dict["closed"] = (approved + timedelta(days=rng.randint(0, 15))).isoformat()
            exceptions.append(e_dict)

        reg = parse(
            [
                (
                    f"trial_{trial}.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": aid} for aid in asset_ids],
                        "controls": controls,
                        "objectives": objectives,
                        "exceptions": exceptions,
                    },
                )
            ]
        )

        assume_lapse = rng.random() < 0.3
        d = as_of + timedelta(days=rng.randint(0, 5))
        failed_pairs = frozenset(
            (c.id, a)
            for c in reg.controls.values()
            for a in c.applies_to
            if rng.random() < 0.1
        )

        st = State(reg, d, as_of, assume_lapse, failed=failed_pairs)
        o_direct, o_lfp, o_gfp, _, pairs, waivers_map = _oracle_fixpoints(
            reg, d, as_of, assume_lapse, None, failed_pairs
        )

        for p in pairs:
            d_val = st.direct(p)
            e_val = st.effective(p)
            g_val = st.on_paper(p)
            assert d_val == (p in o_direct)
            assert e_val == (p in o_lfp)
            assert g_val == (p in o_gfp)
            assert (not d_val) or e_val
            assert (not e_val) or g_val

        # Check exception_verdict against oracle
        for exc in st.open:
            ev = exception_verdict(st, exc)
            expected_by_asset = {}
            for a in exc.scope:
                if not any(a in reg.controls[c].applies_to for c in exc.waives):
                    continue
                if exc.compensated_by is None:
                    expected_by_asset[a] = "accepted"
                elif _oracle_eval(exc.compensated_by, a, o_direct):
                    expected_by_asset[a] = "solid"
                elif _oracle_eval(exc.compensated_by, a, o_lfp):
                    expected_by_asset[a] = "chained"
                elif _oracle_eval(exc.compensated_by, a, o_gfp):
                    expected_by_asset[a] = "circular"
                else:
                    expected_by_asset[a] = "void"
            assert ev.by_asset == expected_by_asset
            assert ev.verdict == min(expected_by_asset.values(), key=lambda v: VERDICT_ORDER[v])

        # Check objective_verdicts against oracle
        ovs = objective_verdicts(st)
        assert len(ovs) == 1
        ov = ovs[0]
        o_obj_onp = _oracle_eval(reg.objectives["O0"].requires, asset_ids[0], o_gfp)
        if _oracle_eval(reg.objectives["O0"].requires, asset_ids[0], o_direct):
            o_obj_v = "held"
        elif _oracle_eval(reg.objectives["O0"].requires, asset_ids[0], o_lfp):
            o_obj_v = "leaning"
        else:
            o_obj_v = "lost"
        assert ov.verdict == o_obj_v
        assert ov.on_paper == o_obj_onp

        # Check support (double counting) against brute-force split oracle
        sup = support(st, "O0", asset_ids[0])
        o_standing, o_dc = _oracle_support(
            reg, "O0", asset_ids[0], o_direct, o_lfp, waivers_map
        )
        assert set(sup.standing) == o_standing
        assert len(sup.standing) == len(o_standing)
        assert sup.certain
        assert set(sup.double_counted) == o_dc

        # Compare blame against brute-force oracle (with empty failed_pairs)
        o_bl, o_brk, o_rep, o_jnt = _oracle_blame(
            reg, "O0", asset_ids[0], d, as_of, assume_lapse, frozenset()
        )
        b_res = blame(reg, "O0", asset_ids[0], d, as_of, assume_lapse, cap=1000)
        assert not b_res.truncated
        assert b_res.baseline_lost == o_bl
        assert b_res.breaking == o_brk
        assert b_res.repair == o_rep
        assert b_res.joint == o_jnt
