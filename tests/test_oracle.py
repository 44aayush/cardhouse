from datetime import date, timedelta
import random

from cardhouse.engine import State, blame
from cardhouse.model import Ref, parse


def _oracle_is_open(exc, d: date, as_of: date, assume_lapse: bool) -> bool:
    if d < exc.approved:
        return False
    if exc.closed is not None and exc.closed <= d:
        return False
    if exc.expires is None or d <= exc.expires:
        return True
    if assume_lapse:
        return True
    return exc.expires < as_of and (exc.closed is None or exc.closed > as_of)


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

    waivers_map: dict[tuple[str, str], list] = {}
    for p in pairs:
        c_id, a_id = p
        if a_id not in reg.controls[c_id].applies_to:
            continue
        ws = []
        for e in open_excs:
            if c_id in e.waives and a_id in e.scope:
                if in_place_map[p] and only is not None and e.id not in only:
                    continue
                ws.append(e)
        if ws:
            waivers_map[p] = ws

    direct_set = {p for p in pairs if in_place_map[p] and p not in waivers_map}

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
                expected = in_place_map[p]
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

    return direct_set, lfp, gfp, open_excs, pairs


def _oracle_blame(reg, obj_id: str, asset: str, d: date, as_of: date, assume_lapse: bool, failed):
    obj = reg.objectives[obj_id]
    _, base_lfp, _, open_excs, _ = _oracle_fixpoints(reg, d, as_of, assume_lapse, None, failed)
    if _oracle_eval(obj.requires, asset, base_lfp):
        return False, (), (), False

    all_ids = [e.id for e in open_excs]

    def f(subset: set[str]) -> bool:
        _, lfp, _, _, _ = _oracle_fixpoints(reg, d, as_of, assume_lapse, subset, failed)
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


def _rand_expr(rng: random.Random, controls: list[str], assets: list[str], depth: int = 0):
    if depth >= 2 or rng.random() < 0.45:
        c = rng.choice(controls)
        if rng.random() < 0.35:
            return f"{c}@{rng.choice(assets)}"
        return c
    kind = rng.choice(["all", "any", "at_least"])
    k = rng.randint(1, 3)
    items = [_rand_expr(rng, controls, assets, depth + 1) for _ in range(k)]
    if kind == "all":
        return {"all": items}
    if kind == "any":
        return {"any": items}
    return {"at_least": rng.randint(1, k), "of": items}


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
            status = "failed" if rng.random() < 0.15 else "in_force"
            c_dict = {"id": cid, "applies_to": applies, "status": status}
            if rng.random() < 0.2:
                start = as_of + timedelta(days=rng.randint(-5, 5))
                c_dict["from"] = start.isoformat()
            controls.append(c_dict)

        objectives = [
            {
                "id": "O0",
                "applies_to": [asset_ids[0]],
                "requires": _rand_expr(rng, ctrl_ids, asset_ids),
            }
        ]

        exceptions = []
        for idx in range(n_excs):
            # Pick a control & asset where control applies so validation always passes.
            cid = rng.choice(ctrl_ids)
            c_applies = next(c["applies_to"] for c in controls if c["id"] == cid)
            scope = rng.sample(c_applies, rng.randint(1, len(c_applies)))
            approved = as_of + timedelta(days=rng.randint(-10, 2))
            e_dict = {
                "id": f"E{idx}",
                "waives": [cid],
                "scope": scope,
                "approved": approved.isoformat(),
            }
            if rng.random() < 0.8:
                e_dict["compensated_by"] = _rand_expr(rng, ctrl_ids, asset_ids)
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
        o_direct, o_lfp, o_gfp, _, pairs = _oracle_fixpoints(
            reg, d, as_of, assume_lapse, None, failed_pairs
        )

        for p in pairs:
            d_val = st.direct(p)
            e_val = st.effective(p)
            g_val = st.on_paper(p)
            assert d_val == (p in o_direct)
            assert e_val == (p in o_lfp)
            assert g_val == (p in o_gfp)
            # Monotonicity invariant: direct => effective => on_paper
            assert (not d_val) or e_val
            assert (not e_val) or g_val

        # Also compare blame against brute-force oracle (with empty failed_pairs since blame uses State(reg, d, as_of, assume_lapse))
        o_bl, o_brk, o_rep, o_jnt = _oracle_blame(
            reg, "O0", asset_ids[0], d, as_of, assume_lapse, frozenset()
        )
        b_res = blame(reg, "O0", asset_ids[0], d, as_of, assume_lapse, cap=1000)
        assert not b_res.truncated
        assert b_res.baseline_lost == o_bl
        assert b_res.breaking == o_brk
        assert b_res.repair == o_rep
        assert b_res.joint == o_jnt
