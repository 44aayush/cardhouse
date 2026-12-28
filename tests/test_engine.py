from datetime import date, timedelta
import time

from cardhouse.engine import (
    Reason,
    State,
    Support,
    blame,
    circles,
    exception_verdict,
    is_open,
    load_on_controls,
    objective_verdicts,
    support,
)
from cardhouse.findings import analyse
from cardhouse.model import parse
from cardhouse.timeline import compare


def _reg(
    *,
    assets=None,
    controls=None,
    objectives=None,
    exceptions=None,
):
    return parse(
        [
            (
                "test.yaml",
                {
                    "version": 1,
                    "assets": assets or [{"id": "a1"}],
                    "controls": controls or [],
                    "objectives": objectives or [],
                    "exceptions": exceptions or [],
                },
            )
        ]
    )


def test_is_open_and_control_date_boundaries():
    d0 = date(2026, 2, 10)
    r = _reg(
        controls=[
            {"id": "C1", "from": "2026-02-10", "until": "2026-02-20"},
        ],
        exceptions=[
            {
                "id": "EX-EXP",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-02-10",
                "expires": "2026-02-15",
            },
            {
                "id": "EX-CLOSED",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-02-10",
                "expires": "2026-02-20",
                "closed": "2026-02-14",
            },
            {
                "id": "EX-SAME-CLOSE",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-02-10",
                "closed": "2026-02-10",
            },
        ],
    )
    ex_exp = r.exceptions["EX-EXP"]
    ex_closed = r.exceptions["EX-CLOSED"]
    ex_same = r.exceptions["EX-SAME-CLOSE"]

    # approved day and day before
    assert not is_open(ex_exp, date(2026, 2, 9), d0)
    assert is_open(ex_exp, date(2026, 2, 10), d0)

    # expires day and day after (future expiry on as_of=d0)
    assert is_open(ex_exp, date(2026, 2, 15), d0)
    assert not is_open(ex_exp, date(2026, 2, 16), d0)
    assert is_open(ex_exp, date(2026, 2, 16), d0, assume_lapse=True)

    # already lapsed on as_of=2026-02-16
    assert is_open(ex_exp, date(2026, 2, 16), date(2026, 2, 16))
    assert is_open(ex_exp, date(2026, 3, 1), date(2026, 2, 16))

    # closed day and day before
    assert is_open(ex_closed, date(2026, 2, 13), d0)
    assert not is_open(ex_closed, date(2026, 2, 14), d0)
    assert not is_open(ex_closed, date(2026, 2, 14), date(2026, 2, 25))
    assert not is_open(ex_same, date(2026, 2, 10), d0)

    # control from / until boundaries
    assert not State(r, date(2026, 2, 9)).in_place(("C1", "a1"))
    assert State(r, date(2026, 2, 10)).in_place(("C1", "a1"))
    assert State(r, date(2026, 2, 19)).in_place(("C1", "a1"))
    assert not State(r, date(2026, 2, 20)).in_place(("C1", "a1"))


def test_exception_and_objective_verdicts_and_all_reason_kinds():
    d = date(2026, 6, 1)
    r2 = _reg(
        assets=[{"id": "a1"}, {"id": "a2"}],
        controls=[
            {"id": "C-DIRECT", "applies_to": ["a1", "a2"]},
            {"id": "C-NOT-A1", "applies_to": ["a2"]},
            {"id": "C-FAIL", "status": "failed"},
            {"id": "C-PLAN", "status": "planned"},
            {"id": "C-FUTURE", "from": "2026-07-01"},
            {"id": "C-RETIRED", "until": "2026-05-01"},
            {"id": "C-WAIVED"},
            {"id": "C-CHAIN"},
            {"id": "C-CIRC-A"},
            {"id": "C-CIRC-B"},
            {"id": "C-VOID-WAIVE"},
            {"id": "C-BASE-LOST", "status": "failed"},
        ],
        objectives=[
            {"id": "O-HELD", "applies_to": ["a1"], "requires": "C-DIRECT"},
            {"id": "O-LEAN", "applies_to": ["a1"], "requires": "C-CHAIN"},
            {"id": "O-LOST-PAPER", "applies_to": ["a1"], "requires": "C-CIRC-A"},
            {"id": "O-LOST-REAL", "applies_to": ["a1"], "requires": "C-BASE-LOST"},
        ],
        exceptions=[
            {
                "id": "EX-ACC",
                "waives": "C-WAIVED",
                "scope": ["a1"],
                "approved": "2026-01-01",
            },
            {
                "id": "EX-SOLID",
                "waives": "C-CHAIN",
                "scope": ["a1"],
                "compensated_by": "C-DIRECT",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-CHAINED",
                "waives": "C-DIRECT",
                "scope": ["a2"],
                "compensated_by": "C-CHAIN@a1",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-CIRC-A",
                "waives": "C-CIRC-A",
                "scope": ["a1"],
                "compensated_by": "C-CIRC-B",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-CIRC-B",
                "waives": "C-CIRC-B",
                "scope": ["a1"],
                "compensated_by": "C-CIRC-A",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-VOID",
                "waives": "C-VOID-WAIVE",
                "scope": ["a1"],
                "compensated_by": [
                    "C-NOT-A1",
                    "C-FAIL",
                    "C-PLAN",
                    "C-FUTURE",
                    "C-RETIRED",
                    "C-WAIVED",
                ],
                "approved": "2026-01-01",
            },
        ],
    )
    st = State(r2, d)

    assert exception_verdict(st, r2.exceptions["EX-ACC"]).verdict == "accepted"
    assert exception_verdict(st, r2.exceptions["EX-SOLID"]).verdict == "solid"
    assert exception_verdict(st, r2.exceptions["EX-CHAINED"]).verdict == "chained"
    assert exception_verdict(st, r2.exceptions["EX-CIRC-A"]).verdict == "circular"

    v_void = exception_verdict(st, r2.exceptions["EX-VOID"])
    assert v_void.verdict == "void"
    assert v_void.reasons["a1"] == (
        Reason(("C-NOT-A1", "a1"), "not_applied", ""),
        Reason(("C-FAIL", "a1"), "failed", ""),
        Reason(("C-PLAN", "a1"), "planned", ""),
        Reason(("C-FUTURE", "a1"), "not_started", "2026-07-01"),
        Reason(("C-RETIRED", "a1"), "retired", "2026-05-01"),
        Reason(("C-WAIVED", "a1"), "waived", "EX-ACC"),
    )

    ovs = {ov.objective: ov for ov in objective_verdicts(st)}
    assert ovs["O-HELD"].verdict == "held" and ovs["O-HELD"].on_paper
    assert ovs["O-LEAN"].verdict == "leaning" and ovs["O-LEAN"].on_paper
    assert ovs["O-LOST-PAPER"].verdict == "lost" and ovs["O-LOST-PAPER"].on_paper
    assert ovs["O-LOST-REAL"].verdict == "lost" and not ovs["O-LOST-REAL"].on_paper
    assert ovs["O-LOST-REAL"].missing == (Reason(("C-BASE-LOST", "a1"), "failed", ""),)


def test_cross_asset_and_non_applying_compensation():
    d = date(2026, 3, 1)
    r = _reg(
        assets=[{"id": "app"}, {"id": "gateway"}],
        controls=[
            {"id": "C-MFA", "applies_to": ["app"]},
            {"id": "C-WAF", "applies_to": ["gateway"]},
        ],
        objectives=[{"id": "O1", "applies_to": ["app"], "requires": "C-MFA"}],
        exceptions=[
            {
                "id": "EX-CROSS",
                "waives": "C-MFA",
                "scope": ["app"],
                "compensated_by": "C-WAF@gateway",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-WRONG-ASSET",
                "waives": "C-WAF",
                "scope": ["gateway"],
                "compensated_by": "C-MFA",
                "approved": "2026-01-01",
            },
        ],
    )
    alone = State(r, d, only=frozenset({"EX-CROSS"}))
    assert exception_verdict(alone, r.exceptions["EX-CROSS"]).verdict == "solid"
    st = State(r, d)
    # The second exception takes away the very WAF the first one relies on.
    assert exception_verdict(st, r.exceptions["EX-CROSS"]).verdict == "void"
    v_wrong = exception_verdict(st, r.exceptions["EX-WRONG-ASSET"])
    assert v_wrong.verdict == "void"
    assert v_wrong.reasons["gateway"] == (Reason(("C-MFA", "gateway"), "not_applied", ""),)


def test_assets_where_the_waived_control_does_not_apply_are_ignored():
    r = _reg(
        assets=[{"id": "app"}, {"id": "printer"}],
        controls=[{"id": "C-MFA", "applies_to": ["app"]}, {"id": "C-VPN", "applies_to": ["app"]}],
        exceptions=[
            {"id": "EX", "waives": "C-MFA", "scope": ["*"], "compensated_by": "C-VPN", "approved": "2026-01-01"},
            {"id": "EX-OPEN", "waives": "C-MFA", "scope": ["*"], "approved": "2026-01-01"},
        ],
    )
    st = State(r, date(2026, 3, 1))
    assert exception_verdict(st, r.exceptions["EX"]).by_asset == {"app": "solid"}
    assert exception_verdict(st, r.exceptions["EX-OPEN"]).by_asset == {"app": "accepted"}


def test_chain_of_three_and_circles():
    d = date(2026, 3, 1)
    # Chain of three: EX1 -> C2 -> EX2 -> C3 -> EX3 -> C4 (direct)
    r_chain = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"},
            {"id": "EX2", "waives": "C2", "scope": ["a1"], "compensated_by": "C3", "approved": "2026-01-01"},
            {"id": "EX3", "waives": "C3", "scope": ["a1"], "compensated_by": "C4", "approved": "2026-01-01"},
        ],
    )
    st_chain = State(r_chain, d)
    assert exception_verdict(st_chain, r_chain.exceptions["EX3"]).verdict == "solid"
    assert exception_verdict(st_chain, r_chain.exceptions["EX2"]).verdict == "chained"
    assert exception_verdict(st_chain, r_chain.exceptions["EX1"]).verdict == "chained"
    assert objective_verdicts(st_chain)[0].verdict == "leaning"
    assert circles(st_chain) == []

    # Self-circle, two-circle, and three-circle together
    r_circ = _reg(
        controls=[
            {"id": "S1"},
            {"id": "A1"},
            {"id": "A2"},
            {"id": "B1"},
            {"id": "B2"},
            {"id": "B3"},
        ],
        exceptions=[
            {"id": "EX-SELF", "waives": "S1", "scope": ["a1"], "compensated_by": "S1", "approved": "2026-01-01"},
            {"id": "EX-2A", "waives": "A1", "scope": ["a1"], "compensated_by": "A2", "approved": "2026-01-01"},
            {"id": "EX-2B", "waives": "A2", "scope": ["a1"], "compensated_by": "A1", "approved": "2026-01-01"},
            {"id": "EX-3A", "waives": "B1", "scope": ["a1"], "compensated_by": "B2", "approved": "2026-01-01"},
            {"id": "EX-3B", "waives": "B2", "scope": ["a1"], "compensated_by": "B3", "approved": "2026-01-01"},
            {"id": "EX-3C", "waives": "B3", "scope": ["a1"], "compensated_by": "B1", "approved": "2026-01-01"},
        ],
    )
    st_circ = State(r_circ, d)
    for eid in r_circ.exceptions:
        assert exception_verdict(st_circ, r_circ.exceptions[eid]).verdict == "circular"
    assert circles(st_circ) == [
        ("EX-2A", "EX-2B"),
        ("EX-3A", "EX-3B", "EX-3C"),
        ("EX-SELF",),
    ]


def test_joint_loss_blame_and_gap_rescue():
    d = date(2026, 3, 1)
    # Classic joint loss: O requires MFA and (VPN or IPALLOW)
    # EX1 waives MFA comp VPN; EX2 waives VPN comp MFA -> each fine alone, together lost.
    r = _reg(
        controls=[{"id": "C-MFA"}, {"id": "C-VPN"}, {"id": "C-IPALLOW", "status": "failed"}],
        objectives=[
            {
                "id": "O-ADMIN",
                "applies_to": ["a1"],
                "requires": {"all": ["C-MFA", {"any": ["C-VPN", "C-IPALLOW"]}]},
            }
        ],
        exceptions=[
            {"id": "EX-1", "waives": "C-MFA", "scope": ["a1"], "compensated_by": "C-VPN", "approved": "2026-01-01"},
            {"id": "EX-2", "waives": "C-VPN", "scope": ["a1"], "compensated_by": "C-MFA", "approved": "2026-01-01"},
        ],
    )
    assert State(r, d, only=frozenset({"EX-1"})).effective(("C-MFA", "a1"))
    assert State(r, d, only=frozenset({"EX-2"})).effective(("C-VPN", "a1"))

    b = blame(r, "O-ADMIN", "a1", d)
    assert not b.baseline_lost
    assert b.joint
    assert not b.truncated
    assert b.breaking == (("EX-1", "EX-2"),)
    assert b.repair == (("EX-1",), ("EX-2",))

    # Gap pair whose exception rescues a failed control:
    # C-FAIL is failed, rescued by EX-RESCUE comp C-COMP.
    # EX-BREAK waives C-COMP (uncompensated) -> breaks the rescue!
    # Under only=frozenset(): EX-RESCUE on failed C-FAIL is kept regardless.
    r_gap = _reg(
        controls=[{"id": "C-FAIL", "status": "failed"}, {"id": "C-COMP"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C-FAIL"}],
        exceptions=[
            {
                "id": "EX-RESCUE",
                "waives": "C-FAIL",
                "scope": ["a1"],
                "compensated_by": "C-COMP",
                "approved": "2026-01-01",
            },
            {
                "id": "EX-BREAK",
                "waives": "C-COMP",
                "scope": ["a1"],
                "approved": "2026-01-01",
            },
        ],
    )
    # With only={}, EX-RESCUE is closed so C-FAIL counts as in place -> O1 holds!
    st_only_empty = State(r_gap, d, only=frozenset())
    assert st_only_empty.effective(("C-FAIL", "a1"))

    b_gap = blame(r_gap, "O1", "a1", d)
    assert not b_gap.baseline_lost
    assert b_gap.joint
    assert b_gap.breaking == (("EX-BREAK", "EX-RESCUE"),)
    assert b_gap.repair == (("EX-BREAK",), ("EX-RESCUE",))
    assert b_gap.needs_fix == (("EX-RESCUE", (Reason(("C-FAIL", "a1"), "failed", ""),)),)

    # Baseline lost: failed control with no rescuing exception
    r_base = _reg(
        controls=[{"id": "C1", "status": "failed"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "EX1", "waives": "C2", "scope": ["a1"], "approved": "2026-01-01"}
        ],
    )
    b_base = blame(r_base, "O1", "a1", d)
    assert b_base.baseline_lost
    assert b_base.breaking == ()
    assert b_base.repair == ()
    assert not b_base.joint


def test_blame_cap_truncation():
    d = date(2026, 3, 1)
    # 4 independent breaking singletons, cap=2 -> truncated=True
    r = _reg(
        controls=[{"id": f"C{i}"} for i in range(4)],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": [f"C{i}" for i in range(4)]}],
        exceptions=[
            {"id": f"EX{i}", "waives": f"C{i}", "scope": ["a1"], "approved": "2026-01-01"}
            for i in range(4)
        ],
    )
    b = blame(r, "O1", "a1", d, cap=2)
    assert b.truncated
    assert len(b.breaking) == 2
    assert not b.joint


def test_load_on_controls():
    d = date(2026, 3, 1)
    r = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}],
        objectives=[
            {"id": "O1", "applies_to": ["a1"], "requires": "C1"},
            {"id": "O2", "applies_to": ["a1"], "requires": "C3"},
        ],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-01-01",
            },
            {
                "id": "EX2",
                "waives": "C3",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-01-01",
            },
        ],
    )
    loads = load_on_controls(r, d)
    # C2 carries EX1, EX2, O1, O2 (and without exceptions C2 hits nothing!)
    assert [l.control for l in loads] == ["C2"]
    c2 = loads[0]
    assert c2.leaning == ("EX1", "EX2")
    assert c2.exceptions_hit == ("EX1", "EX2")
    assert c2.objectives_hit == (("O1", "a1"), ("O2", "a1"))
    assert c2.objectives_hit_without_exceptions == ()


def test_performance_2000_exceptions():
    d = date(2026, 6, 1)
    assets = [{"id": f"a{i}"} for i in range(300)]
    controls = [{"id": f"C{i}"} for i in range(40)]
    objectives = [
        {"id": f"O{i}", "applies_to": [f"a{j}" for j in range(0, 300, 10)], "requires": f"C{i}"}
        for i in range(20)
    ]
    exceptions = [
        {
            "id": f"EX{i}",
            "waives": f"C{i % 20}",
            "scope": [f"a{(i * 7 + k) % 300}" for k in range(10)],
            "compensated_by": f"C{20 + (i % 20)}",
            "approved": (d - timedelta(days=30)).isoformat(),
        }
        for i in range(2000)
    ]
    reg = parse(
        [
            (
                "perf.yaml",
                {
                    "version": 1,
                    "assets": assets,
                    "controls": controls,
                    "objectives": objectives,
                    "exceptions": exceptions,
                },
            )
        ]
    )

    t0 = time.perf_counter()
    st = State(reg, d)
    ovs = objective_verdicts(st)
    evs = [exception_verdict(st, exc) for exc in st.open]
    elapsed = time.perf_counter() - t0

    assert len(ovs) == 600
    assert len(evs) == 2000
    assert elapsed < 5.0


def test_is_open_closed_later_than_expires_and_assume_lapse():
    as_of = date(2026, 3, 1)
    r = _reg(
        controls=[{"id": "C1"}],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-03-01",
                "expires": "2026-03-10",
                "closed": "2026-03-20",
            }
        ],
    )
    exc = r.exceptions["EX1"]
    assert is_open(exc, date(2026, 3, 15), as_of)
    assert is_open(exc, date(2026, 3, 15), as_of, assume_lapse=True)
    assert not is_open(exc, date(2026, 3, 20), as_of)
    # assume_lapse does not override closed
    assert not is_open(exc, date(2026, 3, 20), as_of, assume_lapse=True)


def test_blame_new_fs_repros_needs_fix_51_singletons_and_prebuilt_state():
    as_of = date(2026, 3, 1)

    # Repro A: C1 and X in force, C2 failed, objective requires C2,
    # E waives [C1, C2] comp X, F waives X comp C1
    ra = _reg(
        controls=[{"id": "C1"}, {"id": "X"}, {"id": "C2", "status": "failed"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C2"}],
        exceptions=[
            {"id": "E", "waives": ["C1", "C2"], "scope": ["a1"], "compensated_by": "X", "approved": "2026-03-01"},
            {"id": "F", "waives": "X", "scope": ["a1"], "compensated_by": "C1", "approved": "2026-03-01"},
        ],
    )
    st_a = State(ra, as_of)
    ba = blame(ra, "O1", "a1", as_of, state=st_a)
    assert not ba.baseline_lost
    assert ba.breaking == (("E", "F"),)
    assert ba.repair == (("E",), ("F",))
    assert ba.needs_fix == (("E", (Reason(("C2", "a1"), "failed", ""),)),)

    # Repro B: C1 failed, E1 covers it comp X, E2 covers it without compensation
    rb = _reg(
        controls=[{"id": "C1", "status": "failed"}, {"id": "X"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "E1", "waives": "C1", "scope": ["a1"], "compensated_by": "X", "approved": "2026-03-01"},
            {"id": "E2", "waives": "C1", "scope": ["a1"], "approved": "2026-03-01"},
        ],
    )
    bb = blame(rb, "O1", "a1", as_of)
    assert not bb.baseline_lost
    assert bb.breaking == (("E2",),)
    assert bb.repair == (("E2",),)
    assert bb.needs_fix == (("E2", (Reason(("C1", "a1"), "failed", ""),)),)

    # 51 singleton breakers with default cap=50 give the one repair set of all 51
    r51 = _reg(
        controls=[{"id": f"C{i}"} for i in range(51)],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": [f"C{i}" for i in range(51)]}],
        exceptions=[
            {"id": f"EX{i:02d}", "waives": f"C{i}", "scope": ["a1"], "approved": "2026-03-01"}
            for i in range(51)
        ],
    )
    b51 = blame(r51, "O1", "a1", as_of)
    assert b51.truncated
    assert not b51.joint
    assert len(b51.repair) == 1
    assert b51.repair[0] == tuple(f"EX{i:02d}" for i in range(51))


def test_circles_component_membership_and_effective_filter():
    d = date(2026, 3, 1)
    r = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}, {"id": "C-OK"}],
        exceptions=[
            {"id": "EX-A", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"},
            {"id": "EX-B", "waives": "C2", "scope": ["a1"], "compensated_by": "C1", "approved": "2026-03-01"},
            # Waives C1 (in C1/C2 circle), comp is {any: [C2, C-OK]} -> effective (solid)!
            {"id": "EX-EFFECTIVE", "waives": "C1", "scope": ["a1"], "compensated_by": {"any": ["C2", "C-OK"]}, "approved": "2026-03-01"},
            # Separate circle C3/C4, plus EX-OUTSIDE waiving C1 but compensated by C3 (outside C1/C2)
            {"id": "EX-C", "waives": "C3", "scope": ["a1"], "compensated_by": "C4", "approved": "2026-03-01"},
            {"id": "EX-D", "waives": "C4", "scope": ["a1"], "compensated_by": "C3", "approved": "2026-03-01"},
            {"id": "EX-OUTSIDE", "waives": "C1", "scope": ["a1"], "compensated_by": "C3", "approved": "2026-03-01"},
            # Effective bridges between the two circles: must be filtered out in BOTH adj construction and SCC extraction.
            {"id": "EX-BRIDGE-12", "waives": "C1", "scope": ["a1"], "compensated_by": {"any": ["C3", "C-OK"]}, "approved": "2026-03-01"},
            {"id": "EX-BRIDGE-34", "waives": "C3", "scope": ["a1"], "compensated_by": {"any": ["C1", "C-OK"]}, "approved": "2026-03-01"},
        ],
    )
    st = State(r, d)
    assert exception_verdict(st, r.exceptions["EX-EFFECTIVE"]).verdict == "solid"
    assert exception_verdict(st, r.exceptions["EX-BRIDGE-12"]).verdict == "solid"
    assert exception_verdict(st, r.exceptions["EX-BRIDGE-34"]).verdict == "solid"
    assert exception_verdict(st, r.exceptions["EX-OUTSIDE"]).verdict == "circular"
    assert circles(st) == [("EX-A", "EX-B"), ("EX-C", "EX-D")]


def test_support_double_counting_and_large_shared_set():
    d = date(2026, 3, 1)
    # Double counted: O requires C1 and C2; EX1 waives C1 comp C2
    r_dc = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": ["C1", "C2"]}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"}
        ],
    )
    sup_dc = support(State(r_dc, d), "O1", "a1")
    assert sup_dc == Support(
        standing=(("C2", "a1"),),
        double_counted=(("C2", "a1"),),
        certain=True,
    )

    # Split works: O requires C1 and (C2 or C3); EX1 waives C1 comp C2
    r_ok = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
        objectives=[
            {"id": "O1", "applies_to": ["a1"], "requires": {"all": ["C1", {"any": ["C2", "C3"]}]}}
        ],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"}
        ],
    )
    sup_ok = support(State(r_ok, d), "O1", "a1")
    assert sup_ok.double_counted == ()
    assert sup_ok.certain

    # >10 shared pairs: beyond 10, all shared given to requires -> fails -> certain=False
    ctrls = [{"id": "C0"}] + [{"id": f"S{i}"} for i in range(11)]
    r_big = _reg(
        controls=ctrls,
        objectives=[
            {"id": "O1", "applies_to": ["a1"], "requires": ["C0"] + [f"S{i}" for i in range(11)]}
        ],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C0",
                "scope": ["a1"],
                "compensated_by": [f"S{i}" for i in range(11)],
                "approved": "2026-03-01",
            }
        ],
    )
    sup_big = support(State(r_big, d), "O1", "a1")
    assert len(sup_big.double_counted) == 11
    assert not sup_big.certain


def test_bug_killers_waives_worst_asset_repair_cap_and_load():
    d = date(2026, 3, 1)

    # Kills: only the first control in waives counts
    r_multi_w = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C2"}],
        exceptions=[
            {"id": "EX1", "waives": ["C1", "C2"], "scope": ["a1"], "approved": "2026-03-01"}
        ],
    )
    st_mw = State(r_multi_w, d)
    assert not st_mw.effective(("C2", "a1"))
    assert objective_verdicts(st_mw)[0].verdict == "lost"

    # Kills: exception's verdict is its best asset instead of its worst
    r_worst = _reg(
        assets=[{"id": "a1"}, {"id": "a2"}],
        controls=[
            {"id": "C1", "applies_to": ["a1", "a2"]},
            {"id": "C2", "applies_to": ["a1"]},
        ],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1", "a2"], "compensated_by": "C2", "approved": "2026-03-01"}
        ],
    )
    ev_w = exception_verdict(State(r_worst, d), r_worst.exceptions["EX1"])
    assert ev_w.by_asset == {"a1": "solid", "a2": "void"}
    assert ev_w.verdict == "void"

    # Kills: truncated not set when the repair cap is hit
    r_rep_cap = _reg(
        controls=[{"id": f"C{i}"} for i in range(6)],
        objectives=[
            {
                "id": "O1",
                "applies_to": ["a1"],
                "requires": {"all": [{"any": ["C0", "C1"]}, {"any": ["C2", "C3"]}, {"any": ["C4", "C5"]}]},
            }
        ],
        exceptions=[
            {"id": f"E{i}", "waives": f"C{i}", "scope": ["a1"], "approved": "2026-03-01"}
            for i in range(6)
        ],
    )
    b_rc = blame(r_rep_cap, "O1", "a1", d, cap=4)
    assert b_rc.truncated
    assert len(b_rc.breaking) == 3
    assert len(b_rc.repair) == 4

    # Kills: load failing only one asset; load without exceptions always empty; load counting already bad exceptions
    r_load = _reg(
        assets=[{"id": "a1"}, {"id": "a2"}],
        controls=[
            {"id": "C1", "applies_to": ["a1", "a2"]},
            {"id": "C2", "applies_to": ["a2"]},
            {"id": "C-FAIL", "status": "failed", "applies_to": ["a2"]},
        ],
        objectives=[
            {"id": "O1", "applies_to": ["a1", "a2"], "requires": "C1"},
        ],
        exceptions=[
            {"id": "EX-A2-OK", "waives": "C2", "scope": ["a2"], "compensated_by": "C1", "approved": "2026-03-01"},
            {"id": "EX-ALREADY-VOID", "waives": "C2", "scope": ["a2"], "compensated_by": ["C1", "C-FAIL"], "approved": "2026-03-01"},
        ],
    )
    loads = {ld.control: ld for ld in load_on_controls(r_load, d)}
    assert "C1" in loads
    assert loads["C1"].exceptions_hit == ("EX-A2-OK",)
    assert set(loads["C1"].objectives_hit) == {("O1", "a1"), ("O1", "a2")}
    assert set(loads["C1"].objectives_hit_without_exceptions) == {("O1", "a1"), ("O1", "a2")}


def test_quarter_scale_analyse_and_compare_performance():
    as_of = date(2026, 3, 1)
    assets = [{"id": f"a{i}"} for i in range(75)]
    controls = [{"id": f"C{i}"} for i in range(15)]
    objectives = [
        {"id": f"O{i}", "applies_to": [f"a{j}" for j in range(75)], "requires": f"C{i}"}
        for i in range(5)
    ]
    exceptions = [
        {
            "id": f"EX{i}",
            "waives": f"C{i % 5}",
            "scope": [f"a{(i * 3 + k) % 75}" for k in range(5)],
            "compensated_by": f"C{5 + (i % 10)}",
            "approved": (as_of + timedelta(days=i % 30)).isoformat(),
            "expires": (as_of + timedelta(days=40 + (i % 50))).isoformat(),
        }
        for i in range(500)
    ]
    reg = parse(
        [
            (
                "qperf.yaml",
                {
                    "version": 1,
                    "assets": assets,
                    "controls": controls,
                    "objectives": objectives,
                    "exceptions": exceptions,
                },
            )
        ]
    )
    extra = parse(
        [
            (
                "prop.yaml",
                {
                    "version": 1,
                    "assets": assets,
                    "controls": controls,
                    "objectives": objectives,
                    "exceptions": exceptions
                    + [
                        {
                            "id": "EX-NEW",
                            "waives": "C5",
                            "scope": ["a0"],
                            "compensated_by": "C0",
                            "approved": "2026-03-10",
                        }
                    ],
                },
            )
        ]
    )
    t0 = time.perf_counter()
    a = analyse(reg, as_of, horizon_days=90)
    cmp = compare(reg, extra, as_of, horizon_days=30)
    elapsed = time.perf_counter() - t0
    assert len(a.objective_verdicts) == 375
    assert cmp.bad
    assert elapsed < 10.0
