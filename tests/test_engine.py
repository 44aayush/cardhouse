from datetime import date, timedelta
import time

from cardhouse.engine import (
    Reason,
    State,
    blame,
    circles,
    exception_verdict,
    is_open,
    load_on_controls,
    objective_verdicts,
)
from cardhouse.model import parse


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
    # With only={}, EX-RESCUE is kept on C-FAIL and C-COMP is back -> O1 holds!
    st_only_empty = State(r_gap, d, only=frozenset())
    assert st_only_empty.effective(("C-FAIL", "a1"))

    b_gap = blame(r_gap, "O1", "a1", d)
    assert not b_gap.baseline_lost
    assert not b_gap.joint
    assert b_gap.breaking == (("EX-BREAK",),)
    assert b_gap.repair == (("EX-BREAK",),)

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
