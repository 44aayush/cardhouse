from datetime import date

from cardhouse.model import Exc, Ref, parse
from cardhouse.timeline import compare, event_dates, given_up_by, timeline


def _reg(
    *,
    controls=None,
    objectives=None,
    exceptions=None,
):
    return parse(
        [
            (
                "tl.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": controls or [],
                    "objectives": objectives or [],
                    "exceptions": exceptions or [],
                },
            )
        ]
    )


def test_event_dates_boundaries_and_assume_lapse():
    as_of = date(2026, 3, 1)
    r = _reg(
        controls=[
            {"id": "C1", "from": "2026-03-01", "until": "2026-03-10"},
            {"id": "C2", "from": "2026-03-05", "until": "2026-03-20"},
        ],
        exceptions=[
            {
                "id": "EX-LAPSED",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-01-01",
                "expires": "2026-02-01",
            },
            {
                "id": "EX-FUT",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-03-01",
                "expires": "2026-03-06",
            },
            {
                "id": "EX-CLOSE-EARLY",
                "waives": "C2",
                "scope": ["a1"],
                "approved": "2026-03-02",
                "expires": "2026-03-08",
                "closed": "2026-03-04",
            },
        ],
    )
    # start < date <= end: 2026-03-01 excluded, 2026-03-10 included
    ev = event_dates(r, as_of, date(2026, 3, 10), as_of, assume_lapse=False)
    assert date(2026, 3, 1) not in ev
    assert date(2026, 3, 2) in ev  # EX-CLOSE-EARLY approved
    assert date(2026, 3, 4) in ev  # EX-CLOSE-EARLY closed
    assert date(2026, 3, 5) in ev  # C2 starts
    assert date(2026, 3, 7) in ev  # EX-FUT expires (day after 03-06)
    assert date(2026, 3, 9) not in ev  # already closed on 03-04
    assert date(2026, 3, 10) in ev  # C1 retires

    ev_lapse = event_dates(r, as_of, date(2026, 3, 10), as_of, assume_lapse=True)
    assert ev_lapse[date(2026, 3, 7)] == ("approval of EX-FUT runs out",)


def test_timeline_verdict_progression():
    as_of = date(2026, 3, 1)
    r = _reg(
        controls=[
            {"id": "C1"},
            {"id": "C2", "until": "2026-03-10"},
        ],
        objectives=[
            {"id": "O1", "applies_to": ["a1"], "requires": "C1"},
        ],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-05",
                "expires": "2026-03-15",
            },
        ],
    )
    # 03-01: O1 held, EX1 none
    # 03-05: EX1 approved -> EX1 none->solid, O1 held->leaning
    # 03-10: C2 retires -> EX1 solid->void, O1 leaning->lost
    # 03-16: EX1 expires -> EX1 void->none, O1 lost->held
    changes = timeline(r, as_of, 20)
    assert [c.date for c in changes] == [
        date(2026, 3, 5),
        date(2026, 3, 10),
        date(2026, 3, 16),
    ]
    assert changes[0].objective_changes == (("O1", "a1", "held", "leaning"),)
    assert changes[0].exception_changes == (("EX1", "a1", "none", "solid"),)

    assert changes[1].objective_changes == (("O1", "a1", "leaning", "lost"),)
    assert changes[1].exception_changes == (("EX1", "a1", "solid", "void"),)

    assert changes[2].objective_changes == (("O1", "a1", "lost", "held"),)
    assert changes[2].exception_changes == (("EX1", "a1", "void", "none"),)

    # With assume_lapse=True, EX1 stays open on 03-16 so no 3rd change.
    changes_lapse = timeline(r, as_of, 20, assume_lapse=True)
    assert [c.date for c in changes_lapse] == [date(2026, 3, 5), date(2026, 3, 10)]


def test_compare_propose_and_diff_scenarios():
    as_of = date(2026, 3, 1)
    before = _reg(
        controls=[
            {"id": "C-MFA"},
            {"id": "C-VPN"},
            {"id": "C-IP", "status": "failed"},
            {"id": "C-EXTRA"},
        ],
        objectives=[
            {
                "id": "O-ADMIN",
                "applies_to": ["a1"],
                "requires": {"all": ["C-MFA", {"any": ["C-VPN", "C-IP"]}]},
            },
            {"id": "O-FIXED", "applies_to": ["a1"], "requires": "C-IP"},
        ],
        exceptions=[
            {
                "id": "EX-1",
                "waives": "C-MFA",
                "scope": ["a1"],
                "compensated_by": "C-VPN",
                "approved": "2026-02-01",
                "owner": "Alice",
            },
        ],
    )

    # Propose EX-2 waiving C-VPN compensated by C-MFA (joint loss & EX-1 becomes circular!)
    ex2 = Exc(
        id="EX-2",
        title="Vendor no VPN",
        waives=("C-VPN",),
        scope=("a1",),
        compensated_by=Ref("C-MFA"),
        owner="Bob",
        approver="CISO",
        approved=date(2026, 3, 5),
    )
    after_bad = before.with_exceptions([ex2])
    cmp_bad = compare(before, after_bad, as_of, 30)
    assert cmp_bad.bad
    assert cmp_bad.lost == (("O-ADMIN", "a1", date(2026, 3, 5), (("EX-1", "EX-2"),)),)
    assert cmp_bad.worse == (("EX-1", "a1", "solid", "circular", date(2026, 3, 5)),)
    assert cmp_bad.new == (("EX-2", "circular", date(2026, 3, 5)),)
    assert cmp_bad.fixed == ()

    # Propose a solid exception opening AFTER the horizon -> evaluated at its approved date!
    ex_future_ok = Exc(
        id="EX-FUT-OK",
        title="Future solid",
        waives=("C-EXTRA",),
        scope=("a1",),
        compensated_by=Ref("C-VPN"),
        owner="Carol",
        approver="CISO",
        approved=date(2026, 6, 1),
    )
    after_ok = before.with_exceptions([ex_future_ok])
    cmp_ok = compare(before, after_ok, as_of, 30)
    assert not cmp_ok.bad
    assert cmp_ok.lost == ()
    assert cmp_ok.worse == ()
    assert cmp_ok.new == (("EX-FUT-OK", "solid", date(2026, 6, 1)),)

    # New void exception opening AFTER the horizon makes bad=True
    ex_future_bad = Exc(
        id="EX-FUT-BAD",
        title="Future void",
        waives=("C-EXTRA",),
        scope=("a1",),
        compensated_by=Ref("C-IP"),
        owner="Dan",
        approver="CISO",
        approved=date(2026, 6, 1),
    )
    cmp_fut_bad = compare(before, before.with_exceptions([ex_future_bad]), as_of, 30)
    assert cmp_fut_bad.bad
    assert cmp_fut_bad.new == (("EX-FUT-BAD", "void", date(2026, 6, 1)),)

    # Diff fixing O-FIXED on as_of
    after_fixed = _reg(
        controls=[
            {"id": "C-MFA"},
            {"id": "C-VPN"},
            {"id": "C-IP", "status": "in_force"},
            {"id": "C-EXTRA"},
        ],
        objectives=[
            {
                "id": "O-ADMIN",
                "applies_to": ["a1"],
                "requires": {"all": ["C-MFA", {"any": ["C-VPN", "C-IP"]}]},
            },
            {"id": "O-FIXED", "applies_to": ["a1"], "requires": "C-IP"},
        ],
        exceptions=[
            {
                "id": "EX-1",
                "waives": "C-MFA",
                "scope": ["a1"],
                "compensated_by": "C-VPN",
                "approved": "2026-02-01",
                "owner": "Alice",
            },
        ],
    )
    cmp_fix = compare(before, after_fixed, as_of, 30)
    assert not cmp_fix.bad
    assert cmp_fix.fixed == (("O-FIXED", "a1"),)


def test_given_up_by_and_compare_ch009():
    as_of = date(2026, 3, 1)
    before = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[
            {"id": "O1", "applies_to": ["a1"], "requires": "C1"},
            {"id": "O2", "applies_to": ["a1"], "requires": "C2"},
        ],
    )
    # Adding an uncompensated exception gives up O1 knowingly -> listed in lost, bad is False.
    ex_acc = Exc(
        id="EX-ACC",
        title="Accept C1 risk",
        waives=("C1",),
        scope=("a1",),
        compensated_by=None,
        owner="Sec",
        approver="CISO",
        approved=date(2026, 3, 1),
    )
    after_acc = before.with_exceptions([ex_acc])
    assert given_up_by(after_acc, (("EX-ACC",),)) == ("EX-ACC",)

    cmp_acc = compare(before, after_acc, as_of, 30)
    assert cmp_acc.lost == (("O1", "a1", as_of, (("EX-ACC",),)),)
    assert cmp_acc.new == (("EX-ACC", "accepted", as_of),)
    assert not cmp_acc.bad

    # Compensated void exception on O2 still makes bad=True even alongside EX-ACC.
    ex_bad = Exc(
        id="EX-BAD",
        title="Bad waiver",
        waives=("C2",),
        scope=("a1",),
        compensated_by=Ref("C1"),
        owner="Sec",
        approver="CISO",
        approved=date(2026, 3, 1),
    )
    after_both = after_acc.with_exceptions([ex_bad])
    assert given_up_by(after_both, (("EX-BAD",),)) == ()
    cmp_both = compare(before, after_both, as_of, 30)
    assert cmp_both.bad


def test_event_dates_no_expires_when_closed_given_and_max_dates():
    as_of = date(2026, 3, 1)
    r = _reg(
        controls=[{"id": "C1", "until": "9999-12-31"}],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-03-01",
                "expires": "2026-03-10",
                "closed": "2026-03-20",
            },
            {
                "id": "EX-MAX",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-03-01",
                "expires": "9999-12-31",
            },
        ],
    )
    ev = event_dates(r, as_of, date(2026, 3, 31), as_of)
    assert ev[date(2026, 3, 11)] == ("approval of EX1 runs out",)
    assert ev[date(2026, 3, 20)] == ("EX1 closed",)

    # No OverflowError near date.max
    near_max = date(9999, 12, 20)
    ev_max = event_dates(r, near_max, date.max, near_max)
    assert date(9999, 12, 31) in ev_max
    tl = timeline(r, near_max, 365)
    assert isinstance(tl, list)
    cmp_max = compare(r, r, near_max, 365)
    assert not cmp_max.bad


def test_compare_repros_per_asset_step_downs_dropped_and_redefined():
    as_of = date(2026, 3, 1)

    # (a) Evaluate beyond-horizon approved date for everything (both uncompensated and compensated)
    base_a = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "status": "failed"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
    )
    ex_far_acc = Exc(
        id="EX-FAR-ACC",
        title="",
        waives=("C1",),
        scope=("a1",),
        compensated_by=None,
        owner="",
        approver="",
        approved=date(2026, 6, 1),
    )
    cmp_far_acc = compare(base_a, base_a.with_exceptions([ex_far_acc]), as_of, 30)
    assert cmp_far_acc.lost == (("O1", "a1", date(2026, 6, 1), (("EX-FAR-ACC",),)),)
    assert not cmp_far_acc.bad

    ex_far_void = Exc(
        id="EX-FAR-VOID",
        title="",
        waives=("C1",),
        scope=("a1",),
        compensated_by=Ref("C2"),
        owner="",
        approver="",
        approved=date(2026, 6, 1),
    )
    cmp_far_void = compare(base_a, base_a.with_exceptions([ex_far_void]), as_of, 30)
    assert cmp_far_void.lost == (("O1", "a1", date(2026, 6, 1), (("EX-FAR-VOID",),)),)
    assert cmp_far_void.bad

    # (b1) E1 already void on a1 and turning void on a2 is reported and bad
    before_multi = parse(
        [
            (
                "m.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [
                        {"id": "C1"},
                        {"id": "C2", "applies_to": ["a2"]},
                        {"id": "C3"},
                    ],
                    "exceptions": [
                        {
                            "id": "E1",
                            "waives": "C1",
                            "scope": ["a1", "a2"],
                            "compensated_by": "C2",
                            "approved": "2026-03-01",
                        }
                    ],
                },
            )
        ]
    )
    ex_break_a2 = Exc(
        id="E2",
        title="",
        waives=("C2",),
        scope=("a2",),
        compensated_by=None,
        owner="",
        approver="",
        approved=date(2026, 3, 5),
    )
    cmp_multi = compare(before_multi, before_multi.with_exceptions([ex_break_a2]), as_of, 30)
    assert cmp_multi.bad
    assert cmp_multi.worse == (("E1", "a2", "solid", "void", date(2026, 3, 5)),)
    assert cmp_multi.new == (("E2", "accepted", date(2026, 3, 5)),)

    # (b2) E1 going solid, chained on 03-05, void on 03-20 gives both steps
    before_steps = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}],
        exceptions=[
            {
                "id": "E1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-01",
            }
        ],
    )
    ex_chain = Exc("E-CHAIN", "", ("C2",), ("a1",), Ref("C3"), "", "", date(2026, 3, 5))
    ex_void = Exc("E-VOID", "", ("C3",), ("a1",), None, "", "", date(2026, 3, 20))
    cmp_steps = compare(
        before_steps, before_steps.with_exceptions([ex_chain, ex_void]), as_of, 30
    )
    assert cmp_steps.bad
    assert ("E1", "a1", "solid", "chained", date(2026, 3, 5)) in cmp_steps.worse
    assert ("E1", "a1", "solid", "void", date(2026, 3, 20)) in cmp_steps.worse

    # (b3) worse with before = "none" when exception ended earlier in before, void/circular now
    before_ended = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "until": "2026-03-10"}],
        exceptions=[
            {
                "id": "E1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-01",
                "expires": "2026-03-05",
            }
        ],
    )
    after_extended = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "until": "2026-03-10"}],
        exceptions=[
            {
                "id": "E1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-01",
                "expires": "2026-03-20",
            }
        ],
    )
    cmp_none = compare(before_ended, after_extended, as_of, 30)
    assert cmp_none.bad
    assert cmp_none.worse == (("E1", "a1", "none", "void", date(2026, 3, 10)),)

    # (c) Openly accepted loss 03-02..03-05 followed by joint loss from 03-10 -> 2 entries & bad
    before_c = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": ["C1", "C2"]}],
    )
    e_acc = Exc("E-ACC", "", ("C1",), ("a1",), None, "", "", date(2026, 3, 2), expires=date(2026, 3, 5))
    e_j1 = Exc("E-J1", "", ("C1",), ("a1",), Ref("C2"), "", "", date(2026, 3, 10))
    e_j2 = Exc("E-J2", "", ("C2",), ("a1",), Ref("C1"), "", "", date(2026, 3, 10))
    cmp_c = compare(before_c, before_c.with_exceptions([e_acc, e_j1, e_j2]), as_of, 30)
    assert cmp_c.bad
    assert cmp_c.lost == (
        ("O1", "a1", date(2026, 3, 2), (("E-ACC",),)),
        ("O1", "a1", date(2026, 3, 10), (("E-J1", "E-J2"),)),
    )

    # (d) dropped and (e) redefined
    r_before_def = parse(
        [
            (
                "b.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}],
                    "controls": [
                        {"id": "C1", "applies_to": ["a1", "a2"]},
                        {"id": "C2"},
                    ],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1", "a2"], "requires": "C1", "severity": "high"},
                        {"id": "O2", "applies_to": ["a3"], "requires": "C2", "severity": "medium"},
                    ],
                },
            )
        ]
    )
    r_after_drop = parse(
        [
            (
                "a.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],  # a3 removed!
                    "controls": [
                        {"id": "C1", "applies_to": ["a1"]},
                        {"id": "C2"},
                    ],
                    "objectives": [
                        # a2 still exists but O1 no longer covers a2 -> dropped!
                        # severity changed -> redefined!
                        {"id": "O1", "applies_to": ["a1"], "requires": "C1", "severity": "critical"},
                    ],
                },
            )
        ]
    )
    cmp_dr = compare(r_before_def, r_after_drop, as_of, 30)
    assert cmp_dr.dropped == (("O1", "a2"),)
    assert set(cmp_dr.redefined) == {"O1", "C1"}
    assert cmp_dr.bad

    # redefined alone is not bad
    r_redef_only = parse(
        [
            (
                "r.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}],
                    "controls": [
                        {"id": "C1", "applies_to": ["a1", "a2"], "until": "2026-12-01"},
                        {"id": "C2"},
                    ],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1", "a2"], "requires": "C1", "severity": "critical"},
                        {"id": "O2", "applies_to": ["a3"], "requires": "C2", "severity": "medium"},
                    ],
                },
            )
        ]
    )
    cmp_redef = compare(r_before_def, r_redef_only, as_of, 30)
    assert cmp_redef.dropped == ()
    assert set(cmp_redef.redefined) == {"O1", "C1"}
    assert not cmp_redef.bad


def test_compare_bug_killers():
    as_of = date(2026, 3, 1)

    # Kills: chained and accepted swapped in VERDICT_ORDER
    b_ord = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}, {"id": "C5"}, {"id": "C6"}],
        exceptions=[
            {"id": "EX-H1", "waives": "C2", "scope": ["a1"], "compensated_by": "C3", "approved": "2026-03-01"},
            {"id": "EX-A2C", "waives": "C1", "scope": ["a1"], "approved": "2026-03-01"},
            {"id": "EX-H2", "waives": "C5", "scope": ["a1"], "compensated_by": "C6", "approved": "2026-03-01"},
            {"id": "EX-C2A", "waives": "C4", "scope": ["a1"], "compensated_by": "C5", "approved": "2026-03-01"},
        ],
    )
    a_ord = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4"}, {"id": "C5"}, {"id": "C6"}],
        exceptions=[
            {"id": "EX-H1", "waives": "C2", "scope": ["a1"], "compensated_by": "C3", "approved": "2026-03-01"},
            {"id": "EX-A2C", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"},
            {"id": "EX-H2", "waives": "C5", "scope": ["a1"], "compensated_by": "C6", "approved": "2026-03-01"},
            {"id": "EX-C2A", "waives": "C4", "scope": ["a1"], "approved": "2026-03-01"},
        ],
    )
    cmp_ord = compare(b_ord, a_ord, as_of, 30)
    assert cmp_ord.worse == (("EX-A2C", "a1", "accepted", "chained", as_of),)
    assert not cmp_ord.bad

    # Kills: bad ignoring lost objectives (neither exception is void or circular)
    b_lost = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": {"any": ["C1", "C2"]}}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "approved": "2026-03-01"}
        ],
    )
    ex2_acc = Exc("EX2", "", ("C2",), ("a1",), None, "", "", date(2026, 3, 1))
    cmp_lost_only = compare(b_lost, b_lost.with_exceptions([ex2_acc]), as_of, 30)
    assert cmp_lost_only.lost == (("O1", "a1", as_of, (("EX1", "EX2"),)),)
    assert cmp_lost_only.worse == ()
    assert cmp_lost_only.new == (("EX2", "accepted", as_of),)
    assert cmp_lost_only.dropped == ()
    assert cmp_lost_only.bad

    # Kills: bad ignoring worsened exceptions (no objectives, EX1 turns void)
    b_worsen = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"}
        ],
    )
    a_worsen = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "status": "failed"}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-01"}
        ],
    )
    cmp_worsen = compare(b_worsen, a_worsen, as_of, 30)
    assert cmp_worsen.lost == ()
    assert cmp_worsen.new == ()
    assert cmp_worsen.dropped == ()
    assert cmp_worsen.worse == (("EX1", "a1", "solid", "void", as_of),)
    assert cmp_worsen.bad

    # Kills: as_of replaced by each evaluated date in compare
    b_asof = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-02-01",
                "expires": "2026-03-05",
            }
        ],
    )
    ex_on_0306 = Exc("EX2", "", ("C2",), ("a1",), Ref("C1"), "", "", date(2026, 3, 6))
    cmp_asof = compare(b_asof, b_asof.with_exceptions([ex_on_0306]), as_of, 30)
    assert not cmp_asof.bad

    # Kills: events of old register ignored in compare
    b_old_ev = _reg(
        controls=[{"id": "C1"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "approved": "2026-02-01", "expires": "2026-03-10"}
        ],
    )
    a_old_ev = _reg(
        controls=[{"id": "C1"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "approved": "2026-02-01", "expires": "2026-03-25"}
        ],
    )
    cmp_old_ev = compare(b_old_ev, a_old_ev, as_of, 30)
    assert cmp_old_ev.lost == (("O1", "a1", date(2026, 3, 11), (("EX1",),)),)

    # Kills: assume_lapse not passed to blame
    b_lapse = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "until": "2026-03-10"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
    )
    a_lapse = b_lapse.with_exceptions(
        [Exc("EX1", "", ("C1",), ("a1",), Ref("C2"), "", "", date(2026, 3, 1), expires=date(2026, 3, 5))]
    )
    cmp_lapse = compare(b_lapse, a_lapse, as_of, 30, assume_lapse=True)
    assert cmp_lapse.lost == (("O1", "a1", date(2026, 3, 10), (("EX1",),)),)
    assert cmp_lapse.bad


def test_given_up_by_date_expired_acceptance_and_compare_regressions():
    as_of = date(2026, 3, 1)

    # Item 5: given_up_by ignores uncompensated exceptions whose approval expired (d > expires).
    r_exp = _reg(
        controls=[{"id": "C1"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX-LAPSED-ACC",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-01-01",
                "expires": "2026-02-01",
            }
        ],
    )
    assert given_up_by(r_exp, (("EX-LAPSED-ACC",),), date(2026, 2, 1)) == ("EX-LAPSED-ACC",)
    assert given_up_by(r_exp, (("EX-LAPSED-ACC",),), date(2026, 2, 2)) == ()
    cmp_exp_acc = compare(_reg(controls=[{"id": "C1"}], objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}]), r_exp, as_of, 30)
    assert cmp_exp_acc.bad

    # Item 8: restored objective at as_of that is lost again within horizon records fixed_lost_again.
    before_relost = _reg(
        controls=[{"id": "C1", "status": "failed"}, {"id": "C2", "until": "2026-03-15"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
    )
    after_relost = _reg(
        controls=[{"id": "C1", "status": "in_force"}, {"id": "C2", "until": "2026-03-15"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX-TEMP",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-05",
            }
        ],
    )
    cmp_relost = compare(before_relost, after_relost, as_of, 30)
    assert cmp_relost.fixed == (("O1", "a1"),)
    assert cmp_relost.fixed_lost_again == (("O1", "a1", date(2026, 3, 15)),)

    # Item 9: lost now without acceptance, but only given up knowingly before on same date -> newly lost & bad.
    before_ch009 = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "status": "failed"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {"id": "EX-ACC", "waives": "C1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2026-06-01"}
        ],
    )
    after_unacc = _reg(
        controls=[{"id": "C1"}, {"id": "C2", "status": "failed"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX-VOID",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-01-01",
                "expires": "2026-06-01",
            }
        ],
    )
    cmp_9 = compare(before_ch009, after_unacc, as_of, 30)
    assert cmp_9.lost == (("O1", "a1", as_of, (("EX-VOID",),)),)
    assert cmp_9.bad

    # Item 10: deleted (bad), removed_assets (bad), narrowed (not bad).
    before_10 = parse(
        [
            (
                "b10.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [{"id": "O1", "applies_to": ["a2"], "requires": "C1"}],
                    "exceptions": [
                        {"id": "EX-DEL", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"},
                        {"id": "EX-NAR", "waives": ["C1", "C2"], "scope": ["a1", "a3"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    after_del = parse(
        [
            (
                "a10.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [{"id": "O1", "applies_to": ["a2"], "requires": "C1"}],
                    "exceptions": [
                        {"id": "EX-NAR", "waives": ["C1", "C2"], "scope": ["a1", "a3"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    cmp_del = compare(before_10, after_del, as_of, 30)
    assert cmp_del.deleted == ("EX-DEL",)
    assert cmp_del.bad

    after_rem_asset = parse(
        [
            (
                "ra10.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a3"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [],
                    "exceptions": [
                        {"id": "EX-DEL", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"},
                        {"id": "EX-NAR", "waives": ["C1", "C2"], "scope": ["a1", "a3"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    cmp_rem = compare(before_10, after_rem_asset, as_of, 30)
    assert cmp_rem.removed_assets == ("a2",)
    assert cmp_rem.bad

    after_narrowed = parse(
        [
            (
                "n10.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [{"id": "O1", "applies_to": ["a2"], "requires": "C1"}],
                    "exceptions": [
                        {"id": "EX-DEL", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"},
                        {"id": "EX-NAR", "waives": ["C1"], "scope": ["a1"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    cmp_nar = compare(before_10, after_narrowed, as_of, 30)
    assert cmp_nar.deleted == ()
    assert cmp_nar.removed_assets == ()
    assert cmp_nar.narrowed == (("EX-NAR", "C1", "a3"), ("EX-NAR", "C2", "a1"), ("EX-NAR", "C2", "a3"))
    assert not cmp_nar.bad

    # Mutation killer: fast per-asset overall verdict in compare() must pick worst asset, not best.
    before_worst = parse(
        [
            (
                "bw.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [
                        {"id": "C1", "applies_to": ["a1", "a2"]},
                        {"id": "C2", "applies_to": ["a1"]},
                    ],
                    "objectives": [],
                    "exceptions": [],
                },
            )
        ]
    )
    ex_mixed = Exc("EX-MIX", "", ("C1",), ("a1", "a2"), Ref("C2"), "", "", as_of)
    cmp_mixed = compare(before_worst, before_worst.with_exceptions([ex_mixed]), as_of, 30)
    assert cmp_mixed.new == (("EX-MIX", "void", as_of),)
    assert cmp_mixed.bad
