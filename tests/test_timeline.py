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
    assert date(2026, 3, 7) not in ev_lapse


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
    assert changes[0].exception_changes == (("EX1", "none", "solid"),)

    assert changes[1].objective_changes == (("O1", "a1", "leaning", "lost"),)
    assert changes[1].exception_changes == (("EX1", "solid", "void"),)

    assert changes[2].objective_changes == (("O1", "a1", "lost", "held"),)
    assert changes[2].exception_changes == (("EX1", "void", "none"),)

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
    assert cmp_bad.worse == (("EX-1", "solid", "circular", date(2026, 3, 5)),)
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
