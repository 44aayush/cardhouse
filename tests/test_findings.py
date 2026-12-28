from datetime import date
from pathlib import Path
import time

from cardhouse.findings import analyse
from cardhouse.model import load, load_exceptions, parse
from cardhouse.timeline import compare

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "src" / "cardhouse" / "examples"


def _reg(*, assets=None, controls=None, objectives=None, exceptions=None):
    return parse(
        [
            (
                "t.yaml",
                {
                    "version": 1,
                    "assets": assets or [{"id": "a1", "title": "Asset 1"}],
                    "controls": controls or [],
                    "objectives": objectives or [],
                    "exceptions": exceptions or [],
                },
            )
        ]
    )


def test_council_demo_exact_findings():
    reg = load([EXAMPLES_DIR / "council.yaml"])
    as_of = date(2026, 12, 28)
    analysis = analyse(reg, as_of, horizon_days=365)

    # Objective verdicts: 9 total (2 CH001 lost, 1 CH009 lost, 2 leaning, 4 held)
    ov_map = {(ov.objective, ov.asset): ov for ov in analysis.objective_verdicts}
    assert len(ov_map) == 9
    assert ov_map[("O-ADMIN", "payroll-db")].verdict == "lost"
    assert ov_map[("O-EXPLOIT", "citizen-portal")].verdict == "lost"
    assert ov_map[("O-RECOVER", "hr-fileshare")].verdict == "lost"
    assert ov_map[("O-DETECT", "backup-server")].verdict == "leaning"
    assert ov_map[("O-ADMIN", "backup-server")].verdict == "leaning"

    # Exception verdicts
    assert analysis.exception_verdicts["EX-101"].verdict == "circular"
    assert analysis.exception_verdicts["EX-114"].verdict == "circular"
    assert analysis.exception_verdicts["EX-107"].verdict == "void"
    assert analysis.exception_verdicts["EX-121"].verdict == "accepted"
    assert analysis.exception_verdicts["EX-109"].verdict == "chained"
    assert analysis.exception_verdicts["EX-118"].verdict == "solid"
    assert analysis.exception_verdicts["EX-119"].verdict == "solid"
    assert analysis.exception_verdicts["EX-098"].verdict == "solid"
    assert analysis.exception_verdicts["EX-112"].verdict == "accepted"

    # Joint losses & circles
    assert analysis.circles == [("EX-101", "EX-114")]
    b_admin = analysis.blames[("O-ADMIN", "payroll-db")]
    assert b_admin.joint
    assert b_admin.breaking == (("EX-101", "EX-114"),)

    b_exploit = analysis.blames[("O-EXPLOIT", "citizen-portal")]
    assert b_exploit.joint
    assert b_exploit.breaking == (("EX-107", "EX-121"),)

    # Findings list and ordering: errors (critical->high->rest), warnings (critical->medium->rest), notes
    codes = [(f.level, f.code, f.subject) for f in analysis.findings]
    assert codes == [
        ("error", "CH001", "O-ADMIN@payroll-db"),
        ("error", "CH001", "O-EXPLOIT@citizen-portal"),
        ("error", "CH002", "EX-101, EX-114"),
        ("error", "CH003", "EX-107"),
        ("warning", "CH007", "O-ADMIN@backup-server"),
        ("warning", "CH010", "O-ADMIN@backup-server"),
        ("warning", "CH010", "O-DETECT@backup-server"),
        ("warning", "CH009", "O-RECOVER@hr-fileshare"),
        ("warning", "CH004", "EX-109"),
        ("warning", "CH005", "EX-098"),
        ("warning", "CH006", "C-VPN"),
        ("note", "CH008", "EX-112"),
    ]

    by_key = {(f.code, f.subject): f for f in analysis.findings}
    # CH010 double counting on council demo
    ch010_admin = by_key[("CH010", "O-ADMIN@backup-server")]
    assert ch010_admin.detail["double_counted"] == (("C-VPN", "backup-server"),)
    assert ch010_admin.detail["certain"]
    ch010_detect = by_key[("CH010", "O-DETECT@backup-server")]
    assert ch010_detect.detail["double_counted"] == ()
    # CH003 detail names why
    assert "C-WAF" in by_key[("CH003", "EX-107")].message
    assert "edge-gateway" in by_key[("CH003", "EX-107")].message
    assert "EX-121" in by_key[("CH003", "EX-107")].message

    # CH009 given up by EX-112
    assert by_key[("CH009", "O-RECOVER@hr-fileshare")].detail["given_up_by"] == ("EX-112",)

    # CH007 O-ADMIN on backup-server lost on 2027-04-01 because C-VPN retires while EX-119 leans on it
    ch007 = by_key[("CH007", "O-ADMIN@backup-server")]
    assert ch007.detail["date"] == date(2027, 4, 1)
    assert "C-VPN retires" in ch007.detail["events"]
    assert "C-ZTNA starts" in ch007.detail["events"]
    assert ch007.detail["breaking"] == (("EX-119",),)
    assert ch007.detail["given_up_by"] == ()


def test_council_proposal_ex125():
    before = load([EXAMPLES_DIR / "council.yaml"])
    extra = load_exceptions(EXAMPLES_DIR / "council-proposal.yaml", before)
    after = before.with_exceptions(extra)
    as_of = date(2026, 12, 28)

    cmp = compare(before, after, as_of, 365)
    assert cmp.bad
    assert cmp.lost == (("O-DETECT", "backup-server", date(2027, 1, 5), (("EX-109", "EX-118", "EX-125"),)),)
    assert cmp.new == (("EX-125", "circular", date(2027, 1, 5)),)
    assert ("EX-109", "backup-server", "chained", "circular", date(2027, 1, 5)) in cmp.worse
    assert ("EX-118", "backup-server", "solid", "circular", date(2027, 1, 5)) in cmp.worse

    # At 2027-01-05, EX-109, EX-118, EX-125 form a circle.
    after_analysis = analyse(after, date(2027, 1, 5), horizon_days=90)
    assert ("EX-109", "EX-118", "EX-125") in after_analysis.circles


def test_solo_circular_exception_not_in_circle_gets_own_ch002():
    r = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
        exceptions=[
            {"id": "EX-A", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01", "expires": "2027-01-01"},
            {"id": "EX-B", "waives": "C2", "scope": ["a1"], "compensated_by": "C1", "approved": "2026-01-01", "expires": "2027-01-01"},
            {"id": "EX-DEP", "waives": "C3", "scope": ["a1"], "compensated_by": "C1", "approved": "2026-01-01", "expires": "2027-01-01"},
        ],
    )
    a = analyse(r, date(2026, 6, 1))
    ch002 = [f for f in a.findings if f.code == "CH002"]
    assert [(f.subject, f.detail["in_circle"]) for f in ch002] == [
        ("EX-A, EX-B", True),
        ("EX-DEP", False),
    ]


def test_ch006_overdue_only_when_leaned_on_or_needed():
    r = _reg(
        controls=[
            {"id": "C-UNUSED", "verified": "2025-01-01", "verify_every_days": 90},
            {"id": "C-OBJ", "verified": "2025-01-01", "verify_every_days": 90},
            {"id": "C-COMP", "verified": "2025-01-01", "verify_every_days": 90},
            {"id": "C-WAIVED"},
            {"id": "C-FAIL", "status": "failed", "verified": "2025-01-01", "verify_every_days": 90},
        ],
        objectives=[
            {"id": "O-HELD", "applies_to": ["a1"], "requires": "C-OBJ"},
            {"id": "O-LOST", "applies_to": ["a1"], "requires": "C-FAIL"},
        ],
        exceptions=[
            {
                "id": "EX-1",
                "waives": "C-WAIVED",
                "scope": ["a1"],
                "compensated_by": "C-COMP",
                "approved": "2026-01-01",
                "expires": "2027-01-01",
            }
        ],
    )
    a = analyse(r, date(2026, 6, 1))
    ch006_subjects = [f.subject for f in a.findings if f.code == "CH006"]
    assert ch006_subjects == ["C-COMP", "C-OBJ"]


def test_ch007_future_knowingly_given_up():
    r = _reg(
        controls=[{"id": "C1"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX-FUT",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-06-15",
            }
        ],
    )
    a = analyse(r, date(2026, 6, 1), horizon_days=30)
    ch007 = [f for f in a.findings if f.code == "CH007"]
    assert len(ch007) == 1
    assert ch007[0].detail["given_up_by"] == ("EX-FUT",)
    assert "given up knowingly" in ch007[0].message


def test_ch006_max_verified_and_ch007_assume_lapse():
    huge_int = int("0x" + ("1" * 6000), 16)
    r = _reg(
        controls=[
            {"id": "C1"},
            {"id": "C2", "until": "2026-03-10", "verified": "9999-12-31", "verify_every_days": 90},
            {"id": "C3", "verified": "2026-01-01", "verify_every_days": huge_int},
        ],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX1",
                "waives": "C1",
                "scope": ["a1"],
                "compensated_by": "C2",
                "approved": "2026-03-01",
                "expires": "2026-03-05",
            }
        ],
    )
    a = analyse(r, date(2026, 3, 1), horizon_days=30, assume_lapse=True)
    assert not any(f.code == "CH006" for f in a.findings)
    ch007 = [f for f in a.findings if f.code == "CH007"]
    assert len(ch007) == 1
    assert ch007[0].detail["breaking"] == (("EX1",),)


def test_expired_acceptance_ch001_and_ch009_names_other_breaking_sets():
    as_of = date(2026, 3, 1)
    r_exp = _reg(
        controls=[{"id": "C1"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        exceptions=[
            {
                "id": "EX-EXP",
                "waives": "C1",
                "scope": ["a1"],
                "approved": "2026-01-01",
                "expires": "2026-02-01",
            }
        ],
    )
    a_exp = analyse(r_exp, as_of)
    ch001 = [f for f in a_exp.findings if f.code == "CH001"]
    assert len(ch001) == 1
    assert "2026-02-01" in ch001[0].message
    assert "ended on 2026-02-01" in ch001[0].message

    r_ch009 = _reg(
        controls=[{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
        objectives=[{"id": "O1", "applies_to": ["a1"], "requires": ["C1", "C2", "C3"]}],
        exceptions=[
            {"id": "EX-ACC", "waives": "C1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2026-06-01"},
            {"id": "EX-OTHER", "waives": "C2", "scope": ["a1"], "approved": "2026-01-01"},
        ],
    )
    a_9 = analyse(r_ch009, as_of)
    ch009 = [f for f in a_9.findings if f.code == "CH009"]
    assert len(ch009) == 1
    assert "EX-OTHER" in ch009[0].message


def test_chain_listing_bfs_40_layers_and_1200_depth():
    as_of = date(2026, 3, 1)

    # 40 layers with 2 safeguards each (exponential paths if enumerated): must finish < 1s.
    controls_40 = [{"id": "C0"}, {"id": "C-END"}]
    excs_40 = []
    for layer in range(1, 40):
        controls_40.append({"id": f"CA-{layer}"})
        controls_40.append({"id": f"CB-{layer}"})
    excs_40.append(
        {
            "id": "EX-ROOT",
            "waives": "C0",
            "scope": ["a1"],
            "compensated_by": {"any": ["CA-1", "CB-1"]},
            "approved": "2026-01-01",
        }
    )
    for layer in range(1, 39):
        comp = {"any": [f"CA-{layer + 1}", f"CB-{layer + 1}"]}
        excs_40.append(
            {
                "id": f"EXA-{layer}",
                "waives": f"CA-{layer}",
                "scope": ["a1"],
                "compensated_by": comp,
                "approved": "2026-01-01",
            }
        )
        excs_40.append(
            {
                "id": f"EXB-{layer}",
                "waives": f"CB-{layer}",
                "scope": ["a1"],
                "compensated_by": comp,
                "approved": "2026-01-01",
            }
        )
    excs_40.append(
        {
            "id": "EXA-39",
            "waives": "CA-39",
            "scope": ["a1"],
            "compensated_by": "C-END",
            "approved": "2026-01-01",
        }
    )
    excs_40.append(
        {
            "id": "EXB-39",
            "waives": "CB-39",
            "scope": ["a1"],
            "compensated_by": "C-END",
            "approved": "2026-01-01",
        }
    )
    r40 = _reg(controls=controls_40, exceptions=excs_40)
    t0 = time.perf_counter()
    a40 = analyse(r40, as_of)
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0
    root_ch004 = next(f for f in a40.findings if f.code == "CH004" and f.subject == "EX-ROOT")
    assert len(root_ch004.detail["chains"]) == 1
    assert root_ch004.detail["chains"][0]["other_ways"] == "many"

    # Shortest path chosen by BFS + cheap exact other_ways count
    r_short = _reg(
        controls=[{"id": "C0"}, {"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C-OK"}],
        exceptions=[
            {"id": "EX0", "waives": "C0", "scope": ["a1"], "compensated_by": {"any": ["C1", "C3"]}, "approved": "2026-01-01"},
            {"id": "EX1", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"},
            {"id": "EX2", "waives": "C2", "scope": ["a1"], "compensated_by": "C-OK", "approved": "2026-01-01"},
            {"id": "EX3", "waives": "C3", "scope": ["a1"], "compensated_by": "C-OK", "approved": "2026-01-01"},
        ],
    )
    a_short = analyse(r_short, as_of)
    ch_short = next(f for f in a_short.findings if f.code == "CH004" and f.subject == "EX0")
    assert len(ch_short.detail["chains"]) == 1
    assert len(ch_short.detail["chains"][0]["steps"]) == 1
    assert ch_short.detail["chains"][0]["end_exception"] == "EX3"
    assert ch_short.detail["chains"][0]["other_ways"] == 1

    # Chain of 1,200 exceptions must not raise RecursionError
    n = 1200
    ctrls_1200 = [{"id": f"C{i}"} for i in range(n + 1)]
    excs_1200 = [
        {
            "id": f"EX{i}",
            "waives": f"C{i}",
            "scope": ["a1"],
            "compensated_by": f"C{i + 1}",
            "approved": "2026-01-01",
        }
        for i in range(n)
    ]
    r1200 = _reg(controls=ctrls_1200, exceptions=excs_1200)
    a1200 = analyse(r1200, as_of)
    ch1200 = next(f for f in a1200.findings if f.code == "CH004" and f.subject == "EX0")
    assert len(ch1200.detail["chains"][0]["steps"]) == n - 1
    assert ch1200.detail["chains"][0]["other_ways"] is None
