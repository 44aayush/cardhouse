from datetime import date
import json
from pathlib import Path
import re

from cardhouse.findings import analyse
from cardhouse.model import load, load_exceptions, parse
from cardhouse.report import (
    render_comparison,
    render_explain,
    render_html,
    render_json,
    render_markdown,
    render_text,
)
from cardhouse.timeline import compare

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "src" / "cardhouse" / "examples"


def test_council_text_markdown_html_json_and_explain():
    reg = load([EXAMPLES_DIR / "council.yaml"])
    as_of = date(2026, 12, 28)
    analysis = analyse(reg, as_of, horizon_days=365)

    # Text report
    txt = render_text(analysis, reg)
    assert "2 of 9 protections are gone once all 9 open exceptions are taken together." in txt
    assert "1 more was given up knowingly. 6 hold. 2 of those hold only through substitutes." in txt
    assert "1 more was given up knowingly. 6 hold." in txt
    assert "No single exception does this. It takes these together:" in txt
    assert "relying on Web application firewall (C-WAF) on Internet gateway (edge-gateway), which EX-121 sets aside" in " ".join(txt.split())
    assert "They vouch for each other: EX-101 relies on what EX-114 sets aside, and the other way round." in txt
    assert "To restore it, close EX-101 or EX-114." in txt
    assert "To restore it, close EX-107 or EX-121." in txt
    assert "Resting on another exception" in txt
    assert "EX-109" in txt and "EX-118" in txt and "C-SEGMENT" in txt
    assert "Held up by substitutes" in txt
    assert "C-VPN is counted twice" in txt
    assert "EX-119" in txt and "C-MFA" in txt
    assert "Coming up" in txt
    assert "2027-04-01" in txt and "O-ADMIN" in txt
    assert "Housekeeping" in txt
    assert "Carrying the most weight" in txt
    # Section 3 omitted when all void/circular are already explained in Lost
    assert "Exceptions whose safeguard is not really there" not in txt
    # Line wrapping <= 100 columns
    for line in txt.splitlines():
        assert len(line) <= 100

    # Markdown report
    md = render_markdown(analysis, reg)
    assert "## Lost" in md
    assert "2 of 9 protections are gone once all 9 open exceptions are taken together." in md
    assert "1 more was given up knowingly. 6 hold." in md

    # HTML report
    html_out = render_html(analysis, reg)
    assert '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">' in html_out
    assert "prefers-color-scheme: dark" in html_out
    assert "@media print" in html_out
    assert "60rem" in html_out
    assert "<script" not in html_out.lower()
    # Exact verdict words
    assert "stands" in html_out
    assert "rests on another exception" in html_out
    assert "circular" in html_out
    assert "safeguard missing" in html_out
    assert "risk accepted openly" in html_out
    assert "stands, approval lapsed" in html_out
    assert "Held up by substitutes" in html_out
    assert 'class="nowrap">EX-101</td>' in html_out
    assert 'class="nowrap">2027-02-10</td>' in html_out

    # JSON report
    json_out = render_json(analysis, reg)
    data = json.loads(json_out)
    assert list(data.keys()) == [
        "version",
        "as_of",
        "horizon_days",
        "summary",
        "objectives",
        "exceptions",
        "circles",
        "load",
        "timeline",
        "findings",
        "accounts_hint",
    ]
    assert data["accounts_hint"] is True
    assert data["version"] == 1
    assert data["as_of"] == "2026-12-28"
    assert data["horizon_days"] == 365
    assert data["summary"]["protections_total"] == 9
    assert data["summary"]["protections_lost"] == 2
    assert data["summary"]["protections_given_up_knowingly"] == 1
    assert data["summary"]["exceptions_open"] == 9

    # Explain for exception, control, objective
    exp_exc = render_explain(analysis, reg, "EX-109")
    assert "EX-109" in exp_exc
    assert "EX-118" in exp_exc
    assert "O-DETECT" in exp_exc
    assert "2027-05-05" in exp_exc  # the day after it expires

    exp_ctrl = render_explain(analysis, reg, "C-VPN")
    assert "C-VPN" in exp_ctrl
    assert "2027-04-01" in exp_ctrl

    exp_obj = render_explain(analysis, reg, "O-ADMIN")
    assert "O-ADMIN" in exp_obj
    assert "payroll-db" in exp_obj

    # Proposal comparison
    extra = load_exceptions(EXAMPLES_DIR / "council-proposal.yaml", reg)
    after = reg.with_exceptions(extra)
    cmp = compare(reg, after, as_of, 365)
    cmp_txt = render_comparison(cmp, reg, after, as_of, 365, "text")
    assert "2027-01-05" in cmp_txt
    assert "EX-125" in cmp_txt
    assert "Infrastructure" in cmp_txt  # owner of EX-109/EX-118 notified


def test_zero_lost_headline_and_wrapping_only_at_spaces():
    long_title = "VeryLongUnbreakableIdentifierWithoutAnySpaces_" * 3
    r = parse(
        [
            (
                "ok.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "title": "System A"}],
                    "controls": [{"id": "C1", "title": long_title}],
                    "objectives": [{"id": "O1", "title": "Safe", "applies_to": ["a1"], "requires": "C1"}],
                    "exceptions": [],
                },
            )
        ]
    )
    a = analyse(r, date(2026, 5, 1))
    txt = render_text(a, r)
    assert "1 protection holds with no open exceptions." in txt
    # Check explain does not split long hyphenated tokens or long words
    exp = render_explain(a, r, "C1")
    assert long_title in exp


def test_untrusted_string_injection_sanitized_in_all_formats():
    malicious_title = "Evil\n# Heading\x1b[31mRED\x1b[0m\u200b<script>alert(1)</script>[click](https://evil.test)![img](x)|a|b|@boss"
    r = parse(
        [
            (
                "inj.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "title": "Asset <1> & café"}],
                    "controls": [
                        {"id": "C1", "title": "Control [1]"},
                        {"id": "C2", "status": "failed", "title": "Broken\nControl"},
                    ],
                    "objectives": [
                        {
                            "id": "O1",
                            "title": malicious_title,
                            "applies_to": ["a1"],
                            "requires": "C1",
                            "refs": ["REF\n<script>"],
                        }
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "title": malicious_title,
                            "waives": "C1",
                            "scope": ["a1"],
                            "compensated_by": "C2",
                            "owner": "Team\x1b[32mGreen\x1b[0m",
                            "approver": "Boss\nLine",
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                        }
                    ],
                },
            )
        ]
    )
    a = analyse(r, date(2026, 6, 1))

    # Text & Explain: no ANSI escapes, no control chars, newlines in titles turned to spaces
    txt = render_text(a, r)
    exp = render_explain(a, r, "EX-1")
    for output in (txt, exp):
        assert "\x1b" not in output
        assert "[31m" not in output
        assert "[32m" not in output
        assert "\u200b" not in output
        assert "Evil # Heading" in output
        assert "Boss Line" in output

    # Markdown: dangerous characters and autolink triggers escaped
    md = render_markdown(a, r)
    assert "\x1b" not in md
    assert "<script>" not in md
    assert r"\<script\>" in md
    assert "[click](https://evil.test)" not in md
    assert "https://evil.test" not in md
    assert r"\[click\]\(https\://evil.test\)" in md
    assert "![img](x)" not in md
    assert "<span>@</span>boss" in md
    assert not any(line.startswith("# Heading") for line in md.splitlines())

    # HTML: escaped and no raw <script>
    html_out = render_html(a, r)
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "\x1b" not in html_out

    # JSON: ensure_ascii=True escapes non-ASCII while decoding cleanly
    json_out = render_json(a, r)
    assert "caf\\u00e9" in json_out
    assert "café" not in json_out
    assert json.loads(json_out)["objectives"][0]["asset_title"] == "Asset <1> & café"
    assert re.search(r'"version": 1', json_out)


def test_report_no_objectives_needs_fix_lapsed_html_and_comparison():
    # Register without objectives
    r_no_obj = parse(
        [
            (
                "no_obj.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "approved": "2026-01-01",
                            "expires": "2026-02-01",
                        }
                    ],
                },
            )
        ]
    )
    a_no_obj = analyse(r_no_obj, date(2026, 3, 1))
    expected_hl = "No protections are defined, so only the exceptions themselves were checked."
    assert expected_hl in render_text(a_no_obj, r_no_obj)
    assert expected_hl in render_markdown(a_no_obj, r_no_obj)
    assert expected_hl in render_html(a_no_obj, r_no_obj)

    # needs_fix in repair line + uncompensated arrow line in HTML + open lapsed verdict
    r_fix = parse(
        [
            (
                "fix.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [
                        {"id": "C1"},
                        {"id": "C2", "status": "failed"},
                        {"id": "X"},
                        {"id": "C3"},
                    ],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1"], "requires": "C2"},
                        {"id": "O2", "applies_to": ["a1"], "requires": {"any": ["C1", "C3"]}},
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": ["C1", "C2"],
                            "scope": ["a1"],
                            "compensated_by": "X",
                            "approved": "2026-01-01",
                            "expires": "2026-02-01",
                        },
                        {
                            "id": "EX-F",
                            "waives": "X",
                            "scope": ["a1"],
                            "compensated_by": "C1",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-OPEN",
                            "waives": "C3",
                            "scope": ["a1"],
                            "approved": "2026-01-01",
                        },
                    ],
                },
            )
        ]
    )
    a_fix = analyse(r_fix, date(2026, 3, 1))
    txt_fix = render_text(a_fix, r_fix)
    md_fix = render_markdown(a_fix, r_fix)
    html_fix = render_html(a_fix, r_fix)
    exp_fix = render_explain(a_fix, r_fix, "O1")
    json_fix = json.loads(render_json(a_fix, r_fix))

    phrase = "EX-1 (this means getting C2 working again: it is failed)"
    assert phrase in " ".join(txt_fix.split())
    assert phrase in md_fix
    assert phrase in html_fix
    assert phrase in " ".join(exp_fix.split())
    assert "EX-1" in json_fix["objectives"][0]["blame"]["needs_fix"]
    assert "circular, approval lapsed" in html_fix
    assert "&rarr; relies on nothing, the risk was accepted" in html_fix

    # Comparison rendering for worse (with asset & none), dropped, and redefined
    before = parse(
        [
            (
                "b.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [{"id": "C1"}, {"id": "C2", "until": "2026-03-10"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1", "a2"], "requires": "C1", "severity": "high"}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "compensated_by": "C2",
                            "approved": "2026-03-01",
                            "expires": "2026-03-05",
                        }
                    ],
                },
            )
        ]
    )
    after = parse(
        [
            (
                "a.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [{"id": "C1"}, {"id": "C2", "until": "2026-03-10"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1"], "requires": "C1", "severity": "critical"}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "compensated_by": "C2",
                            "approved": "2026-03-01",
                            "expires": "2026-03-20",
                        }
                    ],
                },
            )
        ]
    )
    cmp = compare(before, after, date(2026, 3, 1), 30)
    for fmt in ("text", "markdown"):
        out = render_comparison(cmp, before, after, date(2026, 3, 1), 30, fmt)
        assert "EX-1" in out and "a1" in out and "2026-03-10" in out
        assert "Dropped protections" in out and "O1" in out and "a2" in out
        assert "Changed definitions" in out
    cmp_json = json.loads(render_comparison(cmp, before, after, date(2026, 3, 1), 30, "json"))
    assert cmp_json["worse"][0]["asset"] == "a1"
    assert cmp_json["worse"][0]["before"] == "none"
    assert cmp_json["dropped"] == [{"objective": "O1", "title": "", "asset": "a2", "account": None, "other_accounts": False, "asset_title": ""}]
    assert cmp_json["redefined"] == ["O1"]


def test_review_repros_c1_c2_c3_c4_and_formatting():
    as_of = date(2026, 3, 1)

    # c1: single protection given up knowingly must never say "holds"
    c1 = parse(
        [
            (
                "c1.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
                    "exceptions": [
                        {
                            "id": "E1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                        }
                    ],
                },
            )
        ]
    )
    a_c1 = analyse(c1, as_of)
    for rendered in (render_text(a_c1, c1), render_markdown(a_c1, c1), render_html(a_c1, c1)):
        assert "1 of 1 protection was given up knowingly." in rendered
        assert "1 protection holds" not in rendered

    # Partial hold + given up (no lost)
    r_part = parse(
        [
            (
                "part.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1"], "requires": "C1"},
                        {"id": "O2", "applies_to": ["a1"], "requires": "C2"},
                        {"id": "O3", "applies_to": ["a1"], "requires": "C3"},
                    ],
                    "exceptions": [
                        {"id": "E1", "waives": "C1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2027-01-01"}
                    ],
                },
            )
        ]
    )
    a_part = analyse(r_part, as_of)
    assert "2 of 3 protections hold. 1 was given up knowingly." in render_text(a_part, r_part)

    # c2: rendered expressions keep parentheses for nested conditions in titles too
    c2 = parse(
        [
            (
                "c2.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [
                        {"id": "MFA", "title": "Multi-factor"},
                        {"id": "VPN", "title": "Staff VPN"},
                        {"id": "IPALLOW", "title": "IP allowlist"},
                        {"id": "P"},
                    ],
                    "objectives": [
                        {
                            "id": "O1",
                            "applies_to": ["a1"],
                            "requires": {"all": ["MFA", {"any": ["VPN", "IPALLOW"]}]},
                        }
                    ],
                    "exceptions": [
                        {
                            "id": "E1",
                            "waives": "P",
                            "scope": ["a1"],
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                            "compensated_by": {"all": ["MFA", {"any": ["VPN", "IPALLOW"]}]},
                        }
                    ],
                },
            )
        ]
    )
    a_c2 = analyse(c2, as_of)
    exp_c2_exc = render_explain(a_c2, c2, "E1")
    exp_c2_obj = render_explain(a_c2, c2, "O1")
    expected_nested = "Multi-factor (MFA) and (Staff VPN (VPN) or IP allowlist (IPALLOW))"
    assert expected_nested in " ".join(exp_c2_exc.split())
    assert expected_nested in " ".join(exp_c2_obj.split())

    # c3: void exception on [a1, a2] with O1 only on [a1] states reason in Lost for a1 and lists a2 separately
    c3 = parse(
        [
            (
                "c3.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [{"id": "C1"}, {"id": "C2", "status": "failed"}, {"id": "C3"}],
                    "objectives": [{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
                    "exceptions": [
                        {
                            "id": "E1",
                            "waives": "C1",
                            "scope": ["a1", "a2"],
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                            "compensated_by": "C2",
                        }
                    ],
                },
            )
        ]
    )
    a_c3 = analyse(c3, as_of)
    for fmt_out in (render_text(a_c3, c3), render_markdown(a_c3, c3), render_html(a_c3, c3)):
        flat = " ".join(fmt_out.split())
        assert "which is failed" in flat
        assert "Exceptions whose safeguard is not really there" in flat
        assert "E1 on a2" in flat

    # c4: several breaking sets never merged across text, markdown, html, explain, and compare
    c4_before = parse(
        [
            (
                "c4b.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "P1"}, {"id": "P2"}, {"id": "Q1"}, {"id": "Q2"}, {"id": "S"}],
                    "objectives": [
                        {
                            "id": "O1",
                            "applies_to": ["a1"],
                            "requires": {"all": [{"any": ["P1", "P2"]}, {"any": ["Q1", "Q2"]}]},
                        }
                    ],
                },
            )
        ]
    )
    c4 = parse(
        [
            (
                "c4.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "P1"}, {"id": "P2"}, {"id": "Q1"}, {"id": "Q2"}, {"id": "S"}],
                    "objectives": [
                        {
                            "id": "O1",
                            "applies_to": ["a1"],
                            "requires": {"all": [{"any": ["P1", "P2"]}, {"any": ["Q1", "Q2"]}]},
                        }
                    ],
                    "exceptions": [
                        {"id": "E-P1", "waives": "P1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2027-01-01"},
                        {"id": "E-P2", "waives": "P2", "scope": ["a1"], "approved": "2026-01-01", "expires": "2027-01-01"},
                        {"id": "E-Q1", "waives": "Q1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2027-01-01"},
                        {"id": "E-Q2", "waives": "Q2", "scope": ["a1"], "approved": "2026-01-01", "expires": "2027-01-01"},
                    ],
                },
            )
        ]
    )
    a_c4 = analyse(c4, as_of)
    cmp_c4 = compare(c4_before, c4, as_of, 30)
    for out_c4 in (
        render_text(a_c4, c4),
        render_markdown(a_c4, c4),
        render_html(a_c4, c4),
        render_explain(a_c4, c4, "O1"),
        render_comparison(cmp_c4, c4_before, c4, as_of, 30, "text"),
        render_comparison(cmp_c4, c4_before, c4, as_of, 30, "markdown"),
    ):
        assert "It takes these together:" in out_c4
        assert "Or:" in out_c4
        assert "E-P1, E-P2, E-Q1, E-Q2" not in out_c4

    # Mixed single + pair breaking sets
    r_mix = parse(
        [
            (
                "mix.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4", "status": "failed"}],
                    "objectives": [
                        {
                            "id": "O1",
                            "applies_to": ["a1"],
                            "requires": {"all": ["C1", {"any": ["C2", "C3"]}]},
                        }
                    ],
                    "exceptions": [
                        {"id": "EX-1", "waives": "C1", "scope": ["a1"], "compensated_by": "C4", "approved": "2026-01-01"},
                        {"id": "EX-2", "waives": "C2", "scope": ["a1"], "approved": "2026-01-01"},
                        {"id": "EX-3", "waives": "C3", "scope": ["a1"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    a_mix = analyse(r_mix, as_of)
    txt_mix = render_text(a_mix, r_mix)
    assert "EX-1 alone is enough:" in txt_mix
    assert "Or:" in txt_mix
    assert "It takes these together:" in txt_mix


def test_markdown_autolinks_workflow_lines_and_comparison_report_regressions():
    as_of = date(2026, 3, 1)

    # Item 7 + Item 14: bare URLs, www., email, @mentions, and no line starting with "::" after trimming
    r_sec = parse(
        [
            (
                "sec.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "title": "Visit https://evil.test http://x.test www.evil.test café"}],
                    "controls": [
                        {"id": "C1", "title": "Contact sec@evil.test or @secadmin"},
                        {"id": "C2", "status": "failed", "title": "Check " + ("word " * 14) + "::error::forged"},
                    ],
                    "objectives": [
                        {"id": "O1", "title": "::error::header", "applies_to": ["a1"], "requires": "C1"}
                    ],
                    "exceptions": [
                        {
                            "id": "::EX-1",
                            "title": "See www.bad.example and admin@bad.example",
                            "waives": "C1",
                            "scope": ["a1"],
                            "compensated_by": "C2",
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                        }
                    ],
                },
            )
        ]
    )
    a_sec = analyse(r_sec, as_of)
    md_sec = render_markdown(a_sec, r_sec)
    txt_sec = render_text(a_sec, r_sec)
    exp_sec = render_explain(a_sec, r_sec, "::EX-1")

    assert "https://evil.test" not in md_sec
    assert "http://x.test" not in md_sec
    assert "www.evil.test" not in md_sec
    assert "www.bad.example" not in md_sec
    assert "sec@evil.test" not in md_sec
    assert "admin@bad.example" not in md_sec
    assert "<span>@</span>secadmin" in md_sec
    assert r"www\.evil.test" in md_sec
    assert "sec<span>@</span>evil.test" in md_sec

    for output in (txt_sec, md_sec, exp_sec):
        for line in output.splitlines():
            assert not line.lstrip().startswith("::")

    # Item 5: expired acceptance in CH001 report + CH009 line naming other breaking sets
    r_5 = parse(
        [
            (
                "r5.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C4", "status": "failed"}],
                    "objectives": [
                        {"id": "O-EXP", "applies_to": ["a1"], "requires": "C1"},
                        {"id": "O-CH9", "applies_to": ["a1"], "requires": ["C2", "C3"]},
                    ],
                    "exceptions": [
                        {"id": "EX-OLD", "waives": "C1", "scope": ["a1"], "approved": "2026-01-01", "expires": "2026-02-01"},
                        {"id": "EX-ACC", "waives": "C2", "scope": ["a1"], "approved": "2026-01-01", "expires": "2026-06-01"},
                        {"id": "EX-ALT", "waives": "C3", "scope": ["a1"], "compensated_by": "C4", "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    a_5 = analyse(r_5, as_of)
    txt_5 = render_text(a_5, r_5)
    assert "the acceptance ended on 2026-02-01" in " ".join(txt_5.split())
    assert "Also broken by: EX-ALT." in " ".join(txt_5.split())

    # Item 8 & 10: render_comparison for deleted, removed_assets, narrowed, fixed_lost_again, ensure_ascii=True
    b_cmp = parse(
        [
            (
                "bc.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "title": "café"}, {"id": "a2"}],
                    "controls": [{"id": "C1", "status": "failed"}, {"id": "C2", "until": "2026-03-15"}, {"id": "C3"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1"], "requires": "C1"},
                        {"id": "O2", "applies_to": ["a2"], "requires": "C3"},
                    ],
                    "exceptions": [
                        {"id": "EX-DEL", "waives": "C3", "scope": ["a1"], "approved": "2026-01-01"},
                        {"id": "EX-NAR", "waives": ["C1", "C3"], "scope": ["a1"], "approved": "2026-01-01"},
                    ],
                },
            )
        ]
    )
    a_cmp = parse(
        [
            (
                "ac.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "title": "café"}],
                    "controls": [{"id": "C1", "status": "in_force"}, {"id": "C2", "until": "2026-03-15"}, {"id": "C3"}],
                    "objectives": [{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
                    "exceptions": [
                        {"id": "EX-NAR", "waives": ["C3"], "scope": ["a1"], "approved": "2026-01-01"},
                        {"id": "EX-TEMP", "waives": "C1", "scope": ["a1"], "compensated_by": "C2", "approved": "2026-03-05"},
                    ],
                },
            )
        ]
    )
    cmp_res = compare(b_cmp, a_cmp, as_of, 30)
    txt_cmp = render_comparison(cmp_res, b_cmp, a_cmp, as_of, 30, "text")
    md_cmp = render_comparison(cmp_res, b_cmp, a_cmp, as_of, 30, "markdown")
    json_cmp_raw = render_comparison(cmp_res, b_cmp, a_cmp, as_of, 30, "json")
    assert "caf\\u00e9" in json_cmp_raw
    assert "café" not in json_cmp_raw
    json_cmp = json.loads(json_cmp_raw)
    assert json_cmp["bad"] is True
    assert json_cmp["deleted"][0]["exception"] == "EX-DEL"
    assert json_cmp["removed_assets"][0]["asset"] == "a2"
    assert json_cmp["narrowed"] == [{"exception": "EX-NAR", "control": "C1", "asset": "a1"}]
    assert json_cmp["fixed"][0]["lost_again"] == "2026-03-15"

    for out_s in (txt_cmp, md_cmp):
        flat = " ".join(out_s.split())
        assert "No new unaccepted losses" not in flat
        assert "EX-DEL" in flat and "deleted" in flat.lower()
        assert "a2" in flat
        assert "EX-NAR" in flat
        assert "will be lost again on 2026-03-15" in flat
