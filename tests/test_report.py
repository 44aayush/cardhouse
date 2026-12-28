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
    assert "1 protection was given up knowingly (not counted above)." in txt
    assert "No single exception does this. Each one is fine alone:" in txt
    assert "They vouch for each other: EX-101 relies on what EX-114 sets aside, and the other way round." in txt
    assert "To restore it, close EX-101 or EX-114." in txt
    assert "To restore it, close EX-107 or EX-121." in txt
    assert "Resting on another exception" in txt
    assert "EX-109" in txt and "EX-118" in txt and "C-SEGMENT" in txt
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
    assert "2 of 9 protections are gone" in md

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
    ]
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

    # Markdown: dangerous characters escaped, no unescaped <script>, link, image, table, heading, mention
    md = render_markdown(a, r)
    assert "\x1b" not in md
    assert "<script>" not in md
    assert r"\<script\>" in md
    assert "[click](https://evil.test)" not in md
    assert r"\[click\]\(https://evil.test\)" in md
    assert "![img](x)" not in md
    assert r"\@boss" in md
    assert not any(line.startswith("# Heading") for line in md.splitlines())

    # HTML: escaped and no raw <script>
    html_out = render_html(a, r)
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "\x1b" not in html_out

    # JSON: ensure_ascii=False preserves café
    json_out = render_json(a, r)
    assert "café" in json_out
    assert re.search(r'"version": 1', json_out)
