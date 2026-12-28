"""Cases where an earlier version said that all was well when it was not."""

import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from cardhouse.cli import main
from cardhouse.findings import analyse
from cardhouse.model import RegisterError, load, parse
from cardhouse.report import _escape_markdown, _sanitize_text, render_comparison, render_json, render_text
from cardhouse.timeline import compare

T = date(2026, 3, 1)


def reg(controls, objectives, exceptions, assets=("a1",)):
    doc = {
        "version": 1,
        "assets": [{"id": a} for a in assets],
        "controls": [c if isinstance(c, dict) else {"id": c} for c in controls],
        "objectives": objectives,
        "exceptions": exceptions,
    }
    return parse([("test", doc)])


def objective(requires, assets=("a1",)):
    return [{"id": "O1", "applies_to": list(assets), "requires": requires}]


def exc(id_, waives, approved="2026-01-01", scope=("a1",), **more):
    return {"id": id_, "waives": waives, "scope": list(scope), "approved": approved, **more}


@pytest.mark.parametrize("more, lapse", [({}, True), ({"closed": "2026-12-01"}, False)])
def test_proposal_whose_acceptance_runs_out_before_the_gap_closes_is_bad(more, lapse):
    before = reg(["C1"], objective("C1"), [])
    after = reg(["C1"], objective("C1"), [exc("E9", "C1", "2026-03-01", expires="2026-04-01", **more)])
    result = compare(before, after, T, 365, lapse)
    assert result.bad
    assert ("O1", "a1", date(2026, 4, 2), (("E9",),)) in result.lost


def test_check_announces_the_day_nobody_accepts_the_loss_any_more():
    register = reg(
        ["C1", "C2", "C3"],
        objective(["C1", {"any": ["C2", "C3"]}]),
        [exc("ACC", "C1", expires="2026-03-10"), exc("J1", "C2"), exc("J2", "C3")],
    )
    analysis = analyse(register, T)
    later = [f for f in analysis.findings if f.code == "CH007"]
    assert [(f.detail["date"], f.detail["breaking"]) for f in later] == [(date(2026, 3, 11), (("J1", "J2"),))]
    assert "nobody accepting it any more" in " ".join(render_text(analysis, register).split())


def test_accepted_loss_becomes_joint_when_another_control_retires():
    register = reg(
        ["MFA", {"id": "LOG", "until": "2027-03-01"}, {"id": "OTHER", "until": "2027-02-01"}],
        objective(["MFA", "LOG"]),
        [exc("E1", "MFA")],
    )
    analysis = analyse(register, date(2026, 12, 28))
    assert [f.detail["date"] for f in analysis.findings if f.code == "CH007"] == [date(2027, 3, 1)]


def test_new_exception_without_end_is_judged_on_every_known_date():
    controls = ["C1", {"id": "VPN", "until": "2028-06-01"}]
    before = reg(controls, objective("C1"), [])
    after = reg(controls, objective("C1"), [exc("N1", "C1", "2026-03-01", compensated_by="VPN")])
    result = compare(before, after, T, 30)
    assert result.bad and result.new == (("N1", "void", date(2028, 6, 1)),)


def test_chain_names_the_asset_of_every_step():
    register = reg(
        ["MFA", "VPN", "S1"],
        objective("MFA"),
        [exc("E1", "MFA", compensated_by="VPN@a2"), exc("E2", "VPN", scope=("a2",), compensated_by="S1")],
        assets=("a1", "a2"),
    )
    text = " ".join(render_text(analyse(register, T), register).split())
    assert "E1 on a1 relies on VPN on a2, which E2 sets aside, relying on S1 on a2 (in place)" in text


def test_moving_the_approval_date_into_the_future_is_bad():
    controls = ["C1", {"id": "C3", "status": "failed"}]
    before = reg(controls, objective("C1"), [exc("E1", "C1", "2025-01-01", compensated_by="C3")])
    after = reg(controls, objective("C1"), [exc("E1", "C1", "2027-06-01", compensated_by="C3")])
    result = compare(before, after, T, 30)
    assert result.bad
    assert result.postponed == (("E1", date(2027, 6, 1)),)
    for fmt in ("text", "markdown", "json"):
        assert "2027-06-01" in render_comparison(result, before, after, T, 30, fmt)


def test_objective_that_stops_covering_an_asset_is_bad():
    before = reg(["C1"], objective("C1", ("a1", "a2")), [], assets=("a1", "a2"))
    after = reg(["C1"], objective("C1", ("a1",)), [], assets=("a1", "a2"))
    result = compare(before, after, T, 30)
    assert result.bad and result.dropped == (("O1", "a2"),)


def test_new_exception_is_judged_beyond_the_horizon():
    controls = ["C1", {"id": "C2", "until": "2027-09-01"}]
    before = reg(controls, objective("C1"), [])
    after = reg(controls, objective("C1"), [exc("E1", "C1", "2026-03-01", compensated_by="C2", expires="2029-01-01")])
    result = compare(before, after, T, 365)
    assert result.bad and result.new == (("E1", "void", date(2027, 9, 1)),)


def test_second_required_safeguard_is_not_presented_as_an_alternative():
    register = reg(
        [{"id": "MFA"}, {"id": "VPN"}, {"id": "WAF"}, {"id": "S1"}, {"id": "S2"}, {"id": "BAD", "status": "failed"}],
        objective("MFA"),
        [
            exc("E1", "MFA", compensated_by=["VPN", "WAF"]),
            exc("E2", "VPN", compensated_by={"any": ["S1", "BAD"]}),
            exc("E3", "WAF", compensated_by="S2"),
        ],
    )
    text = " ".join(render_text(analyse(register, T), register).split())
    assert "E1 on a1 relies on VPN, which E2 sets aside, relying on S1 (in place)" in text
    assert "It also touches 1 more chain of exceptions." in text
    assert "BAD (in place)" not in text and "other way" not in text


def test_broken_link_and_linked_directory_are_errors(tmp_path):
    register_dir = tmp_path / "reg"
    register_dir.mkdir()
    (register_dir / "a.yaml").write_text("version: 1\nassets: [{id: a1}]\ncontrols: [{id: C1}]\n")
    (register_dir / "exceptions.yaml").symlink_to(tmp_path / "moved.yaml")
    with pytest.raises(RegisterError, match="not a readable file"):
        load([register_dir])
    (register_dir / "exceptions.yaml").unlink()
    (register_dir / "team").symlink_to(tmp_path / "nowhere")
    with pytest.raises(RegisterError, match="broken link"):
        load([register_dir])
    (register_dir / "team").unlink()
    (tmp_path / "elsewhere").mkdir()
    (register_dir / "team").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(RegisterError, match="links to directories are not followed"):
        load([register_dir])


def test_register_text_cannot_command_the_github_log_runner():
    assert "##[" not in _sanitize_text("Staff access ##[debug]")
    register = reg(["C1"], [{"id": "O1", "title": "x ##[group]", "applies_to": ["a1"], "requires": "C1"}], [])
    out = render_json(analyse(register, T), register)
    assert "##[" not in out
    assert json.loads(out)["objectives"][0]["title"] == "x ##[group]"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("@octocat", "<span>@</span>octocat"),
        ("&commat;octocat", "&amp;commat;octocat"),
        ("a/b#1", "a/b<span>#</span>1"),
        ("GH-1", "GH<span>-</span>1"),
        ("$200 x$", "<span>$</span>200 x<span>$</span>"),
    ],
)
def test_github_autolinks_are_neutralised(raw, expected):
    assert _escape_markdown(raw) == expected


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_full_disk_is_an_error_not_a_finding():
    src = Path(__file__).parent.parent / "src"
    with open("/dev/full", "w") as full:
        done = subprocess.run(
            [sys.executable, "-m", "cardhouse", "demo"],
            stdout=full, stderr=subprocess.PIPE, env={**os.environ, "PYTHONPATH": str(src)}, check=False,
        )
    assert done.returncode == 2
    assert b"Traceback" not in done.stderr


def test_demo_register_is_loadable_by_path():
    demo = Path(__file__).parent.parent / "src/cardhouse/examples/council.yaml"
    assert main(["check", str(demo), "--as-of", "2026-12-28", "--fail-on", "never", "-o", os.devnull]) == 0
