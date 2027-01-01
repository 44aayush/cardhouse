from datetime import date
import json
import random

import pytest

from cardhouse import align, compare, load_exceptions, parse
from cardhouse.cli import main
from cardhouse.engine import State, blame, exception_verdict, objective_verdicts
from cardhouse.findings import analyse
from cardhouse.model import AtLeast, Ref, RegisterError, _expand, _rewrite_expr
from cardhouse.report import (
    render_comparison,
    render_explain,
    render_html,
    render_json,
    render_markdown,
    render_text,
)

AS_OF = date(2026, 6, 1)
HINT_TEXT = (
    "Exceptions are read as covering every account on a system. "
    "If these are about different accounts, name them with accounts: and check again."
)


def _vendor_batch_doc(*, with_accounts: bool = True) -> dict:
    asset: dict = {"id": "payroll-db", "title": "Payroll database"}
    if with_accounts:
        asset["accounts"] = ["vendor", "batch"]
    ex1: dict = {
        "id": "EX-1",
        "title": "Vendor has no MFA",
        "waives": "C-MFA",
        "scope": ["payroll-db"],
        "compensated_by": "C-VPN",
        "approved": "2026-01-01",
        "expires": "2027-01-01",
    }
    ex2: dict = {
        "id": "EX-2",
        "title": "Batch has no VPN",
        "waives": "C-VPN",
        "scope": ["payroll-db"],
        "compensated_by": "C-MFA",
        "approved": "2026-01-01",
        "expires": "2027-01-01",
    }
    if with_accounts:
        ex1["accounts"] = "vendor"
        ex2["accounts"] = ["batch"]
    return {
        "version": 1,
        "assets": [asset],
        "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}],
        "objectives": [
            {
                "id": "O-ADMIN",
                "title": "Admin protection",
                "applies_to": ["payroll-db"],
                "requires": {"all": ["C-MFA", "C-VPN"]},
            }
        ],
        "exceptions": [ex1, ex2],
    }


def test_vendor_batch_vs_whole_system_and_hint(tmp_path, capsys):
    reg_acc = parse([("acc.yaml", _vendor_batch_doc(with_accounts=True))])
    analysis_acc = analyse(reg_acc, AS_OF)
    codes = {f.code for f in analysis_acc.findings}
    assert not (codes & {"CH001", "CH002", "CH003"})

    ov_map = {(ov.objective, ov.asset): ov.verdict for ov in analysis_acc.objective_verdicts}
    assert ov_map == {
        ("O-ADMIN", "payroll-db"): "held",
        ("O-ADMIN", "vendor@payroll-db"): "leaning",
        ("O-ADMIN", "batch@payroll-db"): "leaning",
    }

    reg_file = tmp_path / "acc.yaml"
    import yaml

    reg_file.write_text(yaml.safe_dump(_vendor_batch_doc(with_accounts=True)), encoding="utf-8")
    assert main(["check", str(reg_file), "--as-of", "2026-06-01"]) == 0
    out_acc = capsys.readouterr().out
    assert HINT_TEXT not in " ".join(out_acc.split())
    assert json.loads(render_json(analysis_acc, reg_acc))["accounts_hint"] is False

    # Same register without accounts -> joint loss and hint printed in text/md/html/json
    reg_no = parse([("no.yaml", _vendor_batch_doc(with_accounts=False))])
    analysis_no = analyse(reg_no, AS_OF)
    ch001 = [f for f in analysis_no.findings if f.code == "CH001"]
    assert len(ch001) == 1
    assert ch001[0].detail["joint"] is True
    assert ch001[0].detail["breaking"] == (("EX-1", "EX-2"),)

    txt_no = render_text(analysis_no, reg_no)
    md_no = render_markdown(analysis_no, reg_no)
    html_no = render_html(analysis_no, reg_no)
    json_no = json.loads(render_json(analysis_no, reg_no))

    assert " ".join(txt_no.split()).count(HINT_TEXT) == 1
    assert md_no.count(HINT_TEXT) == 1
    assert html_no.count(HINT_TEXT) == 1
    assert json_no["accounts_hint"] is True


def test_whole_system_plus_single_account_and_same_account():
    # EX-1 whole system + EX-2 only vendor: lost for vendor@a only, joint {EX-1, EX-2}; plain a leaning.
    doc_mix = _vendor_batch_doc(with_accounts=True)
    del doc_mix["exceptions"][0]["accounts"]
    doc_mix["exceptions"][1]["accounts"] = ["vendor"]
    reg_mix = parse([("mix.yaml", doc_mix)])
    st_mix = State(reg_mix, AS_OF)
    ov_mix = {(ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(st_mix)}
    assert ov_mix == {
        ("O-ADMIN", "payroll-db"): "leaning",
        ("O-ADMIN", "vendor@payroll-db"): "lost",
    }
    b_mix = blame(reg_mix, "O-ADMIN", "vendor@payroll-db", AS_OF, state=st_mix)
    assert b_mix.joint is True
    assert b_mix.breaking == (("EX-1", "EX-2"),)

    # No false hint because EX-2 names accounts (only one exception in breaking set lacks accounts)
    a_mix = analyse(reg_mix, AS_OF)
    assert HINT_TEXT not in " ".join(render_text(a_mix, reg_mix).split())
    assert json.loads(render_json(a_mix, reg_mix))["accounts_hint"] is False

    # Same account named by both: still lost (no false reassurance).
    doc_same = _vendor_batch_doc(with_accounts=True)
    doc_same["exceptions"][1]["accounts"] = ["vendor"]
    reg_same = parse([("same.yaml", doc_same)])
    a_same = analyse(reg_same, AS_OF)
    ov_same = {(ov.objective, ov.asset): ov.verdict for ov in a_same.objective_verdicts}
    assert ov_same == {
        ("O-ADMIN", "payroll-db"): "held",
        ("O-ADMIN", "vendor@payroll-db"): "lost",
    }
    assert a_same.blames[("O-ADMIN", "vendor@payroll-db")].breaking == (("EX-1", "EX-2"),)


def test_accepted_risk_for_vendor_does_not_hide_ch001_for_plain_a():
    reg = parse(
        [
            (
                "r.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a", "accounts": ["vendor"]}],
                    "controls": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a"], "requires": {"all": ["C1", "C2", "C3"]}}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a"],
                            "compensated_by": "C2",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-2",
                            "waives": "C2",
                            "scope": ["a"],
                            "compensated_by": "C1",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-ACC",
                            "waives": "C3",
                            "scope": ["a"],
                            "accounts": ["vendor"],
                            "approved": "2026-01-01",
                            "expires": "2027-01-01",
                        },
                    ],
                },
            )
        ]
    )
    a = analyse(reg, AS_OF)
    ch001 = [(f.detail["objective"], f.detail["asset"]) for f in a.findings if f.code == "CH001"]
    ch009 = [(f.detail["objective"], f.detail["asset"]) for f in a.findings if f.code == "CH009"]
    assert ch001 == [("O1", "a")]
    assert ch009 == [("O1", "vendor@a")]


def test_account_validation_errors():
    # Typo / undeclared account -> error naming exception, account, and asset
    with pytest.raises(RegisterError) as info_typo:
        parse(
            [
                (
                    "typo.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "payroll-db", "accounts": ["vendor"]}],
                        "controls": [{"id": "C1"}],
                        "exceptions": [
                            {
                                "id": "EX-1",
                                "waives": "C1",
                                "scope": ["payroll-db"],
                                "accounts": ["vendro"],
                                "approved": "2026-01-01",
                            }
                        ],
                    },
                )
            ]
        )
    msg = str(info_typo.value)
    assert "EX-1" in msg
    assert "vendro" in msg
    assert "payroll-db" in msg

    # Asset in scope where no waived control applies is ignored for accounts
    ok_ignored = parse(
        [
            (
                "ign.yaml",
                {
                    "version": 1,
                    "assets": [
                        {"id": "payroll-db", "accounts": ["vendor"]},
                        {"id": "printer"},
                    ],
                    "controls": [{"id": "C1", "applies_to": ["payroll-db"]}],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["*"],
                            "accounts": "vendor",
                            "approved": "2026-01-01",
                        }
                    ],
                },
            )
        ]
    )
    assert "vendor@payroll-db" in ok_ignored.assets
    assert "vendor@printer" not in ok_ignored.assets
    assert ok_ignored.exceptions["EX-1"].scope == ("vendor@payroll-db", "printer")

    # Asset accounts: non-list, duplicate declared, whitespace, '@'
    for bad_asset_accounts in ["vendor", 123, None, ["v1", "v1"], ["bad id"], ["v@a"], [""], ["*"]]:
        with pytest.raises(RegisterError):
            parse(
                [
                    (
                        "bad_a.yaml",
                        {
                            "version": 1,
                            "assets": [{"id": "a1", "accounts": bad_asset_accounts}],
                        },
                    )
                ]
            )

    # Exception accounts: non-list/non-str, empty list, whitespace, '@'
    for bad_exc_accounts in [123, None, [], ["bad id"], ["v@a"], "bad id", "v@a", "", "*"]:
        with pytest.raises(RegisterError):
            parse(
                [
                    (
                        "bad_e.yaml",
                        {
                            "version": 1,
                            "assets": [{"id": "a1", "accounts": ["vendor"]}],
                            "controls": [{"id": "C1"}],
                            "exceptions": [
                                {
                                    "id": "EX-1",
                                    "waives": "C1",
                                    "scope": ["a1"],
                                    "accounts": bad_exc_accounts,
                                    "approved": "2026-01-01",
                                }
                            ],
                        },
                    )
                ]
            )


def test_cross_asset_explicit_ref_and_single_asset_relative_and_deep_rewrite():
    # Another system leaning on C-MFA@a while C-MFA is waived on a for account vendor only -> void
    reg_cross = parse(
        [
            (
                "cross.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a", "accounts": ["vendor"]}, {"id": "b"}],
                    "controls": [
                        {"id": "C-MFA", "applies_to": ["a"]},
                        {"id": "C-X", "applies_to": ["b"]},
                    ],
                    "objectives": [
                        {"id": "O-B", "applies_to": ["b"], "requires": "C-MFA@a"}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-V",
                            "waives": "C-MFA",
                            "scope": ["a"],
                            "accounts": ["vendor"],
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-B",
                            "waives": "C-X",
                            "scope": ["b"],
                            "compensated_by": "C-MFA@a",
                            "approved": "2026-01-01",
                        },
                    ],
                },
            )
        ]
    )
    st_cross = State(reg_cross, AS_OF)
    assert exception_verdict(st_cross, reg_cross.exceptions["EX-B"]).verdict == "void"
    assert {(ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(st_cross)} == {
        ("O-B", "b"): "lost"
    }

    # Explicit C@a on an exception/objective whose sole raw asset is a becomes relative Ref(C)
    reg_self = parse(
        [
            (
                "self.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a", "accounts": ["vendor", "batch"]}],
                    "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}],
                    "objectives": [
                        {"id": "O-A", "applies_to": ["a"], "requires": "C-MFA@a"}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-V",
                            "waives": "C-MFA",
                            "scope": ["a"],
                            "accounts": ["vendor"],
                            "compensated_by": "C-VPN@a",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-B",
                            "waives": "C-VPN",
                            "scope": ["a"],
                            "accounts": ["batch"],
                            "compensated_by": "C-MFA@a",
                            "approved": "2026-01-01",
                        },
                    ],
                },
            )
        ]
    )
    assert reg_self.objectives["O-A"].requires == Ref("C-MFA", None)
    assert reg_self.exceptions["EX-V"].compensated_by == Ref("C-VPN", None)
    st_self = State(reg_self, AS_OF)
    assert exception_verdict(st_self, reg_self.exceptions["EX-V"]).verdict == "solid"
    assert exception_verdict(st_self, reg_self.exceptions["EX-B"]).verdict == "solid"

    # Deeply nested iterative rewrite + same-object identity when nothing changes
    deep: Ref | AtLeast = Ref("C1", None)
    for _ in range(1500):
        deep = AtLeast(1, (deep,))
    assert _rewrite_expr(deep, {"a": ["v1"]}, None) is deep

    deep_ref: Ref | AtLeast = Ref("C1", "a")
    for _ in range(1500):
        deep_ref = AtLeast(1, (deep_ref,))
    rewritten = _rewrite_expr(deep_ref, {"a": ["v1"]}, None)
    assert rewritten is not deep_ref

    # No accounts named anywhere -> _expand returns raw unchanged, align returns same objects
    raw_no_names = parse(
        [
            (
                "raw.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a", "accounts": ["vendor"]}],
                    "controls": [{"id": "C1"}],
                    "objectives": [{"id": "O1", "applies_to": ["a"], "requires": "C1"}],
                    "exceptions": [],
                },
            )
        ]
    )
    assert raw_no_names.base is None
    assert _expand(raw_no_names) is raw_no_names
    b_aligned, a_aligned = align(raw_no_names, raw_no_names)
    assert b_aligned is raw_no_names and a_aligned is raw_no_names


def test_unrelated_objective_listed_once_not_per_account():
    reg = parse(
        [
            (
                "unrel.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a", "accounts": ["vendor", "batch"]}],
                    "controls": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
                    "objectives": [
                        {"id": "O-REL", "applies_to": ["a"], "requires": "C1"},
                        {"id": "O-OTHER", "applies_to": ["a"], "requires": "C3"},
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a"],
                            "accounts": ["vendor"],
                            "compensated_by": "C2",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-2",
                            "waives": "C2",
                            "scope": ["a"],
                            "accounts": ["batch"],
                            "approved": "2026-01-01",
                        },
                    ],
                },
            )
        ]
    )
    assert reg.objectives["O-OTHER"].assets == ("a",)
    assert reg.objectives["O-REL"].assets == ("a", "vendor@a", "batch@a")
    ovs = objective_verdicts(State(reg, AS_OF))
    assert [(ov.objective, ov.asset) for ov in ovs if ov.objective == "O-OTHER"] == [("O-OTHER", "a")]


def test_propose_and_diff_with_accounts(tmp_path, capsys):
    base_doc = {
        "version": 1,
        "assets": [{"id": "payroll-db", "title": "Payroll database", "accounts": ["vendor", "batch"]}],
        "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}],
        "objectives": [
            {
                "id": "O-ADMIN",
                "title": "Admin access",
                "applies_to": ["payroll-db"],
                "requires": ["C-MFA", "C-VPN"],
            }
        ],
        "exceptions": [
            {
                "id": "EX-1",
                "waives": "C-MFA",
                "scope": ["payroll-db"],
                "accounts": ["vendor"],
                "compensated_by": "C-VPN",
                "approved": "2026-01-01",
            }
        ],
    }
    import yaml

    base_path = tmp_path / "base.yaml"
    base_path.write_text(yaml.safe_dump(base_doc), encoding="utf-8")

    # Propose adding EX-2 (first one in the register? Here EX-2 names vendor, or test first account in empty register)
    prop_doc = {
        "version": 1,
        "exceptions": [
            {
                "id": "EX-2",
                "waives": "C-VPN",
                "scope": ["payroll-db"],
                "accounts": ["vendor"],
                "compensated_by": "C-MFA",
                "approved": "2026-06-01",
            }
        ],
    }
    prop_path = tmp_path / "prop.yaml"
    prop_path.write_text(yaml.safe_dump(prop_doc), encoding="utf-8")

    rc = main(["propose", str(base_path), "--add", str(prop_path), "--as-of", "2026-06-01"])
    assert rc == 1
    prop_out = capsys.readouterr().out
    assert "vendor@payroll-db" in prop_out

    # Propose adding the first account-naming exception to a register with whole-system EX-1
    whole_base = _vendor_batch_doc(with_accounts=False)
    whole_base["assets"][0]["accounts"] = ["vendor", "batch"]
    whole_base["exceptions"] = [whole_base["exceptions"][0]]
    whole_path = tmp_path / "whole_base.yaml"
    whole_path.write_text(yaml.safe_dump(whole_base), encoding="utf-8")
    prop_first_doc = {
        "version": 1,
        "exceptions": [
            {
                "id": "EX-2",
                "waives": "C-VPN",
                "scope": ["payroll-db"],
                "accounts": ["vendor"],
                "compensated_by": "C-MFA",
                "approved": "2026-06-01",
            }
        ],
    }
    prop_first_path = tmp_path / "prop_first.yaml"
    prop_first_path.write_text(yaml.safe_dump(prop_first_doc), encoding="utf-8")
    assert main(["propose", str(whole_path), "--add", str(prop_first_path), "--as-of", "2026-06-01"]) == 1
    first_out = capsys.readouterr().out
    assert "vendor@payroll-db" in first_out
    assert "O-ADMIN" in first_out

    before_0 = parse([("0.yaml", whole_base)])
    extra_0 = load_exceptions(prop_first_path, before_0)
    cmp_0 = compare(before_0, before_0.with_exceptions(extra_0), AS_OF, 30)
    assert [(o, a) for o, a, _, _ in cmp_0.lost] == [("O-ADMIN", "vendor@payroll-db")]

    # diff: old whole-system exceptions, new names accounts -> not failing, narrowed lists them; reverse fails
    old_reg = parse([("old.yaml", _vendor_batch_doc(with_accounts=False))])
    new_reg = parse([("new.yaml", _vendor_batch_doc(with_accounts=True))])

    cmp_narrow = compare(old_reg, new_reg, AS_OF, 30)
    assert not cmp_narrow.bad
    assert set(cmp_narrow.narrowed) == {
        ("EX-1", "C-MFA", "payroll-db"),
        ("EX-1", "C-MFA", "batch@payroll-db"),
        ("EX-2", "C-VPN", "payroll-db"),
        ("EX-2", "C-VPN", "vendor@payroll-db"),
    }
    assert cmp_narrow.redefined == ()
    assert cmp_narrow.dropped == ()
    assert cmp_narrow.removed_assets == ()

    cmp_rev = compare(new_reg, old_reg, AS_OF, 30)
    assert cmp_rev.bad
    assert {(o, a) for o, a, _, _ in cmp_rev.lost} == {
        ("O-ADMIN", "payroll-db"),
        ("O-ADMIN", "vendor@payroll-db"),
        ("O-ADMIN", "batch@payroll-db"),
    }

    # diff of a register against itself -> nothing
    cmp_self = compare(new_reg, new_reg, AS_OF, 30)
    assert not cmp_self.bad
    assert cmp_self.lost == ()
    assert cmp_self.worse == ()
    assert cmp_self.new == ()
    assert cmp_self.fixed == ()
    assert cmp_self.dropped == ()
    assert cmp_self.redefined == ()
    assert cmp_self.deleted == ()
    assert cmp_self.removed_assets == ()
    assert cmp_self.narrowed == ()
    assert cmp_self.fixed_lost_again == ()
    assert cmp_self.postponed == ()


def test_compare_removed_asset_and_dropped_exclude_places():
    before = parse(
        [
            (
                "b.yaml",
                {
                    "version": 1,
                    "assets": [
                        {"id": "a1", "accounts": ["vendor"]},
                        {"id": "a2", "accounts": ["vendor"]},
                    ],
                    "controls": [{"id": "C1"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a1", "a2"], "requires": "C1"}
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1", "a2"],
                            "accounts": ["vendor"],
                            "approved": "2026-01-01",
                        }
                    ],
                },
            )
        ]
    )
    # Remove a2 completely, and drop a1 from O1
    after = parse(
        [
            (
                "a.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1", "accounts": ["vendor"]}],
                    "controls": [{"id": "C1"}],
                    "objectives": [],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "accounts": ["vendor"],
                            "approved": "2026-01-01",
                        }
                    ],
                },
            )
        ]
    )
    cmp = compare(before, after, AS_OF, 30)
    assert cmp.removed_assets == ("a2",)
    assert cmp.dropped == (("O1", "a1"),)
    # render_comparison works on aligned registers
    txt = render_comparison(cmp, before, after, AS_OF, 30, "text")
    assert "a2" in txt and "a1" in txt


def test_reports_and_explain_and_circular_hint():
    doc = _vendor_batch_doc(with_accounts=True)
    # Make EX-1 and EX-2 circular by changing EX-2 to also cover vendor? Wait, use a mix so all formats have rich output
    doc["exceptions"][1]["accounts"] = ["vendor"]
    reg = parse([("rep.yaml", doc)])
    analysis = analyse(reg, AS_OF)

    txt = render_text(analysis, reg)
    md = render_markdown(analysis, reg)
    html_out = render_html(analysis, reg)
    js_raw = render_json(analysis, reg)
    js = json.loads(js_raw)
    exp = render_explain(analysis, reg, "EX-1")

    expected_place = "Payroll database, account vendor (vendor@payroll-db)"
    assert expected_place in " ".join(txt.split())
    assert "Payroll database, account vendor (vendor<span>@</span>payroll-db)" in md
    assert expected_place in html_out
    assert "Accounts: vendor" in exp
    assert expected_place in " ".join(exp.split())

    obj_by_asset = {row["asset"]: row for row in js["objectives"]}
    assert obj_by_asset["payroll-db"]["account"] is None
    assert obj_by_asset["vendor@payroll-db"]["account"] == "vendor"
    assert obj_by_asset["vendor@payroll-db"]["asset_title"] == "Payroll database, account vendor"
    exc_by_id = {row["id"]: row for row in js["exceptions"]}
    assert exc_by_id["EX-1"]["accounts"] == ["vendor"]

    # Circular finding without joint loss -> hint at end of section showing circles (once in total)
    circ_only = parse(
        [
            (
                "circ.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}, {"id": "C2"}],
                    "objectives": [],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C1",
                            "scope": ["a1"],
                            "compensated_by": "C2",
                            "approved": "2026-01-01",
                        },
                        {
                            "id": "EX-2",
                            "waives": "C2",
                            "scope": ["a1"],
                            "compensated_by": "C1",
                            "approved": "2026-01-01",
                        },
                    ],
                },
            )
        ]
    )
    a_circ = analyse(circ_only, AS_OF)
    assert " ".join(render_text(a_circ, circ_only).split()).count(HINT_TEXT) == 1
    assert render_markdown(a_circ, circ_only).count(HINT_TEXT) == 1
    assert render_html(a_circ, circ_only).count(HINT_TEXT) == 1
    assert json.loads(render_json(a_circ, circ_only))["accounts_hint"] is True


def _gen_raw_expr(
    rng: random.Random,
    ctrl_ids: list[str],
    asset_ids: list[str],
    eval_assets: list[str],
    depth: int = 0,
):
    candidates = [(c, None) for c in ctrl_ids] + [(c, a) for c in ctrl_ids for a in asset_ids]
    n_items = rng.randint(1, 3)
    items = []
    used_pairs: set[tuple[str, str]] = set()

    for _ in range(n_items):
        if depth < 2 and rng.random() < 0.3:
            child = _gen_raw_expr(rng, ctrl_ids, asset_ids, eval_assets, depth + 1)
            if isinstance(child, str):  # a bare control must not repeat one in this list
                ctrl, _, ref_asset = child.partition("@")
                resolved = {(ctrl, ref_asset or ea) for ea in eval_assets}
                if not resolved.isdisjoint(used_pairs):
                    continue
                used_pairs.update(resolved)
            items.append(child)
            continue
        rng.shuffle(candidates)
        picked = None
        for c, ra in candidates:
            resolved = {(c, ra if ra is not None else ea) for ea in eval_assets}
            if resolved.isdisjoint(used_pairs):
                picked = (c, ra)
                used_pairs.update(resolved)
                break
        if picked is None:
            if not items:
                return rng.choice(ctrl_ids)
            break
        c, ra = picked
        items.append(c if ra is None else f"{c}@{ra}")

    if not items:
        return rng.choice(ctrl_ids)
    if len(items) == 1 and rng.random() < 0.5:
        return items[0]
    kind = rng.choice(["list", "all", "any", "at_least"])
    if kind == "list":
        return items
    if kind == "all":
        return {"all": items}
    if kind == "any":
        return {"any": items}
    return {"at_least": rng.randint(1, len(items)), "of": items}


def _eval_raw_expr_oracle(
    node,
    cur_asset: str,
    cur_acc: str | None,
    owner_scope: list[str],
    truth: set[tuple[str, str, str | None]],
    accs_by_asset: dict[str, list[str | None]],
) -> bool:
    if isinstance(node, str):
        if "@" in node:
            ctrl, target_asset = node.split("@", 1)
            if set(owner_scope) == {target_asset}:
                return (ctrl, target_asset, cur_acc) in truth
            return all(
                (ctrl, target_asset, t_acc) in truth for t_acc in accs_by_asset[target_asset]
            )
        return (node, cur_asset, cur_acc) in truth
    if isinstance(node, list):
        return all(
            _eval_raw_expr_oracle(ch, cur_asset, cur_acc, owner_scope, truth, accs_by_asset)
            for ch in node
        )
    if "all" in node:
        return all(
            _eval_raw_expr_oracle(ch, cur_asset, cur_acc, owner_scope, truth, accs_by_asset)
            for ch in node["all"]
        )
    if "any" in node:
        return any(
            _eval_raw_expr_oracle(ch, cur_asset, cur_acc, owner_scope, truth, accs_by_asset)
            for ch in node["any"]
        )
    n = node["at_least"]
    return (
        sum(
            1
            for ch in node["of"]
            if _eval_raw_expr_oracle(ch, cur_asset, cur_acc, owner_scope, truth, accs_by_asset)
        )
        >= n
    )


def test_oracle_200_seeded_random_registers():
    for seed in range(200):
        rng = random.Random(seed)
        n_assets = rng.randint(1, 2)
        asset_ids = [f"a{i}" for i in range(n_assets)]
        declared_accs: dict[str, list[str]] = {}
        assets_doc = []
        for aid in asset_ids:
            accs = [f"v{k}" for k in range(rng.randint(0, 2))]
            declared_accs[aid] = accs
            a_entry: dict = {"id": aid}
            if accs:
                a_entry["accounts"] = accs
            assets_doc.append(a_entry)

        n_ctrls = rng.randint(2, 4)
        ctrl_ids = [f"C{i}" for i in range(n_ctrls)]
        ctrl_applies: dict[str, list[str]] = {}
        ctrl_status: dict[str, str] = {}
        controls_doc = []
        for cid in ctrl_ids:
            applies = rng.sample(asset_ids, rng.randint(1, n_assets))
            status = rng.choice(["in_force", "in_force", "in_force", "failed"])
            ctrl_applies[cid] = applies
            ctrl_status[cid] = status
            controls_doc.append({"id": cid, "applies_to": applies, "status": status})

        n_objs = rng.randint(1, 3)
        objectives_doc = []
        for oi in range(n_objs):
            o_applies = rng.sample(asset_ids, rng.randint(1, n_assets))
            req = _gen_raw_expr(rng, ctrl_ids, asset_ids, o_applies)
            objectives_doc.append({"id": f"O{oi}", "applies_to": o_applies, "requires": req})

        n_excs = rng.randint(0, 5)
        exceptions_doc = []
        for ei in range(n_excs):
            scope = rng.sample(asset_ids, rng.randint(1, n_assets))
            applicable_ctrls = [c for c in ctrl_ids if any(a in ctrl_applies[c] for a in scope)]
            if not applicable_ctrls:
                scope = list(asset_ids)
                applicable_ctrls = list(ctrl_ids)
            waives = rng.sample(applicable_ctrls, rng.randint(1, min(2, len(applicable_ctrls))))
            covered_scope = [a for a in scope if any(a in ctrl_applies[c] for c in waives)]
            common_accs = [
                v
                for v in declared_accs[covered_scope[0]]
                if all(v in declared_accs[a] for a in covered_scope)
            ]
            exc_entry: dict = {
                "id": f"EX{ei}",
                "waives": waives,
                "scope": scope,
                "approved": "2026-01-01",
            }
            if common_accs and rng.random() < 0.6:
                exc_entry["accounts"] = rng.sample(common_accs, rng.randint(1, len(common_accs)))
            if rng.random() < 0.7:
                exc_entry["compensated_by"] = _gen_raw_expr(rng, ctrl_ids, asset_ids, covered_scope)
            exceptions_doc.append(exc_entry)

        doc = {
            "version": 1,
            "assets": assets_doc,
            "controls": controls_doc,
            "objectives": objectives_doc,
            "exceptions": exceptions_doc,
        }
        reg = parse([(f"seed_{seed}.yaml", doc)])

        # Independent brute-force evaluation over triples (control, asset, account-or-rest)
        accs_by_asset: dict[str, list[str | None]] = {
            aid: [None, *declared_accs[aid]] for aid in asset_ids
        }
        all_triples = [
            (cid, aid, acc)
            for cid in ctrl_ids
            for aid in asset_ids
            for acc in accs_by_asset[aid]
        ]

        waivers_map: dict[tuple[str, str, str | None], list[dict]] = {}
        for t in all_triples:
            cid, aid, acc = t
            ws = []
            if aid in ctrl_applies[cid]:
                for exc in exceptions_doc:
                    if cid in exc["waives"] and aid in exc["scope"]:
                        exc_accs = exc.get("accounts")
                        if not exc_accs or acc in exc_accs:
                            ws.append(exc)
            waivers_map[t] = ws

        direct_set: set[tuple[str, str, str | None]] = {
            t
            for t in all_triples
            if ctrl_status[t[0]] == "in_force"
            and t[1] in ctrl_applies[t[0]]
            and not waivers_map[t]
        }

        eff_set = set(direct_set)
        while True:
            added = False
            for t in all_triples:
                if t in eff_set:
                    continue
                ws = waivers_map[t]
                if not ws:
                    continue
                if all(
                    "compensated_by" in exc
                    and _eval_raw_expr_oracle(
                        exc["compensated_by"],
                        t[1],
                        t[2],
                        exc["scope"],
                        eff_set,
                        accs_by_asset,
                    )
                    for exc in ws
                ):
                    eff_set.add(t)
                    added = True
            if not added:
                break

        st = State(reg, AS_OF)
        for cid, aid, acc in all_triples:
            place = f"{acc}@{aid}" if acc is not None and f"{acc}@{aid}" in reg.assets else aid
            assert ((cid, aid, acc) in direct_set) == st.direct((cid, place))
            assert ((cid, aid, acc) in eff_set) == st.effective((cid, place))

        ov_map = {(ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(st)}
        for obj in objectives_doc:
            oid = obj["id"]
            for aid in obj["applies_to"]:
                for acc in accs_by_asset[aid]:
                    if _eval_raw_expr_oracle(
                        obj["requires"], aid, acc, obj["applies_to"], direct_set, accs_by_asset
                    ):
                        expected_v = "held"
                    elif _eval_raw_expr_oracle(
                        obj["requires"], aid, acc, obj["applies_to"], eff_set, accs_by_asset
                    ):
                        expected_v = "leaning"
                    else:
                        expected_v = "lost"

                    place = f"{acc}@{aid}" if acc is not None and f"{acc}@{aid}" in reg.assets else aid
                    actual_v = ov_map.get((oid, place), ov_map[(oid, aid)])
                    assert actual_v == expected_v


def _whole_system_doc():
    return {
        "assets": [{"id": "db", "title": "Payroll database", "accounts": ["vendor", "batch"]}],
        "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}],
        "objectives": [{"id": "O", "applies_to": ["db"], "requires": ["C-MFA", "C-VPN"]}],
        "exceptions": [
            {"id": "EX-1", "waives": "C-MFA", "scope": ["db"], "compensated_by": "C-VPN",
             "approved": "2026-01-01"},
            {"id": "EX-2", "waives": "C-VPN", "scope": ["db"], "compensated_by": "C-MFA",
             "approved": "2026-01-01"},
        ],
    }


def test_diff_says_which_account_is_still_lost():
    before = parse([("b", _whole_system_doc())])
    doc = _whole_system_doc()
    doc["exceptions"][0]["accounts"] = ["vendor"]
    after = parse([("a", doc)])
    cmp = compare(before, after, AS_OF, 30)
    assert not cmp.bad  # the vendor's loss is not new
    text = " ".join(render_comparison(cmp, before, after, AS_OF, 30, "text").split())
    assert "Payroll database, all other accounts (db) holds again" in text
    assert "It is still lost for account vendor." in text
    fixed = json.loads(render_comparison(cmp, before, after, AS_OF, 30, "json"))["fixed"]
    assert [(f["asset"], f["account"], f["other_accounts"]) for f in fixed] == [("db", None, True)]


def test_widened_exception_is_not_called_new():
    narrow = _whole_system_doc()
    narrow["exceptions"][0]["accounts"] = ["vendor"]
    narrow["exceptions"][1]["accounts"] = ["batch"]
    wide = _whole_system_doc()
    before, after = parse([("b", narrow)]), parse([("a", wide)])
    cmp = compare(before, after, AS_OF, 30)
    text = " ".join(render_comparison(cmp, before, after, AS_OF, 30, "text").split())
    assert cmp.bad
    assert "did not cover this before" in text and "was not open before" not in text


def test_exceptions_on_other_systems_do_not_split_a_protection():
    exc = {"approved": "2026-01-01"}
    reg = parse(
        [
            (
                "r",
                {
                    "assets": [{"id": "a", "accounts": ["u", "v", "w"]}, {"id": "b"}],
                    "controls": [{"id": "C1"}, {"id": "C8"}, {"id": "C9"}],
                    "objectives": [{"id": "O1", "applies_to": ["a"], "requires": "C1"}],
                    "exceptions": [
                        {**exc, "id": "EX-B", "waives": "C1", "scope": ["b"], "compensated_by": "C9"},
                        {**exc, "id": "EX-V", "waives": "C9", "scope": ["a"],
                         "accounts": ["u", "v", "w"], "compensated_by": "C8"},
                    ],
                },
            )
        ]
    )
    assert reg.objectives["O1"].assets == ("a",)


def test_controls_of_one_account_elsewhere_are_named_in_words():
    doc = _whole_system_doc()
    doc["exceptions"][0]["accounts"] = ["vendor"]
    del doc["exceptions"][1]
    doc["assets"].append({"id": "gw"})
    doc["objectives"].append({"id": "O-GW", "applies_to": ["gw"], "requires": "C-MFA@db"})
    reg = parse([("r", doc)])
    text = " ".join(render_text(analyse(reg, AS_OF), reg).split())
    assert "C-VPN on Payroll database, account vendor" in text
    assert "@vendor@" not in text
