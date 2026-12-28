from datetime import date, datetime
from pathlib import Path
import pytest

from cardhouse.model import (
    Asset,
    AtLeast,
    Control,
    Exc,
    Objective,
    Ref,
    Register,
    RegisterError,
    holds,
    load,
    load_exceptions,
    parse,
    parse_expr,
    refs,
    render,
)


def _base_doc(**overrides):
    doc = {
        "version": 1,
        "assets": [{"id": "a1", "title": "Asset 1", "groups": ["g1"]}],
        "controls": [{"id": "C1"}, {"id": "C2"}],
        "objectives": [{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
        "exceptions": [],
    }
    doc.update(overrides)
    return doc


def test_parse_valid_and_render_expressions():
    r = parse(
        [
            (
                "reg.yaml",
                {
                    "version": 1,
                    "assets": [
                        {"id": "payroll-db", "title": "Payroll", "groups": ["payroll", "prod"]},
                        {"id": "gateway", "groups": ["dmz"]},
                    ],
                    "controls": [
                        {
                            "id": "C-MFA",
                            "applies_to": ["prod"],
                            "from": "2025-01-01",
                            "until": date(2027, 3, 1),
                            "verified": "2026-10-01",
                            "verify_every_days": 90,
                        },
                        {"id": "C-VPN", "applies_to": ["prod"]},
                        {"id": "C-IPALLOW", "status": "planned"},
                        {"id": "C-WAF", "applies_to": ["dmz"]},
                    ],
                    "objectives": [
                        {
                            "id": "O-ADMIN",
                            "applies_to": ["payroll"],
                            "requires": {"all": ["C-MFA", {"any": ["C-VPN", "C-IPALLOW"]}]},
                            "severity": "critical",
                            "refs": ["NIS2"],
                        }
                    ],
                    "exceptions": [
                        {
                            "id": "EX-1",
                            "waives": "C-MFA",
                            "scope": ["*"],
                            "compensated_by": {
                                "at_least": 2,
                                "of": ["C-VPN", "C-IPALLOW", "C-WAF@gateway"],
                            },
                            "approved": "2026-02-10",
                            "expires": "2027-02-10",
                            "owner": "SecOps",
                            "approver": "CISO",
                            "ticket": "SEC-1",
                        }
                    ],
                },
            )
        ]
    )

    assert isinstance(r, Register)
    assert list(r.assets) == ["payroll-db", "gateway"]
    assert r.assets["payroll-db"] == Asset("payroll-db", "Payroll", ("payroll", "prod"))
    assert r.controls["C-MFA"].applies_to == frozenset({"payroll-db"})
    assert r.controls["C-IPALLOW"].applies_to == frozenset({"payroll-db", "gateway"})
    assert r.objectives["O-ADMIN"].assets == ("payroll-db",)
    assert render(r.objectives["O-ADMIN"].requires) == "C-MFA and (C-VPN or C-IPALLOW)"
    assert (
        render(r.exceptions["EX-1"].compensated_by)
        == "at least 2 of (C-VPN, C-IPALLOW, C-WAF@gateway)"
    )
    assert r.exceptions["EX-1"].scope == ("payroll-db", "gateway")
    assert r.exceptions["EX-1"].waives == ("C-MFA",)


def test_expr_helpers_and_deep_nesting():
    e = parse_expr(["C1", {"any": ["C2@a2", {"at_least": 2, "of": ["C3", "C4", "C5"]}]}])
    assert list(refs(e)) == [
        Ref("C1", None),
        Ref("C2", "a2"),
        Ref("C3", None),
        Ref("C4", None),
        Ref("C5", None),
    ]
    truth = {("C1", "a1"), ("C2", "a2")}
    assert holds(e, "a1", lambda p: p in truth)
    truth2 = {("C1", "a1"), ("C3", "a1"), ("C5", "a1")}
    assert holds(e, "a1", lambda p: p in truth2)
    assert not holds(e, "a1", lambda p: p in {("C1", "a1"), ("C3", "a1")})

    # Nesting up to 50 levels succeeds; deeper nesting is rejected clearly.
    ok_deep: object = "C1"
    for _ in range(50):
        ok_deep = {"all": [ok_deep]}
    parsed_deep = parse_expr(ok_deep)
    assert list(refs(parsed_deep)) == [Ref("C1", None)]
    assert holds(parsed_deep, "a1", lambda p: p == ("C1", "a1"))
    assert render(parsed_deep) == "C1"

    too_deep: object = "C1"
    for _ in range(51):
        too_deep = {"all": [too_deep]}
    with pytest.raises(RegisterError) as info_depth:
        parse_expr(too_deep)
    assert "50" in str(info_depth.value)

    way_too_deep: object = "C1"
    for _ in range(2500):
        way_too_deep = {"all": [way_too_deep]}
    with pytest.raises(RegisterError) as info_way_deep:
        parse_expr(way_too_deep)
    assert "50" in str(info_way_deep.value)


def test_with_exceptions_and_clash():
    r = parse([("a.yaml", _base_doc())])
    ex1 = Exc("EX-1", "", ("C1",), ("a1",), None, "", "", date(2026, 1, 1))
    ex2 = Exc("EX-2", "", ("C2",), ("a1",), None, "", "", date(2026, 1, 1))
    r2 = r.with_exceptions([ex1, ex2])
    assert list(r2.exceptions) == ["EX-1", "EX-2"]
    assert list(r.exceptions) == []

    with pytest.raises(RegisterError) as info:
        r2.with_exceptions([ex1])
    assert "EX-1" in str(info.value)


def test_validation_collects_all_problems():
    bad_doc = {
        "version": True,
        "extra_top": 1,
        "assets": [
            {"id": "a1", "groups": ["a1", "bad id"]},
            {"id": "a1"},
            "not-a-mapping",
        ],
        "controls": [
            {
                "id": "C1",
                "from": "2026-05-01",
                "until": "2026-05-01",
                "verify_every_days": 0,
                "applies_to": ["missing-asset"],
            },
            {
                "id": "C2",
                "verify_every_days": True,
                "verified": "2026-01-01T12:00:00",
                "status": "unknown",
            },
        ],
        "objectives": [
            {
                "id": "O1",
                "applies_to": [],
                "requires": [],
                "severity": "bogus",
            }
        ],
        "exceptions": [
            {
                "id": "EX 1",
                "waives": "NOPE",
                "scope": ["a1"],
                "approved": "2026-05-10",
                "expires": "2026-05-09",
                "closed": "2026-05-09",
                "compensated_by": {"at_least": 2, "of": ["C1"]},
            }
        ],
    }
    with pytest.raises(RegisterError) as info:
        parse([("bad.yaml", bad_doc)])
    err = info.value
    assert len(err.problems) >= 10
    assert str(err) == "\n".join(err.problems)


@pytest.mark.parametrize(
    "doc",
    [
        None,
        [],
        "string",
        42,
        {"assets": None},
        {"controls": None},
        {"objectives": None},
        {"exceptions": None},
        {"version": "1"},
        {"version": 2},
        {"assets": [{"id": "a1", "groups": None}]},
        {"assets": [{"id": "a1", "title": 123}]},
        {"assets": [{"id": "a@1"}]},
        {"assets": [{"id": ""}]},
        {"assets": [{"id": "*"}]},
        {"assets": [{"id": "a1"}], "controls": [{"id": "C1", "from": datetime(2026, 1, 1)}]},
        {"assets": [{"id": "a1"}], "controls": [{"id": "C1", "from": "2026-02-30"}]},
        {"assets": [{"id": "a1"}], "controls": [{"id": "C1", "from": 20260101}]},
        {"assets": [{"id": "a1"}], "controls": [{"id": "C1", "verify_every_days": 10}]},
        {"assets": [{"id": "a1"}], "controls": [{"id": "C1", "verify_every_days": -1, "verified": "2026-01-01"}]},
    ],
)
def test_malformed_inputs_always_register_error(doc):
    with pytest.raises(RegisterError):
        parse([("bad.yaml", doc)])


def test_waived_control_applicability_and_cross_asset_ref():
    # Waived control applies to a1, not a2; scope is [a1, a2] -> allowed.
    # Cross-asset ref C2@a1 where C2 does not apply to a1 -> allowed.
    r = parse(
        [
            (
                "ok.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [
                        {"id": "C1", "applies_to": ["a1"]},
                        {"id": "C2", "applies_to": ["a2"]},
                    ],
                    "objectives": [{"id": "O1", "applies_to": ["a1"], "requires": "C1"}],
                    "exceptions": [
                        {
                            "id": "EX1",
                            "waives": ["C1"],
                            "scope": ["a1", "a2"],
                            "compensated_by": "C2@a1",
                            "approved": "2026-01-01",
                        }
                    ],
                },
            )
        ]
    )
    assert "EX1" in r.exceptions

    # Waived control applies to none of the assets in scope -> RegisterError.
    with pytest.raises(RegisterError) as info:
        parse(
            [
                (
                    "bad.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1"}, {"id": "a2"}],
                        "controls": [{"id": "C1", "applies_to": ["a1"]}],
                        "objectives": [],
                        "exceptions": [
                            {
                                "id": "EX1",
                                "waives": ["C1"],
                                "scope": ["a2"],
                                "approved": "2026-01-01",
                            }
                        ],
                    },
                )
            ]
        )
    assert "applies to none" in str(info.value)


def test_parse_expr_invalid_cases():
    for raw in [
        None,
        123,
        True,
        [],
        "",
        "bad ref",
        "A@B@C",
        "@A",
        "A@",
        {},
        {"all": []},
        {"any": []},
        {"all": ["C1"], "any": ["C2"]},
        {"at_least": 0, "of": ["C1"]},
        {"at_least": 2, "of": ["C1"]},
        {"at_least": True, "of": ["C1"]},
        {"at_least": 1, "of": []},
    ]:
        with pytest.raises(RegisterError):
            parse_expr(raw)


def test_load_yaml_json_directory_and_errors(tmp_path: Path):
    d = tmp_path / "reg"
    d.mkdir()
    (d / "01_base.yaml").write_text(
        """
version: 1
assets:
  - id: a1
    groups: [prod]
controls:
  - id: C1
  - id: C2
objectives:
  - id: O1
    applies_to: [prod]
    requires: C1
""",
        encoding="utf-8",
    )
    (d / "02_ex.json").write_text(
        '{"exceptions": [{"id": "EX-1", "waives": ["C1"], "scope": ["a1"], "compensated_by": "C2", "approved": "2026-01-01"}]}',
        encoding="utf-8",
    )
    reg = load([d])
    assert "EX-1" in reg.exceptions

    # Duplicate YAML key
    dup_yaml = tmp_path / "dup.yaml"
    dup_yaml.write_text("version: 1\nversion: 1\n", encoding="utf-8")
    with pytest.raises(RegisterError) as info:
        load([dup_yaml])
    assert "duplicate key" in str(info.value)

    # Duplicate JSON key
    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"version": 1, "version": 1}', encoding="utf-8")
    with pytest.raises(RegisterError) as info:
        load([dup_json])
    assert "duplicate key" in str(info.value)

    # Unquoted YAML datetime
    dt_yaml = tmp_path / "dt.yaml"
    dt_yaml.write_text(
        "version: 1\nassets:\n  - id: a1\ncontrols:\n  - id: C1\n    from: 2026-01-01T10:00:00\n",
        encoding="utf-8",
    )
    with pytest.raises(RegisterError) as info:
        load([dt_yaml])
    assert "datetime" in str(info.value)

    # Bad UTF-8 bytes
    bad_bytes = tmp_path / "bad.yaml"
    bad_bytes.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(RegisterError):
        load([bad_bytes])

    # Missing file
    with pytest.raises(RegisterError):
        load([tmp_path / "missing.yaml"])

    # load_exceptions valid & invalid
    prop = tmp_path / "prop.yaml"
    prop.write_text(
        """
version: 1
exceptions:
  - id: EX-2
    waives: C2
    scope: [a1]
    approved: 2026-02-01
""",
        encoding="utf-8",
    )
    loaded = load_exceptions(prop, reg)
    assert len(loaded) == 1 and loaded[0].id == "EX-2"

    bad_prop = tmp_path / "bad_prop.yaml"
    bad_prop.write_text("assets:\n  - id: a2\nexceptions: []\n", encoding="utf-8")
    with pytest.raises(RegisterError):
        load_exceptions(bad_prop, reg)


def test_loader_rejects_anchors_aliases_and_constructor_errors(tmp_path: Path):
    for idx, content in enumerate(
        [
            "&a [*a]\n",
            "version: 1\nassets:\n  - id: &aid a1\ncontrols:\n  - id: *aid\n",
            "!!bool foo\n",
            "!!int ''\n",
            "!!float ''\n",
            "!!timestamp foo\n",
        ]
    ):
        p = tmp_path / f"bad_{idx}.yaml"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(RegisterError) as info:
            load([p])
        assert str(p) in str(info.value)


def test_huge_ints_bounded_safe_repr_and_expr_node_limit():
    huge_hex = "0x" + ("f" * 6000)
    huge_int = int(huge_hex, 16)

    with pytest.raises(RegisterError) as info_v:
        parse([("v.yaml", {"version": huge_int})])
    assert len(info_v.value.problems[0]) < 150

    with pytest.raises(RegisterError) as info_al:
        parse_expr({"at_least": huge_int, "of": ["C1"]})
    assert len(info_al.value.problems[0]) < 150

    with pytest.raises(RegisterError) as info_ved_neg:
        parse(
            [
                (
                    "ved.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1"}],
                        "controls": [
                            {
                                "id": "C1",
                                "verified": "2026-01-01",
                                "verify_every_days": -huge_int,
                            }
                        ],
                    },
                )
            ]
        )
    assert len(info_ved_neg.value.problems[0]) < 150

    # Positive huge int in verify_every_days is accepted cleanly without repr crash.
    r_pos = parse(
        [
            (
                "ved_ok.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [
                        {
                            "id": "C1",
                            "verified": "2026-01-01",
                            "verify_every_days": huge_int,
                        }
                    ],
                },
            )
        ]
    )
    assert r_pos.controls["C1"].verify_every_days == huge_int

    # parse_expr stops at 10,000 nodes (cyclic and huge trees)
    cyclic: list = []
    cyclic.append(cyclic)
    with pytest.raises(RegisterError):
        parse_expr(cyclic)

    too_big: object = "C1"
    for _ in range(10005):
        too_big = {"all": [too_big]}
    with pytest.raises(RegisterError):
        parse_expr(too_big)


def test_surrogates_and_max_file_size_rejected(tmp_path: Path):
    # Surrogates in ids and text fields via JSON and direct parse()
    sur_json = tmp_path / "sur.json"
    sur_json.write_text(
        '{"version": 1, "assets": [{"id": "a\\ud800", "title": "bad\\ud800"}]}',
        encoding="utf-8",
    )
    with pytest.raises(RegisterError):
        load([sur_json])

    with pytest.raises(RegisterError):
        parse(
            [
                (
                    "sur.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1", "title": "t\ud800"}],
                        "controls": [{"id": "C1", "title": "c\udfff"}],
                        "objectives": [
                            {
                                "id": "O1",
                                "applies_to": ["a1"],
                                "requires": "C1",
                                "refs": ["r\ud800"],
                            }
                        ],
                        "exceptions": [
                            {
                                "id": "EX1",
                                "waives": "C1",
                                "scope": ["a1"],
                                "owner": "o\ud800",
                                "approved": "2026-01-01",
                            }
                        ],
                    },
                )
            ]
        )

    # Files larger than 20 MB are refused
    big = tmp_path / "big.yaml"
    with big.open("wb") as fh:
        fh.seek(20 * 1024 * 1024)
        fh.write(b" ")
    with pytest.raises(RegisterError) as info_big:
        load([big])
    assert "too large" in str(info_big.value)


def test_load_empty_and_no_objectives(tmp_path: Path):
    with pytest.raises(RegisterError):
        load([])

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(RegisterError) as info_empty:
        load([empty_dir])
    assert f"no register files (*.yaml, *.yml, *.json) in {empty_dir}" in str(info_empty.value)

    sub_dir = tmp_path / "with_sub"
    (sub_dir / "nested").mkdir(parents=True)
    (sub_dir / "nested" / "reg.yaml").write_text(
        "version: 1\nassets:\n  - id: a1\ncontrols:\n  - id: C1\n",
        encoding="utf-8",
    )
    (sub_dir / ".hidden.yaml").write_text("not: valid: yaml: [", encoding="utf-8")
    (sub_dir / ".hidden_dir").mkdir()
    (sub_dir / ".hidden_dir" / "bad.yaml").write_text("not: valid: yaml: [", encoding="utf-8")
    reg_sub = load([sub_dir])
    assert "a1" in reg_sub.assets and "C1" in reg_sub.controls

    # Symlinked directories are not followed.
    sym_target = tmp_path / "outside_dir"
    sym_target.mkdir()
    (sym_target / "extra.yaml").write_text(
        "version: 1\nassets:\n  - id: a_sym\n",
        encoding="utf-8",
    )
    sym_parent = tmp_path / "sym_parent"
    sym_parent.mkdir()
    (sym_parent / "link_dir").symlink_to(sym_target, target_is_directory=True)
    with pytest.raises(RegisterError) as info_sym:
        load([sym_parent])
    assert f"no register files (*.yaml, *.yml, *.json) in {sym_parent}" in str(info_sym.value)

    # Register without objectives is allowed
    reg = parse(
        [
            (
                "no_obj.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}],
                    "controls": [{"id": "C1"}],
                    "exceptions": [
                        {"id": "EX1", "waives": "C1", "scope": ["a1"], "approved": "2026-01-01"}
                    ],
                },
            )
        ]
    )
    assert reg.objectives == {}


def test_duplicate_controls_in_expression_list_rejected():
    for bad_expr in [
        ["C1", "C1"],
        {"all": ["C1", "C1"]},
        {"any": ["C1", "C1"]},
        {"at_least": 1, "of": ["C1", "C1"]},
        ["C1@a1", "C1@a1"],
    ]:
        with pytest.raises(RegisterError):
            parse_expr(bad_expr)

    # C1 and C1@a1 resolve to the same pair when evaluated on a1
    with pytest.raises(RegisterError):
        parse(
            [
                (
                    "dup.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1"}, {"id": "a2"}],
                        "controls": [{"id": "C1"}],
                        "objectives": [
                            {"id": "O1", "applies_to": ["a1", "a2"], "requires": ["C1", "C1@a1"]}
                        ],
                    },
                )
            ]
        )

    # Same expression evaluated only on a2 is distinct (C1@a2 vs C1@a1)
    ok = parse(
        [
            (
                "ok.yaml",
                {
                    "version": 1,
                    "assets": [{"id": "a1"}, {"id": "a2"}],
                    "controls": [{"id": "C1"}],
                    "objectives": [
                        {"id": "O1", "applies_to": ["a2"], "requires": ["C1", "C1@a1"]}
                    ],
                },
            )
        ]
    )
    assert "O1" in ok.objectives


@pytest.mark.parametrize(
    "bad_char",
    [
        "\x00",    # Cc
        "\x1b",    # Cc
        "\u200b",  # Cf
        "\ufeff",  # Cf
        "\ue000",  # Co
        "\ud800",  # Cs
        "\u2028",  # Zl
        "\u2029",  # Zp
    ],
)
def test_ids_and_names_reject_control_and_format_categories(bad_char: str):
    bad_id = f"id{bad_char}x"
    with pytest.raises(RegisterError):
        parse([("a.yaml", {"version": 1, "assets": [{"id": bad_id}]})])
    with pytest.raises(RegisterError):
        parse([("g.yaml", {"version": 1, "assets": [{"id": "a1", "groups": [bad_id]}]})])
    with pytest.raises(RegisterError):
        parse([("c.yaml", {"version": 1, "assets": [{"id": "a1"}], "controls": [{"id": bad_id}]})])
    with pytest.raises(RegisterError):
        parse(
            [
                (
                    "o.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1"}],
                        "controls": [{"id": "C1"}],
                        "objectives": [{"id": bad_id, "applies_to": ["a1"], "requires": "C1"}],
                    },
                )
            ]
        )
    with pytest.raises(RegisterError):
        parse(
            [
                (
                    "e.yaml",
                    {
                        "version": 1,
                        "assets": [{"id": "a1"}],
                        "controls": [{"id": "C1"}],
                        "exceptions": [
                            {
                                "id": bad_id,
                                "waives": "C1",
                                "scope": ["a1"],
                                "approved": "2026-01-01",
                            }
                        ],
                    },
                )
            ]
        )
    with pytest.raises(RegisterError):
        parse_expr(f"C1@{bad_id}")
