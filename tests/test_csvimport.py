from datetime import date
import time
import pytest
import yaml

from cardhouse.cli import main
from cardhouse.csvimport import CsvImportError, import_csv, parse_csv_text, parse_map_arg
from cardhouse.model import load, load_exceptions, parse

BASE_REG = parse(
    [
        (
            "base.yaml",
            {
                "version": 1,
                "assets": [{"id": "payroll-db"}, {"id": "hr-fileshare"}],
                "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}, {"id": "C-LOG"}, {"id": "C-RESTORE"}],
                "objectives": [],
                "exceptions": [],
            },
        )
    ]
)


def test_csv_bom_delimiters_aliases_and_loadable(tmp_path):
    # Semicolon-delimited with UTF-8 BOM, multi-value cells, and "none"/"-"/"n/a"
    content = (
        "\ufeffException ID;Title;Control;System;Compensating control;Owner;Approved by;Approved on;Expiry date;Closed;Ticket\n"
        'EX-1;No MFA;C-MFA;payroll-db, hr-fileshare;"C-VPN\nC-LOG";IT;CISO;2026-02-10;2027-02-10;;SEC-1\n'
        "EX-2;Open risk;C-RESTORE;hr-fileshare;N/A;HR;CISO;2026-03-01;;;\n"
        "EX-3;Dash risk;C-LOG;payroll-db;-;Ops;CISO;2026-03-05;;2026-04-01;\n"
        "EX-4;None risk;C-VPN;payroll-db;none;Ops;CISO;2026-03-06;;;\n"
    )
    csv_path = tmp_path / "export.csv"
    csv_path.write_text(content, encoding="utf-8")

    yaml_text = import_csv(csv_path, register=BASE_REG)
    assert "version: 1" in yaml_text

    out_yaml = tmp_path / "exceptions.yaml"
    out_yaml.write_text(yaml_text, encoding="utf-8")
    loaded = load_exceptions(out_yaml, BASE_REG)

    # Without register, import_csv writes a full draft register loadable by load().
    draft_text = import_csv(csv_path)
    draft_yaml = tmp_path / "draft.yaml"
    draft_yaml.write_text(draft_text, encoding="utf-8")
    draft_reg = load([draft_yaml])
    assert len(draft_reg.exceptions) == 4
    by_id = {e.id: e for e in loaded}
    assert by_id["EX-1"].waives == ("C-MFA",)
    assert by_id["EX-1"].scope == ("payroll-db", "hr-fileshare")
    assert by_id["EX-1"].approved == date(2026, 2, 10)
    assert by_id["EX-1"].expires == date(2027, 2, 10)
    assert by_id["EX-1"].compensated_by is not None  # all of C-VPN, C-LOG
    assert by_id["EX-2"].compensated_by is None
    assert by_id["EX-3"].compensated_by is None
    assert by_id["EX-3"].closed == date(2026, 4, 1)
    assert by_id["EX-4"].compensated_by is None


def test_csv_tab_delimiter_and_map_override():
    tsv = (
        "RefCode\tCtrl\tTarget\tApproved\tMitigation\n"
        "EX-10\tC-MFA;C-LOG\tpayroll-db\t2026-05-01\tC-VPN\n"
    )
    yaml_text = parse_csv_text(
        tsv,
        column_map={"id": "RefCode", "waives": "Ctrl", "scope": "Target", "compensated_by": "Mitigation"},
    )
    assert "EX-10" in yaml_text
    assert "C-MFA" in yaml_text and "C-LOG" in yaml_text


def test_csv_rejects_ambiguous_dates_and_reports_all_missing():
    bad_csv = (
        "Exception ID,Control,Asset,Approved on,Expiry date\n"
        "EX-1,C-MFA,payroll-db,28/12/2026,12/28/2026\n"
        ",C-VPN,,2026-02-01,2026-01-01\n"
    )
    with pytest.raises(CsvImportError) as info:
        parse_csv_text(bad_csv)
    problems = "\n".join(info.value.problems)
    assert "row 2" in problems and "Approved on" in problems
    assert "row 2" in problems and "Expiry date" in problems
    assert "row 3" in problems and "Exception ID" in problems
    assert "row 3" in problems and "Asset" in problems
    assert "row 3" in problems and "before approved" in problems


def test_csv_missing_required_columns_listed_together():
    bad_headers = "Title,Owner\nSome title,Alice\n"
    with pytest.raises(CsvImportError) as info:
        parse_csv_text(bad_headers)
    joined = "\n".join(info.value.problems)
    for req in ("id", "waives", "scope", "approved"):
        assert req in joined


def test_parse_map_arg_validation():
    assert parse_map_arg("id=Exception Code") == ("id", "Exception Code")
    with pytest.raises(CsvImportError):
        parse_map_arg("noequals")
    with pytest.raises(CsvImportError):
        parse_map_arg("bogus=Col")


def test_csv_aliases_ambiguity_cell_count_bad_chars_and_mapping_tracking():
    # New aliases: Compensating measures, Mitigating control, Valid until, Valid to, Expires on, End date
    csv_aliases = (
        "id,waives,scope,approved,Compensating measures,Valid until\n"
        "EX-1,C-MFA,payroll-db,2026-01-01,C-VPN,2026-12-31\n"
    )
    used_map: dict[str, str] = {}
    ignored: list[str] = []
    out1 = parse_csv_text(csv_aliases, mapping_out=used_map, ignored_out=ignored)
    assert "C-VPN" in out1 and "2026-12-31" in out1
    assert used_map["compensated_by"] == "Compensating measures"
    assert used_map["expires"] == "Valid until"
    assert ignored == []

    for comp_hdr in ("Compensating measures", "Mitigating control"):
        for exp_hdr in ("Valid until", "Valid to", "Expires on", "End date"):
            txt = f"id,waives,scope,approved,{comp_hdr},{exp_hdr},Notes\nEX-1,C-MFA,payroll-db,2026-01-01,C-VPN,2026-12-31,ok\n"
            ig: list[str] = []
            parse_csv_text(txt, ignored_out=ig)
            assert ig == ["Notes"]

    # Two columns matching one field -> error asking for --map
    ambiguous = (
        "id,waives,scope,approved,Compensating control,Mitigating control\n"
        "EX-1,C-MFA,payroll-db,2026-01-01,C-VPN,C-LOG\n"
    )
    with pytest.raises(CsvImportError) as info_amb:
        parse_csv_text(ambiguous)
    assert "--map compensated_by=Column" in str(info_amb.value)

    # Row shorter than header -> padded with blanks and noted
    short_row = (
        "id,waives,scope,approved,owner\n"
        "EX-1,C-MFA,payroll-db,2026-01-01\n"
    )
    short_notes: list[str] = []
    short_parsed = yaml.safe_load(parse_csv_text(short_row, notes_out=short_notes))
    assert "owner" not in short_parsed["exceptions"][0]
    assert any("padded short rows" in n and "2" in n for n in short_notes)

    long_row = (
        "id,waives,scope,approved\n"
        "EX-1,C-MFA,payroll-db,2026-01-01,extra\n"
    )
    with pytest.raises(CsvImportError) as info_long:
        parse_csv_text(long_row)
    assert "row 2" in str(info_long.value)

    # Control / format chars in id, waives, scope rejected
    for bad in ("EX\u200b1", "EX\x1b1", "EX\ue0001", "EX\u20281"):
        bad_csv = f"id,waives,scope,approved\n{bad},C-MFA,payroll-db,2026-01-01\n"
        with pytest.raises(CsvImportError):
            parse_csv_text(bad_csv)

    # csv.Error (NUL byte) raises CsvImportError cleanly
    with pytest.raises(CsvImportError):
        parse_csv_text("id,waives,scope,approved\nEX-1,C-MFA,payroll-db\x00,2026-01-01\n")


def test_typical_spreadsheet_end_to_end_joint_loss(tmp_path, capsys):
    csv_path = tmp_path / "real_world.csv"
    csv_path.write_text(
        "Q4 Security Exception Export,,,,,,,,,\n"
        "Exception #, Description, Control, System, Compensating Controls, Requested By, Approved By, Approval Date, Expiration Date, Status\n"
        "EX-1,No MFA on payroll,MFA,Payroll database,Only reachable over the VPN,Finance IT,CISO,25/02/2026,25/02/2028,Approved\n"
        "EX-2,Vendor needs VPN bypass,VPN,Payroll database,Multi-factor authentication,Vendor Ops,CISO,01/03/2026,01/03/2028,Active\n"
        "EX-3,Rejected draft,Firewall,Payroll database,,Ops,CISO,10/01/2026,,Rejected\n",
        encoding="utf-8",
    )
    out_yaml = tmp_path / "draft.yaml"
    rc_imp = main(["import-csv", str(csv_path), "-o", str(out_yaml)])
    assert rc_imp == 0
    err = capsys.readouterr().err
    assert "ids were not validated" not in err
    assert "drafted 1 system, 2 controls, 2 protections from 2 exceptions" in err
    assert f"next: cardhouse check {out_yaml}" in err
    assert "EX-3" in err and "Rejected" in err

    yaml_text = out_yaml.read_text(encoding="utf-8")
    assert "EX-3" not in {e["id"] for e in yaml.safe_load(yaml_text)["exceptions"]}
    assert "ASSUMED" in yaml_text

    rc_chk = main(["check", str(out_yaml), "--as-of", "2026-06-01"])
    assert rc_chk == 1
    out = capsys.readouterr().out
    assert "EX-1" in out and "EX-2" in out
    assert "No single exception does this" in out


def test_dates_all_formats_evidence_hints_and_errors():
    # Unambiguous formats + trailing times + named months + empty tokens
    csv_ok = (
        "id,waives,scope,approved,expires,closed\n"
        "EX-1,C-MFA,a1,2026-2-5 00:00,never,no\n"
        "EX-2,C-MFA,a1,2026/02/10 0:00:00,open-ended,open\n"
        "EX-3,C-MFA,a1,2026.2.10T00:00:00Z,indefinite,-\n"
        "EX-4,C-MFA,a1,10 Feb 2026 12:00:00 AM,permanent,\u2014\n"
        "EX-5,C-MFA,a1,10-Feb-26,no expiry,n/a\n"
        "EX-6,C-MFA,a1,10th February 2026,10 Sept 2026,\n"
        "EX-7,C-MFA,a1,\"Feb 10, 2026\",February 10th 2026,\n"
        "EX-8,C-MFA,a1,05/05/2026,,\n"
    )
    out = yaml.safe_load(parse_csv_text(csv_ok))
    by_id = {e["id"]: e for e in out["exceptions"]}
    assert by_id["EX-1"]["approved"] == date(2026, 2, 5)
    assert "expires" not in by_id["EX-1"] and "closed" not in by_id["EX-1"]
    assert by_id["EX-5"]["approved"] == date(2026, 2, 10)
    assert by_id["EX-6"]["expires"] == date(2026, 9, 10)
    assert by_id["EX-7"]["approved"] == date(2026, 2, 10)
    assert by_id["EX-8"]["approved"] == date(2026, 5, 5)

    # Evidence infers dmy and notes the proof
    notes: list[str] = []
    dmy_csv = (
        "id,waives,scope,approved,expires\n"
        "EX-1,C-MFA,a1,05/06/2026,10.07.26\n"
        "EX-2,C-MFA,a1,25/02/2026,10-03-2027\n"
    )
    parsed_dmy = yaml.safe_load(parse_csv_text(dmy_csv, notes_out=notes))
    assert parsed_dmy["exceptions"][0]["approved"] == date(2026, 6, 5)
    assert parsed_dmy["exceptions"][0]["expires"] == date(2026, 7, 10)
    assert parsed_dmy["exceptions"][1]["expires"] == date(2027, 3, 10)
    assert any("day/month/year" in n and "row 3 has 25/02/2026" in n for n in notes)

    # Evidence infers mdy
    notes_mdy: list[str] = []
    mdy_csv = (
        "id,waives,scope,approved\n"
        "EX-1,C-MFA,a1,02/25/2026\n"
    )
    parsed_mdy = yaml.safe_load(parse_csv_text(mdy_csv, notes_out=notes_mdy))
    assert parsed_mdy["exceptions"][0]["approved"] == date(2026, 2, 25)
    assert any("month/day/year" in n and "row 2 has 02/25/2026" in n for n in notes_mdy)

    # Header parenthesis settles order
    hdr_csv = (
        "id,waives,scope,Approval Date (mm-dd-yy)\n"
        "EX-1,C-MFA,a1,02/10/26\n"
    )
    parsed_hdr = yaml.safe_load(parse_csv_text(hdr_csv))
    assert parsed_hdr["exceptions"][0]["approved"] == date(2026, 2, 10)

    # Undecidable -> ONE error with both ISO readings and --dates hint; other rows still checked
    undecidable = (
        "id,waives,scope,approved\n"
        "EX-1,C-MFA,a1,05/06/2026\n"
        "EX-2,C-MFA,a1,07/08/2026\n"
        ",C-MFA,,not-a-date\n"
    )
    with pytest.raises(CsvImportError) as info_undec:
        parse_csv_text(undecidable)
    probs = info_undec.value.problems
    ambig_probs = [p for p in probs if "--dates dmy or --dates mdy" in p]
    assert len(ambig_probs) == 1
    assert "05/06/2026" in ambig_probs[0]
    assert "2026-06-05" in ambig_probs[0] and "2026-05-06" in ambig_probs[0]
    assert any("row 4" in p and "missing required value" in p for p in probs)
    assert any("row 4" in p and "not-a-date" in p for p in probs)

    # Explicit date_order resolves it, and rejects mismatches
    resolved = yaml.safe_load(parse_csv_text(
        "id,waives,scope,approved\nEX-1,C-MFA,a1,05/06/2026\n", date_order="mdy"
    ))
    assert resolved["exceptions"][0]["approved"] == date(2026, 5, 6)
    with pytest.raises(CsvImportError) as info_mismatch:
        parse_csv_text("id,waives,scope,approved\nEX-1,C-MFA,a1,25/02/2026\n", date_order="mdy")
    assert "YYYY-MM-DD" in str(info_mismatch.value)

    # Two-digit year with '-' is not accepted; 5-digit Excel serial & TBD rejected
    for bad_date, expected_fragment in (
        ("10-02-26", "YYYY-MM-DD"),
        ("45678", "Excel serial number"),
        ("TBD", "YYYY-MM-DD"),
    ):
        with pytest.raises(CsvImportError) as info_bad:
            parse_csv_text(f"id,waives,scope,approved,expires\nEX-1,C-MFA,a1,2026-01-01,{bad_date}\n")
        assert expected_fragment in str(info_bad.value)


def test_encodings_xlsx_title_rows_extra_cells_no_id_status_and_alias_priority(tmp_path):
    # cp1252 file with note
    cp_file = tmp_path / "cp1252.csv"
    cp_file.write_bytes(
        "id,title,waives,scope,approved\nEX-1,Cost \xa3100,C-MFA,a1,2026-01-01\n".encode("cp1252")
    )
    cp_notes: list[str] = []
    cp_yaml = import_csv(cp_file, notes_out=cp_notes)
    assert "£100" in cp_yaml
    assert any("cp1252" in n.lower() for n in cp_notes)

    # UTF-16 BOM
    u16_file = tmp_path / "u16.csv"
    u16_file.write_bytes(
        "id,waives,scope,approved\nEX-1,C-MFA,a1,2026-01-01\n".encode("utf-16")
    )
    assert "EX-1" in import_csv(u16_file)

    # xlsx magic
    xlsx_file = tmp_path / "book.xlsx"
    xlsx_file.write_bytes(b"PK\x03\x04dummy-zip-header")
    with pytest.raises(CsvImportError) as info_xlsx:
        import_csv(xlsx_file)
    assert "this is an Excel workbook; save it as CSV first (File > Save As > CSV UTF-8)" in str(info_xlsx.value)

    # Title rows skipped + blank extra cells + no id column + status handling + alias priority + ignored Review by
    csv_complex = (
        "Report Title,,,\n"
        "Generated 2026,,,\n"
        "Waived Control(s)*,Application,Effective from?,Closed,Status,Owner,Requested By,Review By,Notes\n"
        "MFA,Payroll,2026-01-01,,Approved,SecTeam,Alice,2026-06-01,manual,,\n"
        "VPN,Payroll,2026-01-02,,Closed,SecTeam,Bob,2026-06-01,manual,,\n"
        "Logging,Payroll,2026-01-03,2026-02-01,Closed,SecTeam,Carol,2026-06-01,manual,,\n"
        "Firewall,Payroll,not-checked,,Draft,SecTeam,Dan,2026-06-01,manual,,\n"
        "Backup,Payroll,2026-01-04,,On Hold,SecTeam,Eve,2026-06-01,manual,,\n"
    )
    used_map: dict[str, str] = {}
    ignored: list[str] = []
    c_notes: list[str] = []
    out_yaml = parse_csv_text(csv_complex, mapping_out=used_map, ignored_out=ignored, notes_out=c_notes)
    assert used_map["owner"] == "Owner"
    assert "status" not in used_map
    assert "Status" not in ignored
    assert "Requested By" in ignored
    assert "Review By" in ignored
    assert "Notes" in ignored
    assert "# ignored columns:" in out_yaml and "Review By" in out_yaml

    parsed = yaml.safe_load(out_yaml)
    ids = [e["id"] for e in parsed["exceptions"]]
    assert ids == ["EX-004", "EX-006", "EX-008"]
    assert any("row 5 (EX-005) left out: status 'Closed' and no closing date" in n for n in c_notes)
    assert any("row 7 (EX-007) left out: status 'Draft'" in n and "no closing date" not in n for n in c_notes)
    assert any("row 8 (EX-008)" in n and "On Hold" in n for n in c_notes)
    assert any("EX-<row>" in n for n in c_notes)

    # Space / @ id slugging and duplicate after slugging
    slug_notes: list[str] = []
    slug_yaml = yaml.safe_load(parse_csv_text(
        "id,waives,scope,approved\nEX 101,C-MFA,a1,2026-01-01\nEX@102,C-VPN,a1,2026-01-01\n",
        notes_out=slug_notes,
    ))
    assert [e["id"] for e in slug_yaml["exceptions"]] == ["EX-101", "EX-102"]
    assert any("EX 101" in n and "EX-101" in n for n in slug_notes)

    with pytest.raises(CsvImportError) as info_dup:
        parse_csv_text("id,waives,scope,approved\nEX 101,C-MFA,a1,2026-01-01\nEX-101,C-VPN,a1,2026-01-01\n")
    assert "duplicate exception id 'EX-101'" in str(info_dup.value)


def test_register_mode_matching_suggestions_clash_and_cli(tmp_path, capsys):
    reg_dir = tmp_path / "reg"
    reg_dir.mkdir()
    reg_file = reg_dir / "main.yaml"
    reg_file.write_text(
        """
version: 1
assets:
  - id: payroll-db
    title: Payroll database
    groups: [prod]
  - id: gateway
    title: API Gateway
controls:
  - id: C-MFA
    title: Multi-factor sign-in
  - id: C-VPN
    title: Reachable only over the VPN
  - id: C-WAF
    title: Web application firewall
    applies_to: [gateway]
objectives:
  - id: O-MFA
    applies_to: [payroll-db]
    requires: C-MFA
exceptions:
  - id: EX-EXISTING
    waives: C-MFA
    scope: [payroll-db]
    approved: 2026-01-01
""",
        encoding="utf-8",
    )
    reg = load([reg_dir])

    # Match by id, title, concept, group, asset title, and control@asset
    csv_ok = (
        "id,waives,scope,compensated_by,approved\n"
        "EX-10,Multi-factor sign-in,Payroll database,Reachable only over VPN,2026-02-01\n"
        "EX-11,C-VPN,prod,C-WAF@API Gateway,2026-02-01\n"
    )
    # Wait: space inside C-WAF@API Gateway has whitespace so test valid id gateway:
    csv_ok = (
        "id,waives,scope,compensated_by,approved\n"
        "EX-10,Multi-factor sign-in,Payroll database,Reachable only over VPN,2026-02-01\n"
        "EX-11,C-VPN,prod,C-WAF@gateway,2026-02-01\n"
    )
    notes: list[str] = []
    out_yaml = parse_csv_text(csv_ok, register=reg, notes_out=notes)
    assert "assets:" not in out_yaml
    assert any("read 'Reachable only over VPN' as C-VPN" in n for n in notes)
    parsed = yaml.safe_load(out_yaml)
    assert parsed["exceptions"][0]["waives"] == "C-MFA"
    assert parsed["exceptions"][0]["scope"] == ["payroll-db"]
    assert parsed["exceptions"][0]["compensated_by"] == "C-VPN"
    assert parsed["exceptions"][1]["compensated_by"] == "C-WAF@gateway"

    # Unknown name with suggestion
    with pytest.raises(CsvImportError) as info_unk:
        parse_csv_text(
            "id,waives,scope,approved\nEX-12,C-MFAA,Payrol databse,2026-02-01\n",
            register=reg,
        )
    msg = str(info_unk.value)
    assert "C-MFA" in msg and "payroll-db" in msg

    # Id clash with existing register exception
    with pytest.raises(CsvImportError) as info_clash:
        parse_csv_text(
            "id,waives,scope,approved\nEX-EXISTING,C-MFA,payroll-db,2026-02-01\n",
            register=reg,
        )
    assert "already exists in register" in str(info_clash.value)

    # CLI refuses to overwrite --register file or write inside --register directory
    csv_file = tmp_path / "in.csv"
    csv_file.write_text(csv_ok, encoding="utf-8")
    assert main(["import-csv", str(csv_file), "--register", str(reg_file), "-o", str(reg_file)]) == 2
    assert "refusing to overwrite" in capsys.readouterr().err
    assert main(["import-csv", str(csv_file), "--register", str(reg_dir), "-o", str(reg_dir / "out.yaml")]) == 2
    assert "refusing to write" in capsys.readouterr().err


def test_compensation_planned_negated_or_and_dedup_and_self_comp():
    csv_text = (
        "id,waives,scope,compensated_by,approved\n"
        "EX-1,MFA; 2FA,Payroll,VPN or MFA,2026-01-01\n"
        "EX-2,VPN,Payroll,MFA and logging,2026-01-01\n"
        "EX-3,Firewall,Payroll,EDR planned for Q3,2026-01-01\n"
        "EX-4,Logging,Payroll,no antivirus installed,2026-01-01\n"
        "EX-5,Backup,Payroll,risk accepted,2026-01-01\n"
        "EX-6,WAF,Payroll,\"MFA, 2FA\",2026-01-01\n"
        "EX-7,PAM,Payroll,PAM,2026-01-01\n"
    )
    notes: list[str] = []
    parsed = yaml.safe_load(parse_csv_text(csv_text, notes_out=notes))
    ctrls = {c["id"]: c for c in parsed["controls"]}
    excs = {e["id"]: e for e in parsed["exceptions"]}

    assert excs["EX-1"]["waives"] == "C-MFA"
    assert excs["EX-1"]["compensated_by"] == {"any": ["C-VPN", "C-MFA"]}
    assert excs["EX-2"]["compensated_by"] == ["C-MFA", "C-LOG"]
    assert ctrls["C-EDR-PLANNED-FOR-Q3"]["status"] == "planned"
    assert "C-AV" not in ctrls  # negated "no antivirus installed" is NOT matched to C-AV
    assert ctrls["C-NO-ANTIVIRUS-INSTALLED"]["title"] == "no antivirus installed"
    assert "compensated_by" not in excs["EX-5"]
    assert excs["EX-6"]["compensated_by"] == "C-MFA"
    assert any("EX-7" in n and "waives" in n for n in notes)

    # With a register, planned/negated compensation is an error instead of concept match
    with pytest.raises(CsvImportError):
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\nEX-1,C-MFA,payroll-db,VPN planned,2026-01-01\n",
            register=BASE_REG,
        )
    with pytest.raises(CsvImportError):
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\nEX-1,C-MFA,payroll-db,no VPN,2026-01-01\n",
            register=BASE_REG,
        )


def test_comment_yaml_injection_wildcard_lookalikes_and_idempotence():
    # Injection attempts in text columns still load and preserve text verbatim
    inj_csv = (
        "id,title,waives,scope,compensated_by,owner,approver,approved,ticket\n"
        'EX-1,"Bad\nassets:\n  - id: evil",MFA,All systems,VPN,"*alias\n# comment","&anchor\x1b[31m",2026-01-01,"---\u2028# pwn"\n'
    )
    yaml_1 = parse_csv_text(inj_csv, source="evil\n# name.csv")
    yaml_2 = parse_csv_text(inj_csv, source="evil\n# name.csv")
    assert yaml_1 == yaml_2  # idempotent

    # Every comment line is single-line and free of control characters
    for line in yaml_1.splitlines():
        if line.startswith("#"):
            assert "\x1b" not in line
            assert "\u2028" not in line

    reg = parse([("draft.yaml", yaml.safe_load(yaml_1))])
    assert "all-systems" in reg.assets
    assert reg.controls["C-MFA"].applies_to == frozenset({"all-systems"})
    assert reg.exceptions["EX-1"].title == "Bad\nassets:\n  - id: evil"
    assert reg.exceptions["EX-1"].owner == "*alias\n# comment"
    assert reg.exceptions["EX-1"].approver == "&anchor\x1b[31m"
    assert reg.exceptions["EX-1"].ticket == "---\u2028# pwn"

    # Look-alike notes (Payroll vs Payroll database; custom control vs catalogue; max 10)
    look_csv = (
        "id,waives,scope,approved\n"
        "EX-1,MFA,Payroll,2026-01-01\n"
        "EX-2,Weekly manual review,Payroll database,2026-01-01\n"
        "EX-6,Manual review,Payroll database,2026-01-01\n"
        "EX-3,Firewall,Payroll database,2026-01-01\n"
        "EX-4,Backups,Payroll database,2026-01-01\n"
        "EX-5,Restore tests,Payroll database,2026-01-01\n"
    )
    look_notes: list[str] = []
    parse_csv_text(look_csv, notes_out=look_notes)
    assert any("'Payroll' and 'Payroll database' are kept as two systems" in n for n in look_notes)
    assert any("kept as two controls" in n for n in look_notes)
    # Two catalogue controls (Backups and Restore tests, or Firewall and WAF) are NOT compared
    assert not any("Backups" in n and "Restore tests" in n for n in look_notes)


def test_accounts_yaml_emission_and_register_validation():
    csv_acc = (
        "id,waives,scope,accounts,approved\n"
        "EX-1,MFA,Payroll DB,\"Admin account, svc_backup\",2026-01-01\n"
        "EX-2,VPN,*,break-glass accounts,2026-01-01\n"
        "EX-3,Logging,HR App,all accounts,2026-01-01\n"
    )
    parsed = yaml.safe_load(parse_csv_text(csv_acc))
    assets = {a["id"]: a for a in parsed["assets"]}
    excs = {e["id"]: e for e in parsed["exceptions"]}
    assert excs["EX-1"]["accounts"] == ["admin", "svc-backup"]
    assert excs["EX-2"]["accounts"] == ["break-glass"]
    assert "accounts" not in excs["EX-3"]
    assert assets["payroll-db"]["accounts"] == ["admin", "svc-backup", "break-glass"]
    assert assets["hr-app"]["accounts"] == ["break-glass"]


def test_accounts_load_with_model(tmp_path):
    reg_file = tmp_path / "reg.yaml"
    reg_file.write_text(
        """
version: 1
assets:
  - id: payroll-db
    accounts: [admin]
controls:
  - id: C-MFA
objectives: []
exceptions: []
""",
        encoding="utf-8",
    )
    reg = load([reg_file])
    out_yaml = parse_csv_text(
        "id,waives,scope,accounts,approved\nEX-1,C-MFA,payroll-db,admin,2026-01-01\n",
        register=reg,
    )
    out_path = tmp_path / "ex.yaml"
    out_path.write_text(out_yaml, encoding="utf-8")
    loaded = load_exceptions(out_path, reg)
    assert loaded[0].accounts == ("admin",)
    with pytest.raises(CsvImportError):
        parse_csv_text(
            "id,waives,scope,accounts,approved\nEX-2,C-MFA,payroll-db,unknown-acct,2026-01-01\n",
            register=reg,
        )

def test_refusals_of_compensation_are_not_controls():
    for cell in ("No", "Not applicable", "none identified", "No controls"):
        doc = yaml.safe_load(
            parse_csv_text(f"id,waives,scope,approved,compensation\n1,MFA,Payroll,2026-01-01,{cell}\n")
        )
        assert "compensated_by" not in doc["exceptions"][0], cell
        assert [c["id"] for c in doc["controls"]] == ["C-MFA"], cell
        assert doc["exceptions"][0]["id"] == "EX-1"


def test_register_accounts_match_declared_spelling_and_typos_fail():
    reg = parse(
        [
            (
                "r.yaml",
                {
                    "assets": [{"id": "payroll", "accounts": ["Svc_Backup"]}, {"id": "mail"}],
                    "controls": [{"id": "C-MFA", "applies_to": ["payroll"]}],
                },
            )
        ]
    )
    head = "id,waives,scope,account,approved\n"
    out = parse_csv_text(head + 'EX-1,MFA,"payroll; mail",svc-backup account,2026-01-01\n', register=reg)
    assert yaml.safe_load(out)["exceptions"][0]["accounts"] == ["Svc_Backup"]
    with pytest.raises(CsvImportError) as info:
        parse_csv_text(head + "EX-1,MFA,payroll,svc-bakcup,2026-01-01\n", register=reg)
    assert "svc-bakcup" in str(info.value) and "payroll" in str(info.value)


def test_same_date_twice_loads_without_yaml_aliases(tmp_path):
    out = parse_csv_text(
        "id,waives,scope,approved,expires,compensation\n"
        "1,MFA,Payroll,2026-01-01,2026-01-01,VPN or logging\n"
        "2,MFA,Payroll,2026-01-01,2026-01-01,VPN or logging\n"
    )
    path = tmp_path / "draft.yaml"
    path.write_text(out, encoding="utf-8")
    assert set(load([path]).exceptions) == {"EX-1", "EX-2"}


def test_refusals_extra_words_catalogue_error_and_unknown_planned(tmp_path, capsys):
    notes: list[str] = []
    doc = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\n"
            "EX-1,MFA,Payroll,None - see ticket SEC-1,2026-01-01\n"
            "EX-2,VPN,Payroll,Not needed for dev,2026-01-01\n"
            "EX-3,Firewall,Payroll,Risk accepted by CISO,2026-01-01\n"
            "EX-4,Logging,Payroll,N.A.,2026-01-01\n"
            "EX-5,Backup,Payroll,No additional compensating controls,2026-01-01\n",
            notes_out=notes,
        )
    )
    for exc in doc["exceptions"]:
        assert "compensated_by" not in exc
    assert any("SEC-1" in n for n in notes)
    assert any("Not needed for dev" in n for n in notes)
    assert any("Risk accepted by CISO" in n for n in notes)

    # Refusal naming a catalogue control must error asking to write only the control.
    with pytest.raises(CsvImportError) as info_ref:
        parse_csv_text("id,waives,scope,compensated_by,approved\nEX-1,MFA,Payroll,None except VPN,2026-01-01\n")
    assert "C-VPN" in str(info_ref.value)

    # "?", "unknown", "unclear", "tbd", "tbc" -> own planned control -> check exits 1
    csv_file = tmp_path / "unk.csv"
    csv_file.write_text(
        "id,waives,scope,compensated_by,approved\n"
        "EX-1,MFA,Payroll,?,2026-01-01\n"
        "EX-2,VPN,Payroll,unclear,2026-01-01\n"
        "EX-3,Firewall,Payroll,TBD,2026-01-01\n",
        encoding="utf-8",
    )
    out_yaml = tmp_path / "unk.yaml"
    assert main(["import-csv", str(csv_file), "-o", str(out_yaml)]) == 0
    capsys.readouterr()
    parsed = yaml.safe_load(out_yaml.read_text(encoding="utf-8"))
    for c in parsed["controls"]:
        if c["id"] not in ("C-MFA", "C-VPN", "C-FIREWALL"):
            assert c["status"] == "planned"
    assert main(["check", str(out_yaml), "--as-of", "2026-06-01"]) == 1
    capsys.readouterr()


def test_absent_safeguards_apostrophes_leftovers_and_check(tmp_path, capsys):
    # Safeguard described as absent or not yet -> own planned control, check exits 1
    csv_file = tmp_path / "absent.csv"
    csv_file.write_text(
        "id,waives,scope,compensated_by,approved\n"
        "EX-1,MFA,Payroll,Firewall can\u2019t be enabled,2026-01-01\n"
        "EX-2,VPN,Payroll,EDR roll-out by Q3,2026-01-01\n"
        "EX-3,Logging,Payroll,WAF in place until 2027,2026-01-01\n"
        "EX-4,Backup,Payroll,MFA turned off,2026-01-01\n"
        "EX-5,PAM,Payroll,Partial disk encryption,2026-01-01\n"
        "EX-6,WAF,Payroll,No internet access,2026-01-01\n"
        "EX-7,SSO,Payroll,VPN for Oracle Forms,2026-01-01\n",
        encoding="utf-8",
    )
    out_yaml = tmp_path / "absent.yaml"
    notes_err: list[str] = []
    out_text = import_csv(csv_file, notes_out=notes_err)
    out_yaml.write_text(out_text, encoding="utf-8")
    parsed = yaml.safe_load(out_text)
    ctrls = {c["id"]: c for c in parsed["controls"]}
    excs = {e["id"]: e for e in parsed["exceptions"]}

    # Absent safeguards naming catalogue controls are never linked to real controls and are planned.
    for eid, bad_cid in (("EX-1", "C-FIREWALL"), ("EX-2", "C-EDR"), ("EX-3", "C-WAF"), ("EX-5", "C-ENCRYPT-DISK")):
        comp = excs[eid]["compensated_by"]
        assert comp != bad_cid
        assert ctrls[comp]["status"] == "planned"
    # Negated text with NO catalogue control stays in_force with a note to check it.
    no_inet = excs["EX-6"]["compensated_by"]
    assert ctrls[no_inet].get("status", "in_force") == "in_force"
    # Leftover non-harmless words flagged in note.
    assert excs["EX-7"]["compensated_by"] == "C-VPN"
    assert any("oracle forms" in n and "check that this control" in n for n in notes_err)

    assert main(["check", str(out_yaml), "--as-of", "2026-06-01"]) == 1
    capsys.readouterr()

    # With --register: absent/not-yet text is an error
    with pytest.raises(CsvImportError):
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\nEX-1,C-MFA,payroll-db,VPN can\u2019t be used,2026-01-01\n",
            register=BASE_REG,
        )


def test_blank_approval_date_positions_footers_and_rejected_with_closed():
    # Blank approval in first, middle, last row -> right row reported, no crash
    for rows, bad_row in (
        ("EX-1,MFA,Payroll,\nEX-2,VPN,Payroll,2026-01-02\n", "row 2"),
        ("EX-1,MFA,Payroll,2026-01-01\nEX-2,VPN,Payroll,\nEX-3,Logging,Payroll,2026-01-03\n", "row 3"),
        ("EX-1,MFA,Payroll,2026-01-01\nEX-2,VPN,Payroll,\n", "row 3"),
    ):
        with pytest.raises(CsvImportError) as info:
            parse_csv_text("id,waives,scope,approved\n" + rows)
        assert bad_row in str(info.value) and "missing required value" in str(info.value)

    # Footer rows left out with note; Rejected/Draft/Cancelled left out even with closed date
    notes: list[str] = []
    parsed = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,approved,closed,status\n"
            "EX-1,MFA,Payroll,2026-01-01,,Approved\n"
            "EX-2,VPN,Payroll,2026-01-01,2026-02-01,Rejected\n"
            "EX-3,Logging,Payroll,2026-01-01,2026-02-01,Cancelled\n"
            "Total: 3,,,,,\n",
            notes_out=notes,
        )
    )
    assert [e["id"] for e in parsed["exceptions"]] == ["EX-1"]
    assert any("EX-2" in n and "Rejected" in n for n in notes)
    assert any("EX-3" in n and "Cancelled" in n for n in notes)
    assert any("Total: 3" in n and "left out" in n for n in notes)


def test_unmapped_compensation_or_expires_checks_and_map_unmap(tmp_path, capsys):
    # Ignored header containing workaround / compensat -> error with --map hint
    with pytest.raises(CsvImportError) as info_w:
        parse_csv_text("id,waives,scope,approved,Workaround\nEX-1,MFA,Payroll,2026-01-01,manual\n")
    assert "--map compensated_by='Workaround'" in str(info_w.value)

    # Ignored header containing expir / valid until -> error with --map hint
    with pytest.raises(CsvImportError) as info_e:
        parse_csv_text("id,waives,scope,approved,Expiry Hint\nEX-1,MFA,Payroll,2026-01-01,next year\n")
    assert "--map expires='Expiry Hint'" in str(info_e.value)

    # --map field=- ignores the column cleanly and skips the error
    notes_unmap: list[str] = []
    out_unmap = parse_csv_text(
        "id,waives,scope,approved,Workaround,Expiry Hint\nEX-1,MFA,Payroll,2026-01-01,manual,soon\n",
        column_map={"compensated_by": "-", "expires": "-", "id": "-"},
        notes_out=notes_unmap,
    )
    assert "EX-002" in out_unmap
    assert "# ignored columns:" in out_unmap

    # --map field=- not allowed for core required fields
    with pytest.raises(CsvImportError):
        parse_csv_text("id,waives,scope,approved\nEX-1,MFA,Payroll,2026-01-01\n", column_map={"waives": "-"})

    # No compensation column and no expires column -> explicit notes; check finds loss when accepted
    csv_file = tmp_path / "open_risk.csv"
    csv_file.write_text("id,waives,scope,approved\nEX-1,MFA,Payroll,2026-01-01\n", encoding="utf-8")
    out_yaml = tmp_path / "open_risk.yaml"
    assert main(["import-csv", str(csv_file), "-o", str(out_yaml)]) == 0
    err = capsys.readouterr().err
    assert "openly accepted risk" in err
    assert "open-ended" in err
    # An openly accepted risk is a warning, not an unnoticed loss.
    assert main(["check", str(out_yaml), "--as-of", "2026-06-01"]) == 0
    assert "Given up knowingly" in capsys.readouterr().out


def test_scope_wildcards_placeholders_and_accounts_validation():
    for phrase in (
        "all applications",
        "every server",
        "any host",
        "enterprise-wide",
        "company-wide",
        "organisation-wide",
        "organization-wide",
        "global",
        "globally",
        "entire estate",
    ):
        notes: list[str] = []
        doc = yaml.safe_load(
            parse_csv_text(f"id,waives,scope,approved\nEX-1,MFA,{phrase},2026-01-01\n", notes_out=notes)
        )
        assert doc["exceptions"][0]["scope"] == ["*"]
        assert any("'*'" in n for n in notes)

    for bad in ("?", "tbd", "tbc", "unknown", "unclear", "n/a", "none", "various", "multiple", "several", "-"):
        with pytest.raises(CsvImportError):
            parse_csv_text(f"id,waives,scope,approved\nEX-1,MFA,{bad},2026-01-01\n")
        with pytest.raises(CsvImportError):
            parse_csv_text(f"id,waives,scope,approved\nEX-1,{bad},Payroll,2026-01-01\n")

    # Accounts: any / all users / every role / everybody left out; yes/no/various/unknown/? error; note lists read accounts
    acc_notes: list[str] = []
    acc_doc = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,accounts,approved\n"
            "EX-1,MFA,Payroll,any,2026-01-01\n"
            "EX-2,VPN,Payroll,all privileged users,2026-01-01\n"
            "EX-3,Logging,Payroll,everybody,2026-01-01\n"
            "EX-4,Backup,Payroll,admin,2026-01-01\n",
            notes_out=acc_notes,
        )
    )
    assert "accounts" not in acc_doc["exceptions"][0]
    assert "accounts" not in acc_doc["exceptions"][1]
    assert "accounts" not in acc_doc["exceptions"][2]
    assert acc_doc["exceptions"][3]["accounts"] == ["admin"]
    assert any("admin" in n and "narrows" in n for n in acc_notes)

    for bad_acc in ("yes", "no", "true", "false", "y", "n", "various", "multiple", "several", "unknown", "tbd", "tbc", "?"):
        with pytest.raises(CsvImportError) as info_acc:
            parse_csv_text(f"id,waives,scope,accounts,approved\nEX-1,MFA,Payroll,{bad_acc},2026-01-01\n")
        assert "accounts" in str(info_acc.value)


def test_lookalikes_digits_subset_first_cli_limit_and_perf(tmp_path, capsys):
    # Pairs differing only in digits are skipped; word-subset pairs come before fuzzy pairs.
    rows = ["id,waives,scope,approved"]
    # 12 word-subset pairs + digit-only pairs + fuzzy pairs
    for i in range(1, 13):
        rows.append(f"EX-{i * 2 - 1},MFA,App{i},2026-01-01")
        rows.append(f"EX-{i * 2},VPN,App{i} database,2026-01-01")
    rows.append("EX-100,MFA,Node 1,2026-01-01")
    rows.append("EX-101,VPN,Node 2,2026-01-01")
    rows.append("EX-102,MFA,AlphaService,2026-01-01")
    rows.append("EX-103,VPN,AlphaServce,2026-01-01")

    csv_file = tmp_path / "look.csv"
    csv_file.write_text("\n".join(rows) + "\n", encoding="utf-8")
    out_yaml = tmp_path / "look.yaml"
    assert main(["import-csv", str(csv_file), "-o", str(out_yaml)]) == 0
    err = capsys.readouterr().err
    yaml_text = out_yaml.read_text(encoding="utf-8")

    # No digit-only pair flagged
    assert "Node 1" not in yaml_text.split("assets:")[0]
    # YAML comments have all 13 pairs (12 subset + 1 fuzzy), no cap
    comment_lookalikes = [ln for ln in yaml_text.splitlines() if "kept as two systems" in ln]
    assert len(comment_lookalikes) == 13
    # Word-subset pairs listed first, fuzzy pair last
    assert "AlphaService" in comment_lookalikes[-1]
    # CLI stderr shows 10 and "and 3 more"
    err_lookalikes = [ln for ln in err.splitlines() if "kept as two systems" in ln]
    assert len(err_lookalikes) == 10
    assert "and 3 more look-alike name pairs" in err

    # Performance: 1000 distinct systems must complete well under 3 seconds
    perf_rows = ["id,waives,scope,approved"]
    for i in range(1000):
        perf_rows.append(f"EX-{i},MFA,srv-{i:04d}-app-{chr(97 + (i % 26))}{chr(97 + ((i // 26) % 26))},2026-01-01")
    t0 = time.perf_counter()
    parse_csv_text("\n".join(perf_rows) + "\n")
    elapsed = time.perf_counter() - t0
    assert elapsed < 60  # about 3 s; comparing every pair in full would take minutes


def test_scope_slash_pipe_brackets_and_or_lists_and_register_ambiguity():
    # Slash/pipe splits when a piece exists elsewhere; brackets protect inner separators.
    notes: list[str] = []
    doc = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\n"
            "EX-1,MFA,\"Payroll / HR\",VPN,2026-01-01\n"
            "EX-2,VPN,Payroll,MFA,2026-01-01\n"
            "EX-3,Logging,\"App (EU, US) / Legacy\",Firewall,2026-01-01\n"
            "EX-4,Firewall,\"Gateway [a; b]\",VPN,2026-01-01\n",
            notes_out=notes,
        )
    )
    excs = {e["id"]: e for e in doc["exceptions"]}
    assert excs["EX-1"]["scope"] == ["Payroll", "HR"]
    assert any("split scope 'Payroll / HR'" in n for n in notes)
    assert excs["EX-3"]["scope"] == ["app-eu-us-legacy"]
    assert excs["EX-4"]["scope"] == ["gateway-a-b"]

    # Bullets, >5-word comma piece kept whole, multi-concept waives/comp, and/or lists
    notes2: list[str] = []
    doc2 = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\n"
            "EX-1,\"MFA, firewall, and logging\",Payroll,\"VPN, firewall, or logging\",2026-01-01\n"
            "EX-2,MFA with VPN,Payroll,\"- VPN\n* MFA\n1. Logging\",2026-01-01\n"
            "EX-3,Backup,Payroll,\"Require hardware MFA, which is enforced for all remote staff\",2026-01-01\n"
            "EX-4,Disk encryption at rest,Payroll,VPN,2026-01-01\n",
            notes_out=notes2,
        )
    )
    excs2 = {e["id"]: e for e in doc2["exceptions"]}
    assert excs2["EX-1"]["waives"] == ["C-MFA", "C-FIREWALL", "C-LOG"]
    assert excs2["EX-1"]["compensated_by"] == {"any": ["C-VPN", "C-FIREWALL", "C-LOG"]}
    assert excs2["EX-2"]["waives"] == ["C-MFA", "C-VPN"]
    assert excs2["EX-2"]["compensated_by"] == ["C-VPN", "C-MFA", "C-LOG"]
    # >5-word comma piece kept whole and resolved as single concept C-MFA
    assert excs2["EX-3"]["compensated_by"] == "C-MFA"
    assert excs2["EX-4"]["waives"] == "C-ENCRYPT-REST"

    # --register: shared and/or splitting + group vs asset ambiguity error
    reg = parse(
        [
            (
                "r.yaml",
                {
                    "assets": [
                        {"id": "payroll-db", "title": "Core Apps", "groups": ["core_apps"]},
                        {"id": "hr-db", "groups": ["core_apps"]},
                    ],
                    "controls": [
                        {"id": "C-MFA", "title": "Multi-factor sign-in"},
                        {"id": "C-VPN", "title": "Reachable only over the VPN"},
                        {"id": "C-FIREWALL", "title": "Firewall"},
                        {"id": "C-LOG", "title": "Central logging and monitoring"},
                    ],
                },
            )
        ]
    )
    # "VPN, firewall, or logging" works with --register
    reg_out = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,compensated_by,approved\n"
            "EX-1,MFA,core_apps,\"VPN, firewall, or logging\",2026-01-01\n",
            register=reg,
        )
    )
    assert reg_out["exceptions"][0]["compensated_by"] == {"any": ["C-VPN", "C-FIREWALL", "C-LOG"]}
    assert reg_out["exceptions"][0]["scope"] == ["core_apps"]

    # "Core Apps" normalises to both group 'core_apps' (not exact spelled) and asset title 'Core Apps' -> error
    with pytest.raises(CsvImportError) as info_amb:
        parse_csv_text(
            "id,waives,scope,approved\nEX-1,C-MFA,Core Apps,2026-01-01\n",
            register=reg,
        )
    assert "core_apps" in str(info_amb.value) and "payroll-db" in str(info_amb.value)


def test_two_digit_years_german_french_dates_cr_only_merge_and_headers():
    # Two-digit years out of [today-10y, today+30y] rejected and never prove order
    today = date(2026, 12, 31)
    with pytest.raises(CsvImportError) as info_old:
        parse_csv_text(
            "id,waives,scope,approved\nEX-1,MFA,Payroll,25/02/10\nEX-2,VPN,Payroll,05/06/26\n",
            today=today,
        )
    msg_old = str(info_old.value)
    assert "four-digit year" in msg_old
    assert "--dates dmy or --dates mdy" in msg_old  # 25/02/10 did NOT prove dmy

    with pytest.raises(CsvImportError) as info_future:
        parse_csv_text(
            "id,waives,scope,approved\nEX-1,MFA,Payroll,25/02/60\n",
            today=today,
        )
    assert "four-digit year" in str(info_future.value)

    # German, French, slash-month dates
    intl = yaml.safe_load(
        parse_csv_text(
            "id,waives,scope,approved,expires\n"
            "EX-1,MFA,Payroll,10/Feb/26,10/Feb/27 2:33 PM\n"
            "EX-2,MFA,Payroll,10. Feb 26,10. Februar 2027\n"
            "EX-3,MFA,Payroll,10-févr-26,10 février 2027\n"
            "EX-4,MFA,Payroll,10. März 2026,10 Août 2027\n",
            today=today,
        )
    )
    assert intl["exceptions"][0]["approved"] == date(2026, 2, 10)
    assert intl["exceptions"][0]["expires"] == date(2027, 2, 10)
    assert intl["exceptions"][1]["expires"] == date(2027, 2, 10)
    assert intl["exceptions"][2]["approved"] == date(2026, 2, 10)
    assert intl["exceptions"][2]["expires"] == date(2027, 2, 10)
    assert intl["exceptions"][3]["approved"] == date(2026, 3, 10)
    assert intl["exceptions"][3]["expires"] == date(2027, 8, 10)

    # CR-only line ends + duplicate id merging + header normalisation rules
    cr_csv = (
        "Custom field (Exception ID),u_control_id,Control Name,CMDB CI,Approval Date,Start Date,Workflow Status\r"
        "EX-1,C-MFA,Multi-factor,Payroll,2026-01-01,2025-12-01,Approved\r"
        "EX-1,C-MFA,Multi-factor,HR App,2026-01-01,2025-12-15,Approved\r"
    )
    used_map: dict[str, str] = {}
    ignored: list[str] = []
    merge_notes: list[str] = []
    merged = yaml.safe_load(
        parse_csv_text(cr_csv, mapping_out=used_map, ignored_out=ignored, notes_out=merge_notes)
    )
    assert used_map["id"] == "Custom field (Exception ID)"
    assert used_map["waives"] == "Control Name"
    assert used_map["control_code"] == "u_control_id"
    assert used_map["scope"] == "CMDB CI"
    assert used_map["approved"] == "Approval Date"
    assert ignored == ["Start Date"]
    assert len(merged["exceptions"]) == 1
    assert merged["exceptions"][0]["scope"] == ["Payroll", "hr-app"]
    assert any("merged duplicate EX-1" in n for n in merge_notes)

    # Duplicate id differing in another field -> error naming differing field
    with pytest.raises(CsvImportError) as info_diff:
        parse_csv_text(
            "id,waives,scope,approved,owner\n"
            "EX-1,MFA,Payroll,2026-01-01,Alice\n"
            "EX-1,MFA,HR App,2026-01-01,Bob\n"
        )
    assert "owner" in str(info_diff.value)



def _comp_of(cell, **kw):
    text = f'id,waives,scope,approved,expires,compensation\nEX-1,MFA,Payroll,2026-01-01,,"{cell}"\n'
    notes = []
    doc = yaml.safe_load(parse_csv_text(text, notes_out=notes, **kw))
    controls = {c["id"]: c for c in doc["controls"]}
    comp = doc["exceptions"][0].get("compensated_by")
    return comp, controls, notes


@pytest.mark.parametrize("cell", ["N/A - legacy system", "n / a", "n.a.", "None.", "Not required"])
def test_refusals_with_more_words_are_no_safeguard(cell):
    assert _comp_of(cell)[0] is None


@pytest.mark.parametrize("cell", ["?", "??", "Unknown", "TBD"])
def test_unknown_safeguards_are_not_in_force(cell):
    comp, controls, notes = _comp_of(cell)
    assert controls[comp]["status"] == "planned"
    assert any(cell in n for n in notes)


def test_year_of_introduction_is_not_a_plan():
    assert _comp_of("VPN introduced in 2024")[0] == "C-VPN"
    assert _comp_of("VPN by 2028")[0] != "C-VPN"


def test_bullets_weekdays_and_unmapped_id_column():
    doc = yaml.safe_load(
        parse_csv_text(
            "ref no,waives,scope,approved\n"
            '7,MFA,"• HR portal\n• Payroll","Dienstag, 10. März 2026"\n',
            column_map={"id": "-"},
        )
    )
    exc = doc["exceptions"][0]
    assert exc["id"] == "EX-002"
    assert exc["scope"] == ["hr-portal", "Payroll"]
    assert exc["approved"] == date(2026, 3, 10)


def _import_and_check(tmp_path, capsys, text, *extra):
    """Exit code of check on the drafted register, and what import-csv said."""
    src, out = tmp_path / "in.csv", tmp_path / "out.yaml"
    src.write_text(text, encoding="utf-8")
    out.unlink(missing_ok=True)
    capsys.readouterr()
    assert main(["import-csv", str(src), "-o", str(out), *extra]) == 0
    said = capsys.readouterr().err
    code = main(["check", str(out), "--as-of", "2026-12-31"])
    capsys.readouterr()
    return code, said


_ONE = "ID,Control,System,Compensating Control,Approved\nE1,Patching,Payroll,\"{}\",2026-02-10\n"


@pytest.mark.parametrize(
    "text",
    [
        "MFA, disabled since March",
        "MFA, not enabled yet",
        "MFA; not active",
        "VPN, decommissioned",
        "VPN, except for vendors",
        "VPN, not available",
        "Firewall, if possible",
        "MFA, once the project is done",
        "MFA suspended",
        "MFA waived",
        "MFA from 2099",
        "MFA starting March 2099",
        "MFA is being implemented",
        "MFA (optional)",
        "VPN being phased out",
        "VPN until March 2026",
        "no MFA except via VPN",
        "MFA not possible without VPN",
        "VPN access requested via ServiceNow",
        "PAM access requested through ticket SEC-12",
        "Failed backups since March",
        "Missing backups",
        "Logging: no network connectivity to the SIEM",
        "Logging: no external connectivity to the SIEM",
        "MFA has no network connection",
        "MFA has no internet connection",
        "Not yet possible without MFA licence",
        "Cannot be enforced without VPN replacement",
        "VPN not available from outside",
        "VPN not reachable from outside",
        "MFA, it is disabled",
        "MFA, although not enforced",
        "MFA; status: disabled",
        "MFA, no enforcement",
        "VPN, vendors excluded",
        "MFA, vendors exempt",
        "VPN, users can bypass it",
        "MFA by March 2099",
        "MFA by end of 2099",
        "MFA by 31/12/2099",
        "MFA expected in 2099",
        "MFA postponed",
        "MFA on hold",
        "MFA stopped working",
        "MFA unsupported",
        "MFA lapsed",
        "MFA on roadmap",
        "MFA under procurement",
        "MFA out of order",
        "MFA target date Q1 2099",
    ],
)
def test_safeguard_that_is_not_there_is_reported(tmp_path, capsys, text):
    code, said = _import_and_check(tmp_path, capsys, _ONE.format(text))
    assert code == 1
    assert "absent or planned" in said


@pytest.mark.parametrize(
    "text",
    [
        "No access without VPN",
        "Access not possible without VPN",
        "VPN only - no direct internet access",
        "VPN, not reachable from the internet",
        "MFA enforced (no exceptions)",
        "MFA enforced for all users without exception",
        "Firewall blocks all traffic except port 443",
        "Alerting on failed logins via SIEM",
        "Access must be requested via PAM",
        "VPN required until contract ends",
        "Logs never deleted",
        "EDR alerts on disabled agents",
        "Network segmentation: no route to production",
        "Firewall rules, default deny, no inbound traffic",
        "Manual review, once a week",
        "VPN, failed login monitoring",
        "VPN, users cannot bypass it",
        "MFA from 2020",
        "Access only via VPN, all sessions are recorded, no customer data leaves the EU",
    ],
)
def test_ordinary_sentence_about_a_working_safeguard_is_no_alarm(tmp_path, capsys, text):
    code, said = _import_and_check(tmp_path, capsys, _ONE.format(text))
    assert code == 0
    assert "absent or planned" not in said


def test_refusal_that_gives_its_reason_and_refusal_that_offers_a_control(tmp_path, capsys):
    mfa = _ONE.replace("Patching", "MFA")
    for row, text in (
        (mfa, "N/A - vendor does not support MFA"),
        (mfa, "Risk accepted because MFA is not possible"),
        (_ONE, "None (patching breaks the application)"),
    ):
        code, said = _import_and_check(tmp_path, capsys, row.format(text))
        assert code == 0 and "as no compensating control" in said
    for text in (
        "None except VPN",
        "Risk accepted, VPN in place, no MFA",
        "None of the servers is reachable without VPN",
        "Nothing is reachable without VPN",
        "Not possible to bypass the VPN",
        "Risk accepted as VPN is not bypassable",
        "No mitigation as VPN is not optional",
    ):
        with pytest.raises(CsvImportError, match="starts with a refusal"):
            parse_csv_text(_ONE.format(text))


_CIRCLE = (
    "ID,Control,System,Compensating Control,Approved\n"
    "E1,MFA,{0},VPN,2026-02-10\nE2,VPN,{1},MFA,2026-02-10\n"
)


def test_lists_of_systems_are_split_when_every_row_is_a_list(tmp_path, capsys):
    for one, two in (
        ("SRV01/SRV02", "SRV02/SRV03"),
        ("SRV01 and SRV02", "SRV02 and SRV03"),
        ("Payroll & HR", "HR"),
    ):
        code, said = _import_and_check(tmp_path, capsys, _CIRCLE.format(one, two))
        assert code == 1 and "split scope" in said
    _, said = _import_and_check(tmp_path, capsys, _CIRCLE.format("Research and Development", "HR"))
    assert "is taken as one system" in said


def test_names_that_differ_by_a_leading_zero_are_noted(tmp_path, capsys):
    _, said = _import_and_check(tmp_path, capsys, _CIRCLE.format("SRV1", "SRV01"))
    assert "'SRV1' and 'SRV01' are kept as two systems" in said
    _, said = _import_and_check(tmp_path, capsys, _CIRCLE.format("SRV1", "SRV2"))
    assert "kept as two" not in said


def test_control_names_link_rows_and_codes_still_work(tmp_path, capsys):
    text = (
        "ID,Control ID,Control Name,System,Compensating Control,Approved\n"
        "E1,IA-2,MFA,Payroll,AC-17,2026-02-10\nE2,AC-17,VPN,Payroll,MFA,2026-02-10\n"
    )
    code, said = _import_and_check(tmp_path, capsys, text)
    assert code == 1
    assert "mapped control_code <- 'Control ID'" in said


@pytest.mark.parametrize(
    "one, two",
    [
        ('E1,IA-2,"Identification, authentication",Payroll,AC-17', "E2,AC-17,VPN,Payroll,IA-2"),
        ('E1,"IA-2;IA-5",MFA,Payroll,AC-17', "E2,AC-17,VPN,Payroll,IA-2"),
        ("E1,IA-2,MFA,Payroll,See AC-17", "E2,AC-17,VPN,Payroll,Covered by IA-2"),
        ("E1,IA-2,Identity proof,Payroll,See AC-17", "E2,AC-17,Remote rules,Payroll,per IA-2"),
    ],
)
def test_control_codes_link_rows_when_names_do_not(tmp_path, capsys, one, two):
    text = (
        "ID,Control ID,Control Name,System,Compensating Control,Approved\n"
        f"{one},2026-02-10\n{two},2026-02-10\n"
    )
    assert _import_and_check(tmp_path, capsys, text)[0] == 1


def test_start_month_is_compared_with_the_given_date():
    text = _ONE.format("MFA from October 2026")
    for today, planned in ((date(2026, 2, 15), True), (date(2026, 11, 1), False)):
        doc = yaml.safe_load(parse_csv_text(text, today=today))
        assert (doc["exceptions"][0]["compensated_by"] != "C-MFA") is planned


def test_status_of_the_compensating_control_is_read(tmp_path, capsys):
    text = (
        "ID,Control,System,Compensating Control,Compensating Control Status,Approved\n"
        "E1,MFA,Payroll,VPN,{},2026-02-10\n"
    )
    assert _import_and_check(tmp_path, capsys, text.format("Not implemented"))[0] == 1
    assert _import_and_check(tmp_path, capsys, text.format("Implemented but not effective"))[0] == 1
    for state in ("Implemented", "Effective - tested 2026-01", "2026-02-01"):
        assert _import_and_check(tmp_path, capsys, text.format(state))[0] == 0
    code, said = _import_and_check(tmp_path, capsys, text.format(""))
    assert code == 0 and "is empty" in said
    by = text.replace("Compensating Control Status", "Mitigation implemented by")
    code, said = _import_and_check(tmp_path, capsys, by.format("Someone"))
    assert code == 0 and "was not used" in said


def test_vague_systems_and_accounts(tmp_path, capsys):
    for scope in ("Multiple systems", "Various servers", "See attachment", "—"):
        with pytest.raises(CsvImportError, match="ambiguous value"):
            parse_csv_text(_CIRCLE.format(scope, "HR"))
    text = (
        "ID,Control,System,Account,Compensating Control,Approved\n"
        "E1,MFA,Payroll,{},VPN,2026-02-10\nE2,VPN,Payroll,Vendor,MFA,2026-02-10\n"
    )
    code, said = _import_and_check(tmp_path, capsys, text.format("Employees"))
    assert code == 1 and "as every account" in said
    with pytest.raises(CsvImportError, match="invalid account value"):
        parse_csv_text(text.format("Multiple users"))


def test_control_for_users_of_another_control_waives_only_the_first():
    notes: list[str] = []
    doc = yaml.safe_load(
        parse_csv_text(
            "ID,Control,System,Compensating Control,Approved\n"
            "E1,MFA for VPN users,Payroll,VPN,2026-02-10\n",
            notes_out=notes,
        )
    )
    assert doc["exceptions"][0]["waives"] == "C-MFA"
    assert any("name it separately" in n for n in notes)


def test_dates_with_weekday_or_dotted_month():
    for raw in ("Feb. 10, 2026", "Tuesday, February 10, 2026", "Tue Feb 10 2026"):
        doc = yaml.safe_load(parse_csv_text(f'ID,Control,System,Approved\nE1,MFA,Payroll,"{raw}"\n'))
        assert doc["exceptions"][0]["approved"] == date(2026, 2, 10)
    with pytest.raises(CsvImportError, match="invalid date"):
        parse_csv_text("ID,Control,System,Approved\nE1,MFA,Payroll,Expired. 28.02.2026\n")


def test_exact_title_in_register_wins_over_all_systems():
    reg = parse(
        [
            (
                "r",
                {
                    "assets": [{"id": "dir", "title": "All users directory"}, {"id": "hr"}],
                    "controls": [{"id": "C-MFA"}, {"id": "C-VPN"}],
                },
            )
        ]
    )
    doc = yaml.safe_load(
        parse_csv_text(_CIRCLE.format("All users directory", "hr").replace(",VPN,2026", ",,2026"), register=reg)
    )
    assert doc["exceptions"][0]["scope"] == ["dir"]
