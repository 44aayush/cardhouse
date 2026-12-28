from datetime import date
from pathlib import Path
import pytest

from cardhouse.csvimport import CsvImportError, import_csv, parse_csv_text, parse_map_arg
from cardhouse.model import load_exceptions, parse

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

    yaml_text = import_csv(csv_path)
    assert "version: 1" in yaml_text

    out_yaml = tmp_path / "exceptions.yaml"
    out_yaml.write_text(yaml_text, encoding="utf-8")
    loaded = load_exceptions(out_yaml, BASE_REG)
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

    # Row with different number of cells than header -> error with row number
    short_row = (
        "id,waives,scope,approved,owner\n"
        "EX-1,C-MFA,payroll-db,2026-01-01\n"
    )
    with pytest.raises(CsvImportError) as info_short:
        parse_csv_text(short_row)
    assert "row 2" in str(info_short.value)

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
