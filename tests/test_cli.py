from pathlib import Path
import sys

from cardhouse.cli import main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "src" / "cardhouse" / "examples"


def test_cli_demo_and_version(capsys):
    rc_ver = main(["--version"])
    assert rc_ver == 0
    assert "cardhouse" in capsys.readouterr().out

    rc_demo = main(["demo"])
    assert rc_demo == 0
    out = capsys.readouterr().out
    assert "2 of 9 protections are gone" in out

    rc_prop = main(["demo", "--propose"])
    assert rc_prop == 0
    prop_out = capsys.readouterr().out
    assert "EX-125" in prop_out
    assert "2027-01-05" in prop_out

    # demo --propose --format html is invalid
    rc_bad = main(["demo", "--propose", "--format", "html"])
    assert rc_bad == 2
    assert "cardhouse:" in capsys.readouterr().err


def test_cli_check_fail_on_levels(tmp_path, capsys):
    # Register with only a note (CH008)
    note_reg = tmp_path / "note.yaml"
    note_reg.write_text(
        """
version: 1
assets: [{id: a1}]
controls: [{id: C1}, {id: C2}, {id: C3}]
objectives: [{id: O1, applies_to: [a1], requires: C3}]
exceptions:
  - {id: EX1, waives: C1, scope: [a1], compensated_by: C2, approved: 2026-01-01}
""",
        encoding="utf-8",
    )
    assert main(["check", str(note_reg), "--as-of", "2026-06-01", "--fail-on", "error"]) == 0
    assert main(["check", str(note_reg), "--as-of", "2026-06-01", "--fail-on", "warning"]) == 0
    assert main(["check", str(note_reg), "--as-of", "2026-06-01", "--fail-on", "note"]) == 1
    assert main(["check", str(note_reg), "--as-of", "2026-06-01", "--fail-on", "never"]) == 0
    capsys.readouterr()

    # Register with a warning (CH005) and no errors
    warn_reg = tmp_path / "warn.yaml"
    warn_reg.write_text(
        """
version: 1
assets: [{id: a1}]
controls: [{id: C1}, {id: C2}]
objectives: [{id: O1, applies_to: [a1], requires: C1}]
exceptions:
  - {id: EX1, waives: C1, scope: [a1], compensated_by: C2, approved: 2026-01-01, expires: 2026-03-01}
""",
        encoding="utf-8",
    )
    assert main(["check", str(warn_reg), "--as-of", "2026-06-01", "--fail-on", "error"]) == 0
    assert main(["check", str(warn_reg), "--as-of", "2026-06-01", "--fail-on", "warning"]) == 1
    assert main(["check", str(warn_reg), "--as-of", "2026-06-01", "--fail-on", "note"]) == 1
    assert main(["check", str(warn_reg), "--as-of", "2026-06-01", "--fail-on", "never"]) == 0
    capsys.readouterr()

    # Council register has errors -> fail-on error exits 1
    council = str(EXAMPLES_DIR / "council.yaml")
    assert main(["check", council, "--as-of", "2026-12-28", "--fail-on", "error"]) == 1
    assert main(["check", council, "--as-of", "2026-12-28", "--fail-on", "never"]) == 0


def test_cli_propose_diff_explain_and_import_csv(tmp_path, capsys):
    council = str(EXAMPLES_DIR / "council.yaml")
    proposal = str(EXAMPLES_DIR / "council-proposal.yaml")

    # Propose EX-125 -> exits 1
    rc = main(["propose", council, "--add", proposal, "--as-of", "2026-12-28"])
    assert rc == 1
    assert "EX-125" in capsys.readouterr().out

    # Diff two directories
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()
    (old_dir / "reg.yaml").write_text((EXAMPLES_DIR / "council.yaml").read_text(), encoding="utf-8")
    (new_dir / "reg.yaml").write_text((EXAMPLES_DIR / "council.yaml").read_text(), encoding="utf-8")
    (new_dir / "prop.yaml").write_text((EXAMPLES_DIR / "council-proposal.yaml").read_text(), encoding="utf-8")
    assert main(["diff", str(old_dir), str(new_dir), "--as-of", "2026-12-28", "--format", "json"]) == 1
    assert '"bad": true' in capsys.readouterr().out

    # Explain valid and unknown IDs
    assert main(["explain", "EX-109", "--as-of", "2026-12-28", council]) == 0
    assert "EX-109" in capsys.readouterr().out
    assert main(["explain", "NOPE-999", council, "--as-of", "2026-12-28"]) == 2
    assert "cardhouse:" in capsys.readouterr().err

    # Import CSV to output file and check stderr note
    csv_file = tmp_path / "export.csv"
    csv_file.write_text(
        "Exception ID,Control,Asset,Compensating control,Approved on\n"
        "EX-200,C-MFA,payroll-db,C-VPN,2026-08-01\n",
        encoding="utf-8",
    )
    out_yaml = tmp_path / "imported.yaml"
    assert main(["import-csv", str(csv_file), "-o", str(out_yaml)]) == 0
    err = capsys.readouterr().err
    assert "cardhouse:" in err
    assert "EX-200" in out_yaml.read_text(encoding="utf-8")


def test_cli_errors_refuse_overwrite_and_broken_pipe(tmp_path, capsys, monkeypatch):
    # Refusing -o over an input file (direct and via directory)
    reg_file = tmp_path / "reg.yaml"
    original = (
        "version: 1\nassets: [{id: a1}]\ncontrols: [{id: C1}]\n"
        "objectives: [{id: O1, applies_to: [a1], requires: C1}]\nexceptions: []\n"
    )
    reg_file.write_text(original, encoding="utf-8")
    assert main(["check", str(reg_file), "--as-of", "2026-06-01", "-o", str(reg_file)]) == 2
    assert "refusing to overwrite input file" in capsys.readouterr().err
    assert reg_file.read_text(encoding="utf-8") == original

    assert main(["check", str(tmp_path), "--as-of", "2026-06-01", "-o", str(reg_file)]) == 2
    assert "refusing to overwrite input file" in capsys.readouterr().err

    # Refusing -o over CSV input
    csv_file = tmp_path / "in.csv"
    csv_file.write_text("id,waives,scope,approved\nEX-1,C1,a1,2026-01-01\n", encoding="utf-8")
    assert main(["import-csv", str(csv_file), "-o", str(csv_file)]) == 2
    assert "refusing to overwrite input file" in capsys.readouterr().err

    # Malformed input file
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("version: 99\nunknown: true\n", encoding="utf-8")
    assert main(["check", str(bad_file)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("cardhouse:")
    assert "Traceback" not in err

    # Invalid --as-of and --horizon
    assert main(["check", str(reg_file), "--as-of", "28-12-2026"]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    assert main(["check", str(reg_file), "--horizon", "9999"]) == 2
    assert "cardhouse:" in capsys.readouterr().err

    # Unwritable output path
    missing_dir_out = tmp_path / "no-such-dir" / "out.txt"
    assert main(["check", str(reg_file), "--as-of", "2026-06-01", "-o", str(missing_dir_out)]) == 2
    assert "cardhouse:" in capsys.readouterr().err

    # Broken pipe on stdout
    class _BrokenStdout:
        def write(self, _s):
            raise BrokenPipeError("broken")

        def flush(self):
            raise BrokenPipeError("broken")

    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    assert main(["check", str(reg_file), "--as-of", "2026-06-01"]) == 2
    assert "cardhouse: broken pipe" in capsys.readouterr().err


def test_cli_recursive_output_guard_stderr_sanitization_and_import_csv_force(tmp_path, capsys, monkeypatch):
    # Item 11: recursive register dir refuses -o with .yaml/.yml/.json inside dir (including subdirs)
    reg_dir = tmp_path / "regdir"
    (reg_dir / "nested").mkdir(parents=True)
    (reg_dir / "nested" / "base.yaml").write_text(
        "version: 1\nassets: [{id: a1}]\ncontrols: [{id: C1}]\nobjectives: [{id: O1, applies_to: [a1], requires: C1}]\n",
        encoding="utf-8",
    )
    prop_file = tmp_path / "prop.yaml"
    prop_file.write_text("version: 1\nexceptions: []\n", encoding="utf-8")

    assert main(["check", str(reg_dir), "--as-of", "2026-06-01", "-o", str(reg_dir / "out.yaml")]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    assert main(["check", str(reg_dir), "--as-of", "2026-06-01", "-o", str(reg_dir / "nested" / "out.json")]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    assert main(["propose", str(reg_dir), "--add", str(prop_file), "-o", str(reg_dir / "new.yml")]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    assert main(["diff", str(reg_dir), str(reg_dir), "-o", str(reg_dir / "diff.yaml")]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    assert main(["explain", "O1", str(reg_dir), "-o", str(reg_dir / "exp.yaml")]) == 2
    assert "cardhouse:" in capsys.readouterr().err
    # Non-register extensions like .txt or .html inside reg_dir are allowed
    assert main(["check", str(reg_dir), "--as-of", "2026-06-01", "-o", str(reg_dir / "report.txt")]) == 0
    capsys.readouterr()

    # Item 14: stderr lines are sanitized and every line starts with "cardhouse: "
    inj_json = tmp_path / "inj.json"
    inj_json.write_text('{"version": 1, "unknown\\n::error::pwned\\u001b[31m": 1}', encoding="utf-8")
    assert main(["check", str(inj_json)]) == 2
    err_lines = capsys.readouterr().err.splitlines()
    assert err_lines
    for line in err_lines:
        assert line.startswith("cardhouse: ")
        assert "\x1b" not in line
        assert not line.lstrip().startswith("::")

    # Item 15: import-csv refuses to overwrite existing -o unless --force, and logs mapping + ignored cols
    csv_file = tmp_path / "data.csv"
    csv_file.write_text(
        "Exception ID,Control,Asset,Approved on,Extra Note,Unused Col\n"
        "EX-1,C1,a1,2026-01-01,hi,ignored\n",
        encoding="utf-8",
    )
    out_file = tmp_path / "out.yaml"
    out_file.write_text("existing-content", encoding="utf-8")
    assert main(["import-csv", str(csv_file), "-o", str(out_file)]) == 2
    assert "--force" in capsys.readouterr().err
    assert out_file.read_text(encoding="utf-8") == "existing-content"

    assert main(["import-csv", str(csv_file), "-o", str(out_file), "--force"]) == 0
    err_csv = capsys.readouterr().err
    assert "mapped id" in err_csv
    assert "ignored column 'Extra Note'" in err_csv
    assert "ignored column 'Unused Col'" in err_csv
    assert "EX-1" in out_file.read_text(encoding="utf-8")

    # Item 13: RecursionError and MemoryError exit 2 cleanly without traceback
    import cardhouse.cli as cli_mod

    def _raise_rec(*_a, **_kw):
        raise RecursionError("deep")

    monkeypatch.setattr(cli_mod, "load", _raise_rec)
    assert main(["check", str(reg_dir)]) == 2
    assert "cardhouse:" in capsys.readouterr().err

    def _raise_mem(*_a, **_kw):
        raise MemoryError()

    monkeypatch.setattr(cli_mod, "load", _raise_mem)
    assert main(["check", str(reg_dir)]) == 2
    assert "cardhouse: MemoryError" in capsys.readouterr().err
