"""Command-line interface for cardhouse."""

from __future__ import annotations

import argparse
import csv
from datetime import date, datetime
from importlib.metadata import PackageNotFoundError, version as pkg_version
import os
from pathlib import Path
import re
import sys
from typing import NoReturn

import yaml

from cardhouse.csvimport import CsvImportError, import_csv, parse_map_arg
from cardhouse.findings import LEVEL_ORDER, Analysis, analyse
from cardhouse.model import RegisterError, _walk_register_dir, load, load_exceptions
from cardhouse.report import (
    _sanitize_text,
    render_comparison,
    render_explain,
    render_html,
    render_json,
    render_markdown,
    render_text,
)
from cardhouse.timeline import compare

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

try:
    __version__ = pkg_version("cardhouse")
except PackageNotFoundError:
    __version__ = "0.1.0"


class _UsageError(Exception):
    """Raised when CLI arguments are invalid."""


class _CardhouseParser(argparse.ArgumentParser):
    """ArgumentParser that reports usage errors cleanly without exiting."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _err(message: str) -> None:
    cleaned = _sanitize_text(message)
    try:
        sys.stderr.write(f"cardhouse: {cleaned}\n")
    except OSError:
        pass


def _err_many(messages: list[str]) -> None:
    for msg in messages:
        _err(msg)


def _parse_as_of(raw: str | None) -> date:
    if raw is None:
        return date.today()
    if not _ISO_DATE_RE.match(raw):
        try:
            datetime.fromisoformat(raw)
        except ValueError:
            raise ValueError(f"invalid --as-of date {raw!r}, expected YYYY-MM-DD") from None
        raise ValueError(f"invalid --as-of date {raw!r}, expected YYYY-MM-DD")
    try:
        return date.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"invalid --as-of date {raw!r}: {exc}") from exc


def _parse_horizon(raw: int) -> int:
    if raw < 0 or raw > 3650:
        raise ValueError(f"--horizon must be between 0 and 3650, got {raw}")
    return raw


def _collect_input_files(paths: list[str | Path]) -> list[Path]:
    collected: list[Path] = []
    for raw in paths:
        p = Path(raw)
        collected.append(p)
        if p.is_dir():
            collected.extend(_walk_register_dir(p))
    return collected


def _path_inside_register_dir(out: Path, input_dir: Path) -> bool:
    if out.suffix.lower() not in {".yaml", ".yml", ".json"}:
        return False
    try:
        dir_resolved = input_dir.resolve()
        out_resolved = out.resolve()
        rel = out_resolved.relative_to(dir_resolved)
    except (OSError, ValueError):
        return False
    if not rel.parts or any(part.startswith(".") for part in rel.parts):
        return False
    cur = input_dir
    for part in rel.parts[:-1]:
        cur = cur / part
        try:
            if cur.is_symlink() and cur.is_dir():
                return False
        except OSError:
            return False
    return True


def _check_output_not_input(output_path: str | None, input_paths: list[str | Path]) -> None:
    if output_path is None:
        return
    out = Path(output_path)
    out_resolved = out.resolve()
    for inp in _collect_input_files(input_paths):
        try:
            inp_resolved = inp.resolve()
        except OSError:
            inp_resolved = inp
        same = out_resolved == inp_resolved
        if not same and out.exists() and inp.exists():
            try:
                same = os.path.samefile(out, inp)
            except OSError:
                same = False
        if same:
            raise ValueError(f"refusing to overwrite input file {output_path}")
    for raw in input_paths:
        p = Path(raw)
        if p.is_dir() and _path_inside_register_dir(out, p):
            raise ValueError(f"refusing to write register output inside input directory {raw}")


def _write_output(content: str, output_path: str | None) -> None:
    if output_path is None:
        try:
            sys.stdout.write(content)
            sys.stdout.flush()
        except OSError:
            # Otherwise Python tries again while exiting and replaces our exit code.
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            except (OSError, ValueError, AttributeError):
                pass
            raise
        return
    Path(output_path).write_text(content, encoding="utf-8")


def _render_analysis(analysis: Analysis, register: object, fmt: str) -> str:
    from cardhouse.model import Register

    assert isinstance(register, Register)
    if fmt == "text":
        return render_text(analysis, register)
    if fmt == "markdown":
        return render_markdown(analysis, register)
    if fmt == "html":
        return render_html(analysis, register)
    if fmt == "json":
        return render_json(analysis, register)
    raise ValueError(f"unsupported format {fmt!r}")


def _exit_code_for_findings(analysis: Analysis, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    threshold = LEVEL_ORDER[fail_on]
    return 1 if any(LEVEL_ORDER[f.level] <= threshold for f in analysis.findings) else 0


def _build_parser() -> _CardhouseParser:
    parser = _CardhouseParser(
        prog="cardhouse",
        description="Find security exceptions whose compensating controls have been waived.",
    )
    parser.add_argument("--version", action="version", version=f"cardhouse {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # demo
    p_demo = sub.add_parser("demo", help="Run the bundled council example as of 2026-12-28.")
    p_demo.add_argument("--propose", action="store_true", help="Run the council proposal demo.")
    p_demo.add_argument(
        "--format",
        choices=("text", "markdown", "html", "json"),
        default="text",
        help="Output format.",
    )
    p_demo.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE (UTF-8).")

    # check
    p_check = sub.add_parser("check", help="Check a register for broken safeguards and findings.")
    p_check.add_argument("paths", nargs="+", metavar="PATH", help="Register files or directories.")
    p_check.add_argument("--as-of", metavar="DATE", help="Evaluation date YYYY-MM-DD (default: today).")
    p_check.add_argument(
        "--horizon",
        type=int,
        default=365,
        metavar="DAYS",
        help="Days ahead to evaluate (0..3650, default: 365).",
    )
    p_check.add_argument(
        "--assume-lapse",
        action="store_true",
        help="Assume future-expiring exceptions stay open past expiry.",
    )
    p_check.add_argument(
        "--format",
        choices=("text", "markdown", "html", "json"),
        default="text",
        help="Output format.",
    )
    p_check.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE (UTF-8).")
    p_check.add_argument(
        "--fail-on",
        choices=("error", "warning", "note", "never"),
        default="error",
        help="Minimum finding level that causes exit code 1 (default: error).",
    )

    # propose
    p_propose = sub.add_parser("propose", help="Test adding proposed exceptions to a register.")
    p_propose.add_argument("paths", nargs="+", metavar="PATH", help="Register files or directories.")
    p_propose.add_argument("--add", required=True, metavar="FILE", help="Exceptions YAML/JSON file to add.")
    p_propose.add_argument("--as-of", metavar="DATE", help="Evaluation date YYYY-MM-DD (default: today).")
    p_propose.add_argument(
        "--horizon",
        type=int,
        default=365,
        metavar="DAYS",
        help="Days ahead to evaluate (0..3650, default: 365).",
    )
    p_propose.add_argument(
        "--assume-lapse",
        action="store_true",
        help="Assume future-expiring exceptions stay open past expiry.",
    )
    p_propose.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format.",
    )
    p_propose.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE (UTF-8).")

    # diff
    p_diff = sub.add_parser("diff", help="Compare two versions of a register.")
    p_diff.add_argument("old", metavar="OLD", help="Old register file or directory.")
    p_diff.add_argument("new", metavar="NEW", help="New register file or directory.")
    p_diff.add_argument("--as-of", metavar="DATE", help="Evaluation date YYYY-MM-DD (default: today).")
    p_diff.add_argument(
        "--horizon",
        type=int,
        default=365,
        metavar="DAYS",
        help="Days ahead to evaluate (0..3650, default: 365).",
    )
    p_diff.add_argument(
        "--assume-lapse",
        action="store_true",
        help="Assume future-expiring exceptions stay open past expiry.",
    )
    p_diff.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format.",
    )
    p_diff.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE (UTF-8).")

    # explain
    p_explain = sub.add_parser(
        "explain", help="Explain everything known about an exception, control, or objective."
    )
    p_explain.add_argument("id", metavar="ID", help="Id of an exception, control or objective.")
    p_explain.add_argument("paths", nargs="+", metavar="PATH", help="Register file(s) or directory(ies).")
    p_explain.add_argument("--as-of", metavar="DATE", help="Evaluation date YYYY-MM-DD (default: today).")
    p_explain.add_argument(
        "--horizon",
        type=int,
        default=365,
        metavar="DAYS",
        help="Days ahead to evaluate (0..3650, default: 365).",
    )
    p_explain.add_argument(
        "--assume-lapse",
        action="store_true",
        help="Assume future-expiring exceptions stay open past expiry.",
    )
    p_explain.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE (UTF-8).")

    # import-csv
    p_csv = sub.add_parser(
        "import-csv", help="Convert a CSV export into a draft register or exceptions YAML."
    )
    p_csv.add_argument("file", metavar="FILE", help="Input CSV file.")
    p_csv.add_argument(
        "--register",
        action="append",
        default=[],
        metavar="PATH",
        help="Existing register file or directory to match ids against (repeatable).",
    )
    p_csv.add_argument(
        "--dates",
        choices=("dmy", "mdy"),
        default=None,
        help="Day/month order for numeric dates when ambiguous (dmy or mdy).",
    )
    p_csv.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="field=Column",
        help="Map a cardhouse field to a CSV column name.",
    )
    p_csv.add_argument("-o", "--output", metavar="FILE", help="Write output YAML to FILE (UTF-8).")
    p_csv.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing output file.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning process exit code (0, 1, or 2)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        _err(str(exc))
        return 2
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 0
    except BrokenPipeError:
        _err("broken pipe")
        return 2

    try:
        if args.command == "demo":
            examples_dir = Path(__file__).resolve().parent / "examples"
            council_path = examples_dir / "council.yaml"
            proposal_path = examples_dir / "council-proposal.yaml"
            demo_as_of = date(2026, 12, 28)
            demo_horizon = 365

            if args.propose:
                if args.format == "html":
                    _err("--format html is not supported with --propose")
                    return 2
                _check_output_not_input(args.output, [council_path, proposal_path])
                before = load([council_path])
                extra = load_exceptions(proposal_path, before)
                after = before.with_exceptions(extra)
                cmp = compare(before, after, demo_as_of, demo_horizon, assume_lapse=False)
                out_text = render_comparison(
                    cmp, before, after, demo_as_of, demo_horizon, args.format
                )
                _write_output(out_text, args.output)
                return 0

            _check_output_not_input(args.output, [council_path])
            reg = load([council_path])
            analysis = analyse(reg, demo_as_of, demo_horizon, assume_lapse=False)
            out_text = _render_analysis(analysis, reg, args.format)
            _write_output(out_text, args.output)
            return 0

        if args.command == "check":
            as_of = _parse_as_of(args.as_of)
            horizon = _parse_horizon(args.horizon)
            _check_output_not_input(args.output, args.paths)
            reg = load(args.paths)
            analysis = analyse(reg, as_of, horizon, assume_lapse=args.assume_lapse)
            out_text = _render_analysis(analysis, reg, args.format)
            _write_output(out_text, args.output)
            return _exit_code_for_findings(analysis, args.fail_on)

        if args.command == "propose":
            as_of = _parse_as_of(args.as_of)
            horizon = _parse_horizon(args.horizon)
            _check_output_not_input(args.output, [*args.paths, args.add])
            before = load(args.paths)
            extra = load_exceptions(args.add, before)
            after = before.with_exceptions(extra)
            cmp = compare(before, after, as_of, horizon, assume_lapse=args.assume_lapse)
            out_text = render_comparison(cmp, before, after, as_of, horizon, args.format)
            _write_output(out_text, args.output)
            return 1 if cmp.bad else 0

        if args.command == "diff":
            as_of = _parse_as_of(args.as_of)
            horizon = _parse_horizon(args.horizon)
            _check_output_not_input(args.output, [args.old, args.new])
            before = load([args.old])
            after = load([args.new])
            cmp = compare(before, after, as_of, horizon, assume_lapse=args.assume_lapse)
            out_text = render_comparison(cmp, before, after, as_of, horizon, args.format)
            _write_output(out_text, args.output)
            return 1 if cmp.bad else 0

        if args.command == "explain":
            paths = args.paths
            as_of = _parse_as_of(args.as_of)
            horizon = _parse_horizon(args.horizon)
            _check_output_not_input(args.output, paths)
            reg = load(paths)
            analysis = analyse(reg, as_of, horizon, assume_lapse=args.assume_lapse)
            out_text = render_explain(analysis, reg, args.id)
            _write_output(out_text, args.output)
            return 0

        if args.command == "import-csv":
            _check_output_not_input(args.output, [args.file, *args.register])
            if args.output is not None and Path(args.output).exists() and not args.force:
                _err(f"refusing to overwrite existing file {args.output} (use --force to overwrite)")
                return 2
            col_map: dict[str, str] = {}
            map_problems: list[str] = []
            for spec in args.map:
                try:
                    field, column = parse_map_arg(spec)
                except CsvImportError as exc:
                    map_problems.extend(exc.problems)
                else:
                    col_map[field] = column
            if map_problems:
                _err_many(map_problems)
                return 2
            reg = load(args.register) if args.register else None
            used_map: dict[str, str] = {}
            ignored_cols: list[str] = []
            notes: list[str] = []
            yaml_out = import_csv(
                args.file,
                column_map=col_map,
                mapping_out=used_map,
                ignored_out=ignored_cols,
                register=reg,
                date_order=args.dates,
                notes_out=notes,
            )
            _write_output(yaml_out, args.output)
            for field, column in used_map.items():
                _err(f"mapped {field} <- {column!r}")
            for column in ignored_cols:
                _err(f"ignored column {column!r}")
            lookalike_shown = 0
            lookalike_skipped = 0
            for note in notes:
                if note.endswith("if they are one, use one name in the spreadsheet"):
                    if lookalike_shown < 10:
                        _err(f"note: {note}")
                        lookalike_shown += 1
                    else:
                        lookalike_skipped += 1
                else:
                    _err(f"note: {note}")
            if lookalike_skipped:
                _err(f"note: and {lookalike_skipped} more look-alike name pairs")
            parsed_doc = yaml.safe_load(yaml_out) or {}
            n_excs = len(parsed_doc.get("exceptions") or ())
            if reg is None:
                n_assets = len(parsed_doc.get("assets") or ())
                n_ctrls = len(parsed_doc.get("controls") or ())
                n_objs = len(parsed_doc.get("objectives") or ())
                sys_w = "system" if n_assets == 1 else "systems"
                ctrl_w = "control" if n_ctrls == 1 else "controls"
                obj_w = "protection" if n_objs == 1 else "protections"
                exc_w = "exception" if n_excs == 1 else "exceptions"
                _err(
                    f"drafted {n_assets} {sys_w}, {n_ctrls} {ctrl_w}, "
                    f"{n_objs} {obj_w} from {n_excs} {exc_w}"
                )
                if args.output is not None:
                    _err(f"next: cardhouse check {args.output}")
            else:
                exc_w = "exception" if n_excs == 1 else "exceptions"
                _err(f"imported {n_excs} {exc_w}")
            return 0

        _err(f"unknown command {args.command!r}")
        return 2

    except RegisterError as exc:
        _err_many(exc.problems)
        return 2
    except CsvImportError as exc:
        _err_many(exc.problems)
        return 2
    except BrokenPipeError:
        _err("broken pipe")
        return 2
    except (OSError, UnicodeError, ValueError, KeyError, RecursionError, csv.Error, MemoryError) as exc:
        _err(str(exc) or type(exc).__name__)
        return 2
