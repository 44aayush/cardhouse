"""CSV import for cardhouse exception registers."""

from __future__ import annotations

from collections.abc import Mapping
import csv
from datetime import date
import io
from pathlib import Path
import re
from typing import Any

import yaml

from cardhouse.model import RegisterError, _is_valid_id, parse_expr

FIELDS: tuple[str, ...] = (
    "id",
    "title",
    "waives",
    "scope",
    "compensated_by",
    "owner",
    "approver",
    "approved",
    "expires",
    "closed",
    "ticket",
)

REQUIRED_FIELDS: frozenset[str] = frozenset({"id", "waives", "scope", "approved"})

# Case-insensitive default column aliases for spreadsheet exports.
DEFAULT_ALIASES: dict[str, tuple[str, ...]] = {
    "id": ("id", "exception id", "exc id", "reference", "ref"),
    "title": ("title", "summary", "description", "reason", "name", "exception"),
    "waives": (
        "waives",
        "control",
        "controls",
        "waived control",
        "waived controls",
        "control id",
    ),
    "scope": ("scope", "asset", "assets", "system", "systems", "target", "targets"),
    "compensated_by": (
        "compensated by",
        "compensating control",
        "compensating controls",
        "compensating measures",
        "mitigating control",
        "compensation",
        "mitigation",
        "safeguard",
    ),
    "owner": ("owner", "risk owner", "system owner", "team"),
    "approver": ("approver", "approved by", "signed by"),
    "approved": ("approved", "approved on", "approval date", "approved date", "start date"),
    "expires": (
        "expires",
        "expiry",
        "expiry date",
        "expiration",
        "expiration date",
        "expires on",
        "end date",
        "valid until",
        "valid to",
    ),
    "closed": ("closed", "closed on", "closed date", "remediated", "remediated on"),
    "ticket": ("ticket", "ticket id", "jira", "issue", "change", "request"),
}

_NO_COMPENSATION_VALUES: frozenset[str] = frozenset(
    {"", "none", "n/a", "na", "-", "\u2014", "nil"}
)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_LIST_SPLIT_RE = re.compile(r"[;,\r\n]+")


class CsvImportError(Exception):
    """Raised when importing a CSV file fails with one or more problems."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("\n".join(self.problems))


def _normalize_header(name: str) -> str:
    return " ".join(name.replace("_", " ").split()).lower()


def _sniff_delimiter(text: str) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    sample = "\n".join(lines[:10])
    if len(lines) >= 2:
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
            if dialect.delimiter in (",", ";", "\t"):
                return dialect.delimiter
        except csv.Error:
            pass

    header_line = lines[0] if lines else ""
    in_quotes = False
    counts = {",": 0, ";": 0, "\t": 0}
    for ch in header_line:
        if ch == '"':
            in_quotes = not in_quotes
        elif not in_quotes and ch in counts:
            counts[ch] += 1
    best = max((",", ";", "\t"), key=lambda d: counts[d])
    return best if counts[best] > 0 else ","


def parse_map_arg(spec: str) -> tuple[str, str]:
    """Parse a CLI --map field=Column argument."""
    if "=" not in spec:
        raise CsvImportError([f"invalid --map {spec!r}: expected field=Column"])
    field, column = spec.split("=", 1)
    field = field.strip()
    column = column.strip()
    if field not in FIELDS:
        raise CsvImportError(
            [f"unknown field {field!r} in --map {spec!r} (expected one of {', '.join(FIELDS)})"]
        )
    if not column:
        raise CsvImportError([f"empty column name in --map {spec!r}"])
    return field, column


def _resolve_columns(
    headers: list[str],
    column_map: Mapping[str, str] | None,
    problems: list[str],
) -> tuple[dict[str, tuple[int, str]], list[str]]:
    """Map register fields to (column_index, header_name) and list ignored columns."""
    resolved: dict[str, tuple[int, str]] = {}
    used_indices: dict[int, str] = {}
    overrides = dict(column_map or {})

    for field in overrides:
        if field not in FIELDS:
            problems.append(f"unknown field {field!r} in column mapping")

    # Apply explicit --map overrides first.
    for field, target_col in overrides.items():
        if field not in FIELDS:
            continue
        exact_matches = [i for i, h in enumerate(headers) if h.strip() == target_col.strip()]
        if not exact_matches:
            norm_target = _normalize_header(target_col)
            exact_matches = [
                i for i, h in enumerate(headers) if _normalize_header(h) == norm_target
            ]
        if not exact_matches:
            problems.append(f"mapped column {target_col!r} for field {field!r} not found in header")
            continue
        if len(exact_matches) > 1:
            cols = ", ".join(repr(headers[i]) for i in exact_matches)
            problems.append(f"multiple columns match {target_col!r} for field {field!r}: {cols}")
            continue
        exact_idx = exact_matches[0]
        if exact_idx in used_indices:
            problems.append(
                f"column {headers[exact_idx]!r} is mapped to both {used_indices[exact_idx]!r} and {field!r}"
            )
            continue
        resolved[field] = (exact_idx, headers[exact_idx])
        used_indices[exact_idx] = field

    # Match remaining fields using documented default aliases.
    ambiguous_fields: set[str] = set()
    for field in FIELDS:
        if field in resolved or field in overrides:
            continue
        aliases = DEFAULT_ALIASES[field]
        matches = [
            (idx, header)
            for idx, header in enumerate(headers)
            if idx not in used_indices and _normalize_header(header) in aliases
        ]
        if len(matches) > 1:
            cols = ", ".join(repr(h) for _, h in matches)
            problems.append(
                f"multiple columns match field {field!r}: {cols}; use --map {field}=Column"
            )
            ambiguous_fields.add(field)
        elif len(matches) == 1:
            idx, header = matches[0]
            resolved[field] = (idx, header)
            used_indices[idx] = field

    for req in sorted(REQUIRED_FIELDS):
        if req not in resolved and req not in overrides and req not in ambiguous_fields:
            problems.append(f"missing required column for field {req!r}")

    ignored = [header for idx, header in enumerate(headers) if idx not in used_indices]
    return resolved, ignored


def _parse_iso_date(raw: str, row_num: int, col_name: str, problems: list[str]) -> date | None:
    val = raw.strip()
    if not _ISO_DATE_RE.match(val):
        problems.append(
            f"row {row_num}, column {col_name!r}: invalid date {val!r}, expected YYYY-MM-DD"
        )
        return None
    try:
        return date.fromisoformat(val)
    except ValueError as exc:
        problems.append(f"row {row_num}, column {col_name!r}: invalid date {val!r}: {exc}")
        return None


def _split_list(raw: str) -> list[str]:
    return [part.strip() for part in _LIST_SPLIT_RE.split(raw) if part.strip()]


def parse_csv_text(
    text: str,
    *,
    source: str = "<csv>",
    column_map: Mapping[str, str] | None = None,
    mapping_out: dict[str, str] | None = None,
    ignored_out: list[str] | None = None,
) -> str:
    """Parse CSV text into a cardhouse exceptions-only YAML document string."""
    stripped = text.lstrip("\ufeff")
    if not stripped.strip():
        raise CsvImportError([f"{source}: CSV file is empty"])

    try:
        delimiter = _sniff_delimiter(stripped)
        reader = csv.reader(io.StringIO(stripped), delimiter=delimiter)
        rows = list(reader)
    except csv.Error as exc:
        raise CsvImportError([f"{source}: {exc}"]) from exc

    if not rows or not any(cell.strip() for cell in rows[0]):
        raise CsvImportError([f"{source}: missing CSV header row"])

    headers = [h.strip() for h in rows[0]]
    problems: list[str] = []
    col_map, ignored_cols = _resolve_columns(headers, column_map, problems)
    if mapping_out is not None:
        mapping_out.clear()
        for field, (_, header) in col_map.items():
            mapping_out[field] = header
    if ignored_out is not None:
        ignored_out.clear()
        ignored_out.extend(ignored_cols)

    records: list[dict[str, Any]] = []
    seen_ids: dict[str, int] = {}

    def _cell(row: list[str], field: str) -> tuple[str, str] | None:
        if field not in col_map:
            return None
        idx, col_name = col_map[field]
        val = row[idx].strip() if idx < len(row) else ""
        return val, col_name

    for row_num, row in enumerate(rows[1:], start=2):
        if not row or not any(cell.strip() for cell in row):
            continue
        if len(row) != len(headers):
            problems.append(
                f"row {row_num}: expected {len(headers)} cells to match header, got {len(row)}"
            )
            continue

        row_ok = True

        # id (required)
        exc_id = ""
        id_cell = _cell(row, "id")
        if id_cell is not None:
            raw_id, id_col = id_cell
            if not raw_id:
                problems.append(f"row {row_num}, column {id_col!r}: missing required value")
                row_ok = False
            elif not _is_valid_id(raw_id):
                problems.append(
                    f"row {row_num}, column {id_col!r}: invalid exception id {raw_id!r}"
                )
                row_ok = False
            elif raw_id in seen_ids:
                problems.append(
                    f"row {row_num}, column {id_col!r}: duplicate exception id {raw_id!r} "
                    f"(first seen on row {seen_ids[raw_id]})"
                )
                row_ok = False
            else:
                exc_id = raw_id
                seen_ids[exc_id] = row_num
        else:
            row_ok = False

        # waives (required)
        waives: list[str] = []
        waives_cell = _cell(row, "waives")
        if waives_cell is not None:
            raw_w, w_col = waives_cell
            items = _split_list(raw_w)
            if not items:
                problems.append(f"row {row_num}, column {w_col!r}: missing required value")
                row_ok = False
            else:
                for item in items:
                    if not _is_valid_id(item):
                        problems.append(
                            f"row {row_num}, column {w_col!r}: invalid control id {item!r}"
                        )
                        row_ok = False
                    else:
                        waives.append(item)
        else:
            row_ok = False

        # scope (required)
        scope: list[str] = []
        scope_cell = _cell(row, "scope")
        if scope_cell is not None:
            raw_s, s_col = scope_cell
            items = _split_list(raw_s)
            if not items:
                problems.append(f"row {row_num}, column {s_col!r}: missing required value")
                row_ok = False
            else:
                for item in items:
                    if item != "*" and not _is_valid_id(item):
                        problems.append(
                            f"row {row_num}, column {s_col!r}: invalid asset or group {item!r}"
                        )
                        row_ok = False
                    else:
                        scope.append(item)
        else:
            row_ok = False

        # compensated_by (optional)
        comp_out: str | list[str] | None = None
        comp_cell = _cell(row, "compensated_by")
        if comp_cell is not None:
            raw_c, c_col = comp_cell
            if raw_c.lower() not in _NO_COMPENSATION_VALUES:
                c_items = _split_list(raw_c)
                valid_c: list[str] = []
                for item in c_items:
                    if item.lower() in _NO_COMPENSATION_VALUES:
                        continue
                    try:
                        parse_expr(item, _ctx=f"row {row_num}, column {c_col!r}")
                    except RegisterError as exc:
                        problems.extend(exc.problems)
                        row_ok = False
                    else:
                        valid_c.append(item)
                if len(valid_c) == 1:
                    comp_out = valid_c[0]
                elif len(valid_c) > 1:
                    comp_out = valid_c

        # approved (required)
        approved: date | None = None
        app_cell = _cell(row, "approved")
        if app_cell is not None:
            raw_app, app_col = app_cell
            if not raw_app:
                problems.append(f"row {row_num}, column {app_col!r}: missing required value")
                row_ok = False
            else:
                approved = _parse_iso_date(raw_app, row_num, app_col, problems)
                if approved is None:
                    row_ok = False
        else:
            row_ok = False

        # expires (optional)
        expires: date | None = None
        exp_cell = _cell(row, "expires")
        if exp_cell is not None:
            raw_exp, exp_col = exp_cell
            if raw_exp:
                expires = _parse_iso_date(raw_exp, row_num, exp_col, problems)
                if expires is None:
                    row_ok = False
                elif approved is not None and expires < approved:
                    problems.append(
                        f"row {row_num}, column {exp_col!r}: expires ({expires}) is before approved ({approved})"
                    )
                    row_ok = False

        # closed (optional)
        closed: date | None = None
        closed_cell = _cell(row, "closed")
        if closed_cell is not None:
            raw_closed, closed_col = closed_cell
            if raw_closed:
                closed = _parse_iso_date(raw_closed, row_num, closed_col, problems)
                if closed is None:
                    row_ok = False
                elif approved is not None and closed < approved:
                    problems.append(
                        f"row {row_num}, column {closed_col!r}: closed ({closed}) is before approved ({approved})"
                    )
                    row_ok = False

        if not row_ok:
            continue

        entry: dict[str, Any] = {"id": exc_id}
        title_cell = _cell(row, "title")
        if title_cell is not None and title_cell[0]:
            entry["title"] = title_cell[0]
        entry["waives"] = waives[0] if len(waives) == 1 else waives
        entry["scope"] = scope
        if comp_out is not None:
            entry["compensated_by"] = comp_out
        for opt in ("owner", "approver"):
            c = _cell(row, opt)
            if c is not None and c[0]:
                entry[opt] = c[0]
        assert approved is not None
        entry["approved"] = approved
        if expires is not None:
            entry["expires"] = expires
        if closed is not None:
            entry["closed"] = closed
        ticket_cell = _cell(row, "ticket")
        if ticket_cell is not None and ticket_cell[0]:
            entry["ticket"] = ticket_cell[0]

        records.append(entry)

    if problems:
        raise CsvImportError(problems)

    doc = {"version": 1, "exceptions": records}
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def import_csv(
    path: str | Path,
    column_map: Mapping[str, str] | None = None,
    *,
    mapping_out: dict[str, str] | None = None,
    ignored_out: list[str] | None = None,
) -> str:
    """Read a UTF-8 CSV file (with or without BOM) and return exceptions YAML."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise CsvImportError([f"{p}: {exc}"]) from exc
    return parse_csv_text(
        text,
        source=str(p),
        column_map=column_map,
        mapping_out=mapping_out,
        ignored_out=ignored_out,
    )
