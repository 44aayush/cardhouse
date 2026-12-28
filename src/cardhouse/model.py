"""Data model, YAML/JSON loading, validation, and expressions for cardhouse."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
import json
from pathlib import Path
import re
from typing import Any

import yaml

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_VALID_STATUSES = frozenset({"in_force", "failed", "planned"})
_VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})

_TOP_KEYS = frozenset({"version", "assets", "controls", "objectives", "exceptions"})
_EXC_FILE_KEYS = frozenset({"version", "exceptions"})
_ASSET_KEYS = frozenset({"id", "title", "groups"})
_CONTROL_KEYS = frozenset(
    {"id", "title", "applies_to", "status", "from", "until", "verified", "verify_every_days"}
)
_OBJECTIVE_KEYS = frozenset({"id", "title", "applies_to", "requires", "severity", "refs"})
_EXC_KEYS = frozenset(
    {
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
    }
)


class RegisterError(Exception):
    """Raised when loading or validating a register fails."""

    def __init__(self, problems: Iterable[str]) -> None:
        self.problems: list[str] = list(problems)
        super().__init__("\n".join(self.problems))


@dataclass(frozen=True)
class Ref:
    """Reference to a control, optionally qualified with an explicit asset id."""

    control: str
    asset: str | None = None


@dataclass(frozen=True)
class AtLeast:
    """Monotone threshold expression: true when at least n items hold."""

    n: int
    items: tuple[Expr, ...]


Expr = Ref | AtLeast


@dataclass(frozen=True)
class Asset:
    """A protected system or asset."""

    id: str
    title: str = ""
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class Control:
    """A security control and its applicability and status."""

    id: str
    title: str
    applies_to: frozenset[str]
    status: str = "in_force"
    start: date | None = None
    until: date | None = None
    verified: date | None = None
    verify_every_days: int | None = None


@dataclass(frozen=True)
class Objective:
    """A protection objective required on a set of assets."""

    id: str
    title: str
    assets: tuple[str, ...]
    requires: Expr
    severity: str = "high"
    refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Exc:
    """A security exception (waiver or risk acceptance)."""

    id: str
    title: str
    waives: tuple[str, ...]
    scope: tuple[str, ...]
    compensated_by: Expr | None
    owner: str
    approver: str
    approved: date
    expires: date | None = None
    closed: date | None = None
    ticket: str = ""


@dataclass(frozen=True)
class Register:
    """Validated exception register with assets, controls, objectives, and exceptions."""

    assets: dict[str, Asset]
    controls: dict[str, Control]
    objectives: dict[str, Objective]
    exceptions: dict[str, Exc]

    def with_exceptions(self, extra: Iterable[Exc]) -> Register:
        """Return a new Register with extra exceptions added, rejecting id clashes."""
        problems: list[str] = []
        merged = dict(self.exceptions)
        for exc in extra:
            if exc.id in merged:
                problems.append(f"duplicate exception id {exc.id!r}")
            else:
                merged[exc.id] = exc
        if problems:
            raise RegisterError(problems)
        return Register(
            assets=dict(self.assets),
            controls=dict(self.controls),
            objectives=dict(self.objectives),
            exceptions=merged,
        )


def _is_valid_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) > 0
        and not any(ch.isspace() for ch in value)
        and "@" not in value
        and value != "*"
    )


def _parse_ref_str(raw: str, ctx: str) -> Ref:
    if not raw or any(ch.isspace() for ch in raw):
        raise RegisterError([f"{ctx}: invalid control reference {raw!r}"])
    if "@" in raw:
        parts = raw.split("@")
        if len(parts) != 2 or not _is_valid_id(parts[0]) or not _is_valid_id(parts[1]):
            raise RegisterError([f"{ctx}: invalid control@asset reference {raw!r}"])
        return Ref(control=parts[0], asset=parts[1])
    if not _is_valid_id(raw):
        raise RegisterError([f"{ctx}: invalid control reference {raw!r}"])
    return Ref(control=raw, asset=None)


def parse_expr(raw: object, *, _ctx: str = "expression") -> Expr:
    """Parse a raw YAML/JSON expression into a Ref or AtLeast AST."""
    work: list[tuple[str, Any]] = [("parse", raw)]
    results: list[Expr] = []

    while work:
        op, payload = work.pop()
        if op == "build":
            n, count = payload
            items = tuple(results[-count:])
            del results[-count:]
            results.append(AtLeast(n=n, items=items))
            continue

        node = payload
        if isinstance(node, str):
            results.append(_parse_ref_str(node, _ctx))
        elif isinstance(node, list):
            if not node:
                raise RegisterError([f"{_ctx}: expression list must not be empty"])
            work.append(("build", (len(node), len(node))))
            for child in reversed(node):
                work.append(("parse", child))
        elif isinstance(node, Mapping):
            keys = set(node.keys())
            if keys == {"all"}:
                items = node["all"]
                if not isinstance(items, list) or not items:
                    raise RegisterError([f"{_ctx}: 'all' must be a non-empty list"])
                work.append(("build", (len(items), len(items))))
                for child in reversed(items):
                    work.append(("parse", child))
            elif keys == {"any"}:
                items = node["any"]
                if not isinstance(items, list) or not items:
                    raise RegisterError([f"{_ctx}: 'any' must be a non-empty list"])
                work.append(("build", (1, len(items))))
                for child in reversed(items):
                    work.append(("parse", child))
            elif keys == {"at_least", "of"}:
                n = node["at_least"]
                items = node["of"]
                if not isinstance(items, list) or not items:
                    raise RegisterError([f"{_ctx}: 'of' must be a non-empty list"])
                if not isinstance(n, int) or isinstance(n, bool):
                    raise RegisterError([f"{_ctx}: 'at_least' must be an integer"])
                if n < 1 or n > len(items):
                    raise RegisterError(
                        [f"{_ctx}: 'at_least' ({n}) must be between 1 and {len(items)}"]
                    )
                work.append(("build", (n, len(items))))
                for child in reversed(items):
                    work.append(("parse", child))
            else:
                raise RegisterError([f"{_ctx}: invalid expression mapping keys {sorted(map(str, keys))}"])
        else:
            raise RegisterError([f"{_ctx}: invalid expression type {type(node).__name__}"])

    return results[0]


def refs(expr: Expr) -> Iterator[Ref]:
    """Yield every Ref in expr in left-to-right order."""
    stack: list[Expr] = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, Ref):
            yield node
        else:
            stack.extend(reversed(node.items))


def holds(expr: Expr, asset: str, pred: Callable[[tuple[str, str]], bool]) -> bool:
    """Evaluate expr for asset using pair predicate pred."""
    if isinstance(expr, Ref):
        return bool(pred((expr.control, expr.asset if expr.asset is not None else asset)))
    stack: list[list[Any]] = [[expr, 0, 0]]
    while stack:
        frame = stack[-1]
        node: AtLeast = frame[0]
        idx: int = frame[1]
        cnt: int = frame[2]
        if cnt >= node.n:
            stack.pop()
            if not stack:
                return True
            stack[-1][2] += 1
            continue
        remaining = len(node.items) - idx
        if cnt + remaining < node.n:
            stack.pop()
            if not stack:
                return False
            continue
        child = node.items[idx]
        frame[1] = idx + 1
        if isinstance(child, Ref):
            if pred((child.control, child.asset if child.asset is not None else asset)):
                frame[2] = cnt + 1
        else:
            stack.append([child, 0, 0])
    return False


def render(expr: Expr) -> str:
    """Render an expression into human-readable text."""
    work: list[tuple[str, Any]] = [("visit", expr)]
    results: list[tuple[str, str]] = []

    while work:
        op, payload = work.pop()
        if op == "visit":
            node: Expr = payload
            if isinstance(node, Ref):
                txt = node.control if node.asset is None else f"{node.control}@{node.asset}"
                results.append((txt, "ref"))
            else:
                work.append(("build", (node.n, len(node.items))))
                for child in reversed(node.items):
                    work.append(("visit", child))
        else:
            n, count = payload
            children = results[-count:]
            del results[-count:]
            if count == 1:
                results.append(children[0])
            elif n == count:
                parts = [f"({t})" if k in ("or", "at_least") else t for t, k in children]
                results.append((" and ".join(parts), "and"))
            elif n == 1:
                parts = [f"({t})" if k in ("and", "at_least") else t for t, k in children]
                results.append((" or ".join(parts), "or"))
            else:
                parts = [t for t, _ in children]
                results.append((f"at least {n} of ({', '.join(parts)})", "at_least"))

    return results[0][0]


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader subclass that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"unhashable key {key!r}",
                key_node.start_mark,
            ) from exc
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _load_json_no_dups(text: str) -> object:
    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key {k!r}")
            out[k] = v
        return out

    def _bad_constant(val: str) -> Any:
        raise ValueError(f"invalid JSON constant {val!r}")

    return json.loads(text, object_pairs_hook=_pairs_hook, parse_constant=_bad_constant)


def _read_doc_file(path: Path) -> tuple[object | None, str | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{path}: {exc}"

    try:
        if path.suffix.lower() == ".json":
            data = _load_json_no_dups(text)
        else:
            data = yaml.load(text, Loader=_UniqueKeyLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        return None, f"{path}: {exc}"
    return data, None


def _parse_date(val: object, ctx: str, problems: list[str]) -> date | None:
    if isinstance(val, datetime):
        problems.append(f"{ctx}: expected YYYY-MM-DD date, got datetime {val.isoformat()!r}")
        return None
    if isinstance(val, date):
        return val
    if isinstance(val, str):
        if _ISO_DATE_RE.match(val):
            try:
                return date.fromisoformat(val)
            except ValueError as exc:
                problems.append(f"{ctx}: invalid date {val!r}: {exc}")
                return None
        try:
            datetime.fromisoformat(val)
        except ValueError:
            problems.append(f"{ctx}: invalid date {val!r}, expected YYYY-MM-DD")
            return None
        problems.append(f"{ctx}: expected YYYY-MM-DD date, got datetime {val!r}")
        return None
    problems.append(f"{ctx}: expected date, got {type(val).__name__}")
    return None


def _parse_str(val: object, ctx: str, problems: list[str]) -> str | None:
    if not isinstance(val, str):
        problems.append(f"{ctx}: expected string, got {type(val).__name__}")
        return None
    return val


def _parse_str_list(
    val: object, ctx: str, problems: list[str], *, non_empty: bool = False
) -> list[str] | None:
    if not isinstance(val, list):
        problems.append(f"{ctx}: expected list, got {type(val).__name__}")
        return None
    if non_empty and not val:
        problems.append(f"{ctx}: list must not be empty")
        return None
    out: list[str] = []
    ok = True
    for i, item in enumerate(val):
        if not isinstance(item, str):
            problems.append(f"{ctx}[{i}]: expected string, got {type(item).__name__}")
            ok = False
        else:
            out.append(item)
    return out if ok else None


def _dedup_preserve(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _check_mapping_keys(
    raw: Mapping[Any, Any], allowed: frozenset[str], ctx: str, problems: list[str]
) -> bool:
    ok = True
    for k in raw:
        if not isinstance(k, str):
            problems.append(f"{ctx}: key {k!r} must be a string")
            ok = False
        elif k not in allowed:
            problems.append(f"{ctx}: unknown field {k!r}")
            ok = False
    return ok


def _resolve_targets(
    raw_names: list[str],
    assets: dict[str, Asset],
    groups: dict[str, list[str]],
    ctx: str,
    problems: list[str],
    *,
    allow_wildcard: bool = False,
) -> tuple[str, ...]:
    if allow_wildcard and "*" in raw_names:
        resolved = list(assets.keys())
        for name in raw_names:
            if name != "*" and name not in assets and name not in groups:
                problems.append(f"{ctx}: unknown asset or group {name!r}")
        if not resolved:
            problems.append(f"{ctx}: matches no assets")
        return tuple(resolved)

    resolved_list: list[str] = []
    for name in raw_names:
        if name in assets:
            resolved_list.append(name)
        elif name in groups:
            resolved_list.extend(groups[name])
        else:
            problems.append(f"{ctx}: unknown asset or group {name!r}")
    deduped = _dedup_preserve(resolved_list)
    if not deduped and raw_names:
        # Unknown names already recorded above unless groups were empty
        pass
    return deduped


def _parse_expr_field(
    raw: object,
    controls: dict[str, Control],
    assets: dict[str, Asset],
    ctx: str,
    problems: list[str],
) -> Expr | None:
    try:
        expr = parse_expr(raw, _ctx=ctx)
    except RegisterError as exc:
        problems.extend(exc.problems)
        return None
    for ref in refs(expr):
        if ref.control not in controls:
            problems.append(f"{ctx}: unknown control {ref.control!r}")
        if ref.asset is not None and ref.asset not in assets:
            problems.append(f"{ctx}: unknown asset {ref.asset!r}")
    return expr


def _parse_exception_item(
    item: object,
    idx_ctx: str,
    assets: dict[str, Asset],
    groups: dict[str, list[str]],
    controls: dict[str, Control],
    seen_exc_ids: dict[str, str],
    problems: list[str],
) -> Exc | None:
    if not isinstance(item, Mapping):
        problems.append(f"{idx_ctx}: expected mapping, got {type(item).__name__}")
        return None

    raw_id = item.get("id")
    if "id" not in item:
        problems.append(f"{idx_ctx}: missing required field 'id'")
        exc_id = f"<missing-{idx_ctx}>"
        item_ctx = idx_ctx
    elif not _is_valid_id(raw_id):
        problems.append(f"{idx_ctx}: invalid exception id {raw_id!r}")
        exc_id = f"<invalid-{idx_ctx}>"
        item_ctx = idx_ctx
    else:
        assert isinstance(raw_id, str)
        exc_id = raw_id
        item_ctx = f"{idx_ctx.split(':', 1)[0]} exception {exc_id!r}"
        if exc_id in seen_exc_ids:
            problems.append(f"{item_ctx}: duplicate exception id (already defined in {seen_exc_ids[exc_id]})")
        else:
            seen_exc_ids[exc_id] = idx_ctx.split(":", 1)[0]

    _check_mapping_keys(item, _EXC_KEYS, item_ctx, problems)

    title = ""
    if "title" in item:
        t = _parse_str(item["title"], f"{item_ctx}.title", problems)
        if t is not None:
            title = t

    owner = ""
    if "owner" in item:
        o = _parse_str(item["owner"], f"{item_ctx}.owner", problems)
        if o is not None:
            owner = o

    approver = ""
    if "approver" in item:
        ap = _parse_str(item["approver"], f"{item_ctx}.approver", problems)
        if ap is not None:
            approver = ap

    ticket = ""
    if "ticket" in item:
        tk = _parse_str(item["ticket"], f"{item_ctx}.ticket", problems)
        if tk is not None:
            ticket = tk

    waives_list: list[str] = []
    if "waives" not in item:
        problems.append(f"{item_ctx}: missing required field 'waives'")
    else:
        w_raw = item["waives"]
        if isinstance(w_raw, str):
            waives_list = [w_raw]
        else:
            parsed_w = _parse_str_list(w_raw, f"{item_ctx}.waives", problems, non_empty=True)
            if parsed_w is not None:
                waives_list = parsed_w

    valid_waives: list[str] = []
    for w in waives_list:
        if not _is_valid_id(w):
            problems.append(f"{item_ctx}.waives: invalid control id {w!r}")
        elif w not in controls:
            problems.append(f"{item_ctx}.waives: unknown control {w!r}")
        else:
            valid_waives.append(w)
    waives = _dedup_preserve(valid_waives)

    scope: tuple[str, ...] = ()
    if "scope" not in item:
        problems.append(f"{item_ctx}: missing required field 'scope'")
    else:
        s_raw = _parse_str_list(item["scope"], f"{item_ctx}.scope", problems, non_empty=True)
        if s_raw is not None:
            scope = _resolve_targets(
                s_raw, assets, groups, f"{item_ctx}.scope", problems, allow_wildcard=True
            )

    if waives and scope:
        scope_set = set(scope)
        for ctrl_id in waives:
            if not (controls[ctrl_id].applies_to & scope_set):
                problems.append(
                    f"{item_ctx}: waived control {ctrl_id!r} applies to none of the assets in scope"
                )

    comp: Expr | None = None
    if "compensated_by" in item:
        comp = _parse_expr_field(
            item["compensated_by"], controls, assets, f"{item_ctx}.compensated_by", problems
        )

    approved: date | None = None
    if "approved" not in item:
        problems.append(f"{item_ctx}: missing required field 'approved'")
    else:
        approved = _parse_date(item["approved"], f"{item_ctx}.approved", problems)

    expires: date | None = None
    if "expires" in item:
        expires = _parse_date(item["expires"], f"{item_ctx}.expires", problems)

    closed: date | None = None
    if "closed" in item:
        closed = _parse_date(item["closed"], f"{item_ctx}.closed", problems)

    if approved is not None:
        if expires is not None and expires < approved:
            problems.append(f"{item_ctx}: expires ({expires}) is before approved ({approved})")
        if closed is not None and closed < approved:
            problems.append(f"{item_ctx}: closed ({closed}) is before approved ({approved})")

    if approved is None or not _is_valid_id(raw_id) or not waives or not scope:
        return None

    return Exc(
        id=exc_id,
        title=title,
        waives=waives,
        scope=scope,
        compensated_by=comp,
        owner=owner,
        approver=approver,
        approved=approved,
        expires=expires,
        closed=closed,
        ticket=ticket,
    )


def parse(docs: Sequence[tuple[str, object]]) -> Register:
    """Parse and validate a sequence of (doc_name, raw_data) pairs into a Register."""
    problems: list[str] = []
    valid_docs: list[tuple[str, Mapping[Any, Any]]] = []

    for name, data in docs:
        if not isinstance(data, Mapping):
            problems.append(f"{name}: top-level document must be a mapping, got {type(data).__name__}")
            continue
        _check_mapping_keys(data, _TOP_KEYS, name, problems)
        if "version" in data:
            v = data["version"]
            if not isinstance(v, int) or isinstance(v, bool) or v != 1:
                problems.append(f"{name}.version: version must be integer 1, got {v!r}")
        for section in ("assets", "controls", "objectives", "exceptions"):
            if section in data and not isinstance(data[section], list):
                problems.append(
                    f"{name}.{section}: expected list, got {type(data[section]).__name__}"
                )
        valid_docs.append((name, data))

    # Pass 1: Assets and groups
    assets: dict[str, Asset] = {}
    asset_sources: dict[str, str] = {}
    groups: dict[str, list[str]] = {}

    for name, data in valid_docs:
        raw_assets = data.get("assets")
        if not isinstance(raw_assets, list):
            continue
        for i, item in enumerate(raw_assets):
            idx_ctx = f"{name}: assets[{i}]"
            if not isinstance(item, Mapping):
                problems.append(f"{idx_ctx}: expected mapping, got {type(item).__name__}")
                continue
            raw_id = item.get("id")
            if "id" not in item:
                problems.append(f"{idx_ctx}: missing required field 'id'")
                continue
            if not _is_valid_id(raw_id):
                problems.append(f"{idx_ctx}: invalid asset id {raw_id!r}")
                continue
            assert isinstance(raw_id, str)
            item_ctx = f"{name} asset {raw_id!r}"
            _check_mapping_keys(item, _ASSET_KEYS, item_ctx, problems)

            if raw_id in assets:
                problems.append(
                    f"{item_ctx}: duplicate asset id (already defined in {asset_sources[raw_id]})"
                )
                continue

            title = ""
            if "title" in item:
                t = _parse_str(item["title"], f"{item_ctx}.title", problems)
                if t is not None:
                    title = t

            parsed_groups: tuple[str, ...] = ()
            if "groups" in item:
                g_list = _parse_str_list(item["groups"], f"{item_ctx}.groups", problems)
                if g_list is not None:
                    valid_g: list[str] = []
                    for g in g_list:
                        if not _is_valid_id(g):
                            problems.append(f"{item_ctx}.groups: invalid group name {g!r}")
                        else:
                            valid_g.append(g)
                    parsed_groups = _dedup_preserve(valid_g)

            assets[raw_id] = Asset(id=raw_id, title=title, groups=parsed_groups)
            asset_sources[raw_id] = name
            for g in parsed_groups:
                groups.setdefault(g, []).append(raw_id)

    for g in sorted(set(groups) & set(assets)):
        problems.append(f"name {g!r} cannot be both an asset id and a group name")

    # Pass 2: Controls
    controls: dict[str, Control] = {}
    control_sources: dict[str, str] = {}
    all_asset_ids = frozenset(assets.keys())

    for name, data in valid_docs:
        raw_controls = data.get("controls")
        if not isinstance(raw_controls, list):
            continue
        for i, item in enumerate(raw_controls):
            idx_ctx = f"{name}: controls[{i}]"
            if not isinstance(item, Mapping):
                problems.append(f"{idx_ctx}: expected mapping, got {type(item).__name__}")
                continue
            raw_id = item.get("id")
            if "id" not in item:
                problems.append(f"{idx_ctx}: missing required field 'id'")
                continue
            if not _is_valid_id(raw_id):
                problems.append(f"{idx_ctx}: invalid control id {raw_id!r}")
                continue
            assert isinstance(raw_id, str)
            item_ctx = f"{name} control {raw_id!r}"
            _check_mapping_keys(item, _CONTROL_KEYS, item_ctx, problems)

            if raw_id in controls:
                problems.append(
                    f"{item_ctx}: duplicate control id (already defined in {control_sources[raw_id]})"
                )
                continue

            title = ""
            if "title" in item:
                t = _parse_str(item["title"], f"{item_ctx}.title", problems)
                if t is not None:
                    title = t

            applies_to = all_asset_ids
            if "applies_to" in item:
                a_list = _parse_str_list(
                    item["applies_to"], f"{item_ctx}.applies_to", problems, non_empty=True
                )
                if a_list is not None:
                    applies_to = frozenset(
                        _resolve_targets(a_list, assets, groups, f"{item_ctx}.applies_to", problems)
                    )

            status = "in_force"
            if "status" in item:
                st = _parse_str(item["status"], f"{item_ctx}.status", problems)
                if st is not None:
                    if st not in _VALID_STATUSES:
                        problems.append(
                            f"{item_ctx}.status: invalid status {st!r} (expected one of {sorted(_VALID_STATUSES)})"
                        )
                    else:
                        status = st

            start = _parse_date(item["from"], f"{item_ctx}.from", problems) if "from" in item else None
            until = _parse_date(item["until"], f"{item_ctx}.until", problems) if "until" in item else None
            if start is not None and until is not None and until <= start:
                problems.append(f"{item_ctx}: until ({until}) must be after from ({start})")

            verified = (
                _parse_date(item["verified"], f"{item_ctx}.verified", problems)
                if "verified" in item
                else None
            )
            verify_every_days: int | None = None
            if "verify_every_days" in item:
                ved = item["verify_every_days"]
                if not isinstance(ved, int) or isinstance(ved, bool):
                    problems.append(
                        f"{item_ctx}.verify_every_days: expected integer, got {type(ved).__name__}"
                    )
                elif ved <= 0:
                    problems.append(f"{item_ctx}.verify_every_days: must be positive, got {ved}")
                else:
                    verify_every_days = ved
                if "verified" not in item:
                    problems.append(f"{item_ctx}: verify_every_days requires verified date")

            controls[raw_id] = Control(
                id=raw_id,
                title=title,
                applies_to=applies_to,
                status=status,
                start=start,
                until=until,
                verified=verified,
                verify_every_days=verify_every_days,
            )
            control_sources[raw_id] = name

    # Pass 3: Objectives
    objectives: dict[str, Objective] = {}
    obj_sources: dict[str, str] = {}

    for name, data in valid_docs:
        raw_objs = data.get("objectives")
        if not isinstance(raw_objs, list):
            continue
        for i, item in enumerate(raw_objs):
            idx_ctx = f"{name}: objectives[{i}]"
            if not isinstance(item, Mapping):
                problems.append(f"{idx_ctx}: expected mapping, got {type(item).__name__}")
                continue
            raw_id = item.get("id")
            if "id" not in item:
                problems.append(f"{idx_ctx}: missing required field 'id'")
                continue
            if not _is_valid_id(raw_id):
                problems.append(f"{idx_ctx}: invalid objective id {raw_id!r}")
                continue
            assert isinstance(raw_id, str)
            item_ctx = f"{name} objective {raw_id!r}"
            _check_mapping_keys(item, _OBJECTIVE_KEYS, item_ctx, problems)

            if raw_id in objectives:
                problems.append(
                    f"{item_ctx}: duplicate objective id (already defined in {obj_sources[raw_id]})"
                )
                continue

            title = ""
            if "title" in item:
                t = _parse_str(item["title"], f"{item_ctx}.title", problems)
                if t is not None:
                    title = t

            target_assets: tuple[str, ...] = ()
            if "applies_to" not in item:
                problems.append(f"{item_ctx}: missing required field 'applies_to'")
            else:
                a_list = _parse_str_list(
                    item["applies_to"], f"{item_ctx}.applies_to", problems, non_empty=True
                )
                if a_list is not None:
                    target_assets = _resolve_targets(
                        a_list, assets, groups, f"{item_ctx}.applies_to", problems
                    )

            req_expr: Expr | None = None
            if "requires" not in item:
                problems.append(f"{item_ctx}: missing required field 'requires'")
            else:
                req_expr = _parse_expr_field(
                    item["requires"], controls, assets, f"{item_ctx}.requires", problems
                )

            severity = "high"
            if "severity" in item:
                sev = _parse_str(item["severity"], f"{item_ctx}.severity", problems)
                if sev is not None:
                    if sev not in _VALID_SEVERITIES:
                        problems.append(
                            f"{item_ctx}.severity: invalid severity {sev!r} (expected one of {sorted(_VALID_SEVERITIES)})"
                        )
                    else:
                        severity = sev

            obj_refs: tuple[str, ...] = ()
            if "refs" in item:
                r_list = _parse_str_list(item["refs"], f"{item_ctx}.refs", problems)
                if r_list is not None:
                    obj_refs = tuple(r_list)

            if req_expr is not None:
                objectives[raw_id] = Objective(
                    id=raw_id,
                    title=title,
                    assets=target_assets,
                    requires=req_expr,
                    severity=severity,
                    refs=obj_refs,
                )
                obj_sources[raw_id] = name

    # Pass 4: Exceptions
    exceptions: dict[str, Exc] = {}
    exc_sources: dict[str, str] = {}

    for name, data in valid_docs:
        raw_excs = data.get("exceptions")
        if not isinstance(raw_excs, list):
            continue
        for i, item in enumerate(raw_excs):
            exc = _parse_exception_item(
                item,
                f"{name}: exceptions[{i}]",
                assets,
                groups,
                controls,
                exc_sources,
                problems,
            )
            if exc is not None:
                exceptions[exc.id] = exc

    if problems:
        raise RegisterError(problems)

    return Register(
        assets=assets,
        controls=controls,
        objectives=objectives,
        exceptions=exceptions,
    )


def _expand_paths(paths: Iterable[str | Path], problems: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            problems.append(f"{p}: path does not exist")
        elif p.is_dir():
            matched = sorted(
                child
                for child in p.iterdir()
                if child.is_file() and child.suffix.lower() in {".yaml", ".yml", ".json"}
            )
            files.extend(matched)
        elif p.is_file():
            files.append(p)
        else:
            problems.append(f"{p}: not a file or directory")
    return files


def load(paths: Sequence[str | Path]) -> Register:
    """Load and merge one or more YAML/JSON files or directories into a Register."""
    problems: list[str] = []
    files = _expand_paths(paths, problems)
    docs: list[tuple[str, object]] = []
    for f in files:
        data, err = _read_doc_file(f)
        if err is not None:
            problems.append(err)
        else:
            docs.append((str(f), data))

    if problems:
        try:
            parse(docs)
        except RegisterError as exc:
            problems.extend(exc.problems)
        raise RegisterError(problems)

    return parse(docs)


def load_exceptions(path: str | Path, register: Register) -> list[Exc]:
    """Load an exceptions-only YAML/JSON file and validate against register."""
    p = Path(path)
    if not p.is_file():
        raise RegisterError([f"{p}: file does not exist"])
    data, err = _read_doc_file(p)
    if err is not None:
        raise RegisterError([err])

    problems: list[str] = []
    name = str(p)
    if not isinstance(data, Mapping):
        raise RegisterError([f"{name}: top-level document must be a mapping, got {type(data).__name__}"])

    _check_mapping_keys(data, _EXC_FILE_KEYS, name, problems)
    if "version" in data:
        v = data["version"]
        if not isinstance(v, int) or isinstance(v, bool) or v != 1:
            problems.append(f"{name}.version: version must be integer 1, got {v!r}")

    if "exceptions" not in data:
        problems.append(f"{name}: missing required field 'exceptions'")
        raise RegisterError(problems)

    raw_excs = data["exceptions"]
    if not isinstance(raw_excs, list):
        problems.append(f"{name}.exceptions: expected list, got {type(raw_excs).__name__}")
        raise RegisterError(problems)

    groups: dict[str, list[str]] = {}
    for asset in register.assets.values():
        for g in asset.groups:
            groups.setdefault(g, []).append(asset.id)

    seen_ids: dict[str, str] = {}
    loaded: list[Exc] = []
    for i, item in enumerate(raw_excs):
        exc = _parse_exception_item(
            item,
            f"{name}: exceptions[{i}]",
            register.assets,
            groups,
            register.controls,
            seen_ids,
            problems,
        )
        if exc is not None:
            loaded.append(exc)

    if problems:
        raise RegisterError(problems)
    return loaded
