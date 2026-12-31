"""Human- and machine-readable reports for cardhouse."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from datetime import date
import html
import json
import re
import textwrap
from typing import Any

from cardhouse.engine import (
    VERDICT_ORDER,
    Blame,
    ExcVerdict,
    Load,
    ObjVerdict,
    Pair,
    Reason,
    State,
    is_open,
    objective_verdicts,
)
from cardhouse.findings import Analysis, Finding, format_reason
from cardhouse.model import (
    Exc,
    Expr,
    Ref,
    Register,
    align,
    refs,
    render,
    stands_for_other_accounts,
)
from cardhouse.timeline import Change, Comparison, given_up_by

VERDICT_WORDS: dict[str, str] = {
    "solid": "stands",
    "chained": "rests on another exception",
    "circular": "circular",
    "void": "safeguard missing",
    "accepted": "risk accepted openly",
}

OBJ_VERDICT_WORDS: dict[str, str] = {
    "held": "holds",
    "leaning": "leans on exceptions",
    "lost": "lost",
}

_ACCOUNTS_HINT = (
    "Exceptions are read as covering every account on a system. "
    "If these are about different accounts, name them with accounts: and check again."
)


def _account_for_asset(register: Register, asset_id: str) -> str | None:
    asset = register.assets.get(asset_id)
    if asset is not None and asset.parent is not None:
        return asset_id.split("@", 1)[0]
    return None


def _has_joint_accountless_loss(analysis: Analysis, register: Register) -> bool:
    for f in analysis.findings:
        if f.code != "CH001":
            continue
        b = analysis.blames[(f.detail["objective"], f.detail["asset"])]
        if not b.joint:
            continue
        for grp in b.breaking:
            if sum(1 for eid in grp if not register.exceptions[eid].accounts) >= 2:
                return True
    return False


def _has_circular_accountless(analysis: Analysis, register: Register) -> bool:
    for f in analysis.findings:
        if f.code != "CH002":
            continue
        members = f.detail["members"]
        if sum(1 for eid in members if not register.exceptions[eid].accounts) >= 2:
            return True
    return False


def _unexplained_has_accountless_circle(
    analysis: Analysis,
    register: Register,
    explained_in_lost: set[tuple[str, str]],
) -> bool:
    for f in analysis.findings:
        if f.code == "CH002" and f.detail["in_circle"]:
            members = f.detail["members"]
            if (
                len(members) >= 2
                and sum(1 for eid in members if not register.exceptions[eid].accounts) >= 2
                and any(
                    (m, a) not in explained_in_lost
                    for m in members
                    for a, v in analysis.exception_verdicts[m].by_asset.items()
                    if v == "circular"
                )
            ):
                return True
    return False

_ANSI_RE = re.compile(
    r"(?:\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\x9b[0-9;?]*[ -/]*[@-~])"
)
_MD_ESCAPE_RE = re.compile(r"([\\\[\]()!<>|*_`~])")


def _sanitize_text(value: str) -> str:
    """Strip ANSI escapes and Unicode Cc/Cf control chars; convert newlines to spaces."""
    import unicodedata

    cleaned = _ANSI_RE.sub("", value)
    cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\u2028", " ").replace("\u2029", " ")
    cleaned = cleaned.replace("\x0b", " ").replace("\x0c", " ").replace("\x85", " ")
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) not in ("Cc", "Cf"))
    # GitHub's log runner obeys "##[command]" anywhere in a line.
    return cleaned.replace("##[", "# #[")


def _escape_markdown(value: str) -> str:
    """Sanitize and escape Markdown syntax characters and autolink triggers."""
    escaped = _MD_ESCAPE_RE.sub(r"\\\1", _sanitize_text(value).replace("&", "&amp;"))
    escaped = escaped.replace("://", r"\://")
    escaped = re.sub(r"(?i)\b(mailto|xmpp):", r"\1\\:", escaped)
    escaped = re.sub(r"(?i)(www)\.", r"\1\\.", escaped)
    # GitHub drops backslashes before it looks for mentions, issue links and maths; a tag stays.
    escaped = re.sub(r"([@#$])", r"<span>\1</span>", escaped)
    escaped = re.sub(r"(?i)\b(GH)-(?=\d)", r"\1<span>-</span>", escaped)
    return escaped.replace("::", r"\:\:")


def _dump_json(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
    return text.replace("##[", "##\\u005b")


def _escape_html(value: str) -> str:
    """Sanitize and HTML-escape untrusted register strings."""
    return html.escape(_sanitize_text(value), quote=True)


def _guard_line_no_workflow(line: str) -> str:
    if line.lstrip().startswith("::"):
        return line.replace("::", ": :", 1)
    return line


def _wrap_line(
    text: str,
    *,
    indent: str = "",
    subsequent_indent: str = "  ",
    width: int = 100,
) -> str:
    """Wrap text at spaces only, never splitting words or hyphens."""
    wrapped = textwrap.fill(
        text,
        width=width,
        initial_indent=indent,
        subsequent_indent=subsequent_indent,
        break_long_words=False,
        break_on_hyphens=False,
        expand_tabs=False,
        replace_whitespace=False,
    )
    lines = wrapped.splitlines()
    if not lines:
        return wrapped
    if len(lines) == 1:
        return _guard_line_no_workflow(lines[0])
    fixed: list[str] = [lines[0]]
    for line in lines[1:]:
        if line.lstrip().startswith("::"):
            prev = fixed[-1]
            prev_prefix = indent if len(fixed) == 1 else subsequent_indent
            prev_body = prev[len(prev_prefix):] if prev.startswith(prev_prefix) else prev
            if " " in prev_body:
                head, last_word = prev_body.rsplit(" ", 1)
                cur_body = (
                    line[len(subsequent_indent):]
                    if line.startswith(subsequent_indent)
                    else line.lstrip()
                )
                candidate = f"{subsequent_indent}{last_word} {cur_body}"
                if len(candidate) <= width:
                    fixed[-1] = f"{prev_prefix}{head}"
                    fixed.append(_guard_line_no_workflow(candidate))
                    continue
            fixed.append(_guard_line_no_workflow(line))
        else:
            fixed.append(line)
    fixed[0] = _guard_line_no_workflow(fixed[0])
    return "\n".join(fixed)


def _fmt_label(
    title: str,
    item_id: str,
    clean: Callable[[str], str],
    *,
    id_first: bool = False,
) -> str:
    c_id = clean(item_id)
    c_title = clean(title)
    if not c_title:
        return c_id
    return f"{c_id} ({c_title})" if id_first else f"{c_title} ({c_id})"


def _obj_label(register: Register, obj_id: str, clean: Callable[[str], str]) -> str:
    obj = register.objectives.get(obj_id)
    return _fmt_label(obj.title if obj else "", obj_id, clean)


def _asset_label(
    register: Register,
    asset_id: str,
    clean: Callable[[str], str],
    places: Sequence[str] = (),
) -> str:
    """Name an asset. places: where the exception or objective at hand applies."""
    asset = register.assets.get(asset_id)
    title = asset.title if asset else ""
    if places and stands_for_other_accounts(register, places, asset_id):
        title = f"{title or asset_id}, all other accounts"
    return _fmt_label(title, asset_id, clean)


def _pair_name(register: Register, pair: Pair, asset_id: str, clean: Callable[[str], str]) -> str:
    """Short name of a control: C-MFA here, C-WAF@gateway elsewhere, in words for one account."""
    ctrl_id, place = pair
    if place == asset_id:
        return clean(ctrl_id)
    asset = register.assets.get(place)
    if asset is not None and asset.parent is not None:
        return f"{clean(ctrl_id)} on {clean(asset.title)}"
    return f"{clean(ctrl_id)}@{clean(place)}"


def _ctrl_label(register: Register, ctrl_id: str, clean: Callable[[str], str]) -> str:
    ctrl = register.controls.get(ctrl_id)
    return _fmt_label(ctrl.title if ctrl else "", ctrl_id, clean)


def _exc_label(
    register: Register, exc_id: str, clean: Callable[[str], str], *, id_first: bool = True
) -> str:
    exc = register.exceptions.get(exc_id)
    return _fmt_label(exc.title if exc else "", exc_id, clean, id_first=id_first)


def _render_expr_plain(expr: Expr, register: Register, clean: Callable[[str], str]) -> str:
    """Render an expression with control and asset titles beside ids."""
    def _fmt_ref(ref: Ref) -> str:
        ctrl_str = _ctrl_label(register, ref.control, clean)
        if ref.asset is not None:
            return f"{ctrl_str} on {_asset_label(register, ref.asset, clean)}"
        return ctrl_str

    return render(expr, format_ref=_fmt_ref)


def _waived_controls_for_exc(register: Register, exc: Exc, asset_id: str) -> list[str]:
    direct = [c for c in exc.waives if asset_id in register.controls[c].applies_to]
    if direct:
        return direct
    return list(exc.waives)


def _needs_fix_reason_text(r: Reason, obj_asset: str, clean: Callable[[str], str]) -> str:
    ctrl_name = (
        clean(r.pair[0])
        if not obj_asset or r.pair[1] == obj_asset
        else f"{clean(r.pair[0])}@{clean(r.pair[1])}"
    )
    if r.kind == "failed":
        why = "it is failed"
    elif r.kind == "planned":
        why = "it is planned"
    elif r.kind == "not_started":
        why = f"it does not start until {clean(r.detail)}"
    elif r.kind == "retired":
        why = f"it retired on {clean(r.detail)}"
    else:
        why = "it is not in place"
    return f"getting {ctrl_name} working again: {why}"


def _repair_phrase(
    repair: tuple[tuple[str, ...], ...],
    clean: Callable[[str], str],
    *,
    needs_fix: tuple[tuple[str, tuple[Reason, ...]], ...] = (),
    asset_id: str = "",
) -> str:
    if not repair:
        return ""
    fix_map = dict(needs_fix)
    opts: list[str] = []
    for group in repair:
        items: list[str] = []
        for eid in group:
            rs = fix_map.get(eid)
            if rs:
                reasons_text = "; ".join(_needs_fix_reason_text(r, asset_id, clean) for r in rs)
                items.append(f"{clean(eid)} (this means {reasons_text})")
            else:
                items.append(clean(eid))
        joined = " and ".join(items)
        if len(repair) > 1 and len(group) > 1:
            opts.append(f"({joined})")
        else:
            opts.append(joined)
    return f"To restore it, close {' or '.join(opts)}."


def _is_open_lapsed(exc: Exc, as_of: date) -> bool:
    return (
        exc.expires is not None
        and exc.expires < as_of
        and (exc.closed is None or exc.closed > as_of)
    )


def _exc_verdict_text(exc: Exc, verdict: str, as_of: date) -> str:
    base = VERDICT_WORDS[verdict]
    return f"{base}, approval lapsed" if _is_open_lapsed(exc, as_of) else base


def _involved_exceptions(breaking: tuple[tuple[str, ...], ...]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for group in breaking:
        for eid in group:
            if eid not in seen:
                seen.add(eid)
                ordered.append(eid)
    return ordered


def _headline_lines(analysis: Analysis) -> list[str]:
    lines = _headline_counts(analysis)
    leaning = sum(1 for v in analysis.objective_verdicts if v.verdict == "leaning")
    if leaning:
        holds = "holds" if leaning == 1 else "hold"
        lines[-1] += f" {leaning} of those {holds} only through substitutes."
    return lines


def _headline_counts(analysis: Analysis) -> list[str]:
    total = len(analysis.objective_verdicts)
    if total == 0:
        return ["No protections are defined, so only the exceptions themselves were checked."]
    open_count = len(analysis.exception_verdicts)
    ch001 = [f for f in analysis.findings if f.code == "CH001"]
    ch009 = [f for f in analysis.findings if f.code == "CH009"]
    lost_count = len(ch001)
    given_up_count = len(ch009)
    hold_count = total - lost_count - given_up_count

    prot_word = "protection" if total == 1 else "protections"
    if open_count == 0:
        exc_phrase = "no open exceptions"
    elif open_count == 1:
        exc_phrase = "1 open exception"
    else:
        exc_phrase = f"all {open_count} open exceptions"

    if lost_count == 0 and given_up_count == 0:
        if total == 1:
            if open_count == 0:
                return [f"1 protection holds with {exc_phrase}."]
            return [f"1 protection holds with {exc_phrase}{'' if open_count == 1 else ' taken together'}."]
        if open_count == 0:
            return [f"All {total} {prot_word} hold with {exc_phrase}."]
        return [f"All {total} {prot_word} hold with {exc_phrase}{'' if open_count == 1 else ' taken together'}."]

    if lost_count > 0:
        gone_verb = "is" if lost_count == 1 else "are"
        if open_count == 0:
            first_line = f"{lost_count} of {total} {prot_word} {gone_verb} gone."
        else:
            first_line = (
                f"{lost_count} of {total} {prot_word} {gone_verb} gone once "
                + ("the one open exception applies." if open_count == 1 else f"{exc_phrase} are taken together.")
            )
        second_parts: list[str] = []
        if given_up_count > 0:
            gv = "was" if given_up_count == 1 else "were"
            second_parts.append(f"{given_up_count} more {gv} given up knowingly.")
        if hold_count > 0:
            hv = "holds" if hold_count == 1 else "hold"
            second_parts.append(f"{hold_count} {hv}.")
        if second_parts:
            return [first_line, " ".join(second_parts)]
        return [first_line]

    parts: list[str] = []
    if hold_count > 0:
        hv = "holds" if hold_count == 1 else "hold"
        parts.append(f"{hold_count} of {total} {prot_word} {hv}.")
        gv = "was" if given_up_count == 1 else "were"
        parts.append(f"{given_up_count} {gv} given up knowingly.")
    else:
        gv = "was" if given_up_count == 1 else "were"
        parts.append(f"{given_up_count} of {total} {prot_word} {gv} given up knowingly.")
    return [" ".join(parts)]


def _coming_up_items(
    analysis: Analysis, register: Register, clean: Callable[[str], str]
) -> list[tuple[date, str]]:
    """Build dated future worsening items from CH007 and timeline changes."""
    items: list[tuple[date, int, str, str]] = []
    ch007_first: set[tuple[str, str, date]] = set()

    for f in analysis.findings:
        if f.code != "CH007":
            continue
        obj_id = f.detail["objective"]
        asset_id = f.detail["asset"]
        dt: date = f.detail["date"]
        ch007_first.add((obj_id, asset_id, dt))
        events_str = "; ".join(clean(e) for e in f.detail["events"])
        obj_str = _obj_label(register, obj_id, clean)
        asset_str = _asset_label(register, asset_id, clean, register.objectives[obj_id].assets)
        given_up = f.detail.get("given_up_by", ())
        if given_up:
            who = ", ".join(_exc_label(register, eid, clean) for eid in given_up)
            txt = f"{dt.isoformat()}: {obj_str} on {asset_str} will be given up knowingly by {who} ({events_str})."
        elif f.detail.get("acceptance_ended"):
            who = ", ".join(clean(eid) for eid in _involved_exceptions(f.detail["breaking"]))
            still = f"; {who} still open" if who else ""
            txt = (
                f"{dt.isoformat()}: {obj_str} on {asset_str} is lost with nobody accepting it "
                f"any more ({events_str}{still})."
            )
        else:
            breaking = f.detail.get("breaking", ())
            involved = _involved_exceptions(breaking)
            if involved:
                who = ", ".join(clean(eid) for eid in involved)
                txt = (
                    f"{dt.isoformat()}: {obj_str} on {asset_str} will be lost "
                    f"({events_str}; {who} still open)."
                )
            else:
                txt = f"{dt.isoformat()}: {obj_str} on {asset_str} will be lost ({events_str})."
        items.append((dt, 0, f"{obj_id}@{asset_id}", txt))

    for ch in analysis.timeline:
        events_str = "; ".join(clean(e) for e in ch.events)
        for obj_id, asset_id, bv, av in ch.objective_changes:
            if av == "lost" and (obj_id, asset_id, ch.date) in ch007_first:
                continue
            if (bv == "held" and av in ("leaning", "lost")) or (
                bv == "leaning" and av == "lost"
            ):
                obj_str = _obj_label(register, obj_id, clean)
                asset_str = _asset_label(register, asset_id, clean, register.objectives[obj_id].assets)
                txt = (
                    f"{ch.date.isoformat()}: {obj_str} on {asset_str} changes from "
                    f"{OBJ_VERDICT_WORDS[bv]} to {OBJ_VERDICT_WORDS[av]} ({events_str})."
                )
                items.append((ch.date, 1, f"{obj_id}@{asset_id}", txt))

        for exc_id, asset_id, bv, av in ch.exception_changes:
            if bv != "none" and av != "none" and VERDICT_ORDER[av] < VERDICT_ORDER[bv]:
                exc_str = _exc_label(register, exc_id, clean)
                asset_str = _asset_label(register, asset_id, clean, register.exceptions[exc_id].scope)
                txt = (
                    f"{ch.date.isoformat()}: {exc_str} on {asset_str} worsens from "
                    f"{VERDICT_WORDS[bv]} to {VERDICT_WORDS[av]} ({events_str})."
                )
                items.append((ch.date, 2, f"{exc_id}@{asset_id}", txt))
            elif bv == "none" and av in ("void", "circular"):
                exc_str = _exc_label(register, exc_id, clean)
                asset_str = _asset_label(register, asset_id, clean, register.exceptions[exc_id].scope)
                txt = (
                    f"{ch.date.isoformat()}: {exc_str} on {asset_str} starts with "
                    f"{VERDICT_WORDS[av]} ({events_str})."
                )
                items.append((ch.date, 2, f"{exc_id}@{asset_id}", txt))

    items.sort(key=lambda row: (row[0], row[1], row[2]))
    return [(dt, txt) for dt, _, _, txt in items]


def _leaning_offers_by_pair(
    state: State, register: Register, obj_id: str, asset_id: str
) -> dict[Pair, list[tuple[str, str]]]:
    """Find (exc_id, waived_ctrl_label) pairs offering each direct pair in the cone."""
    obj = register.objectives[obj_id]
    offers: dict[Pair, list[tuple[str, str]]] = {}
    seen_offers: set[tuple[Pair, str, str]] = set()
    visited: set[Pair] = set()
    q: deque[Pair] = deque()

    for r in refs(obj.requires):
        p = (r.control, r.asset if r.asset is not None else asset_id)
        if state.waivers(p) and state.effective(p) and p not in visited:
            visited.add(p)
            q.append(p)

    while q:
        wp = q.popleft()
        waived_name = wp[0] if wp[1] == asset_id else f"{wp[0]}@{wp[1]}"
        for exc in state.waivers(wp):
            if exc.compensated_by is None:
                continue
            for r in refs(exc.compensated_by):
                np = (r.control, r.asset if r.asset is not None else wp[1])
                if state.direct(np):
                    key = (np, exc.id, waived_name)
                    if key not in seen_offers:
                        seen_offers.add(key)
                        offers.setdefault(np, []).append((exc.id, waived_name))
                elif state.waivers(np) and state.effective(np) and np not in visited:
                    visited.add(np)
                    q.append(np)
    return offers


def _leaning_lines(
    analysis: Analysis, register: Register, clean: Callable[[str], str]
) -> list[str]:
    lines: list[str] = []
    for f in analysis.findings:
        if f.code != "CH010":
            continue
        obj_id = f.detail["objective"]
        asset_id = f.detail["asset"]
        standing: tuple[Pair, ...] = f.detail["standing"]
        double_counted: tuple[Pair, ...] = f.detail["double_counted"]
        certain: bool = f.detail["certain"]

        standing_str = ", ".join(
            _pair_name(register, p, asset_id, clean) for p in standing
        )
        obj_str = _obj_label(register, obj_id, clean)
        asset_str = _asset_label(register, asset_id, clean, register.objectives[obj_id].assets)
        msg = f"{obj_str} on {asset_str}: still holds, but only through {standing_str}."

        if double_counted:
            offers_map = _leaning_offers_by_pair(analysis.state, register, obj_id, asset_id)
            dc_sentences: list[str] = []
            for dc_pair in double_counted:
                dc_name = _pair_name(register, dc_pair, asset_id, clean)
                verb = "is counted twice" if certain else "may be counted twice"
                offer_list = [
                    f"{clean(eid)} also offers it in place of {clean(w_name)}"
                    for eid, w_name in offers_map.get(dc_pair, ())
                ]
                if offer_list:
                    dc_sentences.append(
                        f"{dc_name} {verb}: this protection already needs it, and {'; '.join(offer_list)}."
                    )
                else:
                    dc_sentences.append(
                        f"{dc_name} {verb}: this protection already needs it."
                    )
            msg += " " + " ".join(dc_sentences)
        lines.append(msg)
    return lines


def _chained_line(path: dict[str, Any], register: Register, clean: Callable[[str], str]) -> str:
    steps = path["steps"]
    first = steps[0]

    def place(asset_id: str) -> str:
        return "" if asset_id == path["root_asset"] else f" on {_asset_label(register, asset_id, clean)}"

    parts = [
        f"{_exc_label(register, first['from_exception'], clean)} on "
        f"{_asset_label(register, path['root_asset'], clean)} relies on "
        f"{_ctrl_label(register, first['control'], clean)}{place(first['asset'])}"
    ]
    for idx, step in enumerate(steps):
        target_exc = _exc_label(register, step["to_exception"], clean)
        if idx + 1 < len(steps):
            following = steps[idx + 1]
            next_ctrl = _ctrl_label(register, following["control"], clean) + place(following["asset"])
            parts.append(f"which {target_exc} sets aside, relying on {next_ctrl}")
        else:
            standing = " and ".join(
                _ctrl_label(register, ctrl_id, clean) + place(a)
                for ctrl_id, a in path["end_controls"]
            )
            parts.append(f"which {target_exc} sets aside, relying on {standing} (in place)")
    other_ways = path.get("other_ways")
    if isinstance(other_ways, int) and other_ways > 0:
        chain_word = "chain" if other_ways == 1 else "chains"
        return ", ".join(parts) + f". It also touches {other_ways} more {chain_word} of exceptions."
    if other_ways == "many":
        return ", ".join(parts) + ". It also touches many more chains of exceptions."
    return ", ".join(parts) + "."


def _load_entries(analysis: Analysis) -> list[Load]:
    return [
        ld
        for ld in analysis.load
        if ld.exceptions_hit or len(ld.objectives_hit) > len(ld.objectives_hit_without_exceptions)
    ][:5]


def _load_line(ld: Load, register: Register, clean: Callable[[str], str]) -> str:
    n_exc = len(ld.exceptions_hit)
    n_obj = len(ld.objectives_hit)
    n_base = len(ld.objectives_hit_without_exceptions)
    exc_word = "exception" if n_exc == 1 else "exceptions"
    obj_word = "protection" if n_obj == 1 else "protections"
    ctrl_str = _ctrl_label(register, ld.control, clean)
    return (
        f"{ctrl_str}: if it failed, {n_exc} {exc_word} would lose {'its' if n_exc == 1 else 'their'} safeguard "
        f"and {n_obj} {obj_word} would be lost (without the exceptions: {n_base})."
    )


def _missing_safeguard_suffix(
    exc: Exc,
    asset_id: str,
    analysis: Analysis,
    register: Register,
    clean: Callable[[str], str],
) -> str:
    ev = analysis.exception_verdicts.get(exc.id)
    if ev is None or ev.by_asset.get(asset_id) not in ("void", "circular"):
        return ""
    rs = ev.reasons.get(asset_id, ())
    if not rs:
        return ""
    if isinstance(exc.compensated_by, Ref) and len(rs) == 1:
        r = rs[0]
        if r.kind == "waived":
            ws = ", ".join(clean(w) for w in r.detail.split(",") if w)
            return f", which {ws} sets aside"
        if r.kind == "failed":
            return ", which is failed"
        if r.kind == "planned":
            return ", which is planned"
        if r.kind == "not_started":
            return f", which does not start until {clean(r.detail)}"
        if r.kind == "retired":
            return f", which retired on {clean(r.detail)}"
        if r.kind == "not_applied":
            return ", which does not apply there"
    why = "; ".join(clean(format_reason(register, r)) for r in rs)
    return f" ({why})"


def _format_other_breaking_sets(
    breaking: tuple[tuple[str, ...], ...],
    given_up: tuple[str, ...],
    register: Register,
    clean: Callable[[str], str],
) -> str:
    other_sets = [g for g in breaking if not (len(g) == 1 and g[0] in given_up)]
    if not other_sets:
        return ""
    return " or ".join(
        _exc_label(register, g[0], clean)
        if len(g) == 1
        else "(" + " and ".join(_exc_label(register, eid, clean) for eid in g) + ")"
        for g in other_sets
    )


def _format_exc_involvement_line(
    eid: str,
    asset_id: str,
    register: Register,
    clean: Callable[[str], str],
    analysis: Analysis | None = None,
) -> str:
    exc = register.exceptions[eid]
    title_part = f" ({clean(exc.title)})" if exc.title else ""
    owner = clean(exc.owner) if exc.owner else "unassigned"
    approver = clean(exc.approver) if exc.approver else "unspecified"
    waived = _waived_controls_for_exc(register, exc, asset_id)
    waived_str = ", ".join(_ctrl_label(register, c, clean) for c in waived)
    if exc.compensated_by is None:
        if exc.expires is not None and analysis is not None and analysis.as_of > exc.expires:
            comp_str = (
                f"with no compensating safeguard (the acceptance ended on {exc.expires.isoformat()})"
            )
        else:
            comp_str = "with no compensating safeguard"
    else:
        suffix = (
            _missing_safeguard_suffix(exc, asset_id, analysis, register, clean)
            if analysis is not None
            else ""
        )
        comp_str = f"relying on {_render_expr_plain(exc.compensated_by, register, clean)}{suffix}"
    return (
        f"{clean(eid)}{title_part}, owner: {owner}, approved by {approver} on "
        f"{exc.approved.isoformat()}; sets aside {waived_str}, {comp_str}."
    )


def _housekeeping_lines(
    analysis: Analysis, register: Register, clean: Callable[[str], str]
) -> list[str]:
    lines: list[str] = []
    for f in analysis.findings:
        if f.code == "CH005":
            exc_str = _exc_label(register, f.subject, clean)
            owner = clean(f.detail.get("owner") or "") or "unassigned"
            lines.append(
                f"Lapsed: {exc_str} expired on {f.detail['expires'].isoformat()} and has not been "
                f"closed (owner: {owner})."
            )
        elif f.code == "CH006":
            ctrl_str = _ctrl_label(register, f.subject, clean)
            d = f.detail
            day_w = "day" if d["days_overdue"] == 1 else "days"
            lines.append(
                f"Verification overdue: {ctrl_str} was last verified on {d['verified'].isoformat()}, "
                f"due {d['due'].isoformat()} ({d['days_overdue']} {day_w} overdue)."
            )
        elif f.code == "CH008":
            exc_str = _exc_label(register, f.subject, clean)
            owner = clean(f.detail.get("owner") or "") or "unassigned"
            lines.append(
                f"No expiry date: {exc_str}, approved on {f.detail['approved'].isoformat()} "
                f"(owner: {owner})."
            )
        elif f.code == "CH009":
            obj_str = _obj_label(register, f.detail["objective"], clean)
            asset_str = _asset_label(register, f.detail["asset"], clean, register.objectives[f.detail["objective"]].assets)
            given_up = f.detail["given_up_by"]
            who = ", ".join(_exc_label(register, eid, clean) for eid in given_up)
            line = (
                f"Given up knowingly: {obj_str} on {asset_str} "
                f"[{clean(f.detail['severity'])}] by {who}."
            )
            other_text = _format_other_breaking_sets(
                f.detail.get("breaking", ()), given_up, register, clean
            )
            if other_text:
                line += f" Also broken by: {other_text}."
            lines.append(line)
    return lines


def _unexplained_void_or_circular(
    analysis: Analysis,
    register: Register,
    explained_in_lost: set[tuple[str, str]],
    clean: Callable[[str], str],
) -> list[str]:
    lines: list[str] = []
    for f in analysis.findings:
        if f.code == "CH002" and f.detail["in_circle"]:
            members = f.detail["members"]
            if len(members) >= 2 and any(
                (m, a) not in explained_in_lost
                for m in members
                for a, v in analysis.exception_verdicts[m].by_asset.items()
                if v == "circular"
            ):
                names = ", ".join(_exc_label(register, m, clean) for m in members)
                lines.append(f"Circular safeguard: {names} vouch for each other.")

    for eid, ev in analysis.exception_verdicts.items():
        if ev.verdict not in ("void", "circular"):
            continue
        for asset_id, asset_v in ev.by_asset.items():
            if asset_v not in ("void", "circular"):
                continue
            if (eid, asset_id) in explained_in_lost:
                continue
            rs = ev.reasons.get(asset_id, ())
            why = "; ".join(clean(format_reason(register, r)) for r in rs)
            exc_str = _exc_label(register, eid, clean)
            asset_str = _asset_label(register, asset_id, clean, register.exceptions[eid].scope)
            if asset_v == "circular":
                lines.append(
                    f"{exc_str} on {asset_str} (circular): {why}."
                    if why
                    else f"{exc_str} on {asset_str}: circular safeguard."
                )
            else:
                lines.append(
                    f"{exc_str} on {asset_str}: {why}."
                    if why
                    else f"{exc_str} on {asset_str}: safeguard missing."
                )
    return lines


def _breaking_lead(
    grp: tuple[str, ...],
    idx: int,
    total_sets: int,
    joint: bool,
    clean: Callable[[str], str],
) -> str:
    if len(grp) == 1:
        eid = clean(grp[0])
        if eid.startswith("::"):
            return f"Exception {eid} alone is enough:"
        return f"{eid} alone is enough:"
    if idx == 0 and total_sets == 1 and joint:
        return "No single exception does this. It takes these together:"
    return "It takes these together:"


def render_text(analysis: Analysis, register: Register) -> str:
    """Render a plain-language text report wrapped at 100 columns."""
    clean = _sanitize_text
    out: list[str] = []

    for hline in _headline_lines(analysis):
        out.append(_wrap_line(hline, indent="", subsequent_indent=""))
    out.append(f"As of {analysis.as_of.isoformat()} (looking ahead {analysis.horizon_days} days).")

    explained_in_lost: set[tuple[str, str]] = set()
    hint_printed = False
    joint_hint = _has_joint_accountless_loss(analysis, register)
    circ_hint = _has_circular_accountless(analysis, register)
    lost_showed_accountless_circle = False
    ch001 = [f for f in analysis.findings if f.code == "CH001"]
    if ch001:
        out.append("")
        out.append("Lost")
        for f in ch001:
            obj_id = f.detail["objective"]
            asset_id = f.detail["asset"]
            obj = register.objectives[obj_id]
            refs_part = f"; refs: {', '.join(clean(r) for r in obj.refs)}" if obj.refs else ""
            header = (
                f"- {_obj_label(register, obj_id, clean)} on {_asset_label(register, asset_id, clean, register.objectives[obj_id].assets)} "
                f"[severity: {clean(obj.severity)}{refs_part}]"
            )
            out.append(_wrap_line(header, indent="", subsequent_indent="  "))

            b = analysis.blames[(obj_id, asset_id)]
            if b.baseline_lost:
                missing_text = "; ".join(clean(format_reason(register, r)) for r in f.detail["missing"])
                out.append(
                    _wrap_line(
                        f"No exception is to blame: {missing_text}.",
                        indent="  ",
                        subsequent_indent="  ",
                    )
                )
            else:
                for idx, grp in enumerate(b.breaking):
                    if idx > 0:
                        out.append(_wrap_line("Or:", indent="  ", subsequent_indent="  "))
                    lead = _breaking_lead(grp, idx, len(b.breaking), b.joint, clean)
                    out.append(_wrap_line(lead, indent="  ", subsequent_indent="  "))
                    for eid in grp:
                        explained_in_lost.add((eid, asset_id))
                        line = _format_exc_involvement_line(
                            eid, asset_id, register, clean, analysis=analysis
                        )
                        out.append(_wrap_line(line, indent="  * ", subsequent_indent="    "))

                involved_set = set(_involved_exceptions(b.breaking))
                for circle in analysis.circles:
                    if len(circle) >= 2 and set(circle) <= involved_set:
                        if sum(1 for m in circle if not register.exceptions[m].accounts) >= 2:
                            lost_showed_accountless_circle = True
                        if len(circle) == 2:
                            vouch = (
                                f"They vouch for each other: {clean(circle[0])} relies on what "
                                f"{clean(circle[1])} sets aside, and the other way round."
                            )
                        else:
                            names = ", ".join(clean(c) for c in circle)
                            vouch = f"They vouch for each other in a circle: {names}."
                        out.append(_wrap_line(vouch, indent="  ", subsequent_indent="  "))

                rep = _repair_phrase(b.repair, clean, needs_fix=b.needs_fix, asset_id=asset_id)
                if rep:
                    out.append(_wrap_line(rep, indent="  ", subsequent_indent="  "))
                if b.truncated:
                    out.append(
                        _wrap_line(
                            "More combinations exist beyond the search limit.",
                            indent="  ",
                            subsequent_indent="  ",
                        )
                    )
        if joint_hint or (circ_hint and lost_showed_accountless_circle):
            out.append("")
            out.append(_wrap_line(_ACCOUNTS_HINT, indent="", subsequent_indent=""))
            hint_printed = True

    unexplained = _unexplained_void_or_circular(analysis, register, explained_in_lost, clean)
    if unexplained:
        out.append("")
        out.append("Exceptions whose safeguard is not really there")
        for line in unexplained:
            out.append(_wrap_line(line, indent="- ", subsequent_indent="  "))
        if (
            not hint_printed
            and circ_hint
            and _unexplained_has_accountless_circle(analysis, register, explained_in_lost)
        ):
            out.append("")
            out.append(_wrap_line(_ACCOUNTS_HINT, indent="", subsequent_indent=""))
            hint_printed = True

    ch004 = [f for f in analysis.findings if f.code == "CH004"]
    if ch004:
        out.append("")
        out.append("Resting on another exception")
        for f in ch004:
            for path in f.detail["chains"]:
                out.append(
                    _wrap_line(
                        _chained_line(path, register, clean),
                        indent="- ",
                        subsequent_indent="  ",
                    )
                )

    leaning_lines = _leaning_lines(analysis, register, clean)
    if leaning_lines:
        out.append("")
        out.append("Held up by substitutes")
        for line in leaning_lines:
            out.append(_wrap_line(line, indent="- ", subsequent_indent="  "))

    coming = _coming_up_items(analysis, register, clean)
    if coming:
        out.append("")
        out.append("Coming up")
        for _, line in coming:
            out.append(_wrap_line(line, indent="- ", subsequent_indent="  "))

    hk = _housekeeping_lines(analysis, register, clean)
    if hk:
        out.append("")
        out.append("Housekeeping")
        for line in hk:
            out.append(_wrap_line(line, indent="- ", subsequent_indent="  "))

    top_load = _load_entries(analysis)
    if top_load:
        out.append("")
        out.append("Carrying the most weight")
        for ld in top_load:
            out.append(
                _wrap_line(_load_line(ld, register, clean), indent="- ", subsequent_indent="  ")
            )

    return "\n".join(_guard_line_no_workflow(line) for line in out) + "\n"


def render_markdown(analysis: Analysis, register: Register) -> str:
    """Render a Markdown report with escaped untrusted strings."""
    clean = _escape_markdown
    out: list[str] = ["# Cardhouse Report", ""]

    for hline in _headline_lines(analysis):
        out.append(hline)
    out.append("")
    out.append(f"As of {analysis.as_of.isoformat()} (horizon: {analysis.horizon_days} days).")

    explained_in_lost: set[tuple[str, str]] = set()
    hint_printed = False
    joint_hint = _has_joint_accountless_loss(analysis, register)
    circ_hint = _has_circular_accountless(analysis, register)
    lost_showed_accountless_circle = False
    ch001 = [f for f in analysis.findings if f.code == "CH001"]
    if ch001:
        out.extend(["", "## Lost"])
        for f in ch001:
            obj_id = f.detail["objective"]
            asset_id = f.detail["asset"]
            obj = register.objectives[obj_id]
            refs_part = f" | refs: {', '.join(clean(r) for r in obj.refs)}" if obj.refs else ""
            out.append(
                f"### {_obj_label(register, obj_id, clean)} on {_asset_label(register, asset_id, clean, register.objectives[obj_id].assets)}"
            )
            out.append(f"- Severity: {clean(obj.severity)}{refs_part}")
            b = analysis.blames[(obj_id, asset_id)]
            if b.baseline_lost:
                missing_text = "; ".join(clean(format_reason(register, r)) for r in f.detail["missing"])
                out.append(f"- No exception is to blame: {missing_text}.")
            else:
                for idx, grp in enumerate(b.breaking):
                    if idx > 0:
                        out.append("- Or:")
                    lead = _breaking_lead(grp, idx, len(b.breaking), b.joint, clean)
                    out.append(f"- {lead}")
                    for eid in grp:
                        explained_in_lost.add((eid, asset_id))
                        out.append(
                            f"  - {_format_exc_involvement_line(eid, asset_id, register, clean, analysis=analysis)}"
                        )

                involved_set = set(_involved_exceptions(b.breaking))
                for circle in analysis.circles:
                    if len(circle) >= 2 and set(circle) <= involved_set:
                        if sum(1 for m in circle if not register.exceptions[m].accounts) >= 2:
                            lost_showed_accountless_circle = True
                        if len(circle) == 2:
                            out.append(
                                f"- They vouch for each other: {clean(circle[0])} relies on what "
                                f"{clean(circle[1])} sets aside, and the other way round."
                            )
                        else:
                            names = ", ".join(clean(c) for c in circle)
                            out.append(f"- They vouch for each other in a circle: {names}.")
                rep = _repair_phrase(b.repair, clean, needs_fix=b.needs_fix, asset_id=asset_id)
                if rep:
                    out.append(f"- {rep}")
                if b.truncated:
                    out.append("- More combinations exist beyond the search limit.")
        if joint_hint or (circ_hint and lost_showed_accountless_circle):
            out.extend(["", _ACCOUNTS_HINT])
            hint_printed = True

    unexplained = _unexplained_void_or_circular(analysis, register, explained_in_lost, clean)
    if unexplained:
        out.extend(["", "## Exceptions whose safeguard is not really there"])
        for line in unexplained:
            out.append(f"- {line}")
        if (
            not hint_printed
            and circ_hint
            and _unexplained_has_accountless_circle(analysis, register, explained_in_lost)
        ):
            out.extend(["", _ACCOUNTS_HINT])
            hint_printed = True

    ch004 = [f for f in analysis.findings if f.code == "CH004"]
    if ch004:
        out.extend(["", "## Resting on another exception"])
        for f in ch004:
            for path in f.detail["chains"]:
                out.append(f"- {_chained_line(path, register, clean)}")

    leaning_lines = _leaning_lines(analysis, register, clean)
    if leaning_lines:
        out.extend(["", "## Held up by substitutes"])
        for line in leaning_lines:
            out.append(f"- {line}")

    coming = _coming_up_items(analysis, register, clean)
    if coming:
        out.extend(["", "## Coming up"])
        for _, line in coming:
            out.append(f"- {line}")

    hk = _housekeeping_lines(analysis, register, clean)
    if hk:
        out.extend(["", "## Housekeeping"])
        for line in hk:
            out.append(f"- {line}")

    top_load = _load_entries(analysis)
    if top_load:
        out.extend(["", "## Carrying the most weight"])
        for ld in top_load:
            out.append(f"- {_load_line(ld, register, clean)}")

    return "\n".join(_guard_line_no_workflow(line) for line in out) + "\n"


def render_html(analysis: Analysis, register: Register) -> str:
    """Render a self-contained, CSP-protected, print- and mobile-friendly HTML report."""
    clean = _escape_html
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>Cardhouse Report ({analysis.as_of.isoformat()})</title>",
        "<style>",
        ":root {",
        "  --bg: #ffffff;",
        "  --fg: #1b1f23;",
        "  --muted: #57606a;",
        "  --border: #d0d7de;",
        "  --card: #f6f8fa;",
        "  --err-bg: #fff1f0;",
        "  --err-bd: #cf222e;",
        "  --warn-bg: #fff8c5;",
        "  --warn-bd: #9a6700;",
        "  --ok-bg: #dafbe1;",
        "  --ok-bd: #1a7f37;",
        "}",
        "@media (prefers-color-scheme: dark) {",
        "  :root {",
        "    --bg: #0d1117;",
        "    --fg: #e6edf3;",
        "    --muted: #8b949e;",
        "    --border: #30363d;",
        "    --card: #161b22;",
        "    --err-bg: #2b1416;",
        "    --err-bd: #f85149;",
        "    --warn-bg: #2b2109;",
        "    --warn-bd: #d29922;",
        "    --ok-bg: #0f2918;",
        "    --ok-bd: #3fb950;",
        "  }",
        "}",
        "body {",
        "  background: var(--bg);",
        "  color: var(--fg);",
        '  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;',
        "  line-height: 1.5;",
        "  max-width: 60rem;",
        "  margin: 0 auto;",
        "  padding: 1rem;",
        "}",
        "h1, h2, h3 { line-height: 1.25; }",
        ".meta { color: var(--muted); font-size: 0.95rem; }",
        ".lost-block {",
        "  border: 1px solid var(--err-bd);",
        "  background: var(--err-bg);",
        "  border-radius: 6px;",
        "  padding: 0.9rem;",
        "  margin: 0.9rem 0;",
        "  break-inside: avoid;",
        "}",
        ".badge {",
        "  display: inline-block;",
        "  padding: 0.1rem 0.45rem;",
        "  border-radius: 4px;",
        "  border: 1px solid var(--border);",
        "  font-size: 0.85rem;",
        "  font-weight: 600;",
        "}",
        ".badge-err { border-color: var(--err-bd); }",
        ".badge-warn { border-color: var(--warn-bd); background: var(--warn-bg); }",
        ".badge-ok { border-color: var(--ok-bd); background: var(--ok-bg); }",
        ".exc-row {",
        "  display: flex;",
        "  flex-wrap: wrap;",
        "  gap: 0.75rem;",
        "  margin: 0.75rem 0;",
        "}",
        ".exc-card {",
        "  flex: 1 1 15rem;",
        "  min-width: 0;",
        "  background: var(--bg);",
        "  border: 1px solid var(--border);",
        "  border-radius: 6px;",
        "  padding: 0.65rem;",
        "}",
        ".relies { margin-top: 0.4rem; font-weight: 600; }",
        ".nowrap { white-space: nowrap; }",
        ".table-wrap { overflow-x: auto; }",
        "table { border-collapse: collapse; width: 100%; font-size: 0.92rem; }",
        "th, td {",
        "  border: 1px solid var(--border);",
        "  padding: 0.45rem 0.6rem;",
        "  text-align: left;",
        "  vertical-align: top;",
        "}",
        "th { background: var(--card); }",
        "@media print {",
        "  body { background: #ffffff; color: #000000; max-width: none; }",
        "  .lost-block, .exc-card { background: #ffffff; break-inside: avoid; }",
        "}",
        "</style>",
        "</head>",
        "<body>",
        "<header>",
        "<h1>Cardhouse report</h1>",
    ]
    for hline in _headline_lines(analysis):
        parts.append(f"<p><strong>{clean(hline)}</strong></p>")
    parts.append(
        f'<p class="meta">As of {analysis.as_of.isoformat()} (looking ahead {analysis.horizon_days} days).</p>'
    )
    parts.append("</header>")

    explained_in_lost: set[tuple[str, str]] = set()
    hint_printed = False
    joint_hint = _has_joint_accountless_loss(analysis, register)
    circ_hint = _has_circular_accountless(analysis, register)
    lost_showed_accountless_circle = False
    ch001 = [f for f in analysis.findings if f.code == "CH001"]
    if ch001:
        parts.append("<section><h2>Lost</h2>")
        for f in ch001:
            obj_id = f.detail["objective"]
            asset_id = f.detail["asset"]
            obj = register.objectives[obj_id]
            b = analysis.blames[(obj_id, asset_id)]
            status_word = "Lost together" if b.joint else "Lost"
            refs_html = (
                f" &middot; Refs: {', '.join(clean(r) for r in obj.refs)}" if obj.refs else ""
            )
            parts.append('<article class="lost-block">')
            parts.append(
                f'<h3>{_obj_label(register, obj_id, clean)} on {_asset_label(register, asset_id, clean, register.objectives[obj_id].assets)} '
                f'<span class="badge badge-err">{status_word}</span></h3>'
            )
            parts.append(f'<p class="meta">Severity: {clean(obj.severity)}{refs_html}</p>')

            if b.baseline_lost:
                missing_text = "; ".join(clean(format_reason(register, r)) for r in f.detail["missing"])
                parts.append(f"<p>No exception is to blame: {missing_text}.</p>")
            else:
                for idx, grp in enumerate(b.breaking):
                    if idx > 0:
                        parts.append("<p>Or:</p>")
                    lead = _breaking_lead(grp, idx, len(b.breaking), b.joint, clean)
                    parts.append(f"<p>{lead}</p>")
                    parts.append('<div class="exc-row">')
                    for eid in grp:
                        explained_in_lost.add((eid, asset_id))
                        exc = register.exceptions[eid]
                        owner = clean(exc.owner) if exc.owner else "unassigned"
                        approver = clean(exc.approver) if exc.approver else "unspecified"
                        waived = _waived_controls_for_exc(register, exc, asset_id)
                        waived_str = ", ".join(_ctrl_label(register, c, clean) for c in waived)
                        if exc.compensated_by is None:
                            relies_html = "&rarr; relies on nothing, the risk was accepted"
                            if exc.expires is not None and analysis.as_of > exc.expires:
                                relies_html += (
                                    f" (the acceptance ended on {exc.expires.isoformat()})"
                                )
                        else:
                            suffix = _missing_safeguard_suffix(
                                exc, asset_id, analysis, register, clean
                            )
                            relies_html = (
                                f"&rarr; relies on "
                                f"{_render_expr_plain(exc.compensated_by, register, clean)}{suffix}"
                            )
                        ev = analysis.exception_verdicts.get(eid)
                        verdict_word = (
                            _exc_verdict_text(exc, ev.verdict, analysis.as_of) if ev else ""
                        )
                        parts.append('<div class="exc-card">')
                        parts.append(
                            f"<div><strong>{_exc_label(register, eid, clean)}</strong>"
                            + (
                                f' <span class="badge">{clean(verdict_word)}</span>'
                                if verdict_word
                                else ""
                            )
                            + "</div>"
                        )
                        parts.append(
                            f'<div class="meta">Owner: {owner} &middot; Approved by {approver} on '
                            f"{exc.approved.isoformat()}</div>"
                        )
                        parts.append(f"<div>Sets aside {waived_str}</div>")
                        parts.append(f'<div class="relies">{relies_html}</div>')
                        parts.append("</div>")
                    parts.append("</div>")

                involved_set = set(_involved_exceptions(b.breaking))
                for circle in analysis.circles:
                    if len(circle) >= 2 and set(circle) <= involved_set:
                        if sum(1 for m in circle if not register.exceptions[m].accounts) >= 2:
                            lost_showed_accountless_circle = True
                        if len(circle) == 2:
                            parts.append(
                                f"<p>They vouch for each other: {clean(circle[0])} relies on what "
                                f"{clean(circle[1])} sets aside, and the other way round.</p>"
                            )
                        else:
                            names = ", ".join(clean(c) for c in circle)
                            parts.append(f"<p>They vouch for each other in a circle: {names}.</p>")

                rep = _repair_phrase(b.repair, clean, needs_fix=b.needs_fix, asset_id=asset_id)
                if rep:
                    parts.append(f"<p><strong>{rep}</strong></p>")
                if b.truncated:
                    parts.append("<p>More combinations exist beyond the search limit.</p>")
            parts.append("</article>")
        if joint_hint or (circ_hint and lost_showed_accountless_circle):
            parts.append(f"<p>{clean(_ACCOUNTS_HINT)}</p>")
            hint_printed = True
        parts.append("</section>")

    unexplained = _unexplained_void_or_circular(analysis, register, explained_in_lost, clean)
    if unexplained:
        parts.append("<section><h2>Exceptions whose safeguard is not really there</h2><ul>")
        for line in unexplained:
            parts.append(f"<li>{line}</li>")
        parts.append("</ul>")
        if (
            not hint_printed
            and circ_hint
            and _unexplained_has_accountless_circle(analysis, register, explained_in_lost)
        ):
            parts.append(f"<p>{clean(_ACCOUNTS_HINT)}</p>")
            hint_printed = True
        parts.append("</section>")

    ch004 = [f for f in analysis.findings if f.code == "CH004"]
    if ch004:
        parts.append("<section><h2>Resting on another exception</h2><ul>")
        for f in ch004:
            for path in f.detail["chains"]:
                parts.append(f"<li>{_chained_line(path, register, clean)}</li>")
        parts.append("</ul></section>")

    leaning_lines = _leaning_lines(analysis, register, clean)
    if leaning_lines:
        parts.append("<section><h2>Held up by substitutes</h2><ul>")
        for line in leaning_lines:
            parts.append(f"<li>{line}</li>")
        parts.append("</ul></section>")

    coming = _coming_up_items(analysis, register, clean)
    if coming:
        parts.append("<section><h2>Coming up</h2><ul>")
        for _, line in coming:
            parts.append(f"<li>{line}</li>")
        parts.append("</ul></section>")

    hk = _housekeeping_lines(analysis, register, clean)
    if hk:
        parts.append("<section><h2>Housekeeping</h2><ul>")
        for line in hk:
            parts.append(f"<li>{line}</li>")
        parts.append("</ul></section>")

    top_load = _load_entries(analysis)
    if top_load:
        parts.append("<section><h2>Carrying the most weight</h2><ul>")
        for ld in top_load:
            parts.append(f"<li>{_load_line(ld, register, clean)}</li>")
        parts.append("</ul></section>")

    parts.append("<section><h2>All exceptions</h2>")
    parts.append('<div class="table-wrap"><table>')
    parts.append(
        "<thead><tr><th>ID</th><th>Title</th><th>Owner</th><th>Expiry</th>"
        "<th>Verdict</th><th>Why</th></tr></thead><tbody>"
    )
    for exc in register.exceptions.values():
        ev = analysis.exception_verdicts.get(exc.id)
        if ev is not None:
            verdict_text = _exc_verdict_text(exc, ev.verdict, analysis.as_of)
            why_phrases: list[str] = []
            seen_why: set[str] = set()
            for rs in ev.reasons.values():
                for r in rs:
                    phrase = clean(format_reason(register, r))
                    if phrase not in seen_why:
                        seen_why.add(phrase)
                        why_phrases.append(phrase)
            why_text = "; ".join(why_phrases)
        elif exc.closed is not None and exc.closed <= analysis.as_of:
            verdict_text = f"closed ({exc.closed.isoformat()})"
            why_text = ""
        elif exc.approved > analysis.as_of:
            verdict_text = f"starts {exc.approved.isoformat()}"
            why_text = ""
        else:
            verdict_text = "not active"
            why_text = ""
        expiry_text = exc.expires.isoformat() if exc.expires is not None else "none"
        owner_text = clean(exc.owner) if exc.owner else ""
        parts.append(
            "<tr>"
            f'<td class="nowrap">{clean(exc.id)}</td>'
            f"<td>{clean(exc.title)}</td>"
            f"<td>{owner_text}</td>"
            f'<td class="nowrap">{expiry_text}</td>'
            f"<td>{clean(verdict_text)}</td>"
            f"<td>{why_text}</td>"
            "</tr>"
        )
    parts.append("</tbody></table></div></section>")
    parts.extend(["</body>", "</html>"])
    return "\n".join(parts) + "\n"


def _reason_dict(register: Register, reason: Reason) -> dict[str, Any]:
    return {
        "control": reason.pair[0],
        "asset": reason.pair[1],
        "kind": reason.kind,
        "detail": reason.detail,
        "message": format_reason(register, reason),
    }


def _json_safe(value: Any) -> Any:
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Reason):
        return {
            "control": value.pair[0],
            "asset": value.pair[1],
            "kind": value.kind,
            "detail": value.detail,
        }
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def render_json(analysis: Analysis, register: Register) -> str:
    """Render structured JSON output without sorting keys or escaping non-ASCII."""
    ch001 = [f for f in analysis.findings if f.code == "CH001"]
    ch009 = [f for f in analysis.findings if f.code == "CH009"]
    exc_counts = {k: 0 for k in ("solid", "chained", "circular", "void", "accepted")}
    for ev in analysis.exception_verdicts.values():
        exc_counts[ev.verdict] = exc_counts.get(ev.verdict, 0) + 1
    finding_counts = {"error": 0, "warning": 0, "note": 0}
    for f in analysis.findings:
        finding_counts[f.level] = finding_counts.get(f.level, 0) + 1

    held_count = sum(1 for ov in analysis.objective_verdicts if ov.verdict == "held")
    leaning_count = sum(1 for ov in analysis.objective_verdicts if ov.verdict == "leaning")

    objectives_out: list[dict[str, Any]] = []
    for ov in analysis.objective_verdicts:
        obj = register.objectives[ov.objective]
        b: Blame | None = analysis.blames.get((ov.objective, ov.asset))
        blame_dict = None
        if b is not None:
            blame_dict = {
                "baseline_lost": b.baseline_lost,
                "joint": b.joint,
                "truncated": b.truncated,
                "breaking": [list(g) for g in b.breaking],
                "repair": [list(g) for g in b.repair],
                "needs_fix": {
                    eid: [_reason_dict(register, r) for r in rs]
                    for eid, rs in b.needs_fix
                },
                "given_up_by": list(given_up_by(register, b, analysis.as_of)),
            }
        objectives_out.append(
            {
                "objective": ov.objective,
                "title": obj.title,
                "asset": ov.asset,
                "account": _account_for_asset(register, ov.asset),
                "other_accounts": stands_for_other_accounts(
                    register, obj.assets, ov.asset
                ),
                "asset_title": register.assets[ov.asset].title,
                "severity": obj.severity,
                "refs": list(obj.refs),
                "verdict": ov.verdict,
                "on_paper": ov.on_paper,
                "missing": [_reason_dict(register, r) for r in ov.missing],
                "blame": blame_dict,
            }
        )

    exceptions_out: list[dict[str, Any]] = []
    for eid, ev in analysis.exception_verdicts.items():
        exc = register.exceptions[eid]
        exceptions_out.append(
            {
                "id": exc.id,
                "title": exc.title,
                "waives": list(exc.waives),
                "scope": list(exc.scope),
                "accounts": list(exc.accounts),
                "owner": exc.owner,
                "approver": exc.approver,
                "approved": exc.approved.isoformat(),
                "expires": exc.expires.isoformat() if exc.expires is not None else None,
                "closed": exc.closed.isoformat() if exc.closed is not None else None,
                "ticket": exc.ticket,
                "verdict": ev.verdict,
                "verdict_label": _exc_verdict_text(exc, ev.verdict, analysis.as_of),
                "lapsed": _is_open_lapsed(exc, analysis.as_of),
                "by_asset": dict(ev.by_asset),
                "reasons": {
                    a: [_reason_dict(register, r) for r in rs] for a, rs in ev.reasons.items()
                },
            }
        )

    load_out = [
        {
            "control": ld.control,
            "title": register.controls[ld.control].title,
            "leaning": list(ld.leaning),
            "exceptions_hit": list(ld.exceptions_hit),
            "objectives_hit": [[o, a] for o, a in ld.objectives_hit],
            "objectives_hit_without_exceptions": [
                [o, a] for o, a in ld.objectives_hit_without_exceptions
            ],
        }
        for ld in analysis.load
    ]

    timeline_out = [
        {
            "date": ch.date.isoformat(),
            "events": list(ch.events),
            "objective_changes": [
                {"objective": o, "asset": a, "before": bv, "after": av}
                for o, a, bv, av in ch.objective_changes
            ],
            "exception_changes": [
                {"exception": eid, "asset": aid, "before": bv, "after": av}
                for eid, aid, bv, av in ch.exception_changes
            ],
        }
        for ch in analysis.timeline
    ]

    findings_out = [
        {
            "code": f.code,
            "level": f.level,
            "subject": f.subject,
            "message": f.message,
            "detail": _json_safe(f.detail),
        }
        for f in analysis.findings
    ]

    payload = {
        "version": 1,
        "as_of": analysis.as_of.isoformat(),
        "horizon_days": analysis.horizon_days,
        "summary": {
            "protections_total": len(analysis.objective_verdicts),
            "protections_held": held_count,
            "protections_leaning": leaning_count,
            "protections_lost": len(ch001),
            "protections_given_up_knowingly": len(ch009),
            "exceptions_open": len(analysis.exception_verdicts),
            "exceptions_by_verdict": exc_counts,
            "findings_by_level": finding_counts,
        },
        "objectives": objectives_out,
        "exceptions": exceptions_out,
        "circles": [list(c) for c in analysis.circles],
        "load": load_out,
        "timeline": timeline_out,
        "findings": findings_out,
        "accounts_hint": (
            _has_joint_accountless_loss(analysis, register)
            or _has_circular_accountless(analysis, register)
        ),
    }
    return _dump_json(payload)


def render_comparison(
    comparison: Comparison,
    before: Register,
    after: Register,
    as_of: date,
    horizon_days: int,
    fmt: str,
) -> str:
    """Render a propose/diff comparison in text, markdown, or json."""
    before, after = align(before, after)
    relost_map = {(oid, aid): dt for oid, aid, dt in comparison.fixed_lost_again}
    if fmt == "json":
        payload = {
            "version": 1,
            "as_of": as_of.isoformat(),
            "horizon_days": horizon_days,
            "bad": comparison.bad,
            "lost": [
                {
                    "objective": obj_id,
                    "title": after.objectives[obj_id].title,
                    "asset": asset_id,
                    "account": _account_for_asset(after, asset_id),
                    "other_accounts": stands_for_other_accounts(
                        after, after.objectives[obj_id].assets, asset_id
                    ),
                    "asset_title": after.assets[asset_id].title,
                    "date": dt.isoformat(),
                    "breaking": [list(b) for b in breaking],
                    "given_up_by": list(given_up_by(after, breaking, dt)),
                }
                for obj_id, asset_id, dt, breaking in comparison.lost
            ],
            "worse": [
                {
                    "exception": exc_id,
                    "asset": asset_id,
                    "account": _account_for_asset(after, asset_id),
                    "other_accounts": stands_for_other_accounts(
                        after, after.exceptions[exc_id].scope, asset_id
                    ),
                    "asset_title": after.assets[asset_id].title,
                    "title": after.exceptions[exc_id].title,
                    "owner": after.exceptions[exc_id].owner,
                    "before": bv,
                    "after": av,
                    "date": dt.isoformat(),
                }
                for exc_id, asset_id, bv, av, dt in comparison.worse
            ],
            "new": [
                {
                    "exception": exc_id,
                    "title": after.exceptions[exc_id].title,
                    "owner": after.exceptions[exc_id].owner,
                    "verdict": v,
                    "date": dt.isoformat(),
                }
                for exc_id, v, dt in comparison.new
            ],
            "deleted": [
                {
                    "exception": exc_id,
                    "title": before.exceptions[exc_id].title,
                    "owner": before.exceptions[exc_id].owner,
                }
                for exc_id in comparison.deleted
            ],
            "postponed": [
                {"exception": exc_id, "approved": start.isoformat()}
                for exc_id, start in comparison.postponed
            ],
            "removed_assets": [
                {
                    "asset": asset_id,
                    "title": before.assets[asset_id].title,
                }
                for asset_id in comparison.removed_assets
            ],
            "narrowed": [
                {
                    "exception": exc_id,
                    "control": ctrl_id,
                    "asset": asset_id,
                }
                for exc_id, ctrl_id, asset_id in comparison.narrowed
            ],
            "fixed": [
                {
                    "objective": obj_id,
                    "title": before.objectives[obj_id].title,
                    "asset": asset_id,
                    "account": _account_for_asset(before, asset_id),
                    "other_accounts": stands_for_other_accounts(
                        before, before.objectives[obj_id].assets, asset_id
                    ),
                    "asset_title": before.assets[asset_id].title,
                    "lost_again": (
                        relost_map[(obj_id, asset_id)].isoformat()
                        if (obj_id, asset_id) in relost_map
                        else None
                    ),
                }
                for obj_id, asset_id in comparison.fixed
            ],
            "dropped": [
                {
                    "objective": obj_id,
                    "title": before.objectives[obj_id].title,
                    "asset": asset_id,
                    "account": _account_for_asset(before, asset_id),
                    "other_accounts": stands_for_other_accounts(
                        before, before.objectives[obj_id].assets, asset_id
                    ),
                    "asset_title": before.assets[asset_id].title,
                }
                for obj_id, asset_id in comparison.dropped
            ],
            "redefined": list(comparison.redefined),
        }
        return _dump_json(payload)

    if fmt not in ("text", "markdown"):
        raise ValueError(f"unsupported comparison format {fmt!r}")

    clean = _sanitize_text if fmt == "text" else _escape_markdown
    is_md = fmt == "markdown"
    out: list[str] = []

    if comparison.bad:
        headline = "This change breaks or removes protections, safeguards, or open exceptions."
    else:
        headline = "No new unaccepted losses or broken safeguards."

    if is_md:
        out.extend(["# Comparison", "", headline, ""])
    else:
        out.append(_wrap_line(headline, indent="", subsequent_indent=""))
    out.append(
        _wrap_line(
            f"As of {as_of.isoformat()} (looking ahead {horizon_days} days, and over the whole life of every new exception).",
            subsequent_indent="",
        )
    )

    def _emit(line: str, indent: str = "- ", sub: str = "  ") -> None:
        if is_md:
            out.append(f"{indent}{line}")
        else:
            out.append(_wrap_line(line, indent=indent, subsequent_indent=sub))

    if comparison.lost:
        out.append("")
        out.append("## Newly lost protections" if is_md else "Newly lost protections")
        for obj_id, asset_id, dt, breaking in comparison.lost:
            obj_str = _obj_label(after, obj_id, clean)
            asset_str = _asset_label(after, asset_id, clean, after.objectives[obj_id].assets)
            sev = clean(after.objectives[obj_id].severity)
            given_up = given_up_by(after, breaking, dt)
            if given_up:
                who = ", ".join(_exc_label(after, eid, clean) for eid in given_up)
                line = (
                    f"{obj_str} on {asset_str} [{sev}] is given up knowingly from "
                    f"{dt.isoformat()} by {who}."
                )
                other_text = _format_other_breaking_sets(breaking, given_up, after, clean)
                if other_text:
                    line += f" Also broken by: {other_text}."
                _emit(line)
            elif not breaking:
                _emit(f"{obj_str} on {asset_str} [{sev}] is lost from {dt.isoformat()}.")
            else:
                _emit(f"{obj_str} on {asset_str} [{sev}] is lost from {dt.isoformat()}:")
                for idx, grp in enumerate(breaking):
                    if idx > 0:
                        _emit("Or:", indent="  - " if is_md else "  ", sub="  ")
                    if len(grp) == 1:
                        lead = (
                            f"Exception {clean(grp[0])} alone is enough:"
                            if clean(grp[0]).startswith("::")
                            else f"{clean(grp[0])} alone is enough:"
                        )
                    else:
                        lead = "It takes these together:"
                    _emit(lead, indent="  - " if is_md else "  ", sub="  ")
                    for eid in grp:
                        _emit(
                            _exc_label(after, eid, clean),
                            indent="    - " if is_md else "  * ",
                            sub="    ",
                        )

    if comparison.worse:
        out.append("")
        out.append("## Existing exceptions affected" if is_md else "Existing exceptions affected")
        for exc_id, asset_id, bv, av, dt in comparison.worse:
            exc = after.exceptions[exc_id]
            owner = clean(exc.owner) if exc.owner else "unassigned"
            asset_str = _asset_label(after, asset_id, clean, exc.scope)
            if bv == "none":
                old = before.exceptions.get(exc_id)
                was_open = old is not None and is_open(old, dt, as_of)
                why = "did not cover this before" if was_open else "was not open before"
                line = (
                    f"{_exc_label(after, exc_id, clean)} on {asset_str} (owner: {owner}): "
                    f"becomes {VERDICT_WORDS[av]} on {dt.isoformat()} ({why})."
                )
            else:
                line = (
                    f"{_exc_label(after, exc_id, clean)} on {asset_str} (owner: {owner}): "
                    f"changes from {VERDICT_WORDS[bv]} to {VERDICT_WORDS[av]} on {dt.isoformat()}."
                )
            _emit(line)

    if comparison.new:
        out.append("")
        out.append("## New exceptions" if is_md else "New exceptions")
        for exc_id, v, dt in comparison.new:
            exc = after.exceptions[exc_id]
            owner = clean(exc.owner) if exc.owner else "unassigned"
            line = (
                f"{_exc_label(after, exc_id, clean)} (owner: {owner}): {VERDICT_WORDS[v]} "
                f"from {dt.isoformat()}."
            )
            _emit(line)

    if comparison.deleted:
        out.append("")
        out.append("## Deleted open exceptions" if is_md else "Deleted open exceptions")
        for exc_id in comparison.deleted:
            exc = before.exceptions[exc_id]
            owner = clean(exc.owner) if exc.owner else "unassigned"
            _emit(
                f"{_exc_label(before, exc_id, clean)} (owner: {owner}) was open on "
                f"{as_of.isoformat()} and is missing (deleted, not closed)."
            )

    if comparison.postponed:
        out.append("")
        out.append("## Open exceptions moved into the future" if is_md else "Open exceptions moved into the future")
        for exc_id, start in comparison.postponed:
            _emit(
                f"{_exc_label(before, exc_id, clean)} was open on {as_of.isoformat()}, was never closed, "
                f"and its approval now starts on {start.isoformat()}."
            )

    if comparison.removed_assets:
        out.append("")
        out.append("## Removed assets" if is_md else "Removed assets")
        for asset_id in comparison.removed_assets:
            _emit(f"{_asset_label(before, asset_id, clean)} had protections before and is missing.")

    if comparison.narrowed:
        out.append("")
        out.append("## Narrowed exceptions" if is_md else "Narrowed exceptions")
        for exc_id, ctrl_id, asset_id in comparison.narrowed:
            _emit(
                f"{_exc_label(after, exc_id, clean)} no longer covers "
                f"{_ctrl_label(before, ctrl_id, clean)} on "
                f"{_asset_label(before, asset_id, clean, before.exceptions[exc_id].scope)}."
            )

    if comparison.dropped:
        out.append("")
        out.append("## Dropped protections" if is_md else "Dropped protections")
        for obj_id, asset_id in comparison.dropped:
            obj_str = _obj_label(before, obj_id, clean)
            asset_str = _asset_label(before, asset_id, clean, before.objectives[obj_id].assets)
            _emit(f"{obj_str} no longer covers {asset_str}.")

    if comparison.redefined:
        out.append("")
        out.append("## Changed definitions" if is_md else "Changed definitions")
        for item_id in comparison.redefined:
            if item_id in after.objectives:
                _emit(f"Protection {_obj_label(after, item_id, clean)} definition changed.")
            if item_id in after.controls:
                _emit(f"Control {_ctrl_label(after, item_id, clean)} definition changed.")

    if comparison.fixed:
        out.append("")
        out.append("## Restored protections" if is_md else "Restored protections")
        still_lost = {
            (ov.objective, ov.asset)
            for ov in objective_verdicts(State(after, as_of))
            if ov.verdict == "lost"
        }
        for obj_id, asset_id in comparison.fixed:
            obj_str = _obj_label(before, obj_id, clean)
            asset_str = _asset_label(before, asset_id, clean, before.objectives[obj_id].assets)
            still = [
                clean(_account_for_asset(after, p) or "")
                for o, p in sorted(still_lost)
                if o == obj_id and after.assets[p].parent == asset_id
            ]
            rest = f" It is still lost for account {', '.join(still)}." if still else ""
            relost_dt = relost_map.get((obj_id, asset_id))
            if relost_dt is not None:
                _emit(
                    f"{obj_str} on {asset_str} holds again as of {as_of.isoformat()}, "
                    f"but will be lost again on {relost_dt.isoformat()}.{rest}"
                )
            else:
                _emit(f"{obj_str} on {asset_str} holds again as of {as_of.isoformat()}.{rest}")

    return "\n".join(_guard_line_no_workflow(line) for line in out) + "\n"


def _describe_pair_reliance(
    state: State,
    register: Register,
    root_pair: Pair,
    clean: Callable[[str], str],
    *,
    depth: int = 0,
    expanded: set[Pair] | None = None,
) -> list[tuple[int, str]]:
    """Describe how a single control pair stands or is waived in state (iteratively)."""
    from cardhouse.engine import _reason_for_pair  # read-only helper using existing state

    if expanded is None:
        expanded = set()

    lines: list[tuple[int, str]] = []
    stack: list[tuple[str, Any, int]] = [("pair", (root_pair, frozenset()), depth)]

    while stack:
        kind, payload, cur_depth = stack.pop()
        if kind == "text":
            lines.append((cur_depth, payload))
            continue

        pair, visited = payload
        ctrl_str = _ctrl_label(register, pair[0], clean)
        asset_str = _asset_label(register, pair[1], clean)
        if state.direct(pair):
            lines.append((cur_depth, f"{ctrl_str} on {asset_str}: in place"))
            continue

        waivers = state.waivers(pair)
        if not waivers or not state.in_place(pair):
            r = _reason_for_pair(state, pair)
            lines.append((cur_depth, f"{ctrl_str} on {asset_str}: {clean(format_reason(register, r))}"))
            continue

        waiver_names = ", ".join(_exc_label(register, w.id, clean) for w in waivers)
        if state.effective(pair):
            status_note = "waived, safeguard holds through another exception"
        elif state.on_paper(pair):
            status_note = "waived, circular safeguard"
        else:
            status_note = "waived, safeguard missing"
        lines.append((cur_depth, f"{ctrl_str} on {asset_str}: {status_note} ({waiver_names})"))

        if pair in visited:
            lines.append((cur_depth + 1, f"(loop back to {ctrl_str} on {asset_str})"))
            continue
        if pair in expanded:
            lines.append((cur_depth + 1, f"(see {ctrl_str} on {asset_str} above)"))
            continue
        expanded.add(pair)

        next_visited = visited | {pair}
        children: list[tuple[str, Any, int]] = []
        for w in waivers:
            if w.compensated_by is None:
                children.append(
                    ("text", f"{_exc_label(register, w.id, clean)}: no compensating safeguard", cur_depth + 1)
                )
                continue
            seen_p: set[Pair] = set()
            for ref in refs(w.compensated_by):
                np = (ref.control, ref.asset if ref.asset is not None else pair[1])
                if np in seen_p:
                    continue
                seen_p.add(np)
                children.append(("pair", (np, next_visited), cur_depth + 1))
        stack.extend(reversed(children))

    return lines


def render_explain(analysis: Analysis, register: Register, target_id: str) -> str:
    """Render a plain-text explanation of an exception, control, or objective."""
    clean = _sanitize_text
    out: list[str] = []

    def add_line(text: str, *, indent: str = "", subsequent_indent: str = "  ") -> None:
        out.append(_wrap_line(text, indent=indent, subsequent_indent=subsequent_indent))

    if target_id in register.exceptions:
        exc = register.exceptions[target_id]
        add_line(f"Exception: {_exc_label(register, exc.id, clean)}", subsequent_indent="")
        add_line(f"Owner: {clean(exc.owner) or 'unassigned'}", subsequent_indent="  ")
        add_line(f"Approver: {clean(exc.approver) or 'unspecified'}", subsequent_indent="  ")
        add_line(f"Approved: {exc.approved.isoformat()}", subsequent_indent="  ")
        add_line(
            f"Expires: {exc.expires.isoformat() if exc.expires is not None else 'none'}",
            subsequent_indent="  ",
        )
        add_line(
            f"Closed: {exc.closed.isoformat() if exc.closed is not None else 'not closed'}",
            subsequent_indent="  ",
        )
        if exc.ticket:
            add_line(f"Ticket: {clean(exc.ticket)}", subsequent_indent="  ")
        waives_str = ", ".join(_ctrl_label(register, c, clean) for c in exc.waives)
        scope_str = ", ".join(_asset_label(register, a, clean) for a in exc.scope)
        add_line(f"Sets aside: {waives_str}", subsequent_indent="  ")
        add_line(f"Scope: {scope_str}", subsequent_indent="  ")
        if exc.accounts:
            add_line(
                f"Accounts: {', '.join(clean(a) for a in exc.accounts)}",
                subsequent_indent="  ",
            )
        if exc.compensated_by is None:
            add_line("Safeguard: none (risk accepted openly)", subsequent_indent="  ")
        else:
            add_line(
                f"Safeguard: {_render_expr_plain(exc.compensated_by, register, clean)}",
                subsequent_indent="  ",
            )

        ev = analysis.exception_verdicts.get(exc.id)
        out.append("")
        if ev is not None:
            add_line(
                f"Status on {analysis.as_of.isoformat()}: {_exc_verdict_text(exc, ev.verdict, analysis.as_of)}",
                subsequent_indent="  ",
            )
            out.append("Chain of reliance:")
            for asset_id, av in ev.by_asset.items():
                add_line(
                    f"{_asset_label(register, asset_id, clean, exc.scope)}: {VERDICT_WORDS[av]}",
                    indent="- ",
                    subsequent_indent="  ",
                )
                if exc.compensated_by is not None:
                    seen_p: set[Pair] = set()
                    expanded_pairs: set[Pair] = set()
                    for ref in refs(exc.compensated_by):
                        np = (ref.control, ref.asset if ref.asset is not None else asset_id)
                        if np in seen_p:
                            continue
                        seen_p.add(np)
                        for depth, rline in _describe_pair_reliance(
                            analysis.state, register, np, clean, depth=1, expanded=expanded_pairs
                        ):
                            ind = "  " * depth + "* "
                            sub_ind = "  " * (depth + 1)
                            add_line(rline, indent=ind, subsequent_indent=sub_ind)
        elif exc.closed is not None and exc.closed <= analysis.as_of:
            add_line(
                f"Status on {analysis.as_of.isoformat()}: closed on {exc.closed.isoformat()}",
                subsequent_indent="  ",
            )
        else:
            add_line(
                f"Status on {analysis.as_of.isoformat()}: starts on {exc.approved.isoformat()}",
                subsequent_indent="  ",
            )

        waived_pairs = {
            (c, a)
            for c in exc.waives
            for a in exc.scope
            if a in register.controls[c].applies_to
        }
        dep_excs: list[str] = []
        for other in analysis.state.open:
            if other.id == exc.id or other.compensated_by is None:
                continue
            other_refs = {
                (r.control, r.asset if r.asset is not None else a)
                for a in other.scope
                for r in refs(other.compensated_by)
            }
            if other_refs & waived_pairs:
                dep_excs.append(other.id)

        dep_objs: list[tuple[str, str]] = []
        for obj in register.objectives.values():
            for a in obj.assets:
                obj_pairs = {(r.control, r.asset if r.asset is not None else a) for r in refs(obj.requires)}
                if obj_pairs & waived_pairs:
                    dep_objs.append((obj.id, a))

        out.append("")
        out.append("Who relies on what it sets aside:")
        if not dep_excs and not dep_objs:
            add_line("No open exceptions or protections rely on the waived control on these assets.", indent="- ")
        else:
            for deid in dep_excs:
                add_line(f"Exception {_exc_label(register, deid, clean)}", indent="- ")
            for doid, daid in dep_objs:
                add_line(
                    f"Protection {_obj_label(register, doid, clean)} on {_asset_label(register, daid, clean, register.objectives[doid].assets)}",
                    indent="- ",
                )

        first_change = None
        for ch in analysis.timeline:
            for eid, aid, bv, av in ch.exception_changes:
                if eid == exc.id:
                    first_change = (ch.date, aid, bv, av, ch.events)
                    break
            if first_change is not None:
                break

        out.append("")
        out.append("First future change:")
        if first_change is None:
            add_line(f"No verdict change in the next {analysis.horizon_days} days.", indent="- ")
        else:
            dt, aid, bv, av, events = first_change
            bv_w = "not open" if bv == "none" else VERDICT_WORDS[bv]
            av_w = "closed or expired" if av == "none" else VERDICT_WORDS[av]
            ev_text = "; ".join(clean(e) for e in events)
            add_line(
                f"{dt.isoformat()}: {_asset_label(register, aid, clean, exc.scope)} changes from {bv_w} to {av_w} ({ev_text}).",
                indent="- ",
            )

    elif target_id in register.controls:
        ctrl = register.controls[target_id]
        add_line(f"Control: {_ctrl_label(register, ctrl.id, clean)}", subsequent_indent="")
        add_line(f"Status setting: {clean(ctrl.status)}", subsequent_indent="  ")
        if ctrl.start is not None:
            add_line(f"Starts: {ctrl.start.isoformat()}", subsequent_indent="  ")
        if ctrl.until is not None:
            add_line(f"Retires: {ctrl.until.isoformat()}", subsequent_indent="  ")
        if ctrl.verified is not None:
            ver_line = f"Last verified: {ctrl.verified.isoformat()}"
            if ctrl.verify_every_days is not None:
                try:
                    days_txt = str(ctrl.verify_every_days)
                except ValueError:
                    days_txt = f"<{ctrl.verify_every_days.bit_length()}-bit>"
                ver_line += f" (every {days_txt} days)"
            add_line(ver_line, subsequent_indent="  ")
        applies_str = ", ".join(_asset_label(register, a, clean) for a in sorted(ctrl.applies_to))
        add_line(f"Applies to: {applies_str}", subsequent_indent="  ")

        out.append("")
        add_line(f"Where it stands on {analysis.as_of.isoformat()}:")
        for a in sorted(ctrl.applies_to):
            pair = (ctrl.id, a)
            asset_str = _asset_label(register, a, clean)
            if analysis.state.direct(pair):
                add_line(f"{asset_str}: in place", indent="- ")
            elif analysis.state.waivers(pair) and analysis.state.in_place(pair):
                ws = ", ".join(_exc_label(register, w.id, clean) for w in analysis.state.waivers(pair))
                add_line(f"{asset_str}: set aside by {ws}", indent="- ")
            else:
                from cardhouse.engine import _reason_for_pair

                r = _reason_for_pair(analysis.state, pair)
                add_line(f"{asset_str}: {clean(format_reason(register, r))}", indent="- ")

        leaning = [
            exc.id
            for exc in analysis.state.open
            if exc.compensated_by is not None
            and any(r.control == ctrl.id for r in refs(exc.compensated_by))
        ]
        if leaning:
            out.append("")
            out.append("Exceptions leaning on this control:")
            for eid in leaning:
                add_line(_exc_label(register, eid, clean), indent="- ")

        ld = next((item for item in analysis.load if item.control == ctrl.id), None)
        if ld is not None:
            out.append("")
            out.append("If this control failed:")
            add_line(_load_line(ld, register, clean), indent="- ")

        next_events: list[tuple[date, str]] = []
        if ctrl.start is not None and ctrl.start > analysis.as_of:
            next_events.append((ctrl.start, "starts"))
        if ctrl.until is not None and ctrl.until > analysis.as_of:
            next_events.append((ctrl.until, "retires"))
        out.append("")
        out.append("Next scheduled change:")
        if not next_events:
            add_line("None scheduled.", indent="- ")
        else:
            next_events.sort()
            add_line(f"{next_events[0][0].isoformat()}: {next_events[0][1]}.", indent="- ")

    elif target_id in register.objectives:
        obj = register.objectives[target_id]
        add_line(f"Protection: {_obj_label(register, obj.id, clean)}", subsequent_indent="")
        add_line(f"Severity: {clean(obj.severity)}", subsequent_indent="  ")
        if obj.refs:
            add_line(f"Refs: {', '.join(clean(r) for r in obj.refs)}", subsequent_indent="  ")
        add_line(
            f"Requires: {_render_expr_plain(obj.requires, register, clean)}",
            subsequent_indent="  ",
        )
        out.append("")
        add_line(f"Status on {analysis.as_of.isoformat()}:")
        for ov in analysis.objective_verdicts:
            if ov.objective != obj.id:
                continue
            asset_str = _asset_label(register, ov.asset, clean, obj.assets)
            add_line(f"{asset_str}: {OBJ_VERDICT_WORDS[ov.verdict]}", indent="- ")
            b = analysis.blames.get((ov.objective, ov.asset))
            if b is not None:
                if b.baseline_lost:
                    missing_text = "; ".join(clean(format_reason(register, r)) for r in ov.missing)
                    add_line(f"Missing: {missing_text}.", indent="  ")
                else:
                    given_up = given_up_by(register, b, analysis.as_of)
                    if given_up:
                        who = ", ".join(_exc_label(register, eid, clean) for eid in given_up)
                        other_text = _format_other_breaking_sets(
                            b.breaking, given_up, register, clean
                        )
                        msg_line = f"Given up knowingly by {who}."
                        if other_text:
                            msg_line += f" Also broken by: {other_text}."
                        add_line(msg_line, indent="  ")
                    else:
                        for idx, grp in enumerate(b.breaking):
                            if idx > 0:
                                add_line("Or:", indent="  ")
                            lead = _breaking_lead(grp, idx, len(b.breaking), b.joint, clean)
                            add_line(lead, indent="  ")
                            for eid in grp:
                                add_line(
                                    _format_exc_involvement_line(
                                        eid, ov.asset, register, clean, analysis=analysis
                                    ),
                                    indent="  * ",
                                    subsequent_indent="    ",
                                )
                    rep = _repair_phrase(b.repair, clean, needs_fix=b.needs_fix, asset_id=ov.asset)
                    if rep:
                        add_line(rep, indent="  ")

        first_obj_change = None
        for ch in analysis.timeline:
            for oid, aid, bv, av in ch.objective_changes:
                if oid == obj.id:
                    first_obj_change = (ch.date, aid, bv, av, ch.events)
                    break
            if first_obj_change is not None:
                break
        out.append("")
        out.append("First future change:")
        if first_obj_change is None:
            add_line(f"No change in the next {analysis.horizon_days} days.", indent="- ")
        else:
            dt, aid, bv, av, events = first_obj_change
            ev_text = "; ".join(clean(e) for e in events)
            add_line(
                f"{dt.isoformat()}: {_asset_label(register, aid, clean, obj.assets)} changes from "
                f"{OBJ_VERDICT_WORDS[bv]} to {OBJ_VERDICT_WORDS[av]} ({ev_text}).",
                indent="- ",
            )
    else:
        raise KeyError(f"unknown id {target_id!r}")

    related_findings = [
        f
        for f in analysis.findings
        if f.subject == target_id
        or f.subject.startswith(f"{target_id}@")
        or (f.code == "CH002" and target_id in f.detail.get("members", ()))
        or (f.code == "CH009" and target_id in f.detail.get("given_up_by", ()))
    ]
    if related_findings:
        out.append("")
        out.append("Findings:")
        for f in related_findings:
            add_line(f"[{f.code} {f.level}] {clean(f.message)}", indent="- ")

    return "\n".join(_guard_line_no_workflow(line) for line in out) + "\n"
