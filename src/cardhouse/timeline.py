"""Timeline projection and register comparison for cardhouse."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from cardhouse.engine import (
    VERDICT_ORDER,
    Blame,
    State,
    _exception_verdicts_by_asset,
    _objective_verdict_codes,
    blame,
    is_open,
)
from cardhouse.model import Register


@dataclass(frozen=True)
class Change:
    """Verdict changes occurring on a single event date."""

    date: date
    events: tuple[str, ...]
    objective_changes: tuple[tuple[str, str, str, str], ...]
    exception_changes: tuple[tuple[str, str, str, str], ...]


@dataclass(frozen=True)
class Comparison:
    """Comparison of two registers across as_of and the evaluation horizon."""

    lost: tuple[tuple[str, str, date, tuple[tuple[str, ...], ...]], ...]
    worse: tuple[tuple[str, str, str, str, date], ...]
    new: tuple[tuple[str, str, date], ...]
    fixed: tuple[tuple[str, str], ...]
    dropped: tuple[tuple[str, str], ...]
    redefined: tuple[str, ...]
    bad: bool


def _clamp_end(as_of: date, horizon_days: int) -> date:
    if horizon_days >= (date.max - as_of).days:
        return date.max
    if horizon_days <= -(as_of - date.min).days:
        return date.min
    return as_of + timedelta(days=horizon_days)


def event_dates(
    register: Register,
    start: date,
    end: date,
    as_of: date,
    assume_lapse: bool = False,
) -> dict[date, tuple[str, ...]]:
    """Return human-readable events keyed by date for start < date <= end."""
    by_date: dict[date, list[str]] = {}

    def _add(dt: date, text: str) -> None:
        if start < dt <= end:
            by_date.setdefault(dt, []).append(text)

    for ctrl in register.controls.values():
        if ctrl.start is not None:
            _add(ctrl.start, f"{ctrl.id} starts")
        if ctrl.until is not None:
            _add(ctrl.until, f"{ctrl.id} retires")

    for exc in register.exceptions.values():
        _add(exc.approved, f"{exc.id} approved")
        if exc.closed is not None:
            _add(exc.closed, f"{exc.id} closed")
        elif exc.expires is not None and not assume_lapse:
            if exc.expires >= as_of and exc.expires < date.max:
                day_after = exc.expires + timedelta(days=1)
                _add(day_after, f"{exc.id} expires")

    return {dt: tuple(by_date[dt]) for dt in sorted(by_date)}


def timeline(
    register: Register,
    as_of: date,
    horizon_days: int,
    assume_lapse: bool = False,
) -> list[Change]:
    """Evaluate verdicts across event dates in (as_of, as_of + horizon_days]."""
    end = _clamp_end(as_of, horizon_days)
    events_by_date = event_dates(register, as_of, end, as_of, assume_lapse)

    prev_state = State(register, as_of, as_of, assume_lapse)
    prev_obj = _objective_verdict_codes(prev_state)
    prev_exc, _ = _exception_verdicts_by_asset(prev_state)
    exc_covered = prev_state._cache.exc_covered_assets  # noqa: SLF001

    changes: list[Change] = []
    for dt, events in events_by_date.items():
        cur_state = State(register, dt, as_of, assume_lapse)
        cur_obj = _objective_verdict_codes(cur_state)
        cur_exc, _ = _exception_verdicts_by_asset(cur_state)

        obj_changes: list[tuple[str, str, str, str]] = []
        for obj in register.objectives.values():
            for asset_id in obj.assets:
                key = (obj.id, asset_id)
                b_verdict = prev_obj[key]
                a_verdict = cur_obj[key]
                if b_verdict != a_verdict:
                    obj_changes.append((obj.id, asset_id, b_verdict, a_verdict))

        exc_changes: list[tuple[str, str, str, str]] = []
        for exc_id in register.exceptions:
            for asset_id in exc_covered[exc_id]:
                ekey = (exc_id, asset_id)
                b_verdict = prev_exc.get(ekey, "none")
                a_verdict = cur_exc.get(ekey, "none")
                if b_verdict != a_verdict:
                    exc_changes.append((exc_id, asset_id, b_verdict, a_verdict))

        if obj_changes or exc_changes:
            changes.append(
                Change(
                    date=dt,
                    events=events,
                    objective_changes=tuple(obj_changes),
                    exception_changes=tuple(exc_changes),
                )
            )

        prev_obj = cur_obj
        prev_exc = cur_exc

    return changes


def given_up_by(
    register: Register,
    blame_or_breaking: Blame | tuple[tuple[str, ...], ...],
) -> tuple[str, ...]:
    """Return sorted ids of single uncompensated exceptions that alone break the objective."""
    breaking = (
        blame_or_breaking.breaking
        if isinstance(blame_or_breaking, Blame)
        else blame_or_breaking
    )
    found: set[str] = set()
    for group in breaking:
        if len(group) == 1:
            exc = register.exceptions.get(group[0])
            if exc is not None and exc.compensated_by is None:
                found.add(exc.id)
    return tuple(sorted(found))


def compare(
    before: Register,
    after: Register,
    as_of: date,
    horizon_days: int,
    assume_lapse: bool = False,
) -> Comparison:
    """Compare before and after registers across as_of, horizon events, and post-horizon approvals."""
    end = _clamp_end(as_of, horizon_days)
    ev_before = event_dates(before, as_of, end, as_of, assume_lapse)
    ev_after = event_dates(after, as_of, end, as_of, assume_lapse)
    extra_approved = {
        exc.approved
        for exc in after.exceptions.values()
        if exc.id not in before.exceptions
        and exc.approved > end
        and is_open(exc, exc.approved, as_of, assume_lapse)
    }
    dates = sorted({as_of} | set(ev_before) | set(ev_after) | extra_approved)

    common_excs = [exc_id for exc_id in after.exceptions if exc_id in before.exceptions]
    common_exc_set = set(common_excs)
    new_excs = [exc.id for exc in after.exceptions.values() if exc.id not in before.exceptions]
    new_exc_set = set(new_excs)

    lost_by_key: dict[tuple[str, str], list[tuple[date, tuple[tuple[str, ...], ...]]]] = {}
    seen_breakings: dict[tuple[str, str], set[tuple[tuple[str, ...], ...]]] = {}
    fixed_list: list[tuple[str, str]] = []
    worse_by_key: dict[tuple[str, str], list[tuple[str, str, date]]] = {}
    worst_recorded: dict[tuple[str, str], int] = {}
    new_evals: dict[str, list[tuple[date, str]]] = {}

    after_exc_covered: dict[str, tuple[str, ...]] | None = None

    for dt in dates:
        b_state = State(before, dt, as_of, assume_lapse)
        a_state = State(after, dt, as_of, assume_lapse)
        if after_exc_covered is None:
            after_exc_covered = a_state._cache.exc_covered_assets  # noqa: SLF001

        b_obj = _objective_verdict_codes(b_state)
        a_obj = _objective_verdict_codes(a_state)
        b_exc, _ = _exception_verdicts_by_asset(b_state)
        a_exc, a_exc_overall = _exception_verdicts_by_asset(a_state)

        if dt == as_of:
            for obj in before.objectives.values():
                for asset_id in obj.assets:
                    key = (obj.id, asset_id)
                    if b_obj[key] == "lost" and a_obj.get(key) not in (None, "lost"):
                        fixed_list.append(key)

        for obj in after.objectives.values():
            for asset_id in obj.assets:
                key = (obj.id, asset_id)
                if a_obj[key] == "lost" and b_obj.get(key) != "lost":
                    b_res = blame(
                        after,
                        obj.id,
                        asset_id,
                        dt,
                        as_of=as_of,
                        assume_lapse=assume_lapse,
                        state=a_state,
                    )
                    seen_set = seen_breakings.setdefault(key, set())
                    if b_res.breaking not in seen_set:
                        seen_set.add(b_res.breaking)
                        lost_by_key.setdefault(key, []).append((dt, b_res.breaking))

        for (exc_id, asset_id), a_v in a_exc.items():
            if exc_id not in common_exc_set:
                continue
            ekey = (exc_id, asset_id)
            b_v = b_exc.get(ekey)
            prev_worst = worst_recorded.get(ekey)
            if b_v is None:
                if a_v in ("void", "circular") and (
                    prev_worst is None or VERDICT_ORDER[a_v] < prev_worst
                ):
                    worse_by_key.setdefault(ekey, []).append(("none", a_v, dt))
                    worst_recorded[ekey] = VERDICT_ORDER[a_v]
            elif VERDICT_ORDER[a_v] < VERDICT_ORDER[b_v]:
                if prev_worst is None or VERDICT_ORDER[a_v] < prev_worst:
                    worse_by_key.setdefault(ekey, []).append((b_v, a_v, dt))
                    worst_recorded[ekey] = VERDICT_ORDER[a_v]

        for exc_id, overall in a_exc_overall.items():
            if exc_id in new_exc_set:
                new_evals.setdefault(exc_id, []).append((dt, overall))

    lost_list: list[tuple[str, str, date, tuple[tuple[str, ...], ...]]] = []
    for obj in after.objectives.values():
        for asset_id in obj.assets:
            for dt, breaking in lost_by_key.get((obj.id, asset_id), ()):
                lost_list.append((obj.id, asset_id, dt, breaking))

    worse_list: list[tuple[str, str, str, str, date]] = []
    if after_exc_covered is not None:
        for exc_id in common_excs:
            for asset_id in after_exc_covered[exc_id]:
                for bv, av, dt in worse_by_key.get((exc_id, asset_id), ()):
                    worse_list.append((exc_id, asset_id, bv, av, dt))

    new_list: list[tuple[str, str, date]] = []
    for exc_id in new_excs:
        evals = new_evals.get(exc_id)
        if evals:
            worst_rank = min(VERDICT_ORDER[v] for _, v in evals)
            for dt, v in evals:
                if VERDICT_ORDER[v] == worst_rank:
                    new_list.append((exc_id, v, dt))
                    break

    dropped_list: list[tuple[str, str]] = []
    for obj in before.objectives.values():
        after_obj = after.objectives.get(obj.id)
        after_obj_assets = set(after_obj.assets) if after_obj is not None else set()
        for asset_id in obj.assets:
            if asset_id in after.assets and asset_id not in after_obj_assets:
                dropped_list.append((obj.id, asset_id))

    redefined_list: list[str] = []
    # Adding or removing an asset is not a change of every control that applies everywhere.
    common_assets = before.assets.keys() & after.assets.keys()
    for obj_id, b_obj in before.objectives.items():
        a_obj = after.objectives.get(obj_id)
        if a_obj is not None and (
            b_obj.requires != a_obj.requires or b_obj.severity != a_obj.severity
        ):
            redefined_list.append(obj_id)
    for ctrl_id, b_ctrl in before.controls.items():
        a_ctrl = after.controls.get(ctrl_id)
        if a_ctrl is not None and (
            (b_ctrl.applies_to & common_assets) != (a_ctrl.applies_to & common_assets)
            or b_ctrl.status != a_ctrl.status
            or b_ctrl.start != a_ctrl.start
            or b_ctrl.until != a_ctrl.until
        ):
            redefined_list.append(ctrl_id)

    has_unaccepted_loss = any(
        not given_up_by(after, breaking) for _, _, _, breaking in lost_list
    )
    has_bad_worse = any(
        av in ("void", "circular") and bv not in ("void", "circular")
        for _, _, bv, av, _ in worse_list
    )
    has_bad_new = any(v in ("void", "circular") for _, v, _ in new_list)
    bad = has_unaccepted_loss or has_bad_worse or has_bad_new or bool(dropped_list)

    return Comparison(
        lost=tuple(lost_list),
        worse=tuple(worse_list),
        new=tuple(new_list),
        fixed=tuple(fixed_list),
        dropped=tuple(dropped_list),
        redefined=tuple(redefined_list),
        bad=bad,
    )
