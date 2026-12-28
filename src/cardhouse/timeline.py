"""Timeline projection and register comparison for cardhouse."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from cardhouse.engine import (
    VERDICT_ORDER,
    Blame,
    State,
    blame,
    exception_verdict,
    is_open,
    objective_verdicts,
)
from cardhouse.model import Register


@dataclass(frozen=True)
class Change:
    """Verdict changes occurring on a single event date."""

    date: date
    events: tuple[str, ...]
    objective_changes: tuple[tuple[str, str, str, str], ...]
    exception_changes: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class Comparison:
    """Comparison of two registers across as_of and the evaluation horizon."""

    lost: tuple[tuple[str, str, date, tuple[tuple[str, ...], ...]], ...]
    worse: tuple[tuple[str, str, str, date], ...]
    new: tuple[tuple[str, str, date], ...]
    fixed: tuple[tuple[str, str], ...]
    bad: bool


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
        if exc.expires is not None and not assume_lapse:
            day_after = exc.expires + timedelta(days=1)
            already_lapsed = exc.expires < as_of and (
                exc.closed is None or exc.closed > as_of
            )
            already_closed = exc.closed is not None and exc.closed <= day_after
            if not already_lapsed and not already_closed:
                _add(day_after, f"{exc.id} expires")
        if exc.closed is not None:
            _add(exc.closed, f"{exc.id} closed")

    return {dt: tuple(by_date[dt]) for dt in sorted(by_date)}


def timeline(
    register: Register,
    as_of: date,
    horizon_days: int,
    assume_lapse: bool = False,
) -> list[Change]:
    """Evaluate verdicts across event dates in (as_of, as_of + horizon_days]."""
    end = as_of + timedelta(days=horizon_days)
    events_by_date = event_dates(register, as_of, end, as_of, assume_lapse)

    prev_state = State(register, as_of, as_of, assume_lapse)
    prev_obj = {
        (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(prev_state)
    }
    prev_exc = {
        exc.id: exception_verdict(prev_state, exc).verdict for exc in prev_state.open
    }

    changes: list[Change] = []
    for dt, events in events_by_date.items():
        cur_state = State(register, dt, as_of, assume_lapse)
        cur_obj = {
            (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(cur_state)
        }
        cur_exc = {
            exc.id: exception_verdict(cur_state, exc).verdict for exc in cur_state.open
        }

        obj_changes: list[tuple[str, str, str, str]] = []
        for obj in register.objectives.values():
            for asset_id in obj.assets:
                key = (obj.id, asset_id)
                b_verdict = prev_obj[key]
                a_verdict = cur_obj[key]
                if b_verdict != a_verdict:
                    obj_changes.append((obj.id, asset_id, b_verdict, a_verdict))

        exc_changes: list[tuple[str, str, str]] = []
        for exc_id in register.exceptions:
            b_verdict = prev_exc.get(exc_id, "none")
            a_verdict = cur_exc.get(exc_id, "none")
            if b_verdict != a_verdict:
                exc_changes.append((exc_id, b_verdict, a_verdict))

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
    """Compare before and after registers across as_of and the union of event dates."""
    end = as_of + timedelta(days=horizon_days)
    ev_before = event_dates(before, as_of, end, as_of, assume_lapse)
    ev_after = event_dates(after, as_of, end, as_of, assume_lapse)
    dates = sorted({as_of} | set(ev_before) | set(ev_after))

    before_obj_by_date: dict[date, dict[tuple[str, str], str]] = {}
    after_obj_by_date: dict[date, dict[tuple[str, str], str]] = {}
    before_exc_by_date: dict[date, dict[str, str]] = {}
    after_exc_by_date: dict[date, dict[str, str]] = {}

    for dt in dates:
        b_state = State(before, dt, as_of, assume_lapse)
        a_state = State(after, dt, as_of, assume_lapse)
        before_obj_by_date[dt] = {
            (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(b_state)
        }
        after_obj_by_date[dt] = {
            (ov.objective, ov.asset): ov.verdict for ov in objective_verdicts(a_state)
        }
        before_exc_by_date[dt] = {
            exc.id: exception_verdict(b_state, exc).verdict for exc in b_state.open
        }
        after_exc_by_date[dt] = {
            exc.id: exception_verdict(a_state, exc).verdict for exc in a_state.open
        }

    # Lost objectives: lost in after and not lost in before on the same date.
    lost_list: list[tuple[str, str, date, tuple[tuple[str, ...], ...]]] = []
    for obj in after.objectives.values():
        for asset_id in obj.assets:
            key = (obj.id, asset_id)
            for dt in dates:
                if (
                    after_obj_by_date[dt][key] == "lost"
                    and before_obj_by_date[dt].get(key) != "lost"
                ):
                    b_res = blame(
                        after, obj.id, asset_id, dt, as_of=as_of, assume_lapse=assume_lapse
                    )
                    lost_list.append((obj.id, asset_id, dt, b_res.breaking))
                    break

    # Fixed objectives: lost in before and not lost in after on as_of.
    fixed_list: list[tuple[str, str]] = []
    b_as_of_obj = before_obj_by_date[as_of]
    a_as_of_obj = after_obj_by_date[as_of]
    for obj in before.objectives.values():
        for asset_id in obj.assets:
            key = (obj.id, asset_id)
            if (
                b_as_of_obj[key] == "lost"
                and key in a_as_of_obj
                and a_as_of_obj[key] != "lost"
            ):
                fixed_list.append(key)

    # Worse exceptions: present in both, with a worse verdict on the same date.
    worse_list: list[tuple[str, str, str, date]] = []
    newly_bad_existing = False
    for exc_id in after.exceptions:
        if exc_id not in before.exceptions:
            continue
        recorded_worse = False
        for dt in dates:
            b_v = before_exc_by_date[dt].get(exc_id)
            a_v = after_exc_by_date[dt].get(exc_id)
            if a_v in ("void", "circular") and b_v not in ("void", "circular"):
                newly_bad_existing = True
            if (
                not recorded_worse
                and b_v is not None
                and a_v is not None
                and VERDICT_ORDER[a_v] < VERDICT_ORDER[b_v]
            ):
                worse_list.append((exc_id, b_v, a_v, dt))
                recorded_worse = True

    # New exceptions: only in after, worst verdict across open dates (plus approved if after horizon).
    new_list: list[tuple[str, str, date]] = []
    extra_states: dict[date, State] = {}
    for exc in after.exceptions.values():
        if exc.id in before.exceptions:
            continue
        open_evals: list[tuple[date, str]] = []
        for dt in dates:
            v = after_exc_by_date[dt].get(exc.id)
            if v is not None:
                open_evals.append((dt, v))
        if not open_evals and exc.approved > end and is_open(exc, exc.approved, as_of, assume_lapse):
            st = extra_states.get(exc.approved)
            if st is None:
                st = State(after, exc.approved, as_of, assume_lapse)
                extra_states[exc.approved] = st
            open_evals.append((exc.approved, exception_verdict(st, exc).verdict))

        if open_evals:
            worst_rank = min(VERDICT_ORDER[v] for _, v in open_evals)
            for dt, v in open_evals:
                if VERDICT_ORDER[v] == worst_rank:
                    new_list.append((exc.id, v, dt))
                    break

    has_unaccepted_loss = any(
        not given_up_by(after, breaking) for _, _, _, breaking in lost_list
    )
    bad = (
        has_unaccepted_loss
        or newly_bad_existing
        or any(v in ("void", "circular") for _, v, _ in new_list)
    )

    return Comparison(
        lost=tuple(lost_list),
        worse=tuple(worse_list),
        new=tuple(new_list),
        fixed=tuple(fixed_list),
        bad=bad,
    )
