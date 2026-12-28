"""Findings and analysis engine for cardhouse."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from cardhouse.engine import (
    is_open,
    Blame,
    ExcVerdict,
    Load,
    ObjVerdict,
    Pair,
    Reason,
    State,
    Support,
    _eval_compiled,
    blame,
    circles,
    exception_verdict,
    load_on_controls,
    objective_verdicts,
    support,
)
from cardhouse.model import Exc, Register, holds, refs, render
from cardhouse.timeline import Change, _clamp_end, event_dates, given_up_by, timeline


def _approval_ended(exc: Exc, d: date) -> bool:
    return exc.expires is not None and d > exc.expires

LEVEL_ORDER: dict[str, int] = {"error": 0, "warning": 1, "note": 2}
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Finding:
    """A single finding produced from analysing a register."""

    code: str
    level: str
    subject: str
    message: str
    detail: dict[str, Any]


@dataclass(frozen=True)
class Analysis:
    """Complete analysis of a register at as_of across horizon_days."""

    as_of: date
    horizon_days: int
    assume_lapse: bool
    state: State
    exception_verdicts: dict[str, ExcVerdict]
    objective_verdicts: list[ObjVerdict]
    blames: dict[tuple[str, str], Blame]
    circles: list[tuple[str, ...]]
    load: list[Load]
    timeline: list[Change]
    findings: list[Finding]
    supports: dict[tuple[str, str], Support] = field(default_factory=dict)


def _label(title: str, item_id: str) -> str:
    return f"{title} ({item_id})" if title else item_id


def _obj_label(register: Register, obj_id: str) -> str:
    obj = register.objectives.get(obj_id)
    return _label(obj.title, obj_id) if obj is not None else obj_id


def _asset_label(register: Register, asset_id: str) -> str:
    asset = register.assets.get(asset_id)
    return _label(asset.title, asset_id) if asset is not None else asset_id


def _ctrl_label(register: Register, ctrl_id: str) -> str:
    ctrl = register.controls.get(ctrl_id)
    return _label(ctrl.title, ctrl_id) if ctrl is not None else ctrl_id


def _exc_label(register: Register, exc_id: str) -> str:
    exc = register.exceptions.get(exc_id)
    return _label(exc.title, exc_id) if exc is not None else exc_id


def format_reason(register: Register, reason: Reason) -> str:
    """Format a Reason into a plain-English phrase without jargon."""
    ctrl_id, asset_id = reason.pair
    ctrl_str = _ctrl_label(register, ctrl_id)
    asset_str = _asset_label(register, asset_id)
    if reason.kind == "not_applied":
        return f"{ctrl_str} does not apply to {asset_str}"
    if reason.kind == "failed":
        return f"{ctrl_str} on {asset_str} has failed"
    if reason.kind == "planned":
        return f"{ctrl_str} on {asset_str} is only planned"
    if reason.kind == "not_started":
        return f"{ctrl_str} on {asset_str} does not start until {reason.detail}"
    if reason.kind == "retired":
        return f"{ctrl_str} on {asset_str} retired on {reason.detail}"
    if reason.kind == "waived":
        waiver_ids = [w for w in reason.detail.split(",") if w]
        waiver_str = ", ".join(_exc_label(register, w) for w in waiver_ids)
        return f"{ctrl_str} on {asset_str} is waived by {waiver_str}"
    return f"{ctrl_str} on {asset_str} is unavailable"


_MAX_EXACT_CHAIN_WAYS = 10_000


def _chained_paths_for_exc(
    state: State,
    register: Register,
    exc: Exc,
    ev: ExcVerdict,
) -> list[dict[str, Any]]:
    """Build one shortest reliance path per chained asset using iterative linear-time BFS."""
    cache = state._cache  # noqa: SLF001
    dir_arr = state._dir_arr  # noqa: SLF001
    paths: list[dict[str, Any]] = []

    for asset_id, asset_verdict in ev.by_asset.items():
        if asset_verdict != "chained":
            continue

        root = (exc.id, asset_id)
        q: deque[tuple[Exc, str]] = deque([(exc, asset_id)])
        visited: set[tuple[str, str]] = {root}
        parent: dict[tuple[str, str], tuple[tuple[str, str], str, str, str]] = {}
        adj: dict[tuple[str, str], list[tuple[str, str]]] = {}
        solid_nodes: set[tuple[str, str]] = set()
        first_solid: tuple[str, str] | None = None

        while q:
            cur_exc, cur_asset = q.popleft()
            u = (cur_exc.id, cur_asset)
            if u in solid_nodes or cur_exc.compensated_by is None:
                continue

            adj_u: list[tuple[str, str]] = []
            seen_pairs: set[Pair] = set()
            for r in refs(cur_exc.compensated_by):
                pair = (r.control, r.asset if r.asset is not None else cur_asset)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                if state.direct(pair) or not state.waivers(pair) or not state.effective(pair):
                    continue
                ctrl_id, target_asset = pair
                for waiver in state.waivers(pair):
                    if waiver.compensated_by is None:
                        continue
                    v = (waiver.id, target_asset)
                    adj_u.append(v)
                    if v not in visited:
                        visited.add(v)
                        parent[v] = (u, ctrl_id, target_asset, waiver.id)
                        w_node = cache.get_exc_comp_compiled(waiver, target_asset)
                        if _eval_compiled(w_node, dir_arr):
                            solid_nodes.add(v)
                            if first_solid is None:
                                first_solid = v
                        else:
                            q.append((waiver, target_asset))
            adj[u] = adj_u

        if first_solid is None:
            continue

        rev_steps: list[dict[str, str]] = []
        cur_node = first_solid
        while cur_node != root:
            prev_node, ctrl_id, target_asset, to_exc_id = parent[cur_node]
            rev_steps.append(
                {
                    "from_exception": prev_node[0],
                    "from_asset": prev_node[1],
                    "control": ctrl_id,
                    "asset": target_asset,
                    "to_exception": to_exc_id,
                }
            )
            cur_node = prev_node
        rev_steps.reverse()

        rev_adj: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for u, vs in adj.items():
            for v in vs:
                rev_adj.setdefault(v, []).append(u)

        can_reach_solid: set[tuple[str, str]] = set(solid_nodes)
        rq: deque[tuple[str, str]] = deque(solid_nodes)
        while rq:
            v = rq.popleft()
            for u in rev_adj.get(v, ()):
                if u not in can_reach_solid:
                    can_reach_solid.add(u)
                    rq.append(u)

        adj_good: dict[tuple[str, str], list[tuple[str, str]]] = {}
        in_deg: dict[tuple[str, str], int] = {u: 0 for u in can_reach_solid}
        for u in can_reach_solid:
            if u in solid_nodes:
                adj_good[u] = []
                continue
            targets = [v for v in adj.get(u, ()) if v in can_reach_solid]
            adj_good[u] = targets
            for v in targets:
                in_deg[v] += 1

        kq: deque[tuple[str, str]] = deque(u for u, deg in in_deg.items() if deg == 0)
        topo: list[tuple[str, str]] = []
        while kq:
            u = kq.popleft()
            topo.append(u)
            for v in adj_good[u]:
                in_deg[v] -= 1
                if in_deg[v] == 0:
                    kq.append(v)

        other_ways: int | str | None
        if len(topo) < len(can_reach_solid):
            other_ways = "many"
        else:
            ways: dict[tuple[str, str], int] = {}
            for u in reversed(topo):
                if u in solid_nodes:
                    ways[u] = 1
                else:
                    total = sum(ways[v] for v in adj_good[u])
                    ways[u] = min(_MAX_EXACT_CHAIN_WAYS + 1, total)
            total_ways = ways.get(root, 1)
            if total_ways <= 1:
                other_ways = None
            elif total_ways <= _MAX_EXACT_CHAIN_WAYS:
                other_ways = total_ways - 1
            else:
                other_ways = "many"

        end_exc = register.exceptions[first_solid[0]]
        end_asset = first_solid[1]
        assert end_exc.compensated_by is not None
        paths.append(
            {
                "root_exception": exc.id,
                "root_asset": asset_id,
                "steps": tuple(rev_steps),
                "end_exception": end_exc.id,
                "end_asset": end_asset,
                "end_expression": render(end_exc.compensated_by),
                "end_controls": tuple(
                    dict.fromkeys(
                        (r.control, r.asset if r.asset is not None else end_asset)
                        for r in refs(end_exc.compensated_by)
                        if state.direct((r.control, r.asset if r.asset is not None else end_asset))
                    )
                ),
                "other_ways": other_ways,
            }
        )
    return paths


def analyse(
    register: Register,
    as_of: date,
    horizon_days: int = 365,
    assume_lapse: bool = False,
) -> Analysis:
    """Run full register evaluation at as_of across horizon_days and emit Findings."""
    state = State(register, as_of, as_of, assume_lapse)
    exc_verdicts: dict[str, ExcVerdict] = {
        exc.id: exception_verdict(state, exc) for exc in state.open
    }
    obj_verdicts = objective_verdicts(state)
    circ_groups = circles(state)
    loads = load_on_controls(register, as_of, as_of, assume_lapse)
    tl_changes = timeline(register, as_of, horizon_days, assume_lapse)

    blames: dict[tuple[str, str], Blame] = {}
    supports: dict[tuple[str, str], Support] = {}
    findings: list[Finding] = []

    # CH001 (error) and CH009 (warning): lost objectives at as_of
    for ov in obj_verdicts:
        if ov.verdict != "lost":
            continue
        b = blame(
            register,
            ov.objective,
            ov.asset,
            as_of,
            as_of=as_of,
            assume_lapse=assume_lapse,
            state=state,
        )
        blames[(ov.objective, ov.asset)] = b
        obj = register.objectives[ov.objective]
        subject = f"{ov.objective}@{ov.asset}"
        given_up = given_up_by(register, b, as_of)

        if given_up:
            who = ", ".join(_exc_label(register, eid) for eid in given_up)
            other_sets = tuple(g for g in b.breaking if not (len(g) == 1 and g[0] in given_up))
            msg = (
                f"{_obj_label(register, ov.objective)} on {_asset_label(register, ov.asset)} "
                f"is given up knowingly by {who}."
            )
            if other_sets:
                other_text = " or ".join(
                    _exc_label(register, g[0])
                    if len(g) == 1
                    else "(" + " and ".join(_exc_label(register, eid) for eid in g) + ")"
                    for g in other_sets
                )
                msg += f" Would also be lost because of {other_text}."
            findings.append(
                Finding(
                    code="CH009",
                    level="warning",
                    subject=subject,
                    message=msg,
                    detail={
                        "objective": ov.objective,
                        "asset": ov.asset,
                        "severity": obj.severity,
                        "given_up_by": given_up,
                        "breaking": b.breaking,
                        "repair": b.repair,
                        "on_paper": ov.on_paper,
                        "baseline_lost": b.baseline_lost,
                        "joint": b.joint,
                        "truncated": b.truncated,
                    },
                )
            )
        else:
            expired_acceptances = [
                register.exceptions[g[0]]
                for g in b.breaking
                if len(g) == 1
                and register.exceptions[g[0]].compensated_by is None
                and register.exceptions[g[0]].expires is not None
                and as_of > register.exceptions[g[0]].expires
            ]
            if b.baseline_lost:
                missing_text = "; ".join(format_reason(register, r) for r in ov.missing)
                msg = (
                    f"{_obj_label(register, ov.objective)} on {_asset_label(register, ov.asset)} "
                    f"is lost: {missing_text}."
                )
            elif expired_acceptances:
                ended = "; ".join(
                    f"the acceptance ({_exc_label(register, e.id)}) ended on {e.expires.isoformat()}"
                    for e in expired_acceptances
                    if e.expires is not None
                )
                msg = (
                    f"{_obj_label(register, ov.objective)} on {_asset_label(register, ov.asset)} "
                    f"is lost ({ended})."
                )
            elif b.joint:
                msg = (
                    f"{_obj_label(register, ov.objective)} on {_asset_label(register, ov.asset)} "
                    f"is lost when open exceptions are taken together."
                )
            else:
                msg = (
                    f"{_obj_label(register, ov.objective)} on {_asset_label(register, ov.asset)} "
                    f"is lost."
                )
            findings.append(
                Finding(
                    code="CH001",
                    level="error",
                    subject=subject,
                    message=msg,
                    detail={
                        "objective": ov.objective,
                        "asset": ov.asset,
                        "severity": obj.severity,
                        "breaking": b.breaking,
                        "repair": b.repair,
                        "on_paper": ov.on_paper,
                        "baseline_lost": b.baseline_lost,
                        "joint": b.joint,
                        "truncated": b.truncated,
                        "missing": ov.missing,
                    },
                )
            )

    # CH002 (error): circular compensation (one per circle, plus solo circular exceptions)
    in_circle: set[str] = set()
    for group in circ_groups:
        in_circle.update(group)
        if len(group) == 1:
            msg = f"{_exc_label(register, group[0])} has a circular safeguard that relies on itself."
        else:
            members_text = ", ".join(_exc_label(register, eid) for eid in group)
            msg = f"Circular safeguard: {members_text} vouch for each other."
        findings.append(
            Finding(
                code="CH002",
                level="error",
                subject=", ".join(group),
                message=msg,
                detail={"members": group, "in_circle": True},
            )
        )

    for ev in exc_verdicts.values():
        if ev.verdict == "circular" and ev.id not in in_circle:
            msg = (
                f"{_exc_label(register, ev.id)} has a circular safeguard because it depends "
                f"on a circle of other exceptions."
            )
            findings.append(
                Finding(
                    code="CH002",
                    level="error",
                    subject=ev.id,
                    message=msg,
                    detail={"members": (ev.id,), "in_circle": False, "reasons": ev.reasons},
                )
            )

    # CH003 (error): void compensation
    for ev in exc_verdicts.values():
        if ev.verdict != "void":
            continue
        seen_reasons: list[Reason] = []
        seen_keys: set[tuple[Pair, str, str]] = set()
        for asset_id, asset_verdict in ev.by_asset.items():
            if asset_verdict != "void":
                continue
            for r in ev.reasons.get(asset_id, ()):
                rk = (r.pair, r.kind, r.detail)
                if rk not in seen_keys:
                    seen_keys.add(rk)
                    seen_reasons.append(r)
        why_text = "; ".join(format_reason(register, r) for r in seen_reasons)
        msg = (
            f"{_exc_label(register, ev.id)} has no working safeguard: {why_text}."
            if why_text
            else f"{_exc_label(register, ev.id)} has no working safeguard."
        )
        findings.append(
            Finding(
                code="CH003",
                level="error",
                subject=ev.id,
                message=msg,
                detail={
                    "reasons": tuple(seen_reasons),
                    "by_asset": dict(ev.by_asset),
                    "reason_phrases": tuple(format_reason(register, r) for r in seen_reasons),
                },
            )
        )

    # CH004 (warning): chained compensation
    for ev in exc_verdicts.values():
        if ev.verdict != "chained":
            continue
        exc = register.exceptions[ev.id]
        chains = _chained_paths_for_exc(state, register, exc, ev)
        msg = (
            f"{_exc_label(register, ev.id)} rests on another exception rather than a "
            f"safeguard directly in place."
        )
        findings.append(
            Finding(
                code="CH004",
                level="warning",
                subject=ev.id,
                message=msg,
                detail={"chains": tuple(chains), "by_asset": dict(ev.by_asset)},
            )
        )

    # CH005 (warning): lapsed (expires < as_of and not closed by as_of)
    for exc in register.exceptions.values():
        if exc.expires is not None and exc.expires < as_of and (
            exc.closed is None or exc.closed > as_of
        ):
            days_lapsed = (as_of - exc.expires).days
            msg = (
                f"{_exc_label(register, exc.id)} expired on {exc.expires.isoformat()} "
                f"and has not been closed."
            )
            findings.append(
                Finding(
                    code="CH005",
                    level="warning",
                    subject=exc.id,
                    message=msg,
                    detail={
                        "expires": exc.expires,
                        "days_lapsed": days_lapsed,
                        "owner": exc.owner,
                    },
                )
            )

    # CH006 (warning): verification overdue on a control leaned on by open exceptions or needed by non-lost objectives
    non_lost_objs = [ov for ov in obj_verdicts if ov.verdict != "lost"]
    for ctrl in register.controls.values():
        if ctrl.verified is None or ctrl.verify_every_days is None:
            continue
        if ctrl.verify_every_days > (date.max - ctrl.verified).days:
            continue
        due = ctrl.verified + timedelta(days=ctrl.verify_every_days)
        if as_of <= due:
            continue
        leaning_excs = tuple(
            exc.id
            for exc in state.open
            if exc.compensated_by is not None
            and any(r.control == ctrl.id for r in refs(exc.compensated_by))
        )
        needing_objs: list[tuple[str, str]] = []
        for ov in non_lost_objs:
            obj = register.objectives[ov.objective]
            if any(
                r.control == ctrl.id
                and state.effective((r.control, r.asset if r.asset is not None else ov.asset))
                for r in refs(obj.requires)
            ):
                needing_objs.append((ov.objective, ov.asset))

        if not leaning_excs and not needing_objs:
            continue

        days_overdue = (as_of - due).days
        day_word = "day" if days_overdue == 1 else "days"
        msg = (
            f"{_ctrl_label(register, ctrl.id)} has not been verified since "
            f"{ctrl.verified.isoformat()} (due {due.isoformat()}, {days_overdue} {day_word} overdue)."
        )
        findings.append(
            Finding(
                code="CH006",
                level="warning",
                subject=ctrl.id,
                message=msg,
                detail={
                    "verified": ctrl.verified,
                    "verify_every_days": ctrl.verify_every_days,
                    "due": due,
                    "days_overdue": days_overdue,
                    "leaning_exceptions": leaning_excs,
                    "needing_objectives": tuple(needing_objs),
                },
            )
        )

    # CH007 (warning): objective/asset not lost at as_of that is lost at some date in horizon
    non_lost_keys = {(ov.objective, ov.asset) for ov in obj_verdicts if ov.verdict != "lost"}
    recorded_future_loss: set[tuple[str, str]] = set()
    future_states: dict[date, State] = {}
    for ch in tl_changes:
        for obj_id, asset_id, _before_v, after_v in ch.objective_changes:
            key = (obj_id, asset_id)
            if key not in non_lost_keys or key in recorded_future_loss or after_v != "lost":
                continue
            recorded_future_loss.add(key)
            fstate = future_states.get(ch.date)
            if fstate is None:
                fstate = State(register, ch.date, as_of, assume_lapse)
                future_states[ch.date] = fstate
            fb = blame(
                register,
                obj_id,
                asset_id,
                ch.date,
                as_of=as_of,
                assume_lapse=assume_lapse,
                state=fstate,
            )
            given_up = given_up_by(register, fb, ch.date)
            obj = register.objectives[obj_id]
            causes = "; ".join(ch.events)
            if given_up:
                who = ", ".join(_exc_label(register, eid) for eid in given_up)
                msg = (
                    f"{_obj_label(register, obj_id)} on {_asset_label(register, asset_id)} "
                    f"will be given up knowingly on {ch.date.isoformat()} by {who} ({causes})."
                )
            else:
                msg = (
                    f"{_obj_label(register, obj_id)} on {_asset_label(register, asset_id)} "
                    f"will be lost on {ch.date.isoformat()} ({causes})."
                )
            findings.append(
                Finding(
                    code="CH007",
                    level="warning",
                    subject=f"{obj_id}@{asset_id}",
                    message=msg,
                    detail={
                        "objective": obj_id,
                        "asset": asset_id,
                        "severity": obj.severity,
                        "date": ch.date,
                        "events": ch.events,
                        "breaking": fb.breaking,
                        "repair": fb.repair,
                        "baseline_lost": fb.baseline_lost,
                        "joint": fb.joint,
                        "truncated": fb.truncated,
                        "given_up_by": given_up,
                    },
                )
            )

    # CH007 again: a loss that somebody signed for outlives the signature.
    signed: dict[tuple[str, str], tuple[date, tuple[str, ...]]] = {}
    for f in findings:
        if f.code == "CH009":
            obj_id, asset_id = f.subject.split("@")
            signed[(obj_id, asset_id)] = (as_of, ())
        elif f.code == "CH007" and f.detail["given_up_by"]:
            signed[(f.detail["objective"], f.detail["asset"])] = (f.detail["date"], f.detail["given_up_by"])
    future_events = event_dates(
        register, as_of, _clamp_end(as_of, horizon_days), as_of, assume_lapse
    )
    start_dates = {c.start for c in register.controls.values() if c.start is not None}
    for (obj_id, asset_id), (since, signers) in signed.items():
        obj = register.objectives[obj_id]
        for dt, events in future_events.items():
            if dt <= since:
                continue
            if dt not in start_dates and any(
                is_open(register.exceptions[s], dt, as_of, assume_lapse)
                and not _approval_ended(register.exceptions[s], dt)
                for s in signers
            ):
                continue
            fstate = future_states.get(dt)
            if fstate is None:
                fstate = State(register, dt, as_of, assume_lapse)
                future_states[dt] = fstate
            if holds(obj.requires, asset_id, fstate.effective):
                continue
            fb = blame(
                register, obj_id, asset_id, dt, as_of=as_of, assume_lapse=assume_lapse, state=fstate
            )
            signers = given_up_by(register, fb, dt)
            if signers:
                continue
            findings.append(
                Finding(
                    code="CH007",
                    level="warning",
                    subject=f"{obj_id}@{asset_id}",
                    message=(
                        f"{_obj_label(register, obj_id)} on {_asset_label(register, asset_id)} is lost "
                        f"from {dt.isoformat()} with nobody accepting it any more ({'; '.join(events)})."
                    ),
                    detail={
                        "objective": obj_id,
                        "asset": asset_id,
                        "severity": obj.severity,
                        "date": dt,
                        "events": events,
                        "breaking": fb.breaking,
                        "repair": fb.repair,
                        "baseline_lost": fb.baseline_lost,
                        "joint": fb.joint,
                        "truncated": fb.truncated,
                        "given_up_by": (),
                        "acceptance_ended": True,
                    },
                )
            )
            break

    # CH008 (note): open exception without expiry
    for exc in state.open:
        if exc.expires is None:
            msg = f"{_exc_label(register, exc.id)} has no expiry date."
            findings.append(
                Finding(
                    code="CH008",
                    level="note",
                    subject=exc.id,
                    message=msg,
                    detail={"owner": exc.owner, "approved": exc.approved},
                )
            )

    # CH010 (warning): leaning objectives and double-counting check
    for ov in obj_verdicts:
        if ov.verdict != "leaning":
            continue
        sup = support(state, ov.objective, ov.asset)
        supports[(ov.objective, ov.asset)] = sup
        obj = register.objectives[ov.objective]
        standing_str = ", ".join(
            p[0] if p[1] == ov.asset else f"{p[0]}@{p[1]}" for p in sup.standing
        )
        obj_str = _obj_label(register, ov.objective)
        asset_str = _asset_label(register, ov.asset)
        if sup.double_counted:
            dc_str = ", ".join(
                p[0] if p[1] == ov.asset else f"{p[0]}@{p[1]}" for p in sup.double_counted
            )
            verb = "counted twice" if sup.certain else "may be counted twice"
            msg = f"{obj_str} on {asset_str} still holds, but only through {standing_str} ({dc_str} {verb})."
        else:
            msg = f"{obj_str} on {asset_str} still holds, but only through {standing_str}."
        findings.append(
            Finding(
                code="CH010",
                level="warning",
                subject=f"{ov.objective}@{ov.asset}",
                message=msg,
                detail={
                    "objective": ov.objective,
                    "asset": ov.asset,
                    "severity": obj.severity,
                    "standing": sup.standing,
                    "double_counted": sup.double_counted,
                    "certain": sup.certain,
                },
            )
        )

    findings.sort(
        key=lambda f: (
            LEVEL_ORDER[f.level],
            SEVERITY_ORDER.get(f.detail.get("severity"), 4),
            f.code,
            f.subject,
        )
    )

    return Analysis(
        as_of=as_of,
        horizon_days=horizon_days,
        assume_lapse=assume_lapse,
        state=state,
        exception_verdicts=exc_verdicts,
        objective_verdicts=obj_verdicts,
        blames=blames,
        circles=circ_groups,
        load=loads,
        timeline=tl_changes,
        findings=findings,
        supports=supports,
    )
