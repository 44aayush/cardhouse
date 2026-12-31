# cardhouse: design

Date: 2026-12-28

## The problem

Security exceptions (waivers, risk acceptances) are approved one at a time. Each names a compensating control: "no MFA on the payroll system, but it is only reachable over the VPN". Months later somebody else approves "the payroll vendor may connect without the VPN, but they must use MFA". Both approvals were reasonable. Together, nothing is left.

Exception registers track owner, expiry, score and approval. None that we found (see prior-art.md) checks whether the compensating control an exception rests on is itself waived, failed, retired, or absent from the system in question. cardhouse does that.

## Goals

- Say, for every exception, whether its compensation really stands.
- Say, for every protection objective on every asset, whether it still holds once all exceptions are taken together, and name the smallest sets of exceptions that break it and the smallest sets to revoke that restore it.
- Answer the approver's question before signing: would this new exception break something, now or later?
- Show what will break in future, for example when a control retires before the exceptions that lean on it end.
- Run offline on a plain YAML file, in CI.

## Non-goals

- Not a register with workflow, approvals or a database.
- Not a judge of whether a compensating control is *adequate*. People declare that; cardhouse checks that it is *there*.
- Not a scanner. Control status is what the register says.

## Register format

YAML or JSON, one or more files (or directories, searched with their subdirectories for *.yaml, *.yml and *.json; names starting with a dot are skipped; broken links and links to directories are errors, never silently ignored), merged. YAML anchors and aliases are not accepted. Duplicate ids, duplicate YAML keys, unknown fields and dangling references are errors, reported together, with file name and the id concerned.

```yaml
version: 1
assets:
  - id: payroll-db
    title: Payroll database        # optional
    groups: [payroll, prod]        # optional
    accounts: [vendor, batch]      # optional, accounts that exceptions may name
controls:
  - id: C-VPN
    title: Reachable only over the staff VPN
    applies_to: [prod]             # asset ids or groups; default every asset
    status: in_force               # in_force (default) | failed | planned
    from: 2025-01-01               # optional, first day in force
    until: 2027-03-01              # optional, first day no longer in force
    verified: 2026-10-01           # optional, last time somebody tested it
    verify_every_days: 90          # optional, needs verified
objectives:
  - id: O-ADMIN
    title: Only staff can reach admin access
    applies_to: [payroll]
    requires: {all: [C-MFA, {any: [C-VPN, C-IPALLOW]}]}
    severity: high                 # low | medium | high (default) | critical
    refs: ["NIS2 Art. 21(2)(i)"]   # optional free text
exceptions:
  - id: EX-1
    title: No MFA on payroll
    waives: [C-MFA]                # one id or a list
    scope: [payroll]               # asset ids or groups, or ["*"]; required
    accounts: [vendor]             # optional, one or a list; default every account
    compensated_by: C-VPN          # expression; leave out for an openly accepted risk
    owner: Finance IT              # optional
    approver: CISO                 # optional
    approved: 2026-02-10           # required, first day it applies
    expires: 2027-02-10            # optional, last day it is valid
    closed: 2026-12-01             # optional, day the control was confirmed back in place
    ticket: SEC-123                # optional
```

An asset id and a group may not share a name. An exception's scope must match at least one asset. A waived control that does not apply to some asset in scope is ignored for that asset; if it applies to none of them that is an error.

An account that an exception names must be declared by every asset in its scope to which a control it waives applies. This is strict on purpose: with a misspelled account, two exceptions that undermine each other would look unrelated.

**Expressions.** A string is a control on the asset being evaluated. `C-WAF@gateway` is that control on another named asset. A list means all. `{all: [...]}`, `{any: [...]}`, `{at_least: 2, of: [...]}` nest freely. Empty lists are errors, and at_least must be between 1 and the number of items.

## Semantics

Everything is evaluated on pairs *(control, asset)* at a date *d*.

**In place.** A pair is *in place* if the control applies to the asset, its status is in_force and from <= d < until.

**Open exceptions.** If `closed` is given, an exception is open exactly when approved <= d < closed, whatever its expiry says: the register states when the control came back. Without `closed` it is open when approved <= d and either d <= expires, or there is no expiry, or it had already lapsed on the as-of date (expires < as_of). An expiry date passing does not bring a control back. For *future* expiries we assume the plan is kept and the control returns the day after, unless --assume-lapse is given, in which case they stay open too.

A pair is *waived* if an open exception waives that control and has that asset in scope (and the control applies there).

**Three readings of the same register.** For a pair p:

- direct(p): in place and not waived.
- effective(p): if p is waived, every open exception covering p must have its compensation satisfied (an exception with no compensation never is); otherwise p must be in place. Compensations are themselves evaluated with effective. This is recursive; cardhouse takes the **least fixpoint**: start from nothing and add only what is supported.
- on_paper(p): the same equations, **greatest fixpoint**: start by believing everything and remove only what is contradicted. This is what one-at-a-time review believes.

All operators are monotone (expressions have no negation), so both fixpoints exist, and direct implies effective implies on_paper. A pair that is on_paper but not effective is held up only by a circle of exceptions vouching for each other.

**Exception verdicts**, per asset in scope, the worst one being the exception's verdict. Order from worst: void, circular, chained, accepted, solid.

| verdict | meaning |
| --- | --- |
| accepted | no compensation claimed; an openly accepted risk |
| solid | compensation satisfied using direct |
| chained | satisfied using effective but not direct: rests on another exception's compensation |
| circular | satisfied using on_paper but not effective |
| void | not satisfied even on_paper |

Each not-solid verdict carries reasons: for each control in the compensation that is not direct, why: not applied to this asset, failed, planned, not yet started, retired on a date, or waived by a named exception.

**Objective verdicts**, per asset it applies to: held (requires satisfied by direct), leaning (by effective only), lost (not by effective). Lost ones also carry on_paper: true when the greatest fixpoint says it is held.

## Accounts

An exception covers every account on its assets unless it names some. The rules above work on pairs *(control, asset)* and do not change. Instead, the register is expanded before it is evaluated:

- Each account *v* that an exception names on asset *a* becomes a place of its own, written `v@a`. The plain id `a` then stands for every account that no exception names.
- A control that applies to *a* applies to all its places. An exception without `accounts` covers all of them, an exception with `accounts` only the places of those accounts.
- A plain reference stays with the same account. `C@a` in an exception or objective about another asset means every place of *a*, because the register does not say which account is used there. If *a* is the only asset the exception or objective is about, `C@a` is the same as `C`.
- An objective is evaluated on `v@a` as well as on `a` only if an exception naming *v* on *a* waives a control the objective depends on there, directly or through the compensations of other exceptions on *a*. Otherwise the answer would be the same, and the report would only repeat itself. Reports call `a` "all other accounts" where some are listed apart.

Each place has its own verdict, breaking sets and repair sets. That is why a risk accepted for one account does not hide that everybody else has lost the same protection.

`propose` and `diff` expand both versions with the accounts named in either, so that they compare like with like. An exception that covered everybody and now names accounts is listed as narrowed.

When a joint loss or a circle involves two or more exceptions that name no account, the report says that they are read as covering everybody and how to change that.

## Who broke it, and how to repair it

For a lost objective let E be the open exceptions, and f(S) = "the objective is effective when only the exceptions in S are still open and all others have been closed". Closing an exception means what it means in the register: the controls it sets aside are confirmed back in place. So for a pair p:

- some exception in S covers p: every one of those must have its compensation satisfied;
- none in S covers p, but one in E does: p counts as in place, because that exception was closed;
- no exception covers p at all: p is in place or not, as the register says.

With that rule f is monotone decreasing in S. If the control behind a closed exception is currently failed, planned, not started or retired, closing it means first getting that control working; the report says so next to the repair (`needs_fix`).

- If f({}) is false the objective is lost because of a gap no exception covers: report the missing controls instead.
- **Breaking sets**: minimal S with f(S) false. If every breaking set has two or more members, no exception is at fault alone: each passes review by itself. This is the headline finding, called a *joint* loss.
- **Repair sets**: minimal R with f(E minus R) true. These are the minimal hitting sets of the breaking sets.

Both are found together by dualize-and-advance: keep the breaking sets found so far, compute their minimal hitting sets H, test f(E minus H); a failure is shrunk to a new breaking set, a success is a repair set; stop when every H succeeds. Only exceptions in the objective's cone of influence are considered. A cap (default 50 of each) sets a `truncated` flag, never silently. Exceptions that break the objective alone belong to every repair set, so they are all collected first, whatever the cap.

## One control doing two jobs

An objective can be leaning because a control stands in for another that the same objective also needs. If O needs MFA and VPN, and MFA is waived "because there is a VPN", then only the VPN is left. PCI DSS refuses such a compensation for the same reason: a control already required for the item under review cannot also compensate for it.

For a leaning objective let X be the direct pairs that appear both in `requires` and in a compensation in its cone. The objective is *double counted* if there is no way to split X into pairs used only by `requires` and pairs used only by compensations such that it is still effective. All splits are tried for up to 10 shared pairs; beyond that every shared pair is given to `requires` only, and the finding says "may".

Within one list of an expression, naming the same control twice is an error, also as `C` and `C@asset` when they resolve to the same pair for some asset the expression is evaluated on.

## Load

For each control, simulate it failing everywhere it is currently direct, and count exceptions that newly become void or circular and objective/asset pairs newly lost; compare with the pairs that would be lost by the same failure if there were no exceptions. The difference is load that exceptions have put on that control.

## Time

Verdicts change only on event dates: approved, the day after expires, closed, control from and until. The day after expires is also an event for an exception that stays open: the gap is the same, but nobody is accepting it any more. The timeline evaluates each event date between as_of and as_of + horizon and reports each change of an objective or exception verdict with the events of that day.

## Proposals and diffs

`propose` adds exceptions from a file and compares before and after on as_of, and on every event date up to the horizon or the end of the last new exception, whichever is later. If a new exception has no end, every date in the register counts. Exceptions are compared asset by asset. Every distinct step down is reported with its first date, not only the first step: an objective whose breaking sets change later is reported again. It reports objectives newly lost, *other people's* exceptions that get worse (with owner, so they can be told), and the verdict of the new exceptions themselves, each with the first date it happens. `diff` does the same for two versions of a register. Both exit 1 if an objective is newly lost (other than knowingly, see CH009), or an exception newly becomes void or circular on some asset (including one that would have ended by then before the change), or an objective no longer covers an asset that is still in the register. `diff` also lists objectives and controls whose definition changed, because it takes definitions on trust. "Newly lost" includes an objective that was given up knowingly before and is now lost without anybody having signed for it. A failing comparison always shows at least one reason.

Deleting is not closing. `diff` fails when an exception that was open on as_of is missing from the new version, when its approval date was moved into the future without it ever being closed, and when an asset that had an objective is missing. If an exception is still there but no longer covers an asset or control it covered before, that is listed without failing: the record that remains says who claims the control is back. A restored objective that will be lost again within the horizon says when.

## Import from a spreadsheet

`import-csv` reads a CSV export and writes a register. It finds the header below title lines, accepts names in place of ids, and understands the usual ways to write a date. Two rules decide the rest: whatever it had to interpret is listed as a note, on stderr and at the top of the file, and dates, systems and accounts that can be read in two ways are errors that say what to type. A column that is not used is listed too. If no column was recognised as compensating controls or as an expiry date but one looks like it, that is an error, because without it every exception would look like an openly accepted risk or one without end.

**Dates.** ISO dates and dates with a month name need no help. For 10/02/2026 the order comes from `--dates`, else from a header such as "Approved (dd/mm/yyyy)", else from the file itself: one date such as 25/02/2026 settles it for all. A file that proves both orders is an error, and so is one that proves neither.

**Names.** catalogue.py lists common controls with the phrases people use for them, so that "2FA" in one row and "Multi-factor authentication" in another are the same control. This matters: two names for one control would hide a circle. A phrase inside a longer text also counts, with a note that repeats the words it did not understand; the control is then linked, so check those notes. "MFA for VPN users" sets aside MFA only. When a file has both control names and control codes, the names link the rows and the codes are understood in compensations. In a compensation it does not count when the text says the control is missing, partial or still to come: "MFA planned for Q3" and "VPN (decommissioned)" become controls of their own with status planned, and so does "?". A column such as "Compensating control status" is read as well: anything but "implemented", "in place" and the like makes the safeguard planned. "None", "n/a", "not required" and "risk accepted by ..." mean that no safeguard is claimed. If such a text names another control than the one set aside, that is an error, because it may describe a safeguard after all. Other names become controls and assets of their own, and names that look alike but were kept apart are listed.

**Status.** Rows that were rejected or withdrawn, that still wait for approval, or that are closed without a closing date are left out, each with a note. Several rows with one id that differ only in the system are one exception.

**Accounts and systems.** "All servers" or "global" means every system, and "all users" every account. "Employees" and other words for everybody mean every account too. Words that name nothing, such as "various", "multiple systems" or "see attachment", are errors. "A / B" and "A and B" are split when one of the names occurs elsewhere in the file, and are otherwise kept as one system, with a note.

**Draft register.** Without `--register` the result is complete. Each control applies to the assets on which it is waived or leaned on, and is assumed to be in force. For each waived control there is one objective, which requires just that control on the assets where it was waived. Since a compensated control counts as effective, this says no more than the exceptions themselves promise: the control or its agreed substitute is there. It is enough to find joint losses and circles, but not protections that need several independent controls. Those have to be added by hand.

**With `--register`** the result holds only exceptions. Every name must match an id, a title or a catalogue control in that register, and the result is validated against it.

## Findings

| code | level | meaning |
| --- | --- | --- |
| CH001 | error | objective lost |
| CH002 | error | circular compensation |
| CH003 | error | void compensation |
| CH004 | warning | chained compensation |
| CH005 | warning | lapsed: past its expiry and never closed |
| CH006 | warning | a control that open exceptions lean on, or that a protection still standing needs, is overdue for verification |
| CH007 | warning | objective held today will be lost within the horizon, or a loss accepted today will still be there when its acceptance has run out |
| CH008 | note | exception without expiry |
| CH009 | warning | objective given up knowingly: one openly accepted risk is enough to lose it |
| CH010 | warning | objective held only by substitutes, with the controls that really stand; says so when one is double counted |

CH009 replaces CH001 when at least one breaking set is a single exception that claims no compensation and whose approval is still valid on that date. Somebody signed for that loss, so it must not drown out the losses nobody knows about. Once the approval has run out nobody is signing for it any more, and the loss is an ordinary CH001. When other exceptions would break the same objective without the accepted one, the finding names them too. The same rule applies to `propose` and `diff`: a newly lost objective of this kind is reported but does not make them fail.

Exit codes: 0 nothing at or above --fail-on (default error), 1 findings, 2 bad input or usage.

## Modules

model.py (dataclasses, loading, validation, expressions), engine.py (state at a date, fixpoints, verdicts, blame, load), timeline.py (events, timeline, compare), findings.py, report.py (text, markdown, html, json), cli.py, csvimport.py, catalogue.py (common controls and their names), examples/.

Python 3.11+, PyYAML the only dependency.
