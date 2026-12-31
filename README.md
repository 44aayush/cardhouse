# cardhouse

In February somebody signs an exception: the payroll system does not support MFA, but that is acceptable because it can only be reached over the VPN. In July somebody else signs another: the payroll vendor may connect without the VPN, because they must use MFA.

Both decisions were reasonable. Together, payroll has neither.

Exception registers check each entry by itself: is it approved, is it expired, what is its score. cardhouse reads the whole register at once and checks whether the safeguard each exception relies on is still there when all the other exceptions apply. It works on a plain YAML file, runs offline, and changes nothing.

## Try it

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/).

```sh
uv run cardhouse demo                                # a fictional town council with 9 exceptions
uv run cardhouse demo --format html -o report.html   # the same as a page
uv run cardhouse demo --propose                      # should they sign a tenth?
```

Part of the output:

```text
2 of 9 protections are gone once all 9 open exceptions are taken together.
1 more was given up knowingly. 6 hold. 2 of those hold only through substitutes.
As of 2026-12-28 (looking ahead 365 days).

Lost
- Only our own staff can get administrator access (O-ADMIN) on Payroll database (payroll-db)
  [severity: critical; refs: NIS2 Art. 21(2)(j)]
  No single exception does this. It takes these together:
  * EX-101 (Payroll software does not support MFA), owner: Finance IT, approved by CISO on
    2026-02-10; sets aside Multi-factor sign-in for administrators (C-MFA), relying on Reachable
    only over the staff VPN (C-VPN), which EX-114 sets aside.
  * EX-114 (Payroll vendor connects without our VPN for support), owner: Procurement, approved by
    Head of IT on 2026-07-03; sets aside Reachable only over the staff VPN (C-VPN), relying on
    Multi-factor sign-in for administrators (C-MFA), which EX-101 sets aside.
  They vouch for each other: EX-101 relies on what EX-114 sets aside, and the other way round.
  To restore it, close EX-101 or EX-114.
...
Held up by substitutes
- Only our own staff can get administrator access (O-ADMIN) on Backup server (backup-server): still
  holds, but only through C-VPN. C-VPN is counted twice: this protection already needs it, and
  EX-119 also offers it in place of C-MFA.
...
Coming up
- 2027-04-01: Only our own staff can get administrator access (O-ADMIN) on Backup server
  (backup-server) will be lost (C-VPN retires; C-ZTNA starts; EX-119 still open).
```

## What it tells you

- **Protections that are gone**, and the smallest group of exceptions responsible. Often no single one is at fault, which is why nobody noticed. It also lists which ones to close to get the protection back.
- **Exceptions that vouch for each other**, in circles of any length.
- **Exceptions whose safeguard is missing**: waived by somebody else, failed, retired, or never installed on that system.
- **Safeguards counted twice.** If a protection needs MFA and a VPN, and MFA is waived "because there is a VPN", only the VPN is left.
- **What will break later**, for example when the VPN is retired in April but an exception leans on it until June.
- **Which controls carry the most weight**, because many exceptions lean on them.
- **Approvals that lapsed** while the gap stayed open.

A risk that somebody accepted openly, with no safeguard claimed, is listed separately. That was a decision, not a surprise.

## Use it on your own register

Describe your systems, your controls, what must stay protected, and the exceptions:

```yaml
version: 1
assets:
  - {id: payroll-db, title: Payroll database, groups: [internal]}
controls:
  - {id: C-MFA, title: Multi-factor sign-in}
  - {id: C-VPN, title: Reachable only over the staff VPN, applies_to: [internal]}
objectives:
  - id: O-ADMIN
    title: Only our own staff can get administrator access
    applies_to: [internal]
    requires: {all: [C-MFA, C-VPN]}
exceptions:
  - id: EX-101
    title: Payroll software does not support MFA
    waives: C-MFA
    scope: [payroll-db]
    compensated_by: C-VPN        # leave out if the risk is simply accepted
    owner: Finance IT
    approved: 2026-02-10
    expires: 2027-02-10
```

**Exceptions for one account.** An exception covers every account on the systems it names, unless you say otherwise. Suppose the vendor account has no MFA because it comes in over the VPN, and the batch account skips the VPN because it must use MFA. Nothing is lost: each account still has one of the two. Tell cardhouse so, or it will report a loss that is not there:

```yaml
assets:
  - {id: payroll-db, accounts: [vendor, batch]}   # the accounts exceptions may name
exceptions:
  - id: EX-114
    accounts: [vendor]                            # leave out for every account
    # and the other fields as above
```

Each named account then gets its own line in the report. An account that the system does not list is an error, because a spelling mistake would make two exceptions look unrelated and hide a real loss.

The [design document](docs/design.md) describes every field. The [demo register](src/cardhouse/examples/council.yaml) is a complete example.

```sh
uv run cardhouse check register.yaml                          # everything, as of today
uv run cardhouse propose register.yaml --add new.yaml         # before signing a new exception
uv run cardhouse diff old.yaml new.yaml                       # what did this change do?
uv run cardhouse explain EX-101 register.yaml                 # one exception, control or objective
uv run cardhouse import-csv exceptions.csv -o register.yaml   # start from a spreadsheet
```

`check`, `propose` and `diff` write text, Markdown or JSON; `check` also writes HTML. They exit with 0 when nothing is broken, 1 when something is and 2 when the input is wrong, so they fit in a pipeline. `check` prints future losses and other warnings but does not fail on them unless you add `--fail-on warning`. [examples/github-workflow.yml](examples/github-workflow.yml) checks every pull request that changes a register kept in git, and shows the result on its summary page.

## Start from a spreadsheet

You do not have to describe everything by hand first. Save your exception list as CSV and run:

```sh
uv run cardhouse import-csv exceptions.csv -o register.yaml
uv run cardhouse check register.yaml
```

It needs a column for the control that is set aside, one for the system and one for the approval date. Columns for the compensating control, account, owner, expiry and status are used when they are there. The usual column names are recognised, and `--map field=Column` handles the others (`--map field=-` leaves a column out).

- **Names are fine**, IDs are not needed. "MFA", "2FA" and "Multi-factor authentication" become one control, and so do other common controls. Whatever it had to interpret is listed, so read that list.
- **The usual date formats are fine**, such as 25/02/2026, 2/25/2026, 25-Feb-26 and 2026-02-25. Whether the day or the month comes first is worked out from the whole file. If the file does not settle it, cardhouse asks for `--dates dmy` or `--dates mdy` and does not guess.
- **The draft is a complete register**: the systems, the controls, and one protection for each control that was set aside, saying that this control or its agreed substitute must be there. That is enough to find exceptions that undo each other.

The draft assumes that every control in the spreadsheet really works, unless the text says that it is missing or planned. Correct what does not, then add the protections that need several controls at once, starting with your most important systems. A spreadsheet cannot tell cardhouse about those.

Once you have a register, `import-csv more.csv --register register.yaml -o more.yaml` matches new rows to the names already in it, and rejects names it does not know.

## What it cannot do

- It believes the register. If the file says a control is in force, cardhouse takes that as true. Give controls `verified` and `verify_every_days` to be told when that belief is getting old.
- It does not judge whether a safeguard is *good enough* for the risk, only whether it is there.
- It cannot see gaps nobody wrote down.
- It takes each account name as a separate account. If "admins" includes "vendor", name both in the exception. If a control cannot really be switched off for one account only, leave `accounts` out.
- When a safeguard is on another system (`C-WAF@gateway`), it must hold for every account there, because the register does not say which account is used to get through.
- Protections are yes or no. There are no scores or probabilities.

## How it works

Each control on each system is a node, and each exception makes a waived control depend on its safeguard. cardhouse solves that graph twice. The first time it accepts only what can be traced back to a control that is really in place. The second time it believes everything that is not contradicted, as a reviewer does when reading one exception at a time. Where the two answers differ, exceptions are holding each other up and nothing is holding up the group. The groups to blame and the ways to repair them come from the same mathematics that reliability engineers use to find which failures together bring a system down.

The tests compare the engine with a slow, separate implementation that tries every combination on hundreds of random registers.

- [Design](docs/design.md): exact rules, finding codes, file format
- [Prior art](docs/prior-art.md): what already exists, what we searched, and what appears to be new

## Development

```sh
uv run --with pytest python -m pytest -q
```

MIT license.
