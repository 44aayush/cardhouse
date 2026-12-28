# Prior art

Searched on 2026-12-28: the web, GitHub repositories and pull requests, patents that came up in those searches, and the Consensus index of papers. A search can only fail to find something; it cannot prove that nothing exists.

## What exists

| Work | What it does | What it does not do |
| --- | --- | --- |
| Exception registers: [exceptionledger](https://github.com/sp-kernel-stack/exceptionledger), [security-exception-register](https://github.com/yashringe/security-exception-register), [grc-exception-manager](https://github.com/PrathyushU/grc-exception-manager) | Lifecycle, expiry, approval by a second person, risk score, tamper-evident log | Each exception is judged by itself. Compensating controls are absent, or a description that lowers a score |
| [TerraWaive](https://github.com/ydah/terrawaive) | Finds and audits ignore comments of Terraform scanners | No compensating controls, no interaction |
| [Kyverno, PR 17690](https://github.com/kyverno/kyverno/pull/17690) (merged September 2026) | An exception applies only if the resource passes the compensating checks written in it | Checks one exception against one resource. The checks cannot refer to other exceptions |
| [Phoenix Security](https://phoenix.security/phoenix-security-compensating-controls-generally-available/) | Commercial. Lowers the risk score of a finding where a compensating control is present | We found no mention of exceptions that undermine each other |
| Attack-path and "toxic combination" products (Wiz, BloodHound and others) | Combine live misconfigurations into attack paths | Start from systems, not from approved exceptions and what they promise |
| Guidance from [secportal](https://secportal.io/research/aged-compensating-control-half-life) and [NHIMG](https://nhimg.org/security-exceptions-and-risk-acceptance-guide) | Describe compensating controls that quietly stop working, and advise periodic review by control and by asset | Advice, not a method or a tool |
| Attack trees, fault trees and [minimal cut sets](https://consensus.app/papers/details/w:8b4cb5e7-6dcd-446c-ba26-5ee08640e50a/) | The mathematics of "which smallest combination breaks it" | Not applied to exception registers in anything we found |
| [Formal policies with exceptions](https://consensus.app/papers/details/w:3b7d0a24-c57b-4f54-a695-49341571e231/) (Cuppens and others) | Logic for which rule applies when a policy has exceptions | Not about compensating controls that are themselves set aside |

## What is new here, as far as we could find

1. Treating the exception register as a dependency graph and asking whether each compensation still stands once every other exception is applied.
2. Reading the same register twice, with a least and a greatest fixpoint, so that the difference is exactly the set of exceptions that only vouch for each other.
3. Naming the smallest sets of exceptions that jointly break a protection, and the smallest sets to close that restore it.
4. Testing a new exception before it is signed, over its whole lifetime, and naming whose existing exception it would undermine.

The ingredients (fixpoints, minimal hitting sets) are textbook material. The application is what we did not find.

## Ideas looked at and dropped

- **Mutation testing for policy code.** [regodrill](https://github.com/adamaKomi/regodrill) already does it for Rego.
- **How few people could together ship unreviewed code on GitHub.** Close work exists: [BloodHound's GitHub extension](https://bloodhound.specterops.io/opengraph/extensions/github/computed-edges) computes who can effectively get past branch protection, and a command in [human-risk-graph](https://github.com/LF3551/human-risk-graph/pull/73) reports who can release a package alone.
- **Replaying a new policy over past infrastructure changes.** [tf-sim](https://github.com/justr00t/tf-sim) has a `backtest` command that runs a new policy over stored Terraform plans and lists what it would have blocked. Styra DAS [replays past decisions](https://docs.styra.com/das/observability-and-audit/decision-logs/log-replay) against a changed policy.
- **Failing the build when an assumption behind a threat model stops being true.** Two early projects already do close to this: [continuous_software_threat_modeling](https://github.com/Shreyas-V-Mohite/continuous_software_threat_modeling) checks code changes against recorded security assumptions, and [threat-model-as-code](https://github.com/Vincent-P-essy/threat-model-as-code) fails CI when the model no longer matches the code.
