# Security Policy

This policy covers all DevGuard components: the backend, the scanner CLI, the vulnerability database, the [web frontend](https://github.com/l3montree-dev/devguard-web) and the [Helm chart](https://github.com/l3montree-dev/devguard-helm-chart). Please report everything in **this repository**, even if the issue is in the web frontend or the Helm chart.

## Why this policy is strict

We love the open source spirit and are grateful for every report that makes DevGuard more secure. Your feedback matters to us.

At the same time, we are a small team. Lately we receive more and more security advisories that were generated entirely by AI tools and submitted without anyone checking them. Many describe issues that do not exist, cannot be reproduced or are not exploitable. Triaging them takes hours we would rather spend fixing real problems.

So we have to weigh the effort. We do **not** ban AI. Use it as an assistant to find, understand and write up an issue. But a human must have verified the issue and must stand behind the report. Fully automated reports from bots farming advisories are not welcome and will be closed.

## Advisory or bug issue?

Rate the issue with [CVSS 3.1](https://www.first.org/cvss/calculator/3.1) or [CVSS 4.0](https://www.first.org/cvss/calculator/4.0).

| Severity                  | Where to report                                                                                                                  |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| **High or Critical** (≥ 7.0) | Private [GitHub Security Advisory](https://github.com/l3montree-dev/devguard/security/advisories/new)                       |
| **Medium or lower** (< 7.0)  | Public [bug issue](https://github.com/l3montree-dev/devguard/issues/new?template=bug_report.md)                              |

## Test locally only

Only test against a DevGuard instance running on your own machine (`localhost`), set up the same way as for development. Follow the [local setup guide](https://docs.devguard.org/contributing/getting-started/).

**Do not test against any deployed instance.** This includes our public instances and any instance operated by someone else.

## Requirements for an advisory

Keep it short and straightforward. The goal is a report a reviewer can understand and reproduce in a few minutes.

1. **Human verified.** You reproduced the issue yourself on a local DevGuard setup before submitting.
2. **Deterministic steps to reproduce.** Numbered steps that lead to the same result every time on a fresh local development setup (`localhost`). Start from the local setup guide, state the tag you tested and include the exact requests, commands, configuration and payloads.
3. **Self-contained.** Everything is written in Markdown inside the advisory. No external links, attachments, videos or hosted proof-of-concepts.
4. **Concrete impact.** One or two sentences on what an attacker gains and under which preconditions.
5. **CVSS vector.** A CVSS 3.1 or 4.0 vector string matching the described impact.
6. **Versioning rules:**
   - **Affected versions:** a released tag, either a single version (`v1.20.3`) or a range ending in a tag (`<= v1.20.3`). Do not use free text, branch names or commit hashes.
   - **Patched versions:** leave this field **empty**. We fill it in once a fix is released.

Advisories that do not meet these requirements may be closed without a detailed review.

### Template

```markdown
### Summary
One or two sentences describing the vulnerability.

### Affected component
Backend / scanner CLI / web frontend / Helm chart, plus file or endpoint if known.

### Steps to reproduce
Tested on: local development setup (localhost), tag v1.20.3

1. ...
2. ...
3. ...

### Expected vs. actual behavior
What should happen and what happens instead.

### Impact
What an attacker can achieve and which preconditions are required.

### Suggested fix (optional)
```

## What happens next

Once we have confirmed a report, we start a Coordinated Vulnerability Disclosure. We aim to provide a fix as soon as possible and publish the advisory together with the patched release. If you wish, we credit you as the reporter.

Thank you for helping keep DevGuard and its users safe.
