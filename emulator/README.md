# GitHub API emulator

A small server that answers the GitHub API operations this plugin reads, from made-up organizations. It is a Go module of its
own, so the plugin's build and tests do not include it, and it is written with the kit of the
[CCF plugin harness](https://github.com/compliance-framework/ccf-plugin-harness). `go.mod` has the version of the harness
that everything here runs with.

| Operation | What it answers |
|---|---|
| `repos/list-for-org` | The repositories of an organization, in pages |
| `repos/check-vulnerability-alerts` | 204 when Dependabot alerts are turned on for a repository, and 404 when they are not |
| `repos/check-automated-security-fixes` | Whether Dependabot security updates are on or paused for a repository, and 404 when they are off |
| `dependabot/list-alerts-for-repo` | The alerts of a repository, in pages that lead on with `after` |
| `teams/list-members-in-org` | The members of a team, in pages |
| `apps/create-installation-access-token` | A token for a GitHub App. The kit answers this one |

`scenarios/baseline.yaml` is what it holds when it starts, and `many.yaml` has more of everything than one page.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | What GitHub's specification leaves out: the form of errors, rate limits, and which objects are stored |
| `scenarios/` | The states that it can start with |
| `conformance/` | Checks of the answers, made with go-github, the client library that the plugin uses |
| `scope.json`, `spec.lock`, `spec/` | **Generated, do not edit.** The operations, and the part of GitHub's specification that they need, with its licence (MIT) |

## Known differences from GitHub

- **Missing permissions.** Without the permission for them, `repos/check-vulnerability-alerts`, `repos/check-automated-security-fixes` and the alerts give a 403. What
  GitHub answers for the first one is not documented: a 404 there would look like alerts that are turned off.
- **Alerts that are turned off.** Asking for the alerts of such a repository gives a 403. GitHub's
  specification lists the status and does not say when it comes.
- **Filters of alerts.** `classification`, `epss_percentage`, `has`, `assignee`, `relationship` and `before` are not there, and
  a call with one of them fails the run.
- **Alert numbers.** Alerts that a scenario repeats have large numbers that are not in order.
