# Compliance Framework Dependabot Plugin

Fetches dependabot alerts for GitHub repositories, and passes them through the CCF policy engine.

This plugin is intended to be run as part of an aggregate agent, and will execute the policy suite for each repository.

## Authentication

The plugin authenticates with a token (a fine-grained personal access token, for example) or as a
GitHub App installation. Either needs at minimum the following permissions:

* Dependabot Alerts (read-only) - Used for reading alerts
* Administration (read-only) - Used to check whether a repository has alerts and security updates enabled

With a token:

```yaml
plugins:
  dependabot:
    config:
      token: "github_pat_..."
      organization: octocat
```

### GitHub App authentication

Instead of a token, the plugin can authenticate as a GitHub App installed on the organization.
Organizations can govern apps centrally, and the plugin only ever holds short-lived
installation tokens, which it renews as they expire.

1. Create a GitHub App (organization *Settings → Developer settings → GitHub Apps*) with the
   read-only repository permissions above, and generate a private key for it.
2. Install the app on the organization, for all repositories or the ones the plugin checks.
3. Configure the plugin with the app's ID, the installation's ID (the number at the end of the
   installation's settings URL) and the private key:

```yaml
plugins:
  dependabot:
    config:
      app_id: "123456"
      installation_id: "78901234"
      # The PEM file the app's "Generate a private key" downloads (preferred), or
      private_key_file: /etc/ccf/github-app.pem
      # the key inline, as PEM or base64-encoded PEM (e.g. from an environment variable)
      # private_key: "LS0tLS1CRUdJTi..."
      organization: octocat
```

A `token`, when set, takes precedence over the app settings. With neither, the plugin calls
GitHub unauthenticated.

The app keys use underscores (unlike `included-repositories` and the other existing keys), so
the agent can fill them from environment variables such as
`CCF_PLUGINS_DEPENDABOT_CONFIG_PRIVATE_KEY`, when the agent's config file declares the key
(for example `private_key: ""`).

## Limits

The plugin reads the newest alerts of each repository, and the members of the security team, up to a limit:

```yaml
plugins:
  dependabot:
    config:
      max_alerts_per_repository: "1000" # the default
      max_security_team_members: "1000" # the default
```

A limit is a whole number of at least 1. GitHub gives up to 100 of either in one call, so the defaults allow 10 calls for each
repository, and 10 for the team. When a limit leaves something unread, the remarks of each piece of evidence that it affects
say so and name the setting to raise, and the plugin logs a warning. A policy can then pass although an older alert, which was
not read, violates it.

## Data that cannot be read

The plugin skips a repository when GitHub refuses to let it read the alerts, and logs a warning. When GitHub refuses
repositories and none can be read, the run fails, so that a credential without the permissions above does not look like a
success.

When GitHub refuses the members of the security team, the policies that need no team still get their data, and the run ends with
an error, so that the missing check of who dismissed an alert is seen.

## GitHub Enterprise Server

The plugin calls `https://api.github.com/`. For a GitHub Enterprise Server, set the address of its REST API:

```yaml
plugins:
  dependabot:
    config:
      base_url: https://github.example.com/api/v3/
```

A GitHub App gets its installation tokens from the same address.

## Testing against the emulator

[`emulator/`](emulator/README.md) is a small server that answers as GitHub does, from made-up organizations. With it and the
[CCF plugin harness](https://github.com/compliance-framework/ccf-plugin-harness), which holds each call against GitHub's
published specification, the plugin can be tested without a GitHub organization or a credential. CI runs all of this:

```shell
make emulator-conformance                 # does the emulator answer as GitHub's specification says?
go -C integration test -count=1 ./...     # the plugin against the emulator
e2e/check.sh collect "$(mktemp -d)"        # does the plugin read everything, to the last page of every list?
```

The integration tests build the plugin themselves. Go does not see that they depend on it, so without `-count=1` it can show
an old result.

The scenarios on which each policy has to pass and fail are with the policies, in `scenarios/` of
[plugin-dependabot-policies](https://github.com/compliance-framework/plugin-dependabot-policies) and
[plugin-dependabot-granular-policies](https://github.com/compliance-framework/plugin-dependabot-granular-policies). The CI job
`ci / policies` runs this plugin and this emulator with them. To do the same with a checkout of such a repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-dependabot-policies" --plugin "$PWD"
```

When a change here has to change what a policy says, open the pull request here first. Then name its commit in
`scenarios/plugin.yaml` of the policies' pull request, and merge that one before this one.

## Integration testing against GitHub

These tests need a GitHub token to call the GitHub API.

```shell
GITHUB_TOKEN="<TOKEN>" go test ./... -v --tags integration
```

## Policies

When writing OPA / Rego policies for this plugin, they must be added under the `compliance_framework` rego package:

```rego
# deny_critical_severity.rego
# package compliance_framework.[YOUR_RULE_PATH]
package compliance_framework.deny_critical_severity
```

## Releases

This plugin is released using goreleaser to build binaries, and GOOCI to upload artifacts to OCI,
which will ensure a binary is built for most OS and Architecture combinations.

You can find the binaries on each release of this plugin in the GitHub releases page.

You can find the OCI implementations in the GitHub Packages page.
