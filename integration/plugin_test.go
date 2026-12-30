// Package integration runs the plugin against the emulator in emulator/.
package integration

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-dependabot/emulator"
	"github.com/compliance-framework/plugin-dependabot/integration/plugin"
)

func TestMain(m *testing.M) {
	if _, err := plugin.Build(); err != nil { // before kittest sets its proxy
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// input is what the policies get of a repository.
type input struct {
	Alerts []struct {
		Number int    `json:"number"`
		State  string `json:"state"`
	} `json:"alerts"`
	SecurityTeamMembers []struct {
		Login string `json:"login"`
	} `json:"security_team_members"`
}

func start(t *testing.T, options ...kittest.Option) (*kittest.Env, map[string]string) {
	t.Helper()
	env := kittest.Start(t, emulator.Contract, emulator.Register, options...)
	return env, map[string]string{
		"base_url":           env.URL,
		"token":              env.Creds.Token,
		"organization":       "example-org",
		"security-team-name": "security",
	}
}

// bundled gives the input of each repository.
func bundled(t *testing.T, evidence []plugin.Evidence) map[string]input {
	t.Helper()
	out := map[string]input{}
	for _, e := range evidence {
		var in input
		if err := json.Unmarshal(e.Input, &in); err != nil {
			t.Fatal(err)
		}
		if _, twice := out[e.Repository()]; twice {
			t.Errorf("%s was evaluated twice", e.Repository())
		}
		out[e.Repository()] = in
	}
	return out
}

func equal(t *testing.T, what string, got, want []string) {
	t.Helper()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

func TestReadsTheAlertsOfEachRepository(t *testing.T) {
	_, config := start(t)
	evidence, err := plugin.Collect(t, config)
	if err != nil {
		t.Fatal(err)
	}
	repos := bundled(t, evidence)
	// Without attic, which is archived, and quiet, where the alerts are turned off.
	equal(t, "repositories", slices.Collect(maps.Keys(repos)), []string{"example-org/app", "example-org/web", "example-org/lib-1", "example-org/lib-2"})
	for repo, want := range map[string]int{"example-org/app": 10, "example-org/web": 4, "example-org/lib-1": 0} {
		if got := len(repos[repo].Alerts); got != want {
			t.Errorf("%s has %d alerts, want %d", repo, got, want)
		}
	}
	var team []string
	for _, m := range repos["example-org/app"].SecurityTeamMembers {
		team = append(team, m.Login)
	}
	equal(t, "security team", team, []string{"chief", "guard-1", "guard-2", "guard-3"})
}

func TestReadsEveryPage(t *testing.T) {
	_, config := start(t, kittest.Scenario("many"))
	evidence, err := plugin.Collect(t, config)
	if err != nil {
		t.Fatal(err)
	}
	repos := bundled(t, evidence)
	if len(repos) != 44 {
		t.Errorf("%d repositories, want 44", len(repos))
	}
	app := repos["example-org/app"]
	if len(app.Alerts) != 131 {
		t.Errorf("%d alerts, want 131", len(app.Alerts))
	}
	if n := len(app.Alerts); n == 0 || app.Alerts[n-1].State != "open" {
		t.Error("the open alert on the last page is missing")
	}
	if len(app.SecurityTeamMembers) != 114 {
		t.Errorf("%d members of the security team, want 114", len(app.SecurityTeamMembers))
	}
}

func TestGranularEvaluatesEachAlert(t *testing.T) {
	_, config := start(t)
	config["operational-mode"] = "Granular"
	config["included-repositories"] = "example-org/web"
	evidence, err := plugin.Collect(t, config)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 4 {
		t.Errorf("%d evaluations, want one for each of 4 alerts", len(evidence))
	}
	for _, e := range evidence {
		var alerts []json.RawMessage
		if err := json.Unmarshal(e.Input, &alerts); err != nil || len(alerts) != 1 {
			t.Errorf("the input is not a list with one alert: %v", err)
		}
		if e.Repository() != "example-org/web" || e.Labels["cve_id"] == "" {
			t.Errorf("labels %v", e.Labels)
		}
	}
}

func TestSignsInAsAnApp(t *testing.T) {
	env, config := start(t)
	delete(config, "token")
	config["app_id"] = strconv.FormatInt(env.Creds.App.ID, 10)
	config["installation_id"] = strconv.FormatInt(env.Creds.App.InstallationID, 10)
	config["private_key_file"] = env.Creds.KeyFile
	evidence, err := plugin.Collect(t, config)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 4 {
		t.Errorf("%d repositories, want 4", len(evidence))
	}
}

func TestGoesOnWithoutARepositoryItMayNotRead(t *testing.T) {
	env, config := start(t)
	env.Faults(contract.Fault{Kind: "status", Op: "dependabot/list-alerts-for-repo", Status: http.StatusForbidden, Where: map[string]any{"repo": "app"}})
	evidence, err := plugin.Collect(t, config)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "repositories", slices.Collect(maps.Keys(bundled(t, evidence))), []string{"example-org/web", "example-org/lib-1", "example-org/lib-2"})
}

func TestFailsWhenGitHubFails(t *testing.T) {
	for name, fault := range map[string]contract.Fault{
		"repositories":   {Kind: "server-error", Op: "repos/list-for-org", Status: http.StatusBadGateway},
		"alerts enabled": {Kind: "server-error", Op: "repos/check-vulnerability-alerts", Status: http.StatusBadGateway},
		"alerts":         {Kind: "server-error", Op: "dependabot/list-alerts-for-repo", Status: http.StatusBadGateway},
		"team":           {Kind: "server-error", Op: "teams/list-members-in-org", Status: http.StatusBadGateway},
		"rate limit":     {Kind: "rate-limit", Op: "dependabot/list-alerts-for-repo", ResetIn: "10m"},
		"revoked token":  {Kind: "status", Op: "repos/list-for-org", Status: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			env, config := start(t)
			env.Faults(fault)
			if _, err := plugin.Collect(t, config); err == nil {
				t.Error("the plugin ended without an error")
			}
		})
	}
}
