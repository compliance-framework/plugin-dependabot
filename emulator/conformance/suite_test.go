// Package conformance drives the emulator with go-github, as the plugin does.
package conformance

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-dependabot/emulator"
)

type client = *github.Client

func newClient(e conformance.Endpoint) (client, error) {
	transport := http.RoundTripper(&bearer{e.Auth.Token, e.Transport})
	if e.Auth.Kind == "github-app" {
		app, err := ghinstallation.New(e.Transport, e.Auth.App.ID, e.Auth.App.InstallationID, e.Auth.App.Key)
		if err != nil {
			return nil, err
		}
		app.BaseURL = strings.TrimSuffix(e.URL, "/")
		transport = app
	}
	return github.NewClient(github.WithHTTPClient(&http.Client{Transport: transport}), github.WithURLs(&e.URL, &e.URL))
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

var bindings = map[string]conformance.Call[client]{
	"repos/list-for-org": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Repositories.ListByOrg(ctx, in.Path("org"), &github.RepositoryListByOrgOptions{
			Type: in.Query("type"), Sort: in.Query("sort"), Direction: in.Query("direction"),
			ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"repos/check-vulnerability-alerts": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Repositories.GetVulnerabilityAlerts(ctx, in.Path("owner"), in.Path("repo"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"repos/check-automated-security-fixes": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Repositories.GetAutomatedSecurityFixes(ctx, in.Path("owner"), in.Path("repo"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"dependabot/list-alerts-for-repo": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		text := func(name string) *string {
			if v := in.Query(name); v != "" {
				return &v
			}
			return nil
		}
		o, r, err := c.Dependabot.ListRepoAlerts(ctx, in.Path("owner"), in.Path("repo"), &github.ListAlertsOptions{
			State: text("state"), Severity: text("severity"), Ecosystem: text("ecosystem"), Package: text("package"), Scope: text("scope"),
			Sort: text("sort"), Direction: text("direction"),
			ListCursorOptions: github.ListCursorOptions{After: in.Query("after"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"teams/list-members-in-org": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Teams.ListTeamMembersBySlug(ctx, in.Path("org"), in.Path("team_slug"), &github.TeamListTeamMembersOptions{
			Role: in.Query("role"), ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
