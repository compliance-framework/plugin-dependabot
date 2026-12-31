// Package handlers answers the operations that plugin-dependabot needs.
package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// Register adds every handler. The kit itself answers apps/create-installation-access-token.
func Register(s *kit.Server) {
	s.Handle("repos/list-for-org", listRepositories)
	s.Handle("repos/check-vulnerability-alerts", checkAlertsEnabled)
	s.Handle("repos/check-automated-security-fixes", checkSecurityUpdates)
	s.Handle("dependabot/list-alerts-for-repo", listAlerts)
	s.Handle("teams/list-members-in-org", listTeamMembers)
}

func listRepositories(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	repos := []kit.Object{}
	for _, repo := range r.Store.List("repository", r.Path["org"]) {
		if ofType(repo, r.Query.Get("type")) {
			repos = append(repos, r.Store.Public("repository", repo))
		}
	}
	by := cmp.Or(r.Query.Get("sort"), "created")
	field := map[string]string{"created": "created_at", "updated": "updated_at", "pushed": "pushed_at", "full_name": "full_name"}[by]
	order := "desc"
	if by == "full_name" {
		order = "asc"
	}
	sortBy(repos, field, cmp.Or(r.Query.Get("direction"), order))
	return kit.Page(r, repos)
}

// ofType tells whether a repository is of a type of repos/list-for-org. The credentials here are those of a member who
// has access to every repository.
func ofType(repo kit.Object, kind string) bool {
	switch kind {
	case "public":
		return repo["private"] == false
	case "private":
		return repo["private"] == true
	case "forks":
		return repo["fork"] == true
	case "sources":
		return repo["fork"] == false
	}
	return true
}

// repository finds the repository of a call.
func repository(r *kit.Request) (repo kit.Object, key string, err error) {
	key = r.Path["owner"] + "/" + r.Path["repo"]
	repo, ok := r.Store.Get("repository", key)
	if !ok {
		return nil, "", kit.NotFound()
	}
	return repo, key, nil
}

// checkAlertsEnabled answers 204 for yes and 404 for no, without a body for either.
func checkAlertsEnabled(r *kit.Request) (*kit.Response, error) {
	repo, _, err := repository(r)
	if err != nil {
		return nil, err
	}
	if !r.Actor.Can("administration", "read") {
		return nil, kit.Forbidden()
	}
	if repo["alerts_enabled"] != true {
		return nil, kit.NotFound()
	}
	return kit.NoContent(), nil
}

// checkSecurityUpdates answers 404 for a repository where they are off, as GitHub documents.
func checkSecurityUpdates(r *kit.Request) (*kit.Response, error) {
	_, key, err := repository(r)
	if err != nil {
		return nil, err
	}
	if !r.Actor.Can("administration", "read") {
		return nil, kit.Forbidden()
	}
	state, ok := r.Store.Get("security_updates", key+"/state")
	if !ok {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, r.Store.Public("security_updates", state)), nil
}

func listAlerts(r *kit.Request) (*kit.Response, error) {
	repo, key, err := repository(r)
	if err != nil {
		return nil, err
	}
	if !r.Actor.Can("vulnerability_alerts", "read") {
		return nil, kit.Forbidden()
	}
	if repo["alerts_enabled"] != true {
		return nil, kit.Status(http.StatusForbidden, "Dependabot alerts are disabled for this repository.")
	}
	for _, name := range unknown {
		if r.Query.Has(name) {
			return nil, fmt.Errorf("the emulator does not have the parameter %s", name)
		}
	}
	alerts := []kit.Object{}
	for _, alert := range r.Store.List("alert", key) {
		if matches(r, alert) {
			alerts = append(alerts, r.Store.Public("alert", alert))
		}
	}
	field := "created_at"
	if r.Query.Get("sort") == "updated" {
		field = "updated_at"
	}
	sortBy(alerts, field, cmp.Or(r.Query.Get("direction"), "desc"))
	return kit.Page(r, alerts)
}

// filters are the parameters that say which alerts are wanted, with the place in an alert that each looks at. Every one
// takes a list with commas.
var filters = map[string][]string{
	"state":     {"state"},
	"severity":  {"security_vulnerability", "severity"},
	"ecosystem": {"dependency", "package", "ecosystem"},
	"package":   {"dependency", "package", "name"},
	"manifest":  {"dependency", "manifest_path"},
	"scope":     {"dependency", "scope"},
}

// unknown are the parameters that GitHub takes and nothing here looks at. A call with one fails the run: an answer that
// ignores it would be wrong, and nobody would see it.
var unknown = []string{"classification", "epss_percentage", "has", "assignee", "relationship", "before"}

func matches(r *kit.Request, alert kit.Object) bool {
	for name, path := range filters {
		wanted := r.Query.Get(name)
		if wanted != "" && !slices.Contains(strings.Split(wanted, ","), at(alert, path)) {
			return false
		}
	}
	return true
}

// at gives the text that stands at a place in an object.
func at(object map[string]any, path []string) string {
	for _, name := range path[:len(path)-1] {
		object, _ = object[name].(map[string]any)
	}
	text, _ := object[path[len(path)-1]].(string)
	return text
}

func listTeamMembers(r *kit.Request) (*kit.Response, error) {
	team := r.Path["org"] + "/" + r.Path["team_slug"]
	if _, ok := r.Store.Get("team", team); !ok {
		return nil, kit.NotFound()
	}
	if !r.Actor.Can("members", "read") {
		return nil, kit.Forbidden()
	}
	role := r.Query.Get("role")
	members := []kit.Object{}
	for _, m := range r.Store.List("team_member", team) {
		if role == "" || role == "all" || role == m["role"] {
			members = append(members, r.Store.Public("team_member", m))
		}
	}
	return kit.Page(r, members)
}

// sortBy sorts by a field that is a text, and leaves objects with the same value as they are stored.
func sortBy(objects []kit.Object, field, direction string) {
	slices.SortStableFunc(objects, func(a, b kit.Object) int {
		out := cmp.Compare(fmt.Sprint(a[field]), fmt.Sprint(b[field]))
		if direction == "desc" {
			return -out
		}
		return out
	})
}
