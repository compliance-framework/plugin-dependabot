package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	policyManager "github.com/compliance-framework/agent/policy-manager"
	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/google/go-github/v93/github"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	"github.com/mitchellh/mapstructure"
)

type OperationalMode string

const (
	OperationalModeBundled  OperationalMode = "Bundled"  // default: one evidence per repo
	OperationalModeGranular OperationalMode = "Granular" // one evidence per alert/CVE
)

// How much the plugin reads when the config does not say: 10 calls to GitHub for each list.
const (
	defaultMaxAlertsPerRepository = 1000
	defaultMaxSecurityTeamMembers = 1000
)

type PluginConfig struct {
	AuthConfig           `mapstructure:",squash"`
	BaseURL              string          `mapstructure:"base_url"`
	Organization         *string         `mapstructure:"organization"`
	IncludedRepositories *string         `mapstructure:"included-repositories"`
	User                 *string         `mapstructure:"user"`
	SecurityTeamName     *string         `mapstructure:"security-team-name"`
	OperationalMode      OperationalMode `mapstructure:"operational-mode"`
	// Limits on what the plugin reads. Empty stands for the default.
	MaxAlertsPerRepository string `mapstructure:"max_alerts_per_repository"`
	MaxSecurityTeamMembers string `mapstructure:"max_security_team_members"`
}
type ParsedConfig struct {
	Auth                 AuthConfig
	Organization         *string         `mapstructure:"organization"`
	IncludedRepositories []string        `mapstructure:"included-repositories"`
	User                 *string         `mapstructure:"user"`
	SecurityTeamName     *string         `mapstructure:"security-team-name"`
	OperationalMode      OperationalMode `mapstructure:"operational-mode"`

	MaxAlertsPerRepository int
	MaxSecurityTeamMembers int
}
type DependabotPlugin struct {
	logger hclog.Logger

	config       *PluginConfig
	parsedConfig *ParsedConfig
	githubClient *github.Client
	policyData   map[string]interface{}
}

type DependabotData struct {
	Alerts []*github.DependabotAlert `json:"alerts"`
	// Pointer-to-slice allows distinguishing: nil (not configured/fetched) vs &[] (empty team) vs &[members] (has members).
	// omitempty omits nil, but emits empty or non-empty slices.
	SecurityTeamMembers *[]*github.User `json:"security_team_members,omitempty"`
	// SecurityUpdates is left out when GitHub did not let the plugin read it, so that policies don't take that for off.
	SecurityUpdates *SecurityUpdates `json:"security_updates,omitempty"`
}

// SecurityUpdates says whether Dependabot opens pull requests that fix the alerts of a repository.
type SecurityUpdates struct {
	Enabled bool `json:"enabled"`
	Paused  bool `json:"paused"` // GitHub pauses them where nobody has touched Dependabot's pull requests for a while
}

var errDependabotAlertsPermissionDenied = errors.New("insufficient permissions to fetch dependabot alerts")

// errPluginNotConfigured is returned by Init and Eval when Configure has not
// completed successfully, so the plugin has no parsed config or GitHub client.
var errPluginNotConfigured = errors.New("plugin not configured")

var dependabotAlertStates = []string{"auto_dismissed", "dismissed", "fixed", "open"}

var (
	granularActivities = []*proto.Activity{
		{Title: "Collect Individual Dependabot Alert"},
	}
	granularActors = []*proto.OriginActor{
		{
			Title: "The Continuous Compliance Framework",
			Type:  "assessment-platform",
			Links: []*proto.Link{
				{
					Href: "https://compliance-framework.github.io/docs/",
					Rel:  policyManager.Pointer("reference"),
					Text: policyManager.Pointer("The Continuous Compliance Framework"),
				},
			},
		},
		{
			Title: "Continuous Compliance Framework - Dependabot Plugin",
			Type:  "tool",
			Links: []*proto.Link{
				{
					Href: "https://github.com/compliance-framework/plugin-dependabot",
					Rel:  policyManager.Pointer("reference"),
					Text: policyManager.Pointer("The Continuous Compliance Framework Dependabot Plugin"),
				},
			},
		},
	}
	granularComponents = []*proto.Component{
		{
			Identifier:  "common-components/github-repository",
			Type:        "service",
			Title:       "GitHub Repository",
			Description: "A GitHub repository is a discrete codebase or project workspace hosted within a GitHub Organization or user account.",
			Purpose:     "To serve as the authoritative and version-controlled location for a specific software project.",
		},
	}
)

type granularPolicyContext struct {
	labelsBase map[string]string
	inventory  []*proto.InventoryItem
	subjects   []*proto.Subject
}

func (l *DependabotPlugin) ParseConfig() {
	l.parsedConfig = &ParsedConfig{}
	if l.config.IncludedRepositories != nil {
		l.parsedConfig.IncludedRepositories = strings.Split(*l.config.IncludedRepositories, ",")
	}
	l.parsedConfig.Auth = l.config.AuthConfig
	l.parsedConfig.Organization = l.config.Organization
	l.parsedConfig.User = l.config.User
	l.parsedConfig.SecurityTeamName = l.config.SecurityTeamName
	switch strings.ToLower(string(l.config.OperationalMode)) {
	case strings.ToLower(string(OperationalModeGranular)):
		l.parsedConfig.OperationalMode = OperationalModeGranular
	case strings.ToLower(string(OperationalModeBundled)):
		l.parsedConfig.OperationalMode = OperationalModeBundled
	default:
		l.logger.Debug("ParseConfig: operational-mode not set or unrecognised, defaulting to Bundled", "raw_value", l.config.OperationalMode)
		l.parsedConfig.OperationalMode = OperationalModeBundled
	}
	l.logger.Debug("ParseConfig: resolved operational mode",
		"raw_value", l.config.OperationalMode,
		"resolved_value", l.parsedConfig.OperationalMode,
		"included_repositories", l.parsedConfig.IncludedRepositories,
	)
}

// parseLimit reads a setting that limits how much the plugin reads.
func parseLimit(name, raw string, byDefault int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return byDefault, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 {
		return 0, fmt.Errorf("%s must be a whole number of at least 1, not %q", name, raw)
	}
	return limit, nil
}

// parseBaseURL checks the base_url setting, the address of GitHub's REST API. An empty one stands for
// api.github.com. The result ends with a slash, as go-github needs it.
func parseBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base_url must be an address such as https://github.example.com/api/v3/")
	}
	return strings.TrimSuffix(raw, "/") + "/", nil
}

func (l *DependabotPlugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	config := &PluginConfig{}
	if err := mapstructure.Decode(req.GetConfig(), config); err != nil {
		l.logger.Error("Configure: failed to decode config", "error", err)
		return nil, err
	}
	l.config = config
	if policyData := req.GetPolicyData(); policyData != nil {
		l.policyData = policyData.AsMap()
	} else {
		l.policyData = nil
	}
	l.logger.Debug("Configure: received raw config",
		"operational_mode", l.config.OperationalMode,
		"organization", l.config.Organization,
		"included_repositories", l.config.IncludedRepositories,
		"security_team_name", l.config.SecurityTeamName,
	)

	l.ParseConfig()
	if err := l.parsedConfig.Auth.validateAuth(); err != nil {
		return nil, err
	}
	var err error
	if l.parsedConfig.MaxAlertsPerRepository, err = parseLimit("max_alerts_per_repository", l.config.MaxAlertsPerRepository, defaultMaxAlertsPerRepository); err != nil {
		return nil, err
	}
	if l.parsedConfig.MaxSecurityTeamMembers, err = parseLimit("max_security_team_members", l.config.MaxSecurityTeamMembers, defaultMaxSecurityTeamMembers); err != nil {
		return nil, err
	}
	baseURL, err := parseBaseURL(l.config.BaseURL)
	if err != nil {
		return nil, err
	}
	httpClient, err := l.parsedConfig.Auth.httpClient(context.Background(), baseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create github http client: %w", err)
	}
	var opts []github.ClientOptionsFunc
	if httpClient != nil {
		opts = append(opts, github.WithHTTPClient(httpClient))
	}
	if baseURL != "" {
		opts = append(opts, github.WithURLs(&baseURL, nil))
	}
	client, err := github.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create github client: %w", err)
	}
	l.githubClient = client

	return &proto.ConfigureResponse{}, nil
}

func (l *DependabotPlugin) Init(req *proto.InitRequest, apiHelper runner.ApiHelper) (*proto.InitResponse, error) {
	ctx := context.Background()
	if l.parsedConfig == nil {
		return nil, errPluginNotConfigured
	}
	l.logger.Debug("Init: starting with operational mode", "operational_mode", l.parsedConfig.OperationalMode)

	subjectTemplates := []*proto.SubjectTemplate{
		{
			Name:                "dependabot-repository",
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       "Dependabot for repository: {{ .repository }}",
			DescriptionTemplate: "Dependabot alerts for GitHub repository {{ .repository }} in organization {{ .organization }}",
			PurposeTemplate:     "Represents Dependabot monitoring for a GitHub repository being evaluated for compliance",
			IdentityLabelKeys:   []string{"repository", "organization"},
			SelectorLabels:      []*proto.SubjectLabelSelector{},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "repository", Description: "The name of the GitHub repository"},
				{Key: "organization", Description: "The GitHub organization owning the repository"},
			},
		},
	}

	return runner.InitWithSubjectsAndRisksFromPolicies(ctx, l.logger, req, apiHelper, subjectTemplates)
}

func (l *DependabotPlugin) Eval(req *proto.EvalRequest, apiHelper runner.ApiHelper) (*proto.EvalResponse, error) {
	ctx := context.Background()
	if l.parsedConfig == nil || l.githubClient == nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, errPluginNotConfigured
	}
	l.logger.Debug("Eval: starting", "operational_mode", l.parsedConfig.OperationalMode, "policy_paths", req.GetPolicyPaths())
	repochan, errchan := l.FetchRepositories(ctx)
	l.logger.Debug("Fetching repositories from Github API")
	var securityTeamMembers []*github.User
	teamCut := false
	// Set when GitHub does not let the plugin read the security team. The policies that need no team still get their data.
	var teamRefused error
	// The granular policies get single alerts, without the team.
	needsTeam := l.parsedConfig.OperationalMode != OperationalModeGranular
	if needsTeam && l.parsedConfig.SecurityTeamName != nil && *l.parsedConfig.SecurityTeamName != "" {
		var err error
		securityTeamMembers, teamCut, err = l.FetchSecurityTeamMembers(ctx)
		if isPermissionError(err) {
			teamRefused = fmt.Errorf("the members of the security team %s could not be read, so no dismissal was checked against it; the team has to exist, and the credential needs read access to the members of the organization: %w", *l.parsedConfig.SecurityTeamName, err)
			l.logger.Warn("Continuing without the security team", "error", teamRefused)
		} else if err != nil {
			l.logger.Error("Failed to fetch security team members from Github API", "error", err)
			return &proto.EvalResponse{
				Status: proto.ExecutionStatus_FAILURE,
			}, err
		}
	}

	done := false
	read := 0
	// The repositories that GitHub does not let the plugin read, each with the reason
	var refused []error
	// What is missing from the evidence of repositories that were read
	var incomplete []error

	for !done {
		select {
		case err, ok := <-errchan:
			if !ok {
				done = true
				continue
			}
			if errors.Is(err, errDependabotAlertsPermissionDenied) {
				refused = append(refused, err)
				continue
			}
			l.logger.Debug("Error fetching repositories from Github API", "error", err)
			return &proto.EvalResponse{
				Status: proto.ExecutionStatus_FAILURE,
			}, err
		case repo, ok := <-repochan:
			if !ok {
				done = true
				continue
			}
			l.logger.Debug("Fetching repository dependabot alerts from Github API", "repo", repo.GetFullName())
			alerts, alertsCut, err := l.FetchRepositoryDependabotAlerts(ctx, repo)
			if err != nil {
				if errors.Is(err, errDependabotAlertsPermissionDenied) {
					l.logger.Warn("Skipping repository due to insufficient permissions for alerts fetch", "repo", repo.GetFullName(), "error", err)
					refused = append(refused, err)
					continue
				}
				l.logger.Error("Failed to fetch repository dependabot alerts from Github API", "repo", repo.GetFullName(), "error", err)
				return &proto.EvalResponse{
					Status: proto.ExecutionStatus_FAILURE,
				}, err
			}

			read++
			remarks := l.limitRemarks(repo, alertsCut, teamCut)

			l.logger.Debug("Eval: dispatching repo",
				"repo", repo.GetFullName(),
				"operational_mode", l.parsedConfig.OperationalMode,
				"operational_mode_bytes", fmt.Sprintf("%q", string(l.parsedConfig.OperationalMode)),
				"is_granular", l.parsedConfig.OperationalMode == OperationalModeGranular,
			)
			switch l.parsedConfig.OperationalMode {
			case OperationalModeGranular:
				l.logger.Debug("Eval: using granular path", "repo", repo.GetFullName())
				if err := l.evalForGranular(ctx, repo, alerts, remarks, req, apiHelper); err != nil {
					return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
				}
			default:
				l.logger.Debug("Eval: using bundle path", "repo", repo.GetFullName())
				securityUpdates, err := l.FetchSecurityUpdates(ctx, repo)
				if err != nil {
					l.logger.Warn("Going on without the state of the security updates", "repo", repo.GetFullName(), "error", err)
					incomplete = append(incomplete, fmt.Errorf("failed to read whether security updates are enabled in %s: %w", repo.GetFullName(), err))
				}
				data := &DependabotData{Alerts: alerts, SecurityUpdates: securityUpdates}
				if securityTeamMembers != nil {
					data.SecurityTeamMembers = &securityTeamMembers
				}
				if err := l.evalForBundle(ctx, repo, data, remarks, req, apiHelper); err != nil {
					return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
				}
			}
		}
	}

	if len(refused) > 0 {
		l.logger.Warn("Repositories skipped due to insufficient permissions", "count", len(refused), "read", read, "errors", errors.Join(refused...))
		// Without any evidence, a success would hide that the credential does not work.
		if read == 0 {
			err := fmt.Errorf("no repository could be read, and GitHub refused %d; the credential needs read access to Dependabot alerts and Administration: %w", len(refused), refused[0])
			return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, errors.Join(err, teamRefused)
		}
	}

	// A policy that skips sends no evidence, so without this error nobody would see why.
	if teamRefused != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, errors.Join(append(incomplete, teamRefused)...)
	}
	if len(incomplete) > 0 {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, errors.Join(incomplete...)
	}

	return &proto.EvalResponse{
		Status: proto.ExecutionStatus_SUCCESS,
	}, nil
}

// limitRemarks says what the plugin did not read of a repository because of a limit in its config. The evidence carries
// it, since a policy may pass or fail only because of what is missing.
func (l *DependabotPlugin) limitRemarks(repo *github.Repository, alertsCut, teamCut bool) []string {
	var remarks []string
	if alertsCut {
		remarks = append(remarks, fmt.Sprintf("Incomplete: only the newest %d Dependabot alerts of the repository were read. Raise max_alerts_per_repository in the config of the plugin to read more.", l.parsedConfig.MaxAlertsPerRepository))
	}
	if teamCut && l.parsedConfig.OperationalMode != OperationalModeGranular {
		remarks = append(remarks, fmt.Sprintf("Incomplete: only %d members of the security team were read. Raise max_security_team_members in the config of the plugin to read more.", l.parsedConfig.MaxSecurityTeamMembers))
	}
	if len(remarks) > 0 {
		l.logger.Warn("A limit left something unread", "repo", repo.GetFullName(), "remarks", remarks)
	}
	return remarks
}

func appendRemarks(evidences []*proto.Evidence, remarks []string) {
	if len(remarks) == 0 {
		return
	}
	for _, evidence := range evidences {
		if evidence == nil {
			continue
		}
		all := remarks
		if evidence.GetRemarks() != "" {
			all = append([]string{evidence.GetRemarks()}, remarks...)
		}
		evidence.Remarks = policyManager.Pointer(strings.Join(all, "\n\n"))
	}
}

func (l *DependabotPlugin) evalForGranular(ctx context.Context, repo *github.Repository, alerts []*github.DependabotAlert, remarks []string, req *proto.EvalRequest, apiHelper runner.ApiHelper) error {
	l.logger.Debug("evalForGranular: starting", "repo", repo.GetFullName(), "alert_count", len(alerts), "policy_paths", req.GetPolicyPaths())
	if len(req.GetPolicyPaths()) == 0 {
		l.logger.Debug("evalForGranular: skipping repo because no policy paths were configured", "repo", repo.GetFullName())
		return nil
	}
	policyContext := newGranularPolicyContext(repo)
	totalEvidence := 0
	for i, alert := range alerts {
		cveID := granularAlertIdentifier(alert)
		l.logger.Debug("evalForGranular: evaluating alert", "index", i, "cve_id", cveID, "state", alert.GetState())
		alertEvidences, err := l.EvaluateGranularPolicies(ctx, repo, alert, req, policyContext)
		if err != nil {
			l.logger.Error("Failed to evaluate granular policies", "repo", repo.GetFullName(), "cve_id", cveID, "error", err)
			return err
		}
		l.logger.Debug("evalForGranular: evidence produced", "cve_id", cveID, "count", len(alertEvidences))
		appendRemarks(alertEvidences, remarks)
		totalEvidence += len(alertEvidences)
		if len(alertEvidences) == 0 {
			l.logger.Debug("evalForGranular: skipping evidence submission because policy evaluation produced no evidence", "cve_id", cveID, "repo", repo.GetFullName())
			continue
		}
		if err = apiHelper.CreateEvidence(ctx, alertEvidences); err != nil {
			l.logger.Error("Failed to send granular evidence", "repo", repo.GetFullName(), "cve_id", cveID, "error", err)
			return err
		}
		l.logger.Debug("evalForGranular: evidence sent", "cve_id", cveID)
	}
	l.logger.Info("Granular evaluation summary", "repo", repo.GetFullName(), "alert_count", len(alerts), "evidence_count", totalEvidence)
	return nil
}

func (l *DependabotPlugin) evalForBundle(ctx context.Context, repo *github.Repository, data *DependabotData, remarks []string, req *proto.EvalRequest, apiHelper runner.ApiHelper) error {
	l.logger.Debug("evalForBundle: starting", "repo", repo.GetFullName(), "alert_count", len(data.Alerts), "policy_paths", req.GetPolicyPaths())

	evidences, err := l.EvaluatePolicies(ctx, repo, data, req)
	if err != nil {
		l.logger.Error("Failed to evaluate policies", "repo", repo.GetFullName(), "error", err)
		return err
	}
	appendRemarks(evidences, remarks)
	l.logger.Debug("evalForBundle: evidence produced", "repo", repo.GetFullName(), "count", len(evidences))

	if err = apiHelper.CreateEvidence(ctx, evidences); err != nil {
		l.logger.Error("Failed to send evidence", "repo", repo.GetFullName(), "error", err)
		return err
	}
	l.logger.Debug("evalForBundle: evidence sent", "repo", repo.GetFullName())
	return nil
}

// FetchSecurityTeamMembers gives the members of the security team, and whether the limit left some out.
func (l *DependabotPlugin) FetchSecurityTeamMembers(ctx context.Context) ([]*github.User, bool, error) {
	limit := l.parsedConfig.MaxSecurityTeamMembers
	opts := &github.TeamListTeamMembersOptions{ListOptions: github.ListOptions{PerPage: min(100, limit)}}
	allMembers := make([]*github.User, 0)
	for {
		members, resp, err := l.githubClient.Teams.ListTeamMembersBySlug(ctx, *l.parsedConfig.Organization, *l.parsedConfig.SecurityTeamName, opts)
		if err != nil {
			return nil, false, err
		}
		allMembers = append(allMembers, members...)
		more := resp.NextPage != 0
		if len(allMembers) > limit || (more && len(allMembers) == limit) {
			return allMembers[:limit], true, nil
		}
		if !more {
			return allMembers, false, nil
		}
		opts.Page = resp.NextPage
	}
}

// FetchRepositoryDependabotAlerts gives the newest alerts of a repository, and whether the limit left older ones out.
func (l *DependabotPlugin) FetchRepositoryDependabotAlerts(ctx context.Context, repo *github.Repository) ([]*github.DependabotAlert, bool, error) {
	limit := l.parsedConfig.MaxAlertsPerRepository
	stateFilter := dependabotAlertStateFilter()
	opts := &github.ListAlertsOptions{
		State: &stateFilter,
		ListCursorOptions: github.ListCursorOptions{
			PerPage: min(100, limit),
		},
	}

	allAlerts := make([]*github.DependabotAlert, 0)
	cut := false
	for {
		alerts, resp, err := l.githubClient.Dependabot.ListRepoAlerts(ctx, repo.GetOwner().GetLogin(), repo.GetName(), opts)
		if isPermissionError(err) {
			return nil, false, fmt.Errorf("%w: %s: %w", errDependabotAlertsPermissionDenied, repo.GetFullName(), err)
		}
		if err != nil {
			return nil, false, err
		}

		allAlerts = append(allAlerts, alerts...)
		more := advanceDependabotAlertsPage(opts, resp)
		if len(allAlerts) > limit || (more && len(allAlerts) == limit) {
			allAlerts, cut = allAlerts[:limit], true
		}
		if cut || !more {
			break
		}
	}

	l.logger.Debug("Fetched repository dependabot alerts from GitHub API", "repo", repo.GetFullName(), "state", stateFilter, "count", len(allAlerts), "cut", cut)
	return allAlerts, cut, nil
}

// FetchSecurityUpdates tells whether Dependabot security updates are on for a repository. GitHub documents 404 as its
// answer for a repository where they are off.
func (l *DependabotPlugin) FetchSecurityUpdates(ctx context.Context, repo *github.Repository) (*SecurityUpdates, error) {
	call, err := l.githubClient.NewRequest(ctx, http.MethodGet, fmt.Sprintf("repos/%s/%s/dependabot/security-updates", repo.GetOwner().GetLogin(), repo.GetName()), nil)
	if err != nil {
		return nil, err
	}
	state := &github.AutomatedSecurityFixes{}
	resp, err := l.githubClient.Do(call, state)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return &SecurityUpdates{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &SecurityUpdates{Enabled: state.GetEnabled(), Paused: state.GetPaused()}, nil
}

func dependabotAlertStateFilter() string {
	return strings.Join(dependabotAlertStates, ",")
}

func advanceDependabotAlertsPage(opts *github.ListAlertsOptions, resp *github.Response) bool {
	if resp == nil {
		return false
	}

	// GitHub pages the alerts of a repository with "after".
	if resp.After != "" {
		opts.After = resp.After
		return true
	}

	if resp.Cursor != "" {
		opts.Cursor = resp.Cursor
		opts.ListCursorOptions.Page = ""
		opts.ListOptions.Page = 0
		return true
	}

	if resp.NextPageToken != "" {
		opts.ListCursorOptions.Page = resp.NextPageToken
		opts.Cursor = ""
		opts.ListOptions.Page = 0
		return true
	}

	if resp.NextPage != 0 {
		opts.ListOptions.Page = resp.NextPage
		opts.ListCursorOptions.Page = ""
		opts.Cursor = ""
		return true
	}

	return false
}

// FetchRepositories gives the repositories with alerts turned on. A repository that GitHub refuses comes as an
// errDependabotAlertsPermissionDenied, after which the others follow. Any other error is the last thing it gives.
func (l *DependabotPlugin) FetchRepositories(ctx context.Context) (<-chan *github.Repository, <-chan error) {
	repositories := make(chan *github.Repository)
	errs := make(chan error)
	go func() {
		defer close(repositories)
		defer close(errs)
		page := 1
		done := false
		// Tracking for logging visibility
		emittedRepos := make([]string, 0)
		noPermissionRepos := make([]string, 0)
		archivedSkipped := 0
		for !done {
			l.logger.Trace("Fetching repositories from Github API")
			repos, _, err := l.githubClient.Repositories.ListByOrg(ctx, *l.parsedConfig.Organization, &github.RepositoryListByOrgOptions{
				ListOptions: github.ListOptions{
					Page: page,
				},
			})
			if err != nil {
				l.logger.Error("Failed while fetching repositories from Github API", "error", err)
				errs <- err
				break
			}
			for _, repo := range repos {
				if repo.GetArchived() {
					l.logger.Debug("Skipping archived repository", "repo", repo.GetFullName())
					archivedSkipped++
					continue
				}

				if l.parsedConfig.IncludedRepositories != nil && !slices.Contains(l.parsedConfig.IncludedRepositories, repo.GetFullName()) {
					l.logger.Debug("Skipping repository due to not being explicitly included in config", "repo", repo.GetFullName())
					continue
				}

				alertsEnabled, _, err := l.githubClient.Repositories.GetVulnerabilityAlerts(ctx, repo.GetOwner().GetLogin(), repo.GetName())
				if err != nil {
					if isPermissionError(err) {
						l.logger.Warn("Skipping repository due to insufficient permissions for vulnerability alerts check", "repo", repo.GetFullName(), "error", err)
						noPermissionRepos = append(noPermissionRepos, repo.GetFullName())
						errs <- fmt.Errorf("%w: %s: %w", errDependabotAlertsPermissionDenied, repo.GetFullName(), err)
						continue
					}
					l.logger.Error("Failed while fetching vulnerability alerts from Github API", "repo", repo.GetFullName(), "error", err)
					errs <- err
					done = true
					break
				}
				if alertsEnabled {
					repositories <- repo
					emittedRepos = append(emittedRepos, repo.GetFullName())
				}
			}
			page++
			if len(repos) == 0 {
				break
			}
		}
		// Emit a summary for engineers to understand visibility
		l.logger.Info("Repository enumeration summary", "emitted", len(emittedRepos), "skipped_permissions", len(noPermissionRepos), "skipped_archived", archivedSkipped)
		if len(emittedRepos) > 0 {
			l.logger.Debug("Repositories with sufficient permissions (and alerts enabled)", "repos", emittedRepos)
		}
		if len(noPermissionRepos) > 0 {
			l.logger.Info("Repositories without sufficient permissions", "repos", noPermissionRepos)
		}
	}()
	return repositories, errs
}

func (l *DependabotPlugin) EvaluatePolicies(ctx context.Context, repo *github.Repository, data *DependabotData, req *proto.EvalRequest) ([]*proto.Evidence, error) {
	var accumulatedErrors error

	activities := make([]*proto.Activity, 0)
	evidences := make([]*proto.Evidence, 0)
	activities = append(activities, &proto.Activity{
		Title: "Collect Repository Dependabot Alerts",
	})
	actors := []*proto.OriginActor{
		{
			Title: "The Continuous Compliance Framework",
			Type:  "assessment-platform",
			Links: []*proto.Link{
				{
					Href: "https://compliance-framework.github.io/docs/",
					Rel:  policyManager.Pointer("reference"),
					Text: policyManager.Pointer("The Continuous Compliance Framework"),
				},
			},
			Props: nil,
		},
		{
			Title: "Continuous Compliance Framework - Dependabot Plugin",
			Type:  "tool",
			Links: []*proto.Link{
				{
					Href: "https://github.com/compliance-framework/plugin-dependabot",
					Rel:  policyManager.Pointer("reference"),
					Text: policyManager.Pointer("The Continuous Compliance Framework Dependabot Plugin"),
				},
			},
			Props: nil,
		},
	}
	components := []*proto.Component{
		{
			Identifier:  "common-components/github-repository",
			Type:        "service",
			Title:       "GitHub Repository",
			Description: "A GitHub repository is a discrete codebase or project workspace hosted within a GitHub Organization or user account. It contains source code, documentation, configuration files, workflows, and version history managed through Git. Repositories support access control, issues, pull requests, branch protection, and automated CI/CD pipelines.",
			Purpose:     "To serve as the authoritative and version-controlled location for a specific software project, enabling secure collaboration, code review, automation, and traceability of changes throughout the development lifecycle.",
		},
		{
			Identifier:  "common-components/version-control",
			Type:        "service",
			Title:       "Version Control",
			Description: "Version control systems track and manage changes to source code and configuration files over time. They provide collaboration, traceability, and the ability to audit or revert code to previous states. Version control enables parallel development workflows and structured release management across software projects.",
			Purpose:     "To maintain a complete and auditable history of code and configuration changes, enable collaboration across distributed teams, and support secure and traceable software development lifecycle (SDLC) practices.",
		},
	}
	inventory := []*proto.InventoryItem{
		{
			Identifier: fmt.Sprintf("github-repository/%s", repo.GetFullName()),
			Type:       "github-repository",
			Title:      fmt.Sprintf("GitHub Repository [%s]", repo.GetName()),
			Props: []*proto.Property{
				{
					Name:  "name",
					Value: repo.GetName(),
				},
				{
					Name:  "path",
					Value: repo.GetFullName(),
				},
				{
					Name:  "organization",
					Value: repo.GetOwner().GetLogin(),
				},
			},
			Links: []*proto.Link{
				{
					Href: repo.GetURL(),
					Text: policyManager.Pointer("Repository URL"),
				},
			},
			ImplementedComponents: []*proto.InventoryItemImplementedComponent{
				{
					Identifier: "common-components/github-repository",
				},
				{
					Identifier: "common-components/version-control",
				},
			},
		},
	}
	subjects := []*proto.Subject{
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
			Identifier: fmt.Sprintf("github-repository/%s", repo.GetFullName()),
		},
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
			Identifier: fmt.Sprintf("github-organization/%s", repo.GetOwner().GetLogin()),
		},
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			Identifier: "common-components/github-repository",
		},
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			Identifier: "common-components/version-control",
		},
	}

	for _, policyPath := range req.GetPolicyPaths() {
		l.logger.Debug("EvaluatePolicies: running policy", "repo", repo.GetFullName(), "policy_path", policyPath)
		// Explicitly reset steps to make things readable
		processor := policyManager.NewPolicyProcessor(
			l.logger,
			map[string]string{
				"provider":     "github",
				"type":         "repository",
				"repository":   repo.GetName(),
				"organization": repo.GetOwner().GetLogin(),
			},
			subjects,
			components,
			inventory,
			actors,
			activities,
			l.policyData,
		)
		if l.logger.IsTrace() {
			if inputJSON, jsonErr := json.Marshal(data); jsonErr == nil {
				l.logger.Trace("EvaluatePolicies: policy input", "policy_path", policyPath, "input", string(inputJSON))
			} else {
				l.logger.Trace("EvaluatePolicies: failed to marshal policy input", "policy_path", policyPath, "error", jsonErr)
			}
		}
		evidence, err := processor.GenerateResults(ctx, policyPath, data)
		l.logger.Debug("EvaluatePolicies: policy result", "policy_path", policyPath, "evidence_count", len(evidence), "error", err)
		evidences = slices.Concat(evidences, evidence)
		if err != nil {
			accumulatedErrors = errors.Join(accumulatedErrors, err)
		}
	}

	appendEvidenceLink(evidences, repositorySecurityLink(repo))
	l.logger.Info("collected evidence", "count", len(evidences))

	return evidences, accumulatedErrors
}

func (l *DependabotPlugin) EvaluateGranularPolicies(ctx context.Context, repo *github.Repository, alert *github.DependabotAlert, req *proto.EvalRequest, policyContext *granularPolicyContext) ([]*proto.Evidence, error) {
	var accumulatedErrors error

	labels := buildGranularPolicyLabels(policyContext.labelsBase, alert)
	cveID := labels["cve_id"]

	evidences := make([]*proto.Evidence, 0)
	for _, policyPath := range req.GetPolicyPaths() {
		l.logger.Debug("EvaluateGranularPolicies: running policy", "cve_id", cveID, "repo", repo.GetFullName(), "policy_path", policyPath)
		processor := policyManager.NewPolicyProcessor(
			l.logger,
			labels,
			policyContext.subjects,
			granularComponents,
			policyContext.inventory,
			granularActors,
			granularActivities,
			l.policyData,
		)
		policyInput := granularPolicyInput(alert)
		if l.logger.IsTrace() {
			if inputJSON, jsonErr := json.Marshal(policyInput); jsonErr == nil {
				l.logger.Trace("EvaluateGranularPolicies: policy input", "cve_id", cveID, "policy_path", policyPath, "input", string(inputJSON))
			} else {
				l.logger.Trace("EvaluateGranularPolicies: failed to marshal policy input", "cve_id", cveID, "policy_path", policyPath, "error", jsonErr)
			}
		}
		evidence, err := processor.GenerateResults(ctx, policyPath, policyInput)
		l.logger.Debug("EvaluateGranularPolicies: policy result", "cve_id", cveID, "policy_path", policyPath, "evidence_count", len(evidence), "error", err)
		evidences = slices.Concat(evidences, evidence)
		if err != nil {
			accumulatedErrors = errors.Join(accumulatedErrors, err)
		}
	}

	appendEvidenceLink(evidences, dependabotAlertLink(repo, alert))
	l.logger.Debug("collected granular evidence", "cve_id", cveID, "repo", repo.GetFullName(), "count", len(evidences))

	return evidences, accumulatedErrors
}

func appendEvidenceLink(evidences []*proto.Evidence, link *proto.Link) {
	if link == nil || link.GetHref() == "" {
		return
	}
	for _, evidence := range evidences {
		if evidence == nil {
			continue
		}
		evidence.Links = append(evidence.Links, &proto.Link{
			Href: link.GetHref(),
			Rel:  policyManager.Pointer(link.GetRel()),
			Text: policyManager.Pointer(link.GetText()),
		})
	}
}

func repositorySecurityLink(repo *github.Repository) *proto.Link {
	repositoryURL := repositoryWebURL(repo)
	if repositoryURL == "" {
		return nil
	}
	return &proto.Link{
		Href: fmt.Sprintf("%s/security", repositoryURL),
		Rel:  policyManager.Pointer("reference"),
		Text: policyManager.Pointer("Repository security page"),
	}
}

func dependabotAlertLink(repo *github.Repository, alert *github.DependabotAlert) *proto.Link {
	if alert == nil {
		return nil
	}
	if alert.GetHTMLURL() != "" {
		return &proto.Link{
			Href: alert.GetHTMLURL(),
			Rel:  policyManager.Pointer("reference"),
			Text: policyManager.Pointer("Dependabot alert"),
		}
	}
	if alert.GetNumber() == 0 {
		return nil
	}
	repositoryURL := repositoryWebURL(repo)
	if repositoryURL == "" {
		return nil
	}
	return &proto.Link{
		Href: fmt.Sprintf("%s/security/dependabot/%d", repositoryURL, alert.GetNumber()),
		Rel:  policyManager.Pointer("reference"),
		Text: policyManager.Pointer("Dependabot alert"),
	}
}

func repositoryWebURL(repo *github.Repository) string {
	if repo == nil {
		return ""
	}
	if repo.GetHTMLURL() != "" {
		return strings.TrimRight(repo.GetHTMLURL(), "/")
	}
	if repo.GetFullName() != "" {
		return fmt.Sprintf("https://github.com/%s", repo.GetFullName())
	}
	if repo.GetOwner().GetLogin() != "" && repo.GetName() != "" {
		return fmt.Sprintf("https://github.com/%s/%s", repo.GetOwner().GetLogin(), repo.GetName())
	}
	return ""
}

func newGranularPolicyContext(repo *github.Repository) *granularPolicyContext {
	repositoryIdentifier := fmt.Sprintf("github-repository/%s", repo.GetFullName())
	return &granularPolicyContext{
		labelsBase: map[string]string{
			"provider":     "github",
			"type":         "dependabot",
			"repository":   repo.GetName(),
			"organization": repo.GetOwner().GetLogin(),
		},
		inventory: []*proto.InventoryItem{
			{
				Identifier: repositoryIdentifier,
				Type:       "github-repository",
				Title:      fmt.Sprintf("GitHub Repository [%s]", repo.GetName()),
				Props: []*proto.Property{
					{Name: "name", Value: repo.GetName()},
					{Name: "path", Value: repo.GetFullName()},
					{Name: "organization", Value: repo.GetOwner().GetLogin()},
				},
				Links: []*proto.Link{
					{
						Href: repo.GetURL(),
						Text: policyManager.Pointer("Repository URL"),
					},
				},
				ImplementedComponents: []*proto.InventoryItemImplementedComponent{
					{Identifier: "common-components/github-repository"},
				},
			},
		},
		subjects: []*proto.Subject{
			{
				Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
				Identifier: repositoryIdentifier,
			},
			{
				Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
				Identifier: fmt.Sprintf("github-organization/%s", repo.GetOwner().GetLogin()),
			},
			{
				Type:       proto.SubjectType_SUBJECT_TYPE_COMPONENT,
				Identifier: "common-components/github-repository",
			},
		},
	}
}

func buildGranularPolicyLabels(baseLabels map[string]string, alert *github.DependabotAlert) map[string]string {
	severity := alert.GetSecurityVulnerability().GetSeverity()
	impact := severity
	if severity == "medium" {
		impact = "moderate"
	}

	cvssScoreVal := alert.GetSecurityAdvisory().GetCVSS().GetScore()

	labels := make(map[string]string, len(baseLabels)+6)
	for key, value := range baseLabels {
		labels[key] = value
	}
	labels["cve_id"] = granularAlertIdentifier(alert)
	labels["package_name"] = alert.GetDependency().GetPackage().GetName()
	labels["ecosystem"] = alert.GetDependency().GetPackage().GetEcosystem()
	labels["severity"] = severity
	labels["impact"] = impact
	labels["cvss_score"] = fmt.Sprintf("%.1f", cvssScoreVal)
	return labels
}

func granularAlertIdentifier(alert *github.DependabotAlert) string {
	cveID := alert.GetSecurityAdvisory().GetCVEID()
	if cveID == "" {
		cveID = alert.GetSecurityAdvisory().GetGHSAID()
	}
	return cveID
}

func granularPolicyInput(alert *github.DependabotAlert) []*github.DependabotAlert {
	return []*github.DependabotAlert{alert}
}

// isPermissionError returns true if the error from the GitHub client indicates
// a permissions or visibility issue (e.g., 401/403/404).
func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	var ger *github.ErrorResponse
	if errors.As(err, &ger) {
		if ger.Response != nil {
			switch ger.Response.StatusCode {
			case 401, 403, 404:
				return true
			}
		}
	}
	return false
}

func main() {
	logger := hclog.New(&hclog.LoggerOptions{
		Level:      hclog.Debug,
		JSONFormat: true,
	})

	dependabot := &DependabotPlugin{
		logger: logger,
	}
	// pluginMap is the map of plugins we can dispense.
	logger.Debug("initiating dependabot plugin")

	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: runner.HandshakeConfig,
		Plugins: map[string]goplugin.Plugin{
			"runner": &runner.RunnerV2GRPCPlugin{
				Impl: dependabot,
			},
		},
		GRPCServer: goplugin.DefaultGRPCServer,
	})
}
