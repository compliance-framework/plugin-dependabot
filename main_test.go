package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/google/go-github/v94/github"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// mockApiHelper implements runner.ApiHelper for unit tests.
type mockApiHelper struct {
	createEvidenceErr   error
	createEvidenceCalls int
	subjectTemplates    []*proto.SubjectTemplate
}

func (m *mockApiHelper) CreateEvidence(_ context.Context, _ []*proto.Evidence) error {
	m.createEvidenceCalls++
	return m.createEvidenceErr
}

func (m *mockApiHelper) UpsertRiskTemplates(_ context.Context, _ string, _ []*proto.RiskTemplate) error {
	return nil
}

func (m *mockApiHelper) UpsertSubjectTemplates(_ context.Context, templates []*proto.SubjectTemplate) error {
	m.subjectTemplates = append(m.subjectTemplates, templates...)
	return nil
}

// ptr returns a pointer to s, useful for building github objects in tests.
func ptr(s string) *string { return &s }

// DependabotPluginSuite holds shared helpers for all plugin unit tests.
type DependabotPluginSuite struct {
	suite.Suite
}

func TestDependabotPluginSuite(t *testing.T) {
	suite.Run(t, new(DependabotPluginSuite))
}

func (s *DependabotPluginSuite) newPlugin(mode OperationalMode) *DependabotPlugin {
	org := "test-org"
	return &DependabotPlugin{
		logger: hclog.NewNullLogger(),
		parsedConfig: &ParsedConfig{
			Organization:    &org,
			OperationalMode: mode,

			MaxAlertsPerRepository: defaultMaxAlertsPerRepository,
			MaxSecurityTeamMembers: defaultMaxSecurityTeamMembers,
		},
	}
}

func (s *DependabotPluginSuite) newRepo() *github.Repository {
	return &github.Repository{
		Name:     ptr("test-repo"),
		FullName: ptr("test-org/test-repo"),
		HTMLURL:  ptr("https://github.com/test-org/test-repo"),
		Owner: &github.User{
			Login: ptr("test-org"),
			Name:  ptr("test-org"),
		},
		URL: ptr("https://github.com/test-org/test-repo"),
	}
}

func (s *DependabotPluginSuite) newAlert() *github.DependabotAlert {
	return &github.DependabotAlert{}
}

func (s *DependabotPluginSuite) newDetailedAlert(cveID, ghsaID, severity, packageName, ecosystem string, cvssScore *float64) *github.DependabotAlert {
	return &github.DependabotAlert{
		State: ptr("open"),
		Dependency: &github.Dependency{
			Package: &github.VulnerabilityPackage{
				Name:      ptr(packageName),
				Ecosystem: ptr(ecosystem),
			},
		},
		SecurityAdvisory: &github.DependabotSecurityAdvisory{
			CVEID:  ptr(cveID),
			GHSAID: ptr(ghsaID),
			CVSS: &github.AdvisoryCVSS{
				Score: cvssScore,
			},
		},
		SecurityVulnerability: &github.AdvisoryVulnerability{
			Severity: ptr(severity),
		},
	}
}

// --- Init / Eval before Configure ---

func (s *DependabotPluginSuite) TestInit_WithoutConfigureReturnsNotConfigured() {
	plugin := &DependabotPlugin{logger: hclog.NewNullLogger()}
	helper := &mockApiHelper{}

	var (
		resp *proto.InitResponse
		err  error
	)
	require.NotPanics(s.T(), func() {
		resp, err = plugin.Init(&proto.InitRequest{}, helper)
	})

	require.ErrorIs(s.T(), err, errPluginNotConfigured)
	assert.EqualError(s.T(), err, "plugin not configured")
	assert.Nil(s.T(), resp)
	assert.Empty(s.T(), helper.subjectTemplates)
}

func (s *DependabotPluginSuite) TestInit_AfterConfigureUpsertsRepositorySubjectTemplate() {
	plugin := &DependabotPlugin{logger: hclog.NewNullLogger()}
	helper := &mockApiHelper{}

	_, err := plugin.Configure(&proto.ConfigureRequest{Config: map[string]string{
		"token":        "test-token",
		"organization": "test-org",
	}})
	require.NoError(s.T(), err)

	resp, err := plugin.Init(&proto.InitRequest{}, helper)

	require.NoError(s.T(), err)
	assert.NotNil(s.T(), resp)
	require.Len(s.T(), helper.subjectTemplates, 1)
	template := helper.subjectTemplates[0]
	assert.Equal(s.T(), "dependabot-repository", template.GetName())
	assert.Equal(s.T(), proto.SubjectType_SUBJECT_TYPE_COMPONENT, template.GetType())
	assert.Equal(s.T(), []string{"repository", "organization"}, template.GetIdentityLabelKeys())
}

func (s *DependabotPluginSuite) TestEval_WithoutConfigureReturnsNotConfigured() {
	plugin := &DependabotPlugin{logger: hclog.NewNullLogger()}
	helper := &mockApiHelper{}

	var (
		resp *proto.EvalResponse
		err  error
	)
	require.NotPanics(s.T(), func() {
		resp, err = plugin.Eval(&proto.EvalRequest{}, helper)
	})

	require.ErrorIs(s.T(), err, errPluginNotConfigured)
	assert.Equal(s.T(), proto.ExecutionStatus_FAILURE, resp.GetStatus())
	assert.Zero(s.T(), helper.createEvidenceCalls)
}

// --- evalForGranular ---

func (s *DependabotPluginSuite) TestEvalForGranular_NoAlerts() {
	plugin := s.newPlugin(OperationalModeGranular)
	helper := &mockApiHelper{}

	err := plugin.evalForGranular(context.Background(), s.newRepo(), nil, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 0, helper.createEvidenceCalls)
}

func (s *DependabotPluginSuite) TestEvalForGranular_NoPolicyPathsSkipsCreateEvidence() {
	plugin := s.newPlugin(OperationalModeGranular)
	helper := &mockApiHelper{}
	alerts := []*github.DependabotAlert{s.newAlert(), s.newAlert(), s.newAlert()}

	err := plugin.evalForGranular(context.Background(), s.newRepo(), alerts, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 0, helper.createEvidenceCalls)
}

func (s *DependabotPluginSuite) TestEvalForGranular_NoPolicyPathsDoNotSurfaceCreateEvidenceErrors() {
	plugin := s.newPlugin(OperationalModeGranular)
	wantErr := errors.New("api unavailable")
	helper := &mockApiHelper{createEvidenceErr: wantErr}

	err := plugin.evalForGranular(context.Background(), s.newRepo(), []*github.DependabotAlert{s.newAlert()}, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 0, helper.createEvidenceCalls)
}

func (s *DependabotPluginSuite) TestEvalForGranular_NoPolicyPathsSkipAllNoOpApiCalls() {
	plugin := s.newPlugin(OperationalModeGranular)
	helper := &mockApiHelper{createEvidenceErr: errors.New("fail")}
	alerts := []*github.DependabotAlert{s.newAlert(), s.newAlert(), s.newAlert()}

	err := plugin.evalForGranular(context.Background(), s.newRepo(), alerts, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 0, helper.createEvidenceCalls)
}

// --- evalForBundle ---

func (s *DependabotPluginSuite) TestEvalForBundle_CallsCreateEvidenceOnce() {
	plugin := s.newPlugin(OperationalModeBundled)
	helper := &mockApiHelper{}

	// no policy paths → EvaluatePolicies returns empty evidence without invoking OPA
	err := plugin.evalForBundle(context.Background(), s.newRepo(), nil, nil, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 1, helper.createEvidenceCalls)
}

func (s *DependabotPluginSuite) TestEvalForBundle_WithSecurityTeamMembers() {
	plugin := s.newPlugin(OperationalModeBundled)
	helper := &mockApiHelper{}
	members := []*github.User{{Login: ptr("security-bot")}}

	err := plugin.evalForBundle(context.Background(), s.newRepo(), nil, members, nil, &proto.EvalRequest{}, helper)

	require.NoError(s.T(), err)
	assert.Equal(s.T(), 1, helper.createEvidenceCalls)
}

func (s *DependabotPluginSuite) TestEvalForBundle_CreateEvidenceError() {
	plugin := s.newPlugin(OperationalModeBundled)
	wantErr := errors.New("api unavailable")
	helper := &mockApiHelper{createEvidenceErr: wantErr}

	err := plugin.evalForBundle(context.Background(), s.newRepo(), nil, nil, nil, &proto.EvalRequest{}, helper)

	require.ErrorIs(s.T(), err, wantErr)
}

func (s *DependabotPluginSuite) TestBuildGranularPolicyLabels_UsesGHSAFallbackAndMapsMediumToModerate() {
	repo := s.newRepo()
	policyContext := newGranularPolicyContext(repo)
	score := 7.23
	alert := s.newDetailedAlert("", "GHSA-123", "medium", "openssl", "gomod", &score)

	labels := buildGranularPolicyLabels(policyContext.labelsBase, alert)

	assert.Equal(s.T(), "GHSA-123", labels["cve_id"])
	assert.Equal(s.T(), "moderate", labels["impact"])
	assert.Equal(s.T(), "7.2", labels["cvss_score"])
	assert.Equal(s.T(), "test-repo", labels["repository"])
	assert.Equal(s.T(), "test-org", labels["organization"])
}

func (s *DependabotPluginSuite) TestBuildGranularPolicyLabels_UsesCVEDefaultsAndGitHubBranding() {
	repo := s.newRepo()
	policyContext := newGranularPolicyContext(repo)
	alert := s.newDetailedAlert("CVE-2026-0001", "GHSA-ignored", "critical", "lodash", "npm", nil)

	labels := buildGranularPolicyLabels(policyContext.labelsBase, alert)

	assert.Equal(s.T(), "CVE-2026-0001", labels["cve_id"])
	assert.Equal(s.T(), "critical", labels["impact"])
	assert.Equal(s.T(), "0.0", labels["cvss_score"])
	require.Len(s.T(), policyContext.inventory, 1)
	assert.Equal(s.T(), "GitHub Repository [test-repo]", policyContext.inventory[0].GetTitle())
}

func (s *DependabotPluginSuite) TestGranularPolicyInput_WrapsAlertInSingleElementSlice() {
	alert := s.newDetailedAlert("CVE-2026-0002", "GHSA-456", "high", "requests", "pip", nil)

	input := granularPolicyInput(alert)

	require.Len(s.T(), input, 1)
	assert.Same(s.T(), alert, input[0])
}

func (s *DependabotPluginSuite) TestRepositorySecurityLink_UsesRepositorySecurityPage() {
	link := repositorySecurityLink(s.newRepo())

	require.NotNil(s.T(), link)
	assert.Equal(s.T(), "https://github.com/test-org/test-repo/security", link.GetHref())
	assert.Equal(s.T(), "reference", link.GetRel())
	assert.Equal(s.T(), "Repository security page", link.GetText())
}

func (s *DependabotPluginSuite) TestDependabotAlertLink_UsesHTMLURL() {
	alert := s.newDetailedAlert("CVE-2026-0002", "GHSA-456", "high", "requests", "pip", nil)
	alert.HTMLURL = ptr("https://github.com/test-org/test-repo/security/dependabot/7")

	link := dependabotAlertLink(s.newRepo(), alert)

	require.NotNil(s.T(), link)
	assert.Equal(s.T(), "https://github.com/test-org/test-repo/security/dependabot/7", link.GetHref())
	assert.Equal(s.T(), "reference", link.GetRel())
	assert.Equal(s.T(), "Dependabot alert", link.GetText())
}

func (s *DependabotPluginSuite) TestDependabotAlertLink_BuildsNumberFallback() {
	alert := s.newDetailedAlert("CVE-2026-0002", "GHSA-456", "high", "requests", "pip", nil)
	alert.Number = github.Ptr(42)

	link := dependabotAlertLink(s.newRepo(), alert)

	require.NotNil(s.T(), link)
	assert.Equal(s.T(), "https://github.com/test-org/test-repo/security/dependabot/42", link.GetHref())
}

func (s *DependabotPluginSuite) TestAppendEvidenceLink_AddsLinkToEvidence() {
	evidences := []*proto.Evidence{
		{},
		nil,
		{},
	}

	appendEvidenceLink(evidences, repositorySecurityLink(s.newRepo()))

	require.Len(s.T(), evidences[0].GetLinks(), 1)
	assert.Equal(s.T(), "https://github.com/test-org/test-repo/security", evidences[0].GetLinks()[0].GetHref())
	assert.Empty(s.T(), evidences[1].GetLinks())
	require.Len(s.T(), evidences[2].GetLinks(), 1)
	assert.Equal(s.T(), "https://github.com/test-org/test-repo/security", evidences[2].GetLinks()[0].GetHref())
}

func (s *DependabotPluginSuite) TestDependabotAlertStateFilter_IncludesLifecycleStates() {
	assert.Equal(s.T(), "auto_dismissed,dismissed,fixed,open", dependabotAlertStateFilter())
}

func (s *DependabotPluginSuite) TestFetchRepositoryDependabotAlerts_UsesSingleCombinedStateFilter() {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		assert.Equal(s.T(), "/repos/test-org/test-repo/dependabot/alerts", r.URL.Path)
		assert.Equal(s.T(), "auto_dismissed,dismissed,fixed,open", r.URL.Query().Get("state"))
		assert.Equal(s.T(), "100", r.URL.Query().Get("per_page"))
		w.Header().Set("Content-Type", "application/json")
		_, err := w.Write([]byte(`[{"number":1,"state":"fixed"},{"number":2,"state":"dismissed"}]`))
		require.NoError(s.T(), err)
	}))
	defer server.Close()

	baseURL := server.URL + "/"

	plugin := s.newPlugin(OperationalModeBundled)
	var err error
	plugin.githubClient, err = github.NewClient(
		github.WithTransport(server.Client().Transport),
		github.WithURLs(&baseURL, &baseURL),
	)
	require.NoError(s.T(), err)

	alerts, cut, err := plugin.FetchRepositoryDependabotAlerts(context.Background(), s.newRepo())

	require.NoError(s.T(), err)
	require.Len(s.T(), alerts, 2)
	assert.False(s.T(), cut)
	assert.Equal(s.T(), 1, requests)
	assert.Equal(s.T(), "fixed", alerts[0].GetState())
	assert.Equal(s.T(), "dismissed", alerts[1].GetState())
}

func (s *DependabotPluginSuite) TestAdvanceDependabotAlertsPage_UsesAfter() {
	opts := &github.ListAlertsOptions{}

	hasNext := advanceDependabotAlertsPage(opts, &github.Response{After: "after-2"})

	require.True(s.T(), hasNext)
	assert.Equal(s.T(), "after-2", opts.After)
}

func (s *DependabotPluginSuite) TestAdvanceDependabotAlertsPage_UsesCursor() {
	opts := &github.ListAlertsOptions{}

	hasNext := advanceDependabotAlertsPage(opts, &github.Response{Cursor: "cursor-2"})

	require.True(s.T(), hasNext)
	assert.Equal(s.T(), "cursor-2", opts.ListCursorOptions.Cursor)
	assert.Empty(s.T(), opts.ListCursorOptions.Page)
	assert.Zero(s.T(), opts.ListOptions.Page)
}

func (s *DependabotPluginSuite) TestAdvanceDependabotAlertsPage_UsesNextPageToken() {
	opts := &github.ListAlertsOptions{
		ListCursorOptions: github.ListCursorOptions{
			Cursor: "cursor-1",
		},
	}

	hasNext := advanceDependabotAlertsPage(opts, &github.Response{NextPageToken: "page-token-2"})

	require.True(s.T(), hasNext)
	assert.Equal(s.T(), "page-token-2", opts.ListCursorOptions.Page)
	assert.Empty(s.T(), opts.ListCursorOptions.Cursor)
	assert.Zero(s.T(), opts.ListOptions.Page)
}

func (s *DependabotPluginSuite) TestAdvanceDependabotAlertsPage_UsesNextPageNumber() {
	opts := &github.ListAlertsOptions{
		ListCursorOptions: github.ListCursorOptions{
			Cursor: "cursor-1",
			Page:   "page-token-1",
		},
	}

	hasNext := advanceDependabotAlertsPage(opts, &github.Response{NextPage: 2})

	require.True(s.T(), hasNext)
	assert.Equal(s.T(), 2, opts.ListOptions.Page)
	assert.Empty(s.T(), opts.ListCursorOptions.Page)
	assert.Empty(s.T(), opts.ListCursorOptions.Cursor)
}

func (s *DependabotPluginSuite) TestAdvanceDependabotAlertsPage_StopsWithoutPaginationMetadata() {
	opts := &github.ListAlertsOptions{}

	hasNext := advanceDependabotAlertsPage(opts, &github.Response{})

	assert.False(s.T(), hasNext)
}

func TestParseBaseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                   "",
		"https://github.example.com/api/v3":  "https://github.example.com/api/v3/",
		"https://github.example.com/api/v3/": "https://github.example.com/api/v3/",
		"http://127.0.0.1:18090":             "http://127.0.0.1:18090/",
	} {
		got, err := parseBaseURL(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got)
	}
	for _, raw := range []string{"github.example.com", "ftp://github.example.com", "https://", "https://user:secret@github.example.com", "https://github.example.com/?a=b"} {
		_, err := parseBaseURL(raw)
		require.Error(t, err, raw)
		assert.NotContains(t, err.Error(), "secret")
	}
}

func TestParseLimit(t *testing.T) {
	for raw, want := range map[string]int{"": 1000, " ": 1000, "1": 1, "250": 250} {
		got, err := parseLimit("max", raw, 1000)
		require.NoError(t, err)
		assert.Equal(t, want, got, "%q", raw)
	}
	for _, raw := range []string{"0", "-1", "1.5", "all"} {
		_, err := parseLimit("max", raw, 1000)
		assert.Error(t, err, "%q", raw)
	}
}

func TestAppendRemarks(t *testing.T) {
	evidences := []*proto.Evidence{{}, {Remarks: ptr("From the policy.")}}
	appendRemarks(evidences, nil)
	assert.Nil(t, evidences[0].Remarks)
	appendRemarks(evidences, []string{"Incomplete."})
	assert.Equal(t, "Incomplete.", evidences[0].GetRemarks())
	assert.Equal(t, "From the policy.\n\nIncomplete.", evidences[1].GetRemarks())
}
