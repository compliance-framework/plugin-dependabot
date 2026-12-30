// Package plugin runs the plugin as the CCF agent does: it builds the program and talks to it over go-plugin.
package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

// Evidence is what the plugin sent of one evaluation of the probe policy.
type Evidence struct {
	Labels map[string]string
	Input  json.RawMessage
}

// Repository is the full name that the labels give.
func (e Evidence) Repository() string { return e.Labels["organization"] + "/" + e.Labels["repository"] }

// Collect configures the plugin, has it collect once, and gives the evidence that it sent, also when it ends with an
// error.
func Collect(t testing.TB, config map[string]string) ([]Evidence, error) {
	t.Helper()
	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  runner.HandshakeConfig,
		Plugins:          runner.PluginMap,
		Cmd:              exec.Command(build(t)),
		Logger:           hclog.New(&hclog.LoggerOptions{Level: hclog.Warn, Output: t.Output()}),
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
	})
	defer client.Kill()
	connection, err := client.Client()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := connection.Dispense("runner")
	if err != nil {
		t.Fatal(err)
	}
	plugin, ok := raw.(runner.RunnerV2)
	if !ok {
		t.Fatalf("the plugin is a %T", raw)
	}

	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		return nil, fmt.Errorf("configure: %w", err)
	}
	sent := &receiver{}
	policies := []string{filepath.Join(root(), "integration", "testdata", "policy")}
	if _, err := plugin.Init(&proto.InitRequest{PolicyPaths: policies}, sent); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	_, err = plugin.Eval(&proto.EvalRequest{PolicyPaths: policies}, sent)
	return sent.evidence, err
}

// receiver stands in the place of the agent.
type receiver struct {
	mu       sync.Mutex
	evidence []Evidence
}

func (r *receiver) CreateEvidence(_ context.Context, all []*proto.Evidence) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range all {
		r.evidence = append(r.evidence, Evidence{Labels: e.GetLabels(), Input: e.GetPolicyEvaluation().GetInput()})
	}
	return nil
}

func (r *receiver) UpsertRiskTemplates(context.Context, string, []*proto.RiskTemplate) error {
	return nil
}

func (r *receiver) UpsertSubjectTemplates(context.Context, []*proto.SubjectTemplate) error {
	return nil
}

var program struct {
	once sync.Once
	path string
	err  error
}

// build builds the plugin of this checkout, once for each test program. The system removes the temporary folder.
func build(t testing.TB) string {
	t.Helper()
	program.once.Do(func() {
		dir, err := os.MkdirTemp("", "plugin-dependabot")
		if err != nil {
			program.err = err
			return
		}
		program.path = filepath.Join(dir, "plugin")
		if out, err := exec.Command("go", "build", "-C", root(), "-o", program.path, ".").CombinedOutput(); err != nil {
			program.err = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if program.err != nil {
		t.Fatal(program.err)
	}
	return program.path
}

// root is the folder of the repo.
func root() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}
