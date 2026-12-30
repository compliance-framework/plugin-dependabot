// Package collect has one test, which reads everything once from the emulator behind harness run. That judges the calls:
// with --coverage read it tells what the plugin does not read, such as the last page of a list.
package collect

import (
	"os"
	"testing"

	"github.com/compliance-framework/plugin-dependabot/integration/plugin"
)

func TestCollectEverything(t *testing.T) {
	address := os.Getenv("EMU_URL")
	if address == "" {
		t.Skip("EMU_URL is not set: harness run sets it")
	}
	evidence, err := plugin.Collect(t, map[string]string{
		"base_url":           address,
		"token":              os.Getenv("EMU_TOKEN"),
		"organization":       "example-org",
		"security-team-name": "security",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) == 0 {
		t.Fatal("the plugin sent no evidence")
	}
}
