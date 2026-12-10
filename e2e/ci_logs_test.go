//go:build e2e

package e2e_test

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestE2EFailureArtifactsOnlyUploadGatewayLogs(t *testing.T) {
	raw, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs["e2e"].Steps {
		if !strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			continue
		}
		const gatewayLogs = "${{ runner.temp }}/e2e-logs/TestE2E*.log"
		if step.With["path"] != gatewayLogs {
			t.Errorf("e2e artifact path = %q, want %q", step.With["path"], gatewayLogs)
		}
	}
}
